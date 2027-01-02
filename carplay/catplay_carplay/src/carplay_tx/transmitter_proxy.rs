use catplay_tokio::TcpState;
use catplay_util::{AbortOnDropHandle, EventReconciler, event_select};
use catplay_util::{mpsc, oneshot};
use futures::future::BoxFuture;
use log::{debug, error};
use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::watch;

use crate::{
    audio::{AudioPlayerBox, AudioRecorderBox},
    carplay_tx::{
        AirPlayRtspClient, AirPlayTransmitter, AirPlayTransmitterBootstrap, AirPlayTransmitterBootstrapError, AirPlayTransmitterImpl,
        AirPlayTransmitterSessionError, TeardownGuard,
    },
    clock::{MediaClockBox, MediaClockProxy},
    events::{CommandPending, CommandQueueDrain},
    modes::AirPlayModeState,
    msg::{AudioFormat, AudioType, Command, InfoMessageResponse, StreamType},
    rtsp_frame::{RtspError, RtspFuture, RtspResult},
    screen::tx::ScreenTransmitProxy,
};

type CallbackType =
    Box<dyn Send + 'static + for<'a> FnOnce(&'a mut AirPlayTransmitterImpl) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>>;

/// Wraps [AirPlayTransmitterImpl] to create an easy to use, reference counted version of the transmitter that can be shared by multiple components.
///
/// All maintainence tasks are handled inside a background task that's alive as long as the last reference is alive.
#[derive(Clone)]
pub struct AirPlayTransmitterProxy {
    task_queue: mpsc::UnboundedSender<CallbackType>,
    cmd_queue: mpsc::SharableReceiverUnbounded<CommandPending>,
    raw_client: AirPlayRtspClient,
    media_clock: MediaClockProxy,
    info: InfoMessageResponse,
    closed: watch::Sender<Option<AirPlayTransmitterSessionError>>,
    task: Arc<Mutex<Option<AbortOnDropHandle<()>>>>,
}

pub type AirPlayTransmitterProxyRef = Arc<AirPlayTransmitterProxy>;

impl AirPlayTransmitterProxy {
    pub fn new(mut transmitter: AirPlayTransmitterImpl) -> AirPlayTransmitterProxyRef {
        let streams = transmitter.raw_streams();
        let raw_client = streams.client.clone().unwrap();
        let media_clock = streams.media_clock.clone().unwrap();
        let info = streams.info.clone().unwrap();

        let (rx, tx) = mpsc::unbounded();
        let (cmd_queue_tx, cmd_queue_rx) = mpsc::unbounded();
        let (closed, _) = watch::channel(None);
        let task = Self::task(transmitter, tx, cmd_queue_tx, closed.clone());
        let task = Arc::new(Mutex::new(Some(catplay_util::spawn(task))));

        Arc::new(Self {
            task_queue: rx,
            cmd_queue: cmd_queue_rx.sharable(),
            raw_client,
            media_clock,
            info,
            closed,
            task,
        })
    }

    pub async fn connect(bootstrap: AirPlayTransmitterBootstrap) -> Result<AirPlayTransmitterProxyRef, AirPlayTransmitterBootstrapError> {
        let b = AirPlayTransmitterImpl::connect(bootstrap).await?;
        Ok(Self::new(b))
    }

    pub async fn task(
        mut imp: AirPlayTransmitterImpl,
        mut task_queue: mpsc::UnboundedReceiver<CallbackType>,
        cmd_queue: mpsc::UnboundedSender<CommandPending>,
        closed: watch::Sender<Option<AirPlayTransmitterSessionError>>,
    ) {
        // CommandQueue is fed by its own TCP task. Detach its drain from
        // the mutable media state so a SETUP/TEARDOWN RTSP wait cannot
        // prevent the peer's inbound command (and its ACK) from progressing.
        let mut commands = imp.raw_streams().cmd_drain.take();
        loop {
            if let Err(err) = imp.reconcile().await {
                error!("Transmitter error: {err:?}");
                closed.send_replace(Some(err));
                return;
            }

            if let Some(cb) = task_queue.take() {
                debug!("Received queued task");
                let streams = imp.raw_streams();
                let rtsp = streams.rtsp.as_ref().map(|s| s.subscribe_status());
                let events = streams.events.as_ref().map(|s| s.subscribe_status());
                let timing = streams.timing.as_ref().map(|s| s.subscribe_status());
                let keep_alive = streams.keep_alive.as_ref().map(|s| s.subscribe_status());
                let fut = (cb)(&mut imp);
                tokio::select! {
                    biased;
                    err = wait_tcp_failure(rtsp) => { closed.send_replace(Some(AirPlayTransmitterSessionError::Disconnected(err))); return; }
                    err = wait_tcp_failure(events) => { closed.send_replace(Some(AirPlayTransmitterSessionError::EventsDisconnected(err))); return; }
                    err = wait_udp_failure(timing) => { closed.send_replace(Some(AirPlayTransmitterSessionError::TimingDisconnected(err))); return; }
                    err = wait_udp_failure(keep_alive) => { closed.send_replace(Some(AirPlayTransmitterSessionError::KeepAliveDisconnected(err))); return; }
                    _ = drive_with_commands(fut, &mut commands, &cmd_queue) => {}
                }
                debug!("Finished queued task");
            }

            if let Some(cmd) = commands.as_ref().and_then(CommandQueueDrain::pop) {
                let _ = cmd_queue.unbounded_send(cmd);
                // There may be another command. Do not wait for a fresh
                // notification after consuming one already-buffered command.
                continue;
            }

            event_select!(task_queue, imp, commands);
            debug!("... wake up");
        }
    }

    fn schedule(&self, cb: impl 'static + Send + for<'a> FnOnce(&'a mut AirPlayTransmitterImpl) -> BoxFuture<'a, ()>) -> Result<(), ()> {
        self.task_queue.unbounded_send(Box::new(cb)).map_err(|_| ())
    }
}

async fn wait_tcp_failure(status: Option<watch::Receiver<TcpState<RtspError>>>) -> RtspError {
    let Some(mut status) = status else { return std::future::pending().await; };
    match status.wait_for(|state| matches!(state, TcpState::ConnectFailed(_) | TcpState::Eof(_))).await {
        Ok(state) => match &*state {
            TcpState::ConnectFailed(err) => err.clone(),
            TcpState::Eof(err) => err.clone().into(),
            _ => RtspError::Closed,
        },
        Err(_) => RtspError::Closed,
    }
}

async fn wait_udp_failure(status: Option<watch::Receiver<Result<(), Option<RtspError>>>>) -> RtspError {
    let Some(mut status) = status else { return std::future::pending().await; };
    match status.wait_for(Result::is_err).await {
        Ok(state) => state.clone().err().flatten().into(),
        Err(_) => RtspError::Closed,
    }
}

/// Independently poll a bounded media transaction and the command drain.
/// No command ACK may depend on the media-side mutable borrow being released.
async fn drive_with_commands<T>(
    transaction: impl Future<Output = T>,
    commands: &mut Option<CommandQueueDrain>,
    queue: &mpsc::UnboundedSender<CommandPending>,
) -> T {
    tokio::pin!(transaction);
    loop {
        tokio::select! {
            biased;
            result = &mut transaction => return result,
            _ = async {
                match commands.as_mut() {
                    Some(drain) => {
                        if let Some(cmd) = drain.pop() {
                            let _ = queue.unbounded_send(cmd);
                        } else {
                            drain.wait().await;
                        }
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
}

impl AirPlayTransmitter for AirPlayTransmitterProxy {
    fn info_cached(&self) -> &InfoMessageResponse {
        &self.info
    }

    async fn closed(&self) -> AirPlayTransmitterSessionError {
        let mut closed = self.closed.subscribe();

        loop {
            if let Some(err) = closed.borrow().clone() {
                return err;
            }
            if closed.changed().await.is_err() {
                return AirPlayTransmitterSessionError::Disconnected(RtspError::Closed);
            }
        }
    }

    async fn shutdown(&self) {
        if self.closed.borrow().is_none() {
            self.closed.send_replace(Some(AirPlayTransmitterSessionError::Disconnected(RtspError::Closed)));
        }

        let handle = self.task.lock().unwrap().take();
        if let Some(handle) = handle {
            handle.abort();
            handle.await.unwrap();
        }
    }

    async fn pop_command(&self) -> Option<CommandPending> {
        let mut cmd_queue = self.cmd_queue.clone();
        event_select!(cmd_queue);
        cmd_queue.take()
    }

    fn media_clock(&self) -> MediaClockBox {
        self.media_clock.boxed()
    }

    fn send_command_noresp(&self, command: &Command, timeout: Duration) -> RtspResult<RtspFuture> {
        self.raw_client.with_timeout(timeout).command_unchecked(command)
    }

    async fn assert_modes(&self, modes: AirPlayModeState) -> RtspResult<()> {
        self.raw_client.assert_modes(modes).await
    }

    async fn setup_screen(&self, latency: Duration) -> RtspResult<TeardownGuard<ScreenTransmitProxy>> {
        let (tx, rx) = oneshot::channel();

        let _ = self.schedule(move |t| {
            Box::pin(async move {
                let _ = tx.send(t.do_setup_video(StreamType::Screen, latency).await);
            })
        });

        match rx.await {
            Err(_) => Err(RtspError::Closed),
            Ok(v) => v,
        }
    }

    async fn setup_audio(
        &self,
        latency: Duration,
        stream_type: StreamType,
        audio_format: AudioFormat,
        audio_type: AudioType,
        // Player (optional)
        player: Option<AudioPlayerBox<i16>>,
        // Recorder (required)
        recorder: AudioRecorderBox<i16>,
    ) -> RtspResult<TeardownGuard<StreamType>> {
        let (tx, rx) = oneshot::channel();

        let _ = self.schedule(move |t| {
            Box::pin(async move {
                let _ = tx.send(t.do_setup_audio(latency, stream_type, audio_format, audio_type, player, recorder).await);
            })
        });

        match rx.await {
            Err(_) => Err(RtspError::Closed),
            Ok(v) => v,
        }
    }

    async fn record(&self) -> RtspResult<()> {
        let (tx, rx) = oneshot::channel();

        let _ = self.schedule(move |t| {
            Box::pin(async move {
                let _ = tx.send(t.do_record().await);
            })
        });

        match rx.await {
            Err(_) => Err(RtspError::Closed),
            Ok(v) => v,
        }
    }

    async fn drain_teardown_queue(&self) -> RtspResult<()> {
        let (tx, rx) = oneshot::channel();

        let _ = self.schedule(move |t| {
            Box::pin(async move {
                let _ = tx.send(t.drain_teardown_queue().await);
            })
        });

        match rx.await {
            Err(_) => Err(RtspError::Closed),
            Ok(v) => v,
        }
    }
}

#[cfg(test)]
mod transport_recovery_tests {
    use super::*;
    use crate::{events::CommandQueue, msg::CommandForceKeyFrame, rtsp_frame::{HttpStatus, RtspMethod, RtspQueue, RtspRequest, RtspResponse}};
    use futures::StreamExt;

    #[tokio::test]
    async fn pending_rtsp_setup_allows_peer_command_ack_before_response() {
        let (rtsp, mut rtsp_drain) = RtspQueue::new();
        let (peer_events, event_drain) = CommandQueue::new();
        let (out, mut incoming) = mpsc::unbounded::<CommandPending>();
        let mut drain = Some(event_drain);
        let request = rtsp.request_timeout(RtspRequest::new(RtspMethod::Setup, "/stream"), Duration::from_secs(1));
        let pending = rtsp_drain.drain();
        assert_eq!(pending.len(), 1);
        let cseq = pending[0].cseq;
        let peer = async {
            // Fake accessory waits for its event ACK before replying to SETUP.
            let response = peer_events.run(Command::ForceKeyFrame(CommandForceKeyFrame {})).await.unwrap().unwrap();
            assert_eq!(response.status, HttpStatus::Ok);
            rtsp_drain.feed(RtspResponse::new(cseq, HttpStatus::Ok));
        };
        let consumer = async {
            let mut command = incoming.next().await.unwrap();
            assert!(matches!(command.command(), Command::ForceKeyFrame(_)));
            command.respond_ok();
        };
        let (response, _, _) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(drive_with_commands(request, &mut drain, &out), peer, consumer)
        }).await.unwrap();
        assert_eq!(response.unwrap().status, HttpStatus::Ok);
    }

    #[tokio::test]
    async fn fatal_control_event_and_timing_watchers_do_not_wait_for_transaction() {
        for initial in [TcpState::Connected, TcpState::Unwritable] {
            let (tx, rx) = watch::channel(initial);
            tx.send_replace(TcpState::Eof(None));
            let result = tokio::time::timeout(Duration::from_millis(100), wait_tcp_failure(Some(rx))).await.unwrap();
            assert!(matches!(result, RtspError::Closed));
        }
        let (tx, rx) = watch::channel(Ok(()));
        let _ = tx.send_replace(Err(None));
        assert!(matches!(tokio::time::timeout(Duration::from_millis(100), wait_udp_failure(Some(rx))).await.unwrap(), RtspError::Closed));
    }
}
