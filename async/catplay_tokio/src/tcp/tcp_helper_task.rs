use std::{io, net::SocketAddr, sync::Arc, time::Instant};

use catplay_util::{EventSleeper, LazyAsync};
use futures::StreamExt;
use log::{debug, trace, warn};
use tokio::{
    io::AsyncWriteExt,
    net::{
        TcpStream as TokioTcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    select,
    sync::{Mutex as TokioMutex, watch},
};
use tokio_util::{codec::FramedRead, sync::CancellationToken};

use super::{BytesMutQueue, TcpBootstrap, TcpSession, TcpSinkBuffer, TcpWriteDiagnostics, tcp_diagnostics::{TcpWriteTracker, read_tcp_info}};
use crate::CItem;

#[derive(Debug, PartialEq, Clone)]
pub enum TcpState<E> {
    Connecting,
    ConnectFailed(E),
    Connected,
    Unwritable,
    Eof(Option<E>),
}

pub struct TcpHelperTask<F: TcpSession> {
    session: Arc<TokioMutex<F>>,
    composites: BytesMutQueue,
    token: CancellationToken,
    state: TcpHelperTaskState<F>,
    sleep_outcome: Option<TcpSleepOutcome<CItem<F::Codec>, F::Error>>,
    ext_status: watch::Sender<TcpState<F::Error>>,
    had_shutdown: bool,
}

enum TcpHelperTaskState<F: TcpSession> {
    Bootstrapping { socket: LazyAsync<io::Result<TokioTcpStream>> },
    Initialized(TcpHelperInitialized<F>),
    Eof,
}

struct TcpHelperInitialized<F: TcpSession> {
    framed: FramedRead<OwnedReadHalf, F::Codec>,
    write: OwnedWriteHalf,
    local_addr: Option<SocketAddr>,
    peer_addr: Option<SocketAddr>,
    kernel_written_total: u64,
    write_diagnostics: Option<TcpWriteTracker>,
}

impl<F: TcpSession> TcpHelperInitialized<F> {
    fn flush_queue(&mut self, composites: &mut BytesMutQueue) -> io::Result<()> {
        let before = self.kernel_written_total;
        let result = TcpSinkBuffer::<F>::flush_queue(&self.write, composites, &mut self.kernel_written_total);
        // A later syscall may fail even if earlier writes in this flush
        // succeeded. Their accepted bytes must still be counted.
        if self.kernel_written_total != before && let Some(tracker) = &mut self.write_diagnostics {
            tracker.on_progress();
        }
        result
    }

    fn diagnostics(&mut self, composites: &BytesMutQueue, final_sample: bool) -> Option<TcpWriteDiagnostics> {
        let tracker = self.write_diagnostics.as_mut()?;
        let now = Instant::now();
        if !tracker.due(now, final_sample) {
            return None;
        }
        Some(tracker.sample(now, self.kernel_written_total, composites.queued_bytes(), read_tcp_info(&self.write), final_sample))
    }
}

enum TcpSleepOutcome<Item, Error> {
    Continue,
    Message(Item),
    Eof,
    Cancelled,
    Error(Error),
}

enum TcpReconcileOutcome {
    Continue,
    Eof,
    Cancelled,
}

impl<F: TcpSession> TcpHelperTask<F> {
    pub fn new(bootstrap: TcpBootstrap, token: CancellationToken, session: F) -> Self {
        let ch = watch::channel(TcpState::Connecting);
        Self {
            session: Arc::new(TokioMutex::new(session)),
            composites: BytesMutQueue::new(),
            token,
            state: TcpHelperTaskState::Bootstrapping {
                socket: LazyAsync::new(move || async move { bootstrap.resolve().await }),
            },
            sleep_outcome: None,
            had_shutdown: false,
            ext_status: ch.0,
        }
    }

    pub fn token(&mut self) -> CancellationToken {
        self.token.clone()
    }

    pub fn state(&mut self) -> watch::Receiver<TcpState<F::Error>> {
        self.ext_status.subscribe()
    }

    pub fn session(&mut self) -> Arc<TokioMutex<F>> {
        self.session.clone()
    }

    pub fn update_state(&mut self, state: TcpState<F::Error>) {
        self.ext_status.send_replace(state);
    }

    pub async fn run(&mut self) {
        let ret = self.work().await;
        let (local_addr, peer_addr) = self.socket_addrs();
        warn!("EOF on TCP socket {:?} -> {:?}! Error: {:?}", local_addr, peer_addr, ret,);
        let err = ret.err();
        let ext_err = err.clone();

        let final_diagnostics = if let TcpHelperTaskState::Initialized(init) = &mut self.state {
            let _ = init.flush_queue(&mut self.composites);
            let sample = init.diagnostics(&self.composites, true);
            let _ret = init.write.shutdown().await;
            // warn!("shutdown() returned {ret:?}");
            sample
        } else {
            None
        };

        // if let Ok((stream, composites)) = self.initialized_and_composites_mut() {
        //     warn!("Starting stream.framed.next() POLL");
        //     let ret = stream.framed.next().await;
        //     warn!("Finished stream.framed.next() POLL {ret:?}");
        // }

        // fd is dropped here
        self.state = TcpHelperTaskState::Eof;

        {
            let mut session = self.session.lock().await;
            if let Some(sample) = final_diagnostics {
                session.on_tcp_write_diagnostics(sample);
            }
            session.on_eof(err).await;
            session.shutdown().await;
            self.had_shutdown = true;
        }
        self.update_state(TcpState::Eof(ext_err));
    }

    async fn work(&mut self) -> Result<(), F::Error> {
        if self.token.is_cancelled() {
            debug!("Returning, because cancel token is active");
            return Ok(());
        }

        loop {
            match self.reconcile().await? {
                TcpReconcileOutcome::Continue => {}
                TcpReconcileOutcome::Eof => {
                    debug!("Observed EOF on TCP socket!");
                    break;
                }
                TcpReconcileOutcome::Cancelled => {
                    debug!("Returning, because cancel token is active");
                    return Ok(());
                }
            }

            self.sleep().await;
        }

        Ok(())
    }

    async fn init_connected(&mut self, socket: TokioTcpStream) -> Result<(), F::Error> {
        let session_arc = self.session.clone();
        let mut session = session_arc.lock().await;

        let local_addr = socket.local_addr().ok();
        let peer_addr = socket.peer_addr().ok();

        if let Some(local_addr) = local_addr {
            session.on_local_addr(local_addr).await?;
        }
        if let Some(peer_addr) = peer_addr {
            session.on_peer_addr(peer_addr).await?;
        }

        session.on_connected().await?;

        let mut stream_std = socket.into_std()?;
        session.init_stream(&mut stream_std)?;

        let stream = TokioTcpStream::from_std(stream_std)?;

        let codec = session.init_codec()?;
        let (read, write) = stream.into_split();
        let framed = FramedRead::new(read, codec);

        self.state = TcpHelperTaskState::Initialized(TcpHelperInitialized {
            framed,
            write,
            local_addr,
            peer_addr,
            kernel_written_total: 0,
            write_diagnostics: session.tcp_write_diagnostics_interval().map(TcpWriteTracker::new),
        });
        Ok(())
    }

    async fn reconcile(&mut self) -> Result<TcpReconcileOutcome, F::Error> {
        if self.token.is_cancelled() {
            return Ok(TcpReconcileOutcome::Cancelled);
        }

        if let Some(outcome) = self.sleep_outcome.take() {
            match outcome {
                TcpSleepOutcome::Continue => {}
                TcpSleepOutcome::Message(msg) => self.on_msg(msg).await?,
                TcpSleepOutcome::Eof => return Ok(TcpReconcileOutcome::Eof),
                TcpSleepOutcome::Cancelled => return Ok(TcpReconcileOutcome::Cancelled),
                TcpSleepOutcome::Error(e) => return Err(e),
            }
        }

        if let TcpHelperTaskState::Bootstrapping { socket } = &mut self.state
            && let Some(socket) = socket.take()
        {
            match socket {
                Ok(socket) => {
                    self.init_connected(socket).await?;
                    self.update_state(TcpState::Connected);
                }
                Err(err) => {
                    let err: F::Error = err.into();
                    self.update_state(TcpState::ConnectFailed(err.clone()));
                    return Err(err);
                }
            }
        }

        if let TcpHelperTaskState::Bootstrapping { .. } = self.state {
            return Ok(TcpReconcileOutcome::Continue);
        }

        let session_arc = self.session.clone();
        let mut session = session_arc.lock().await;
        let (init, composites) = self.initialized_and_composites_mut()?;
        let kernel_written_total = init.write_diagnostics.as_ref().map(|_| init.kernel_written_total);
        let mut out = TcpSinkBuffer::new(composites, init.framed.decoder_mut()).with_kernel_written_total(kernel_written_total);
        let result = session.reconcile(&mut out).await;
        if let Some(sample) = init.diagnostics(composites, false) {
            session.on_tcp_write_diagnostics(sample);
        }
        result?;
        Ok(TcpReconcileOutcome::Continue)
    }

    async fn sleep(&mut self) {
        let token = self.token.clone();
        if token.is_cancelled() {
            self.sleep_outcome = Some(TcpSleepOutcome::Cancelled);
            return;
        }

        match &mut self.state {
            TcpHelperTaskState::Bootstrapping { socket } => {
                select! {
                    _ = token.cancelled() => {
                        self.sleep_outcome = Some(TcpSleepOutcome::Cancelled);
                    }
                    _ = socket.sleep() => {
                        self.sleep_outcome = Some(TcpSleepOutcome::Continue);
                    }
                }
            }
            _ => {
                let session_arc = self.session.clone();
                let mut session = session_arc.lock().await;
                let (init, composites) = match self.initialized_and_composites_mut() {
                    Ok(v) => v,
                    Err(e) => {
                        self.sleep_outcome = Some(TcpSleepOutcome::Error(e));
                        return;
                    }
                };

                let write = &mut init.write;
                let framed = &mut init.framed;
                select! {
                    _ = token.cancelled() => {
                        self.sleep_outcome = Some(TcpSleepOutcome::Cancelled);
                    }
                    _ = write.writable(), if !composites.is_empty() => {
                        if let Err(e) = init.flush_queue(composites) {
                            self.sleep_outcome = Some(TcpSleepOutcome::Error(e.into()));
                            return;
                        }
                        self.sleep_outcome = Some(TcpSleepOutcome::Continue);
                    }
                    result = framed.next() => {
                        match result {
                            Some(Ok(msg)) => self.sleep_outcome = Some(TcpSleepOutcome::Message(msg)),
                            Some(Err(e)) => self.sleep_outcome = Some(TcpSleepOutcome::Error(e.into())),
                            None => self.sleep_outcome = Some(TcpSleepOutcome::Eof),
                        }
                    }
                    Some(_event) = session.sleep() => {
                        self.sleep_outcome = Some(TcpSleepOutcome::Continue);
                    }
                }
            }
        }
    }

    async fn on_msg(&mut self, msg: CItem<F::Codec>) -> Result<(), F::Error> {
        #[cfg(debug_assertions)]
        trace!("Received frame: {msg:?}");

        let session_arc = self.session.clone();
        let mut session = session_arc.lock().await;
        let (init, composites) = self.initialized_and_composites_mut()?;
        let kernel_written_total = init.write_diagnostics.as_ref().map(|_| init.kernel_written_total);
        let mut out = TcpSinkBuffer::new(composites, init.framed.decoder_mut()).with_kernel_written_total(kernel_written_total);
        session.on_msg(&mut out, msg).await
    }

    fn initialized_and_composites_mut(&mut self) -> Result<(&mut TcpHelperInitialized<F>, &mut BytesMutQueue), F::Error> {
        match (&mut self.state, &mut self.composites) {
            (TcpHelperTaskState::Initialized(init), composites) => Ok((init, composites)),
            (TcpHelperTaskState::Bootstrapping { .. }, _) => {
                Err(io::Error::new(io::ErrorKind::WouldBlock, "TCP task still bootstrapping").into())
            }
            (TcpHelperTaskState::Eof, _) => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TCP task reached EOF").into()),
        }
    }

    fn socket_addrs(&self) -> (Option<SocketAddr>, Option<SocketAddr>) {
        match &self.state {
            TcpHelperTaskState::Initialized(init) => (init.local_addr, init.peer_addr),
            TcpHelperTaskState::Bootstrapping { .. } | TcpHelperTaskState::Eof => (None, None),
        }
    }
}
