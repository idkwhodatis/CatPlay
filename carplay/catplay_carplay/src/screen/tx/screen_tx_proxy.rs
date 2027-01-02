use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use catplay_util::{event_select, notify::Notify};
use log::debug;

use crate::{
    screen::tx::{
        screen_tx_session::{ScreenTransmitOp, ScreenTransportProgress},
        screen_tx_sink::{ScreenTransmitError, ScreenTransmitSink},
    },
    rtsp_frame::RtspError,
    video::{AvccConfigExtended, EncodedVideoFrame, Pts},
};
pub struct ScreenTransmitProxy {
    stream_latency: Duration,

    queue: Arc<Mutex<VecDeque<ScreenTransmitOp>>>,
    closed: Arc<Mutex<bool>>,
    notify_frame_added: Notify,
    notify_frame_consumed: Notify,
    max_queued_frames: usize,
    last_config: Option<AvccConfigExtended>,

    needs_keyframe: bool,
    progress: Arc<Mutex<ScreenTransportProgress>>,
    failure: Arc<Mutex<Option<RtspError>>>,
}

impl ScreenTransmitProxy {
    pub fn new(
        stream_latency: Duration,
        queue: Arc<Mutex<VecDeque<ScreenTransmitOp>>>,
        closed: Arc<Mutex<bool>>,
        notify_frame_added: Notify,
        notify_frame_consumed: Notify,
        max_queue: usize,
    ) -> Self {
        Self {
            stream_latency,
            queue,
            closed,
            notify_frame_added,
            notify_frame_consumed,
            max_queued_frames: max_queue,
            last_config: None,
            needs_keyframe: true,
            progress: Arc::new(Mutex::new(ScreenTransportProgress::default())),
            failure: Arc::new(Mutex::new(None)),
        }
    }

    pub(super) fn shared_progress(&self) -> Arc<Mutex<ScreenTransportProgress>> {
        self.progress.clone()
    }

    pub(super) fn shared_failure(&self) -> Arc<Mutex<Option<RtspError>>> {
        self.failure.clone()
    }

    /// Snapshot scoped to this specific screen socket, never inherited by a reopened stream.
    pub fn transport_progress(&self) -> ScreenTransportProgress {
        *self.progress.lock().unwrap()
    }

    pub fn recoverable_socket_failure(&self) -> bool {
        self.failure.lock().unwrap().as_ref().is_some_and(screen_socket_recoverable)
    }
}

/// Only a screen-local TCP disconnect may take the recovery path. Crypto,
/// protocol and authentication errors must still terminate their session.
pub fn screen_socket_recoverable(error: &RtspError) -> bool {
    use std::io::ErrorKind;
    match error {
        RtspError::Closed => true,
        RtspError::Io(error) => matches!(error.kind(),
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted |
            ErrorKind::BrokenPipe | ErrorKind::UnexpectedEof | ErrorKind::NotConnected |
            ErrorKind::TimedOut | ErrorKind::ConnectionRefused),
        _ => false,
    }
}

impl ScreenTransmitSink for ScreenTransmitProxy {
    fn stream_latency(&self) -> Duration {
        self.stream_latency
    }

    fn queue_len(&self) -> usize {
        let ops = self.queue.lock().unwrap();
        ops.iter().filter(|op| op.is_frame()).count()
    }

    fn queue_max(&self) -> usize {
        self.max_queued_frames
    }

    fn is_full(&self) -> bool {
        self.queue_len() > self.queue_max()
    }

    fn is_closed(&self) -> bool {
        *self.closed.lock().unwrap()
    }

    fn push_avcc_config(&mut self, config: AvccConfigExtended, pts: Pts) -> Result<(), ScreenTransmitError> {
        let closed = self.closed.lock().unwrap();
        if *closed {
            return Err(ScreenTransmitError::Closed);
        }

        // Not deduplicated: a config frame goes out for exactly the frames the sender attaches one
        // to, so the sender can answer a receiver that has lost its decoder without this second
        // guessing it.
        let mut ops = self.queue.lock().unwrap();
        ops.push_back(ScreenTransmitOp::Configure(config.clone(), pts));
        self.last_config.replace(config);
        self.notify_frame_added.notify();

        Ok(())
    }

    fn needs_keyframe(&self) -> bool {
        self.needs_keyframe
    }

    async fn push_frame(&mut self, frame: EncodedVideoFrame) -> Result<(), (ScreenTransmitError, EncodedVideoFrame)> {
        if *self.closed.lock().unwrap() {
            return Err((ScreenTransmitError::Closed, frame));
        }

        if self.last_config.is_none() && frame.config.is_none() {
            return Err((ScreenTransmitError::NotConfigured, frame));
        }
        if self.needs_keyframe && !frame.is_known_keyframe() {
            return Err((ScreenTransmitError::NeedsKeyframe, frame));
        }

        loop {
            let overflow = {
                let closed = self.closed.lock().unwrap();
                if *closed { return Err((ScreenTransmitError::Closed, frame)); }
                let mut ops = self.queue.lock().unwrap();
                let queued = ops.iter().filter(|op| op.is_frame()).count();
                if queued <= self.max_queued_frames {
                    // Admit config and the corresponding frame atomically. A cancelled
                    // overflow waiter cannot leave an orphaned opening config on wire.
                    if let Some(config) = frame.config.clone() {
                        ops.push_back(ScreenTransmitOp::Configure(config.clone(), frame.pts));
                        self.last_config = Some(config);
                    }
                    ops.push_back(ScreenTransmitOp::Frame(frame));
                    self.notify_frame_added.notify();
                    self.needs_keyframe = false;
                    return Ok(());
                }
                true
            };
            if overflow { event_select!(self.notify_frame_consumed); }
        }
    }
}

impl Drop for ScreenTransmitProxy {
    fn drop(&mut self) {
        debug!("Screen transmitter was dropped!");
        // self.queue.lock().unwrap().push_back(ScreenTransmitOp::TransmitterDropped);
        self.notify_frame_added.notify();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    #[test]
    fn recovery_is_only_for_screen_transport_errors() {
        assert!(screen_socket_recoverable(&RtspError::Closed));
        assert!(screen_socket_recoverable(&std::io::Error::from(std::io::ErrorKind::ConnectionReset).into()));
        assert!(!screen_socket_recoverable(&RtspError::ProtocolViolationGeneric));
        assert!(!screen_socket_recoverable(&RtspError::UnexpectedState("bad config".into())));
    }

    use super::*;
    use crate::video::AvccConfig;

    fn config() -> AvccConfigExtended {
        AvccConfigExtended {
            hevc: true,
            avcc: AvccConfig {
                nal_size_len: 4,
                sps_pps: vec![0, 0, 0, 1, 0x40, 0x01],
            },
            video_latency: Duration::ZERO,
            width: 800,
            height: 1280,
            respect_timestamps: true,
            view: None,
        }
    }

    /// Which keyframes carry a config is the sender's decision - an unchanged one still goes out
    /// when it attaches it, because that is how it answers a `ForceKeyFrame`.
    #[test]
    fn an_unchanged_config_still_goes_out_when_attached() {
        let queue = Arc::new(Mutex::new(VecDeque::new()));
        let mut proxy = ScreenTransmitProxy::new(
            Duration::ZERO,
            queue.clone(),
            Arc::new(Mutex::new(false)),
            Notify::new(),
            Notify::new(),
            8,
        );

        let pts = Pts(Instant::now());
        proxy.push_avcc_config(config(), pts).unwrap();
        proxy.push_avcc_config(config(), pts).unwrap();

        let queued = queue.lock().unwrap().iter().filter(|op| op.is_configure()).count();
        assert_eq!(queued, 2);
    }
}
