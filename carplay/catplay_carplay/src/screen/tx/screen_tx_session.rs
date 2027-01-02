use std::{
    collections::VecDeque,
    net::TcpStream,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use catplay_tokio::{CItem, TcpSession, TcpSink, TcpWriteDiagnostics};
use catplay_util::{AsyncShutdown, EventSleeper, EventToken, deadline, event_select, notify::Notify};
use log::{debug, info, trace, warn};

use crate::{
    cipher::AirPlayStreamEncryption,
    clock::{MediaClock, MediaClockBox},
    rtsp_frame::{RtspError, RtspResult},
    screen::{ScreenFrame, ScreenFrameCodec, ScreenSenderStats, tx::screen_tx_proxy::ScreenTransmitProxy},
    video::{AvccConfigExtended, EncodedVideoFrame, Pts},
};

// A failed codec conversion leaves an empty payload. Sending it would mark
// the next frame as decodable even though the receiver has no configuration.
fn video_config(config: &AvccConfigExtended, pts: Instant, clock: &dyn MediaClock) -> RtspResult<ScreenFrame> {
    let frame = ScreenFrame::config(config, pts, clock);
    if frame.data.is_empty() {
        let codec = if config.hevc { "HEVC" } else { "H.264" };
        return Err(RtspError::UnexpectedState(format!("Could not serialize {codec} video configuration")));
    }
    Ok(frame)
}

pub enum ScreenTransmitOp {
    Configure(AvccConfigExtended, Pts),
    Frame(EncodedVideoFrame),
    TransmitterDropped,
}

impl ScreenTransmitOp {
    pub fn is_frame(&self) -> bool {
        matches!(self, ScreenTransmitOp::Frame(_))
    }

    pub fn is_shutdown(&self) -> bool {
        matches!(self, ScreenTransmitOp::TransmitterDropped)
    }

    pub fn is_configure(&self) -> bool {
        matches!(self, ScreenTransmitOp::Configure(..))
    }
}

#[derive(Clone, Copy, Debug)]
struct FrameStamp {
    sequence: u64,
    wire_pts: u64,
    local_pts: Instant,
    wire_bytes: Option<u64>,
    keyframe: bool,
    opening: bool,
}

/// Actual transport evidence sampled on the writer. Neither completion of a
/// kernel write nor a TCP ACK says that the receiver decoded/displayed video.
#[derive(Default, Clone, Copy, Debug)]
pub struct ScreenTransportProgress {
    pub sampled_at: Option<Instant>,
    /// Final TCP sample precedes the EOF callback; it is never health evidence.
    pub terminal: bool,
    pub serialized_frames: u64,
    pub kernel_complete_frames: u64,
    pub kernel_written_bytes: u64,
    pub acked_frames: Option<u64>,
    pub tcp_bytes_acked: Option<u64>,
    pub userspace_pending_bytes: usize,
    pub tcp_notsent_bytes: Option<u32>,
    pub last_kernel_idr_pts: Option<Instant>,
    pub last_acked_idr_pts: Option<Instant>,
}

/// Frame markers carry only timestamps and serialized byte offsets. A full
/// frame is kernel-accepted only when TCP writes have crossed its end offset.
#[derive(Default)]
struct ScreenWriteProgress {
    serialized_frames: u64,
    serialized_video_wire_bytes: u64,
    serialized_config_pts: Option<u64>,
    last_serialized: Option<FrameStamp>,
    last_kernel_frame: Option<FrameStamp>,
    last_kernel_opening: Option<FrameStamp>,
    markers: VecDeque<(u64, FrameStamp)>,
    ack_markers: VecDeque<(u64, FrameStamp)>,
    last_acked: Option<FrameStamp>,
    last_acked_opening: Option<FrameStamp>,
    evicted_markers: u64,
}

impl ScreenWriteProgress {
    // Bounded independently of the video queue. At the normal sample
    // cadence this exceeds the number of frames in an interval.
    const MAX_MARKERS: usize = 512;

    fn serialized(&mut self, start_offset: Option<u64>, end_offset: Option<u64>, wire_pts: u64, local_pts: Instant, keyframe: bool, opening: bool) {
        self.serialized_frames += 1;
        let wire_bytes = end_offset.zip(start_offset).and_then(|(end, start)| end.checked_sub(start));
        self.serialized_video_wire_bytes += wire_bytes.unwrap_or(0);
        let frame = FrameStamp { sequence: self.serialized_frames, wire_pts, local_pts, wire_bytes, keyframe, opening };
        self.last_serialized = Some(frame);
        if let Some(offset) = end_offset {
            if self.markers.len() == Self::MAX_MARKERS {
                self.markers.pop_front();
                self.evicted_markers += 1;
            }
            self.markers.push_back((offset, frame));
        }
    }

    fn observe_kernel_written(&mut self, written: u64) {
        while self.markers.front().is_some_and(|(end, _)| *end <= written) {
            let (offset, frame) = self.markers.pop_front().expect("marker checked above");
            self.last_kernel_frame = Some(frame);
            if frame.opening && frame.keyframe {
                self.last_kernel_opening = Some(frame);
            }
            if self.ack_markers.len() == Self::MAX_MARKERS {
                self.ack_markers.pop_front();
            }
            self.ack_markers.push_back((offset, frame));
        }
    }

    fn observe_tcp_ack(&mut self, acked: u64) {
        // Linux counts the SYN sequence position in bytes_acked; subtract
        // one conservatively, and never treat unavailable metrics as zero.
        let acked = acked.saturating_sub(1);
        while self.ack_markers.front().is_some_and(|(end, _)| *end <= acked) {
            let (_, frame) = self.ack_markers.pop_front().expect("marker checked");
            self.last_acked = Some(frame);
            if frame.opening && frame.keyframe {
                self.last_acked_opening = Some(frame);
            }
        }
    }
}

fn pts_lead_ms(pts: Instant, now: Instant) -> i64 {
    let millis = |duration: Duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX);
    if pts >= now {
        millis(pts.duration_since(now))
    } else {
        -millis(now.duration_since(pts))
    }
}

pub struct ScreenTransmitSession {
    closed: Arc<Mutex<bool>>,

    clock: MediaClockBox,
    cipher: AirPlayStreamEncryption,
    stream_connection_id: u64,

    keep_alive_interval: Duration,
    last_keepalive: Instant,

    pending_ops: Arc<Mutex<VecDeque<ScreenTransmitOp>>>,
    nal_size_len: usize,
    /// Set by a config frame, cleared by the video frame that follows it - see
    /// [`ScreenFrame::mark_opening_frame`].
    opening_frame: bool,
    configured_local_pts: Option<Instant>,
    /// What the next keep-alive reports about the interval it closes.
    frames_since_keepalive: u32,
    bytes_since_keepalive: u64,
    queued_frames_sum: u64,
    queued_frames_samples: u64,

    notify_frame_added: Notify,
    notify_frame_consumed: Notify,
    write_progress: ScreenWriteProgress,
    transport: Arc<Mutex<ScreenTransportProgress>>,
    failure: Arc<Mutex<Option<RtspError>>>,
    next_diagnostic_log: Instant,
    diagnostic_log_bytes: u64,
    diagnostic_log_at: Instant,
}

impl ScreenTransmitSession {
    pub const DEFAULT_MAX_PENDING_FRAMES: usize = 8;
    pub const DEFAULT_KEEP_ALIVE: Duration = Duration::from_millis(1000);
    const NOTSENT_LOWAT: libc::c_int = 32 * 1024;

    pub fn new(
        cipher: AirPlayStreamEncryption,
        stream_connection_id: u64,
        clock: MediaClockBox,
        max_pending_frames: usize,
        keep_alive_interval: Duration,
        stream_latency: Duration,
    ) -> (Self, ScreenTransmitProxy) {
        let pending_ops = Arc::new(Mutex::new(VecDeque::with_capacity(max_pending_frames * 4)));
        let closed = Arc::new(Mutex::new(false));
        let notify_frame_added = Notify::new();
        let notify_frame_consumed = Notify::new();

        let proxy = ScreenTransmitProxy::new(
            stream_latency,
            pending_ops.clone(),
            closed.clone(),
            notify_frame_added.clone(),
            notify_frame_consumed.clone(),
            max_pending_frames,
        );

        let me = Self {
            closed,

            clock,
            cipher,
            stream_connection_id,

            keep_alive_interval,
            last_keepalive: Instant::now(),
            nal_size_len: 4,
            opening_frame: false,
            configured_local_pts: None,
            frames_since_keepalive: 0,
            bytes_since_keepalive: 0,
            queued_frames_sum: 0,
            queued_frames_samples: 0,

            pending_ops,
            notify_frame_added,
            notify_frame_consumed,
            write_progress: ScreenWriteProgress::default(),
            transport: proxy.shared_progress(),
            failure: proxy.shared_failure(),
            next_diagnostic_log: Instant::now() + Duration::from_secs(5),
            diagnostic_log_bytes: 0,
            diagnostic_log_at: Instant::now(),
        };
        (me, proxy)
    }

    fn close(&mut self) {
        *self.closed.lock().unwrap() = true;
        self.notify_frame_consumed.notify();
    }
}

#[async_trait]
impl TcpSession for ScreenTransmitSession {
    type Codec = ScreenFrameCodec;
    type Error = RtspError;

    fn init_codec(&mut self) -> RtspResult<ScreenFrameCodec> {
        let codec = ScreenFrameCodec::new(self.cipher, self.stream_connection_id, false);
        Ok(codec)
    }

    /// Bounds unsent bytes in the kernel, so a slow link backs up into the queue instead.
    fn init_stream(&mut self, stream: &mut TcpStream) -> RtspResult<()> {
        stream.set_nodelay(true)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::fd::AsRawFd;
            let lowat: libc::c_int = Self::NOTSENT_LOWAT;
            // SAFETY: a valid fd and a c_int option the size passed.
            let ret = unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_NOTSENT_LOWAT,
                    (&lowat as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if ret != 0 {
                warn!("TCP_NOTSENT_LOWAT failed: {}", std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    async fn reconcile(&mut self, sink: &mut dyn TcpSink<Self>) -> RtspResult<()> {
        let mut ops = self.pending_ops.lock().unwrap();
        let shutting_down = ops.iter().any(|op| op.is_shutdown());
        let writable = sink.is_writable() || shutting_down;

        if !writable {
            debug!("Skip reconcile, socket unwritable");
            return Ok(());
        }

        // Sampled before the drain: how far behind the sink was when this woke.
        self.queued_frames_sum += ops.iter().filter(|op| op.is_frame()).count() as u64;
        self.queued_frames_samples += 1;

        // A frame at a time: frames left queued are ones the sender can still drop.
        while let Some(elem) = ops.pop_front() {
            if elem.is_frame() && !sink.is_writable() && !shutting_down {
                ops.push_front(elem);
                break;
            }
            match elem {
                ScreenTransmitOp::Configure(config, pts) => {
                    debug!("Writing AVCC config now");
                    let frame = video_config(&config, pts.0, self.clock.as_ref())?;
                    let wire_pts = frame.header.params[0].as_u64();
                    sink.write(frame)?;
                    self.write_progress.serialized_config_pts = Some(wire_pts);
                    self.nal_size_len = config.avcc.nal_size_len;
                    self.opening_frame = true;
                    self.configured_local_pts = Some(pts.0);
                }
                ScreenTransmitOp::Frame(frame) => {
                    trace!("Serializing video frame pts={:?} keyframe={}", frame.pts, frame.is_known_keyframe());
                    let local_pts = frame.pts.0;
                    let keyframe = frame.is_known_keyframe();
                    let mut screen_frame = ScreenFrame::video_proxied(frame, self.nal_size_len, self.clock.as_ref())
                        .map_err(|e| RtspError::UnexpectedState(format!("unexpected failure during NAL serialization: {e:?}")))?;
                    let opening = std::mem::take(&mut self.opening_frame);
                    let configured_idr = opening && self.configured_local_pts.take() == Some(local_pts);
                    if opening {
                        screen_frame.mark_opening_frame();
                    }
                    self.frames_since_keepalive += 1;
                    self.bytes_since_keepalive += screen_frame.data.len() as u64;
                    let wire_pts = screen_frame.header.params[0].as_u64();
                    let start_offset = sink.write_position();
                    sink.write_composite(screen_frame)?;
                    self.write_progress.serialized(start_offset, sink.write_position(), wire_pts, local_pts, keyframe, configured_idr);
                    self.notify_frame_consumed.notify();
                }
                _ => {}
            }
        }

        // Send periodic keep-alives (if outside low-power mode)
        let now = Instant::now();
        if !self.keep_alive_interval.is_zero() && now > self.last_keepalive + self.keep_alive_interval {
            let elapsed = now.duration_since(self.last_keepalive).as_secs_f64().max(f64::MIN_POSITIVE);
            let frames = std::mem::take(&mut self.frames_since_keepalive);
            let stats = ScreenSenderStats {
                tx_usage_avg: std::mem::take(&mut self.bytes_since_keepalive) as f64 / elapsed,
                encoder_current_fps: (frames as f64 / elapsed).round() as u32,
                sent_frames_avg: frames,
                queued_frames_avg: (std::mem::take(&mut self.queued_frames_sum)
                    / std::mem::replace(&mut self.queued_frames_samples, 0).max(1)) as u32,
                loss_avg: 0.0,
            };
            self.last_keepalive = now;
            sink.write(ScreenFrame::keep_alive_with_stats(&stats))?;
        }

        if shutting_down {
            return Err(RtspError::DisconnectNow);
        }

        Ok(())
    }

    fn tcp_write_diagnostics_interval(&self) -> Option<Duration> {
        Some(Duration::from_millis(200))
    }

    fn on_tcp_write_diagnostics(&mut self, sample: TcpWriteDiagnostics) {
        self.write_progress.observe_kernel_written(sample.kernel_written_bytes);
        let now = Instant::now();
        let tcp_bytes_acked = sample.tcp_info.and_then(|tcp| tcp.bytes_acked);
        if let Some(acked) = tcp_bytes_acked {
            self.write_progress.observe_tcp_ack(acked);
        }
        let progress = &self.write_progress;
        *self.transport.lock().unwrap() = ScreenTransportProgress {
            sampled_at: Some(now),
            terminal: sample.final_sample,
            serialized_frames: progress.serialized_frames,
            kernel_complete_frames: progress.last_kernel_frame.map_or(0, |frame| frame.sequence),
            kernel_written_bytes: sample.kernel_written_bytes,
            acked_frames: tcp_bytes_acked.map(|_| progress.last_acked.map_or(0, |frame| frame.sequence)),
            tcp_bytes_acked,
            userspace_pending_bytes: sample.userspace_pending_bytes,
            tcp_notsent_bytes: sample.tcp_info.and_then(|tcp| tcp.notsent_bytes),
            last_kernel_idr_pts: progress.last_kernel_opening.map(|frame| frame.local_pts),
            last_acked_idr_pts: tcp_bytes_acked.and_then(|_| progress.last_acked_opening.map(|frame| frame.local_pts)),
        };
        if !sample.final_sample && now < self.next_diagnostic_log {
            return;
        }
        self.next_diagnostic_log = now + Duration::from_secs(5);
        let elapsed = now.saturating_duration_since(self.diagnostic_log_at);
        let delta = sample.kernel_written_bytes.saturating_sub(self.diagnostic_log_bytes);
        self.diagnostic_log_at = now;
        self.diagnostic_log_bytes = sample.kernel_written_bytes;
        let (queued_frames, queued_configs) = {
            let ops = self.pending_ops.lock().unwrap();
            (
                ops.iter().filter(|op| op.is_frame()).count(),
                ops.iter().filter(|op| op.is_configure()).count(),
            )
        };
        let progress = &self.write_progress;
        let last = progress.last_kernel_frame;
        let timing = self.clock.timing_diagnostics();
        // This separate target is intentionally not the per-frame noisy
        // screen_tx_session target filtered by SlipStream's Android logger.
        // All values are metadata/counters, never video payloads.
        info!(
            target: "catplay_carplay::screen::tx::diagnostics",
            "Screen TCP stream_id={} final={} interval_ms={} queued_frames={} queued_configs={} serialized_frames={} serialized_video_wire_bytes={} kernel_complete_frames={} userspace_pending_bytes={} kernel_written_total={} kernel_written_delta={} last_kernel_write_age_ms={:?} tcp_info_len={:?} tcp_rtt_us={:?} tcp_unacked_segments={:?} tcp_retransmits_total={:?} tcp_bytes_acked={:?} tcp_notsent_bytes={:?} tcp_peer_window_bytes={:?} clock_now_wire_pts={} last_serialized_wire_pts={:?} last_config_wire_pts={:?} last_kernel_frame_wire_pts={:?} last_kernel_frame_wire_bytes={:?} last_kernel_frame_pts_lead_ms_at_sample={:?} last_kernel_frame_keyframe={:?} last_kernel_opening_wire_pts={:?} evicted_frame_markers={} timing_requests={:?} timing_replies_kernel_accepted={:?} last_timing_request_age_ms={:?} last_timing_reply_age_ms={:?}",
            self.stream_connection_id,
            sample.final_sample,
            elapsed.as_millis(),
            queued_frames,
            queued_configs,
            progress.serialized_frames,
            progress.serialized_video_wire_bytes,
            last.map_or(0, |frame| frame.sequence),
            sample.userspace_pending_bytes,
            sample.kernel_written_bytes,
            delta,
            sample.last_kernel_write_age.map(|age| age.as_millis()),
            sample.tcp_info.map(|tcp| tcp.returned_len),
            sample.tcp_info.and_then(|tcp| tcp.rtt_us),
            sample.tcp_info.and_then(|tcp| tcp.unacked_segments),
            sample.tcp_info.and_then(|tcp| tcp.total_retransmits),
            sample.tcp_info.and_then(|tcp| tcp.bytes_acked),
            sample.tcp_info.and_then(|tcp| tcp.notsent_bytes),
            sample.tcp_info.and_then(|tcp| tcp.peer_window_bytes),
            self.clock.encode_local(now).0,
            progress.last_serialized.map(|frame| frame.wire_pts),
            progress.serialized_config_pts,
            last.map(|frame| frame.wire_pts),
            last.and_then(|frame| frame.wire_bytes),
            last.map(|frame| pts_lead_ms(frame.local_pts, now)),
            last.map(|frame| frame.keyframe),
            progress.last_kernel_opening.map(|frame| frame.wire_pts),
            progress.evicted_markers,
            timing.map(|t| t.requests),
            timing.map(|t| t.replies_kernel_accepted),
            timing.and_then(|t| t.last_request_at).map(|at| now.saturating_duration_since(at).as_millis()),
            timing.and_then(|t| t.last_reply_at).map(|at| now.saturating_duration_since(at).as_millis()),
        );
    }

    async fn on_eof(&mut self, status: Option<RtspError>) {
        warn!("Observed EOF on screen socket! {status:?}");
        *self.failure.lock().unwrap() = Some(status.unwrap_or(RtspError::Closed));
        self.close();
    }

    async fn on_msg(&mut self, _sink: &mut dyn TcpSink<Self>, _msg: CItem<Self::Codec>) -> RtspResult<()> {
        Err(RtspError::ProtocolViolationGeneric)
    }
}

impl EventSleeper for ScreenTransmitSession {
    async fn sleep(&mut self) -> Option<EventToken> {
        event_select!(self.notify_frame_added, deadline(Instant::now() + Duration::from_millis(100)))
    }
}

impl AsyncShutdown for ScreenTransmitSession {
    async fn shutdown(&mut self) {}
}

impl Drop for ScreenTransmitSession {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{clock::MediaClockSession, video::AvccConfig};

    #[test]
    fn reject_empty_video_config_before_writing_to_screen() {
        let clock = MediaClockSession::new();
        let mut config = AvccConfigExtended {
            hevc: false,
            avcc: AvccConfig {
                nal_size_len: 4,
                sps_pps: vec![0, 0, 1, 0x67],
            },
            video_latency: Duration::ZERO,
            width: 1920,
            height: 720,
            respect_timestamps: false,
            view: None,
        };
        assert!(matches!(
            video_config(&config, Instant::now(), &clock),
            Err(RtspError::UnexpectedState(_))
        ));
        config.avcc.sps_pps = vec![0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1e, 0x89, 0x8b, 0, 0, 1, 0x68, 0xce];
        assert!(video_config(&config, Instant::now(), &clock).is_ok());
    }

    #[test]
    fn a_partially_written_frame_is_not_kernel_complete() {
        let now = Instant::now();
        let mut progress = ScreenWriteProgress::default();
        progress.serialized(Some(0), Some(1000), 123, now, true, true);
        progress.serialized(Some(1200), Some(3000), 456, now + Duration::from_millis(30), false, false);
        progress.observe_kernel_written(999);
        assert!(progress.last_kernel_frame.is_none());
        progress.observe_kernel_written(2999);
        assert_eq!(progress.last_kernel_frame.unwrap().wire_pts, 123);
        assert_eq!(progress.last_kernel_opening.unwrap().wire_pts, 123);
        progress.observe_kernel_written(3000);
        assert_eq!(progress.last_kernel_frame.unwrap().wire_pts, 456);
        assert_eq!(progress.last_kernel_frame.unwrap().sequence, 2);
        assert_eq!(progress.last_kernel_frame.unwrap().wire_bytes, Some(1800));
        assert_eq!(progress.serialized_video_wire_bytes, 2800);
        assert_eq!(progress.last_kernel_opening.unwrap().wire_pts, 123);
        assert!(progress.markers.is_empty());
    }

    #[test]
    fn configured_idr_requires_complete_kernel_write_and_ack_past_full_wire_end() {
        let pts = Instant::now();
        let mut progress = ScreenWriteProgress::default();
        // Includes prior config, packet headers and framing bytes in the absolute end offset.
        progress.serialized(Some(300), Some(1300), 123, pts, true, true);
        progress.observe_kernel_written(1299);
        progress.observe_tcp_ack(1301);
        assert!(progress.last_acked_opening.is_none());
        progress.observe_kernel_written(1300);
        assert_eq!(progress.last_kernel_opening.unwrap().local_pts, pts);
        progress.observe_tcp_ack(1300); // includes SYN; one data byte remains
        assert!(progress.last_acked_opening.is_none());
        progress.observe_tcp_ack(1301);
        assert_eq!(progress.last_acked_opening.unwrap().local_pts, pts);
    }

    #[test]
    fn diagnostic_markers_remain_bounded_and_pts_lead_has_a_sign() {
        let now = Instant::now();
        let mut progress = ScreenWriteProgress::default();
        for i in 1..=ScreenWriteProgress::MAX_MARKERS + 10 {
            progress.serialized(Some((i as u64 - 1) * 10), Some(i as u64 * 10), i as u64, now, false, false);
        }
        assert_eq!(progress.markers.len(), ScreenWriteProgress::MAX_MARKERS);
        assert_eq!(progress.evicted_markers, 10);
        progress.observe_kernel_written(105);
        assert!(progress.last_kernel_frame.is_none());
        let total = (ScreenWriteProgress::MAX_MARKERS + 10) as u64;
        progress.observe_kernel_written(total * 10);
        assert_eq!(progress.last_kernel_frame.unwrap().sequence, total);
        assert_eq!(pts_lead_ms(now + Duration::from_millis(100), now), 100);
        assert_eq!(pts_lead_ms(now, now + Duration::from_millis(100)), -100);
    }

}
