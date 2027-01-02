use catplay_tokio::TcpHelper;
use catplay_util::{AsyncShutdown, EventReconciler, EventSleeper, LazyAsync, deadline, mpsc};
use futures::{FutureExt, StreamExt};
use log::{debug, info, warn};
use std::{collections::BTreeMap, time::{Duration, Instant}};

use crate::{
    audio::{AudioCodec, AudioPlayerBox, AudioRecorderBox, codec::AudioEncoder},
    carplay_tx::{
        AirPlayTransmitterBootstrap, AirPlayTransmitterBootstrapError, AirPlayTransmitterBootstrapSession, AirPlayTransmitterSessionError,
        StreamState, StreamStateError, TeardownGuard, transmitter::AirPlayTransmitterBootstrapStreams,
    },
    cipher::AirPlayStreamEncryption,
    events::CommandPending,
    msg::{
        AudioFormat, AudioType, Command, FeedbackPayload, Setup, StreamDescriptionAudio, StreamDescriptionResponse,
        StreamDescriptionScreen, StreamType,
    },
    rtp::RtpReceiver,
    rtsp_frame::{RtspError, RtspFuture, RtspResult},
    screen::tx::{ScreenTransmitProxy, ScreenTransmitSession, screen_socket_recoverable},
};

type TimedFeedback = (Duration, Option<FeedbackPayload>);
type FeedbackResult = (Instant, RtspResult<TimedFeedback>);

/// Feedback is advisory; a slow reply must not block screen teardown, event handling or SETUP.
#[derive(EventSleeper)]
#[sleep(deadline(self.next))]
struct FeedbackPoll {
    next: Instant,
    #[sleep]
    pending: Option<LazyAsync<FeedbackResult>>,
}

impl FeedbackPoll {
    const INTERVAL: Duration = Duration::from_secs(1);
    const TIMEOUT: Duration = Duration::from_secs(2);

    fn new(now: Instant) -> Self {
        Self { next: now, pending: None }
    }

    fn due(&mut self, now: Instant) -> bool {
        if now < self.next {
            return false;
        }
        // While the future is pending, the deadline remains a harmless bounded wakeup.
        self.next = now + Self::INTERVAL;
        self.pending.is_none()
    }

    fn start(&mut self, now: Instant, future: impl Future<Output = RtspResult<TimedFeedback>> + Send + 'static) {
        debug_assert!(self.pending.is_none());
        self.pending = Some(LazyAsync::new(move || async move { (now, future.await) }));
    }

    fn take(&mut self) -> Option<FeedbackResult> {
        let result = self.pending.as_mut()?.take()?;
        self.pending = None;
        Some(result)
    }
}

/// Rate-limit healthy feedback without reducing the poll cadence or hiding a slow reply.
#[derive(Default)]
struct FeedbackDiagnostics {
    last_report: Option<Instant>,
    streams: Option<Vec<(u8, u64)>>,
    failed: bool,
    was_slow: bool,
    samples: u64,
    min_us: u128,
    max_us: u128,
    total_us: u128,
    rates: BTreeMap<(u8, u64), FeedbackRate>,
}

#[derive(Debug, Default, PartialEq)]
struct FeedbackRate {
    count: u64,
    invalid_or_missing: u64,
    min_hz: Option<f32>,
    max_hz: Option<f32>,
}

impl FeedbackRate {
    fn observe(&mut self, rate: Option<f32>) {
        if let Some(rate) = rate.filter(|rate| rate.is_finite() && *rate > 0.0) {
            self.count += 1;
            self.min_hz = Some(self.min_hz.map_or(rate, |min| min.min(rate)));
            self.max_hz = Some(self.max_hz.map_or(rate, |max| max.max(rate)));
        } else {
            self.invalid_or_missing += 1;
        }
    }
}

#[derive(Debug, PartialEq)]
struct FeedbackSummary {
    samples: u64,
    min_us: u128,
    max_us: u128,
    mean_us: u128,
    slow: bool,
    recovered: bool,
    rates: BTreeMap<(u8, u64), FeedbackRate>,
}

impl FeedbackDiagnostics {
    const PERIOD: Duration = Duration::from_secs(10);
    const SLOW: Duration = Duration::from_millis(200);

    fn observe(&mut self, now: Instant, rtt: Duration, payload: Option<&FeedbackPayload>) -> Option<FeedbackSummary> {
        // Sample rates and timestamps change on every poll; only topology is an event.
        let streams = payload.map(|payload| {
            let mut ids: Vec<_> = payload.streams.iter()
                .map(|stream| (stream.stream_type as u8, stream.stream_connection_id)).collect();
            ids.sort_unstable();
            ids
        });
        if let Some(payload) = payload {
            for stream in &payload.streams {
                self.rates.entry((stream.stream_type as u8, stream.stream_connection_id))
                    .or_default().observe(stream.sr);
            }
        }
        let changed = self.streams != streams;
        self.streams = streams;
        let us = rtt.as_micros();
        self.min_us = if self.samples == 0 { us } else { self.min_us.min(us) };
        self.max_us = self.max_us.max(us);
        self.total_us += us;
        self.samples += 1;
        let slow = rtt >= Self::SLOW;
        let recovered = self.failed || self.was_slow && !slow;
        self.failed = false;
        self.was_slow = slow;
        let due = self.last_report.is_none_or(|last| now.duration_since(last) >= Self::PERIOD);
        if !due && !changed && !slow && !recovered {
            return None;
        }
        self.last_report = Some(now);
        let result = FeedbackSummary {
            samples: self.samples,
            min_us: self.min_us,
            max_us: self.max_us,
            mean_us: self.total_us / u128::from(self.samples),
            slow,
            recovered,
            rates: std::mem::take(&mut self.rates),
        };
        self.samples = 0;
        self.min_us = 0;
        self.max_us = 0;
        self.total_us = 0;
        Some(result)
    }
}

#[derive(EventSleeper, EventReconciler, AsyncShutdown)]
#[reconcile_error(AirPlayTransmitterSessionError)]
#[reconcile_func(send_feedback)]
#[reconcile_func(reconcile)]
pub struct AirPlayTransmitterImpl {
    #[sleep]
    #[reconcile]
    #[shutdown]
    streams: AirPlayTransmitterBootstrapStreams,
    #[sleep]
    #[reconcile]
    #[shutdown]
    media: MediaStreams,

    #[sleep]
    teardown_queue: mpsc::UnboundedReceiver<TeardownRequest>,
    teardown_queue_tx: mpsc::UnboundedSender<TeardownRequest>,
    teardown_error: Option<RtspError>,

    #[sleep]
    feedback: FeedbackPoll,
    feedback_diagnostics: FeedbackDiagnostics,
}

#[derive(Clone, Copy, Debug)]
enum TeardownRequest {
    Audio(StreamType),
    Screen(u64),
}

#[derive(EventSleeper, EventReconciler, AsyncShutdown)]
#[reconcile_error(AirPlayTransmitterSessionError)]
#[reconcile_func(reconcile_screen)]
struct MediaStreams {
    command_pending: Option<CommandPending>,

    #[sleep]
    #[shutdown]
    screen: StreamState<TcpHelper<ScreenTransmitSession>>,
    screen_generation: u64,
    screen_fault_logged: bool,
    screen_setup_uncertain: bool,

    #[sleep]
    #[reconcile(|err| AirPlayTransmitterSessionError::StreamDisconnected(self.main_audio.stream_type(), err))]
    #[shutdown]
    main_audio: StreamState<RtpReceiver>,
    #[sleep]
    #[reconcile(|err| AirPlayTransmitterSessionError::StreamDisconnected(self.alt_audio.stream_type(), err))]
    #[shutdown]
    alt_audio: StreamState<RtpReceiver>,
}

impl Default for MediaStreams {
    fn default() -> Self {
        Self {
            command_pending: Default::default(),
            main_audio: StreamState::new(StreamType::MainAudio),
            alt_audio: StreamState::new(StreamType::AltAudio),
            screen: StreamState::new(StreamType::Screen),
            screen_generation: 0,
            screen_fault_logged: false,
            screen_setup_uncertain: false,
        }
    }
}

impl MediaStreams {
    async fn reconcile_screen(&mut self) -> Result<(), AirPlayTransmitterSessionError> {
        match self.screen.reconcile().await {
            Ok(()) => Ok(()),
            Err(StreamStateError::Socket(ref error)) if screen_socket_recoverable(error) => {
                // The proxy for this exact stream observes its socket loss; the
                // control/event/timing channels stay owned by this projection.
                if !self.screen_fault_logged {
                    warn!("Recoverable screen transport failure generation={}: {error}", self.screen_generation);
                    self.screen_fault_logged = true;
                }
                Ok(())
            }
            Err(error) => Err(AirPlayTransmitterSessionError::StreamDisconnected(StreamType::Screen, error)),
        }
    }

    async fn drain_screen_teardown(&mut self) -> Option<RtspResult<()>> {
        let result = self.screen.drain_teardown().await;
        if result.as_ref().is_some_and(Result::is_err) { self.screen_setup_uncertain = true; }
        result
    }

    fn accepts_screen_teardown(&self, generation: u64) -> bool {
        generation == self.screen_generation
    }
}

impl AirPlayTransmitterImpl {
    const TCP_CONN_TIMEOUT_SCREEN: Duration = Duration::from_millis(2000);

    pub fn new(streams: AirPlayTransmitterBootstrapStreams) -> Self {
        let (teardown_queue_tx, teardown_queue) = mpsc::unbounded();

        Self {
            streams,
            media: MediaStreams::default(),
            teardown_queue,
            teardown_queue_tx,
            teardown_error: Default::default(),
            feedback: FeedbackPoll::new(Instant::now()),
            feedback_diagnostics: FeedbackDiagnostics::default(),
        }
    }

    pub async fn connect(bootstrap: AirPlayTransmitterBootstrap) -> Result<Self, AirPlayTransmitterBootstrapError> {
        let b = AirPlayTransmitterBootstrapSession::connect(bootstrap).await?;
        Ok(Self::new(b))
    }

    pub fn raw_streams(&mut self) -> &mut AirPlayTransmitterBootstrapStreams {
        &mut self.streams
    }

    pub fn pop_command(&mut self) -> Option<CommandPending> {
        self.media.command_pending.take()
    }

    pub async fn drain_teardown_queue(&mut self) -> RtspResult<()> {
        // This method is cancel-safe
        let media = &mut self.media;

        loop {
            let client = self.streams.client.clone().unwrap();

            while let Some(request) = self.teardown_queue.next().now_or_never().flatten() {
                debug!("Received from TEARDOWN queue: {request:?}");
                match request {
                    TeardownRequest::Audio(stream_type) => {
                        if let Some(stream) = Self::find_audio_stream(media, stream_type) {
                            stream.teardown_audio(client.clone(), false);
                        }
                    }
                    TeardownRequest::Screen(generation) if media.accepts_screen_teardown(generation) => {
                        media.screen.teardown_screen(client.clone().with_timeout(Duration::from_secs(4)), true);
                    }
                    TeardownRequest::Screen(_) => {}
                }
            }

            let mut drained = false;

            if let Some(result) = media.main_audio.drain_teardown().await {
                result?;
                drained = true;
            }
            if let Some(result) = media.alt_audio.drain_teardown().await {
                result?;
                drained = true;
            }
            if let Some(result) = media.drain_screen_teardown().await {
                result?;
                drained = true;
            }

            if !drained {
                return Ok(());
            }
        }
    }

    pub async fn is_idle(&mut self) -> bool {
        let media = &mut self.media;

        for stream in [&mut media.main_audio, &mut media.alt_audio] {
            if stream.is_connected() {
                return false;
            }
        }

        if media.screen.is_connected() {
            return false;
        }

        true
    }

    fn find_audio_stream(s: &mut MediaStreams, stream_type: StreamType) -> Option<&mut StreamState<RtpReceiver>> {
        Some(match stream_type {
            StreamType::MainAudio | StreamType::MainHighAudio => &mut s.main_audio,
            StreamType::AltAudio => &mut s.alt_audio,
            _ => return None,
        })
    }

    pub fn command(&mut self, cmd: &Command, timeout: Duration) -> RtspResult<RtspFuture> {
        let client = self.streams.client.as_ref().unwrap();
        client.with_timeout(timeout).command_unchecked(cmd)
    }

    pub async fn do_record(&mut self) -> RtspResult<()> {
        let client = self.streams.client.as_ref().unwrap();
        client.record().await
    }

    pub async fn do_setup_audio(
        &mut self,
        mut latency: Duration,
        stream_type: StreamType,
        audio_format: AudioFormat,
        audio_type: AudioType,
        // Player (optional)
        player: Option<AudioPlayerBox<i16>>,
        // Recorder (required)
        recorder: AudioRecorderBox<i16>,
    ) -> RtspResult<TeardownGuard<StreamType>> {
        // Sanity: clamp to 32..2000ms to prevent insane memory allocations
        latency = latency.clamp(Duration::from_millis(32), Duration::from_millis(2000));

        let stream = Self::find_audio_stream(&mut self.media, stream_type).ok_or(RtspError::ProtocolViolationGeneric)?;
        match stream {
            StreamState::Unconnected { .. } => {}
            StreamState::Stream { stream_type, .. } => return Err(RtspError::StreamConflict(*stream_type)),
            StreamState::Teardown { .. } => {
                if let Some(Err(err)) = stream.drain_teardown().await {
                    return Err(err);
                }
            }
        }

        let id = match self.streams.cipher {
            AirPlayStreamEncryption::ChaCha { .. } => rand::random::<u64>().saturating_add(1),
            _ => 0,
        };
        let client = self.streams.client.as_ref().ok_or(RtspError::Unknown)?;

        let mut desc = StreamDescriptionAudio::new(
            id,
            latency,
            stream_type,
            audio_format,
            audio_type,
            None,
            None,
            player.is_some(),
            false,
            true,
        );

        let encoder = RtpReceiver::init_codec_record(&desc)?;
        let _sample_rate = encoder.output_type().sample_rate;
        // AAC-LC media: declare the samples per access unit the encoder produces.
        if stream_type == StreamType::MainHighAudio && encoder.output_type().format == AudioCodec::Mpeg4Aac {
            desc.spf = Some(u64::from(encoder.output_type().frames_per_packet));
        }

        let mut player_pair = None;
        if let Some(player) = player {
            let decoder = RtpReceiver::init_codec(&desc)?;
            player_pair.replace((decoder, player));
        }

        let mut rtp = RtpReceiver::new_tx(
            self.streams.bind_ip,
            self.streams.peer_ip,
            self.streams.cipher,
            &mut desc,
            player_pair,
        )?;
        let setup = Setup::new(&[desc.into()]);

        let guard = Self::create_guard(stream_type, TeardownRequest::Audio(stream_type), self.teardown_queue_tx.clone());

        info!("Audio setup request to send: {setup:?}");

        let resp = client.setup(setup).await?;
        let resp = resp.streams.first().ok_or(RtspError::ProtocolViolationGeneric)?;
        let StreamDescriptionResponse::Audio(resp) = resp else {
            return Err(RtspError::ProtocolViolationGeneric);
        };

        info!("Audio setup response received: {resp:?}");
        // self.feedback_drift.register_stream(resp.stream_connection_id, stream_type, sample_rate);

        rtp.finish_tx(
            self.streams.bind_ip,
            self.streams.peer_ip,
            self.streams.cipher,
            resp,
            (encoder, recorder),
        )?;

        stream.connect(rtp, stream_type, latency);
        Ok(guard)
    }

    fn create_guard<T>(stream: T, request: TeardownRequest, teardown_queue: mpsc::UnboundedSender<TeardownRequest>) -> TeardownGuard<T> {
        TeardownGuard::new(stream, move || {
            debug!("TeardownGuard dropped at {request:?}");
            debug!("Adding TEARDOWN to queue: {request:?}");
            if teardown_queue.unbounded_send(request).is_err() {
                debug!("Failed to add TEARDOWN to queue: {request:?}");
            }
        })
    }

    pub async fn do_setup_video(&mut self, stream_type: StreamType, latency: Duration) -> RtspResult<TeardownGuard<ScreenTransmitProxy>> {
        if stream_type != StreamType::Screen { return Err(RtspError::ProtocolViolation("not a screen stream")); }
        if self.media.screen_setup_uncertain {
            return Err(RtspError::UnexpectedState("Previous screen SETUP outcome unknown; reconnect projection".into()));
        }
        self.drain_teardown_queue().await?;

        loop {
            match &mut self.media.screen {
                StreamState::Unconnected { .. } => break,
                StreamState::Stream { .. } => {
                    let client = self.streams.client.as_ref().ok_or(RtspError::ProtocolViolation("client missing"))?;
                    self.media.screen.teardown_screen(client.clone().with_timeout(Duration::from_secs(4)), true);
                }
                StreamState::Teardown { .. } => {
                    if let Some(result) = self.media.drain_screen_teardown().await {
                        result?;
                    }
                }
            }
        }

        let display = self
            .streams
            .info
            .as_ref()
            .ok_or(RtspError::ProtocolViolation("missing info"))?
            .displays
            .first()
            .ok_or(RtspError::ProtocolViolation("missing display"))?;
        let media_clock = self.streams.media_clock.as_ref().ok_or(RtspError::ProtocolViolation("missing clock"))?;
        let client = self.streams.client.as_ref().ok_or(RtspError::ProtocolViolation("client missing"))?;
        let id = rand::random::<u64>().saturating_add(1);

        let (session, sink) = ScreenTransmitSession::new(
            self.streams.cipher,
            id,
            media_clock.boxed(),
            ScreenTransmitSession::DEFAULT_MAX_PENDING_FRAMES,
            ScreenTransmitSession::DEFAULT_KEEP_ALIVE,
            latency,
        );

        let display_uuid = display.uuid.clone();
        let setup = Setup::new(&[StreamDescriptionScreen::new(id, latency, &display_uuid).into()]);
        let generation = self.media.screen_generation.checked_add(1).ok_or(RtspError::UnexpectedState("screen generation exhausted".into()))?;
        self.media.screen_generation = generation;
        self.media.screen_fault_logged = false;
        let guard = Self::create_guard(sink, TeardownRequest::Screen(generation), self.teardown_queue_tx.clone());

        // If the response is lost, the peer may already have accepted this SETUP.
        // Fence subsequent attempts until a fresh projection, rather than orphaning
        // a receiver stream by issuing overlapping transactions.
        self.media.screen_setup_uncertain = true;
        info!("Sending screen SETUP: {setup:?}");
        let resp = client.with_timeout(Duration::from_secs(4)).setup(setup).await?;
        let resp = resp.streams.first().ok_or(RtspError::ProtocolViolation("invalid SETUP response"))?;
        let StreamDescriptionResponse::Screen(resp) = resp else {
            return Err(RtspError::ProtocolViolation("invalid SETUP response #2"));
        };
        info!("Screen setup response received: {resp:?}");

        let mut video_ip = self.streams.peer_ip;
        video_ip.set_port(resp.data_port);

        // TODO: await connection and reconcile it with media stream state lifecycle.
        let socket = TcpHelper::connect_timeout(video_ip, Self::TCP_CONN_TIMEOUT_SCREEN, session)?;
        self.media.screen.connect_with_uuid(socket, latency, display_uuid);
        self.media.screen_setup_uncertain = false;

        Ok(guard)
    }

    fn handle_feedback_payload(&mut self, payload: Option<FeedbackPayload>, rtt: Duration) {
        let Some(summary) = self.feedback_diagnostics.observe(Instant::now(), rtt, payload.as_ref()) else {
            return;
        };
        let streams = payload.as_ref().map(|payload| &payload.streams);
        let level = if summary.slow { log::Level::Warn } else { log::Level::Info };
        log::log!(level,
            "Receiver stream feedback request_to_response_ms={} samples={} min_us={} max_us={} mean_us={} recovered={} streams={:?} rate_windows_by_type_id={:?}",
            rtt.as_millis(), summary.samples, summary.min_us, summary.max_us, summary.mean_us, summary.recovered, streams, summary.rates,
        );
    }

    async fn send_feedback(&mut self) -> Result<(), AirPlayTransmitterSessionError> {
        let now = Instant::now();
        if let Some((started, result)) = self.feedback.take() {
            match result {
                Ok((elapsed, payload)) => self.handle_feedback_payload(payload, elapsed),
                Err(err) => {
                    self.feedback_diagnostics.failed = true;
                    warn!(
                        "RTSP /feedback failure observed after {} ms (UDP keep-alive enabled={}): {err:?}",
                        started.elapsed().as_millis(),
                        self.streams.keep_alive.is_some()
                    );
                }

            }
        }

        if self.feedback.due(now) && !self.is_idle().await {
            debug!("Sending /feedback");
            let client = self.streams.client.as_ref().unwrap().with_timeout(FeedbackPoll::TIMEOUT);
            self.feedback.start(now, async move { client.feedback_payload_timed().await });
        }

        Ok(())
    }

    async fn reconcile(&mut self) -> Result<(), AirPlayTransmitterSessionError> {
        if let Some(err) = self.teardown_error.as_ref() {
            return Err(AirPlayTransmitterSessionError::Teardown(err.clone()));
        }

        if let Some(Err(err)) = self.drain_teardown_queue().now_or_never() {
            self.teardown_error.replace(err.clone());
            return Err(AirPlayTransmitterSessionError::Teardown(err));
        }

        // Only consume one command per reconcile() to ensure fairness
        if self.media.command_pending.is_none()
            && let Some(cmd) = self.streams.cmd_drain.as_mut().and_then(|drain| drain.pop())
        {
            debug!("Saving command for pickup: {cmd:?}");
            self.media.command_pending.replace(cmd);
        }

        Ok(())
    }
}


#[cfg(test)]
mod feedback_tests {
    use super::*;
    use crate::rtsp_frame::{HttpStatus, RtspMethod, RtspQueue, RtspRequest, RtspResponse};

    #[tokio::test]
    async fn screen_tcp_eof_is_scoped_and_does_not_busy_loop() {
        use crate::{clock::MediaClockSession, screen::tx::ScreenTransmitSink};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (session, sink) = ScreenTransmitSession::new(
            AirPlayStreamEncryption::ChaCha { shared_secret: [7; 32] }, 1,
            Box::new(MediaClockSession::new()), 3, Duration::from_secs(1), Duration::ZERO,
        );
        let socket = TcpHelper::connect_timeout(listener.local_addr().unwrap(), Duration::from_secs(1), session).unwrap();
        let mut terminal = socket.subscribe_status();
        let mut media = MediaStreams::default();
        media.screen.connect_with_uuid(socket, Duration::ZERO, "test-display".into());
        let (peer, _) = listener.accept().await.unwrap();
        drop(peer);
        tokio::time::timeout(Duration::from_secs(1), terminal.wait_for(|status| matches!(status, catplay_tokio::TcpState::Eof(_)))).await.unwrap().unwrap();
        assert!(sink.is_closed());
        assert!(sink.recoverable_socket_failure());
        assert!(media.reconcile_screen().await.is_ok());
        assert!(media.screen_fault_logged);
        // The previous event can be consumed once. A terminal socket must
        // not keep waking the still-live control task.
        assert!(media.screen.sleep().await.is_some());
        assert!(tokio::time::timeout(Duration::from_millis(30), media.screen.sleep()).await.is_err());
        assert!(media.reconcile_screen().await.is_ok());
    }

    #[tokio::test]
    async fn ambiguous_teardown_timeout_fences_later_setup() {
        let (queue, mut drain) = RtspQueue::new();
        let request = queue.request_timeout(RtspRequest::new(RtspMethod::Teardown, "/screen"), Duration::from_millis(5));
        let sent = drain.drain();
        assert_eq!(sent.len(), 1);
        let mut imp = AirPlayTransmitterImpl::new(AirPlayTransmitterBootstrapStreams::default());
        imp.media.screen = StreamState::Teardown {
            stream_type: StreamType::Screen,
            task: super::super::teardown_task::TeardownTask::from_test_future(async move { request.await.map(|_| ()) }),
        };
        assert!(matches!(imp.media.drain_screen_teardown().await, Some(Err(RtspError::Timeout))));
        assert!(matches!(imp.media.screen, StreamState::Unconnected { .. }));
        assert!(imp.media.screen_setup_uncertain);
        let result = imp.do_setup_video(StreamType::Screen, Duration::ZERO).await;
        assert!(matches!(result, Err(RtspError::UnexpectedState(_))));
        assert!(drain.drain().is_empty());
    }

    #[test]
    fn stale_screen_guard_cannot_teardown_new_generation() {
        let mut streams = MediaStreams::default();
        streams.screen_generation = 2;
        assert!(!streams.accepts_screen_teardown(1));
        assert!(streams.accepts_screen_teardown(2));
    }

    #[test]
    fn feedback_summary_preserves_poll_statistics_and_reports_slow_recovery() {
        let mut diag = FeedbackDiagnostics::default();
        let now = Instant::now();
        let ms = Duration::from_millis;
        let first = diag.observe(now, ms(3), None).unwrap();
        assert_eq!(first.samples, 1);
        for i in 1..10 {
            assert!(diag.observe(now + Duration::from_secs(i), ms(i + 2), None).is_none());
        }
        let report = diag.observe(now + Duration::from_secs(10), ms(12), None).unwrap();
        assert_eq!(report.samples, 10);
        assert_eq!((report.min_us, report.max_us, report.mean_us), (3000, 12000, 7500));
        assert!(diag.observe(now + Duration::from_secs(11), ms(230), None).unwrap().slow);
        assert!(diag.observe(now + Duration::from_secs(12), ms(4), None).unwrap().recovered);
        diag.failed = true;
        assert!(diag.observe(now + Duration::from_secs(13), ms(4), None).unwrap().recovered);
        assert!(diag.observe(now + Duration::from_secs(14), ms(4), None).is_none());
    }

    #[test]
    fn feedback_topology_changes_report_immediately_but_not_sample_clock_updates() {
        let now = Instant::now();
        let mut diag = FeedbackDiagnostics::default();
        let mut payload = FeedbackPayload::new(&[crate::msg::StreamFeedback {
            sr: Some(48000.0), stream_type: StreamType::MainHighAudio, stream_connection_id: 0,
            sample_time: Some(0), timestamp: None, timestamp_raw_ns: None,
        }]);
        let rtt = Duration::from_millis(3);
        assert!(diag.observe(now, rtt, Some(&payload)).is_some());
        payload.streams[0].sample_time = Some(48000);
        payload.streams[0].sr = Some(47999.0);
        assert!(diag.observe(now + Duration::from_secs(1), rtt, Some(&payload)).is_none());
        payload.streams[0].stream_connection_id = 1;
        assert!(diag.observe(now + Duration::from_secs(2), rtt, Some(&payload)).is_some());
        assert!(diag.observe(now + Duration::from_secs(3), rtt, None).is_some());
    }

    #[test]
    fn feedback_rate_extrema_survive_summary_and_reset() {
        let now = Instant::now();
        let mut diag = FeedbackDiagnostics::default();
        let mut payload = FeedbackPayload::new(&[crate::msg::StreamFeedback {
            sr: Some(48000.0), stream_type: StreamType::MainHighAudio, stream_connection_id: 4,
            sample_time: None, timestamp: None, timestamp_raw_ns: None,
        }]);
        let rtt = Duration::from_millis(3);
        let first = diag.observe(now, rtt, Some(&payload)).unwrap();
        assert_eq!(first.rates.values().next().unwrap().count, 1);
        for (i, rate) in [(1, Some(47940.0)), (2, Some(48060.0)), (3, None)] {
            payload.streams[0].sr = rate;
            assert!(diag.observe(now + Duration::from_secs(i), rtt, Some(&payload)).is_none());
        }
        payload.streams[0].sr = Some(48000.0);
        let report = diag.observe(now + Duration::from_secs(10), rtt, Some(&payload)).unwrap();
        let rate = report.rates.values().next().unwrap();
        assert_eq!((rate.count, rate.invalid_or_missing, rate.min_hz, rate.max_hz),
            (3, 1, Some(47940.0), Some(48060.0)));
        let report = diag.observe(now + Duration::from_secs(20), rtt, Some(&payload)).unwrap();
        assert_eq!(report.rates.values().next().unwrap().min_hz, Some(48000.0));
    }

    #[tokio::test]
    async fn pending_feedback_does_not_block_or_consume_control_responses() {
        let (queue, mut drain) = RtspQueue::new();
        let now = Instant::now();
        let mut poll = FeedbackPoll::new(now);
        assert!(poll.due(now));
        let request = queue.request_timeout(RtspRequest::new(RtspMethod::Post, "/feedback"), FeedbackPoll::TIMEOUT);
        poll.start(now, async move { request.await.map(|_| (Duration::ZERO, None)) });
        assert!(!poll.due(now + FeedbackPoll::INTERVAL));
        assert!(poll.take().is_none());

        // A SETUP/TEARDOWN response is routed by CSeq even while feedback is unanswered.
        let control = queue.request(RtspRequest::new(RtspMethod::Post, "/control"));
        let sent = drain.drain();
        assert_eq!(sent.len(), 2);
        drain.feed(RtspResponse::new(sent[1].cseq, HttpStatus::Ok));
        assert_eq!(control.await.unwrap().status, HttpStatus::Ok);
        assert!(poll.take().is_none());
        drain.feed(RtspResponse::new(sent[0].cseq, HttpStatus::Ok));
        poll.sleep().await;
        assert!(poll.take().unwrap().1.is_ok());
        assert!(poll.due(now + FeedbackPoll::INTERVAL * 2));
    }

    #[tokio::test]
    async fn timed_out_feedback_cannot_complete_the_new_control_request() {
        let (queue, mut drain) = RtspQueue::new();
        let now = Instant::now();
        let mut poll = FeedbackPoll::new(now);
        assert!(poll.due(now));
        let stale = queue.request_timeout(RtspRequest::new(RtspMethod::Post, "/feedback"), Duration::from_millis(5));
        poll.start(now, async move { stale.await.map(|_| (Duration::ZERO, None)) });
        let sent = drain.drain();
        poll.sleep().await;
        assert!(matches!(poll.take().unwrap().1, Err(RtspError::Timeout)));

        let control = queue.request(RtspRequest::new(RtspMethod::Post, "/control"));
        let next = drain.drain();
        drain.feed(RtspResponse::new(sent[0].cseq, HttpStatus::Ok));
        assert_eq!(queue.size(), 1);
        drain.feed(RtspResponse::new(next[0].cseq, HttpStatus::Ok));
        assert!(control.await.is_ok());
    }

}
