use std::time::{Duration, Instant};

/// Counts bytes accepted by the local TCP socket, not necessarily sent on the
/// network or received/decoded by the peer.
#[derive(Debug, Clone, Copy)]
pub struct TcpWriteDiagnostics {
    pub interval: Duration,
    pub kernel_written_bytes: u64,
    pub kernel_written_delta: u64,
    pub last_kernel_write_age: Option<Duration>,
    pub userspace_pending_bytes: usize,
    pub tcp_info: Option<TcpInfo>,
    pub final_sample: bool,
}

/// Linux TCP_INFO fields. A missing field is None, never a guessed zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInfo {
    pub returned_len: usize,
    pub rtt_us: Option<u32>,
    pub unacked_segments: Option<u32>,
    pub total_retransmits: Option<u32>,
    pub bytes_acked: Option<u64>,
    pub notsent_bytes: Option<u32>,
    pub peer_window_bytes: Option<u32>,
}

pub(crate) struct TcpWriteTracker {
    interval: Duration,
    last_sample_at: Instant,
    last_sample_bytes: u64,
    last_write_at: Option<Instant>,
}

impl TcpWriteTracker {
    pub(crate) fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_sample_at: Instant::now(),
            last_sample_bytes: 0,
            last_write_at: None,
        }
    }

    pub(crate) fn on_progress(&mut self) {
        self.last_write_at = Some(Instant::now());
    }

    pub(crate) fn due(&self, now: Instant, final_sample: bool) -> bool {
        final_sample || now.duration_since(self.last_sample_at) >= self.interval
    }

    pub(crate) fn sample(
        &mut self,
        now: Instant,
        kernel_written_bytes: u64,
        userspace_pending_bytes: usize,
        tcp_info: Option<TcpInfo>,
        final_sample: bool,
    ) -> TcpWriteDiagnostics {
        let sample = TcpWriteDiagnostics {
            interval: now.duration_since(self.last_sample_at),
            kernel_written_bytes,
            kernel_written_delta: kernel_written_bytes.saturating_sub(self.last_sample_bytes),
            last_kernel_write_age: self.last_write_at.map(|last| now.saturating_duration_since(last)),
            userspace_pending_bytes,
            tcp_info,
            final_sample,
        };
        self.last_sample_at = now;
        self.last_sample_bytes = kernel_written_bytes;
        sample
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_tcp_info(bytes: &[u8]) -> TcpInfo {
    // Stable Linux UAPI struct tcp_info offsets through tcpi_snd_wnd. Android
    // libc does not expose the full struct. Every field is gated on optlen,
    // since older kernels can return shorter structs.
    fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
        Some(u32::from_ne_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?))
    }
    fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
        Some(u64::from_ne_bytes(bytes.get(offset..offset + 8)?.try_into().ok()?))
    }
    TcpInfo {
        returned_len: bytes.len(),
        unacked_segments: u32_at(bytes, 24),
        rtt_us: u32_at(bytes, 68),
        total_retransmits: u32_at(bytes, 100),
        bytes_acked: u64_at(bytes, 120),
        notsent_bytes: u32_at(bytes, 144),
        peer_window_bytes: u32_at(bytes, 228),
    }
}

pub(crate) fn read_tcp_info(stream: &tokio::net::tcp::OwnedWriteHalf) -> Option<TcpInfo> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;

        // Request only the prefix we use. getsockopt copies bytes and
        // reports the number it returned; no alignment or Android libc
        // struct layout assumption is needed.
        let mut buf = [0u8; 232];
        let mut len = buf.len() as libc::socklen_t;
        // SAFETY: the live stream owns the fd, and buf/len are writable
        // for the duration of this call.
        let result = unsafe {
            libc::getsockopt(
                stream.as_ref().as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if result == 0 {
            return buf.get(..len as usize).map(parse_tcp_info);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = stream;
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_kernels_never_report_missing_fields_as_zero() {
        let mut bytes = [0u8; 232];
        bytes[24..28].copy_from_slice(&17u32.to_ne_bytes());
        bytes[68..72].copy_from_slice(&1234u32.to_ne_bytes());
        bytes[100..104].copy_from_slice(&4u32.to_ne_bytes());
        bytes[120..128].copy_from_slice(&9876u64.to_ne_bytes());
        bytes[144..148].copy_from_slice(&32u32.to_ne_bytes());
        let old = parse_tcp_info(&bytes[..104]);
        assert_eq!(old.unacked_segments, Some(17));
        assert_eq!(old.rtt_us, Some(1234));
        assert_eq!(old.total_retransmits, Some(4));
        assert_eq!(old.bytes_acked, None);
        assert_eq!(old.notsent_bytes, None);
        assert_eq!(old.peer_window_bytes, None);
        let current = parse_tcp_info(&bytes);
        assert_eq!(current.bytes_acked, Some(9876));
        assert_eq!(current.notsent_bytes, Some(32));
        // A genuinely zero peer window is distinct from an absent field.
        assert_eq!(current.peer_window_bytes, Some(0));
        assert_eq!(parse_tcp_info(&bytes[..231]).peer_window_bytes, None);
        assert_eq!(parse_tcp_info(&bytes[..121]).bytes_acked, None);
    }

    #[test]
    fn samples_report_progress_and_then_stall_without_resetting_the_total() {
        let mut tracker = TcpWriteTracker::new(Duration::from_secs(2));
        let start = tracker.last_sample_at;
        assert!(!tracker.due(start + Duration::from_secs(1), false));
        tracker.last_write_at = Some(start + Duration::from_secs(1));
        let at = start + Duration::from_secs(2);
        assert!(tracker.due(at, false));
        let sample = tracker.sample(at, 1024, 20, None, false);
        assert_eq!(sample.kernel_written_delta, 1024);
        assert_eq!(sample.last_kernel_write_age, Some(Duration::from_secs(1)));
        let sample = tracker.sample(at + Duration::from_secs(2), 1024, 50, None, true);
        assert_eq!(sample.kernel_written_bytes, 1024);
        assert_eq!(sample.kernel_written_delta, 0);
        assert_eq!(sample.last_kernel_write_age, Some(Duration::from_secs(3)));
        assert_eq!(sample.userspace_pending_bytes, 50);
        assert!(sample.final_sample);
    }
}
