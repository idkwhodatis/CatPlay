use crate::rtsp_frame::{RtspError, RtspRequest, RtspResponse, RtspResult};
use catplay_util::{EventSleeper, EventToken, Sleep, event_select, notify::Notify, oneshot, sleep_until};
use log::debug;
use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    mem,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct RtspQueue {
    inner: Arc<Inner>,
}

pub struct RtspDrain {
    inner: Arc<Inner>,
}

type ReceivedResponse = (Instant, RtspResponse);
type RtspSender = oneshot::Sender<RtspResult<ReceivedResponse>>;

struct PendingSend {
    request: RtspRequest,
    advisory_deadline: Option<Instant>,
}

struct FifoPending {
    cseq: u32,
    sender: Option<RtspSender>,
}

struct Inner {
    next_cseq: AtomicU32,

    pending_send: Mutex<Vec<PendingSend>>,
    pending_response: Mutex<BTreeMap<u32, RtspSender>>,
    pending_response_fifo: Mutex<VecDeque<FifoPending>>,

    notify_pending: Notify,
    notify_closed: Notify,

    fifo: bool,
    closed: Mutex<bool>,
}

impl RtspDrain {
    pub fn close(&mut self) {
        let mut closed = self.inner.closed.lock().unwrap();
        if *closed {
            return;
        }

        debug!("RTSP: Closing drain!");
        *closed = true;

        let pending = mem::take(&mut *self.inner.pending_response.lock().unwrap());
        for (_seq, future) in pending {
            let _ = future.send(Err(RtspError::Closed));
        }

        let pending_fifo = mem::take(&mut *self.inner.pending_response_fifo.lock().unwrap());
        for pending in pending_fifo {
            if let Some(future) = pending.sender {
                let _ = future.send(Err(RtspError::Closed));
            }
        }

        self.inner.notify_pending.notify();
    }

    pub fn feed(&self, resp: RtspResponse) {
        self.feed_at(resp, Instant::now());
    }

    fn feed_at(&self, resp: RtspResponse, received_at: Instant) {
        if self.inner.fifo {
            if let Some(mut pending) = self.inner.pending_response_fifo.lock().unwrap().pop_front() {
                if let Some(sender) = pending.sender.take() {
                    let _ = sender.send(Ok((received_at, resp)));
                    debug!("RTSP: fullfilling FIFO promise for cseq={}", pending.cseq);
                } else {
                    debug!("RTSP: consuming FIFO response for dropped cseq={}", pending.cseq);
                }
            } else {
                debug!("RTSP: unexpected FIFO response without pending request");
            }
            return;
        }

        if let Some(cseq) = resp.cseq {
            if let Some(sender) = { self.inner.pending_response.lock().unwrap().remove(&cseq) } {
                let _ = sender.send(Ok((received_at, resp)));
                debug!("RTSP: fullfilling promise for cseq={cseq}");
            } else {
                debug!("RTSP: unexpected response with cseq={cseq} (future was dropped?)");
            }
        } else {
            debug!("RTSP: unexpected response without cseq");
        }
    }

    pub fn drain(&mut self) -> Vec<RtspRequest> {
        let pending = mem::take(&mut *self.inner.pending_send.lock().unwrap());
        let now = Instant::now();
        pending.into_iter().filter_map(|entry| {
            if entry.advisory_deadline.is_some_and(|deadline| now >= deadline) {
                if let Some(cseq) = entry.request.cseq
                    && let Some(sender) = self.inner.pending_response.lock().unwrap().remove(&cseq)
                {
                    let _ = sender.send(Err(RtspError::Timeout));
                }
                None
            } else {
                Some(entry.request)
            }
        }).collect()
    }
}

impl Drop for RtspDrain {
    fn drop(&mut self) {
        self.close()
    }
}

impl EventSleeper for RtspDrain {
    async fn sleep(&mut self) -> Option<EventToken> {
        // Wake up when there is a pending request to be serialized and stored into socket's buffer.
        event_select!(self.inner.notify_pending.clone())
    }
}

impl RtspQueue {
    /// A normal RTSP connection with a remote.
    pub fn new() -> (Self, RtspDrain) {
        Self::create(false)
    }

    /// A special case for the event socket - match responses to requests in FIFO mode
    /// as iPhone does not generate CSeq in response.
    pub fn fifo() -> (Self, RtspDrain) {
        Self::create(true)
    }

    pub fn is_closed(&self) -> bool {
        *self.inner.closed.lock().unwrap()
    }

    pub fn size(&self) -> usize {
        let fifo_size = self
            .inner
            .pending_response_fifo
            .lock()
            .unwrap()
            .iter()
            .filter(|entry| entry.sender.is_some())
            .count();
        let size = self.inner.pending_response.lock().unwrap().len();

        fifo_size + size
    }

    pub fn outgoing_size(&self) -> usize {
        self.inner.pending_send.lock().unwrap().len()
    }

    fn create(fifo: bool) -> (Self, RtspDrain) {
        let inner = Arc::new(Inner {
            next_cseq: AtomicU32::new(0),
            pending_send: Mutex::new(Vec::new()),
            pending_response: Mutex::new(BTreeMap::new()),
            pending_response_fifo: Mutex::new(VecDeque::new()),
            notify_pending: Notify::new(),
            notify_closed: Notify::new(),
            closed: Mutex::new(false),
            fifo,
        });

        (Self { inner: inner.clone() }, RtspDrain { inner })
    }

    pub fn queue(&self, req: RtspRequest, deadline: Option<Instant>) -> (u32, RtspFuture) {
        self.queue_inner(req, deadline, false)
    }

    fn queue_inner(&self, mut req: RtspRequest, deadline: Option<Instant>, advisory: bool) -> (u32, RtspFuture) {
        debug_assert!(!advisory || !self.inner.fifo);
        let closed = self.inner.closed.lock().unwrap();

        let cseq = self.inner.next_cseq.fetch_add(1, Ordering::Relaxed);
        req.cseq.replace(cseq);

        let (tx, rx) = oneshot::channel::<RtspResult<ReceivedResponse>>();
        if !*closed {
            if self.inner.fifo {
                let mut fifo = self.inner.pending_response_fifo.lock().unwrap();
                fifo.push_back(FifoPending { cseq, sender: Some(tx) });
                let mut pending = self.inner.pending_send.lock().unwrap();
                pending.push(PendingSend { request: req, advisory_deadline: if advisory { deadline } else { None } });
            } else {
                self.inner.pending_response.lock().unwrap().insert(cseq, tx);
                let mut pending = self.inner.pending_send.lock().unwrap();
                pending.push(PendingSend { request: req, advisory_deadline: if advisory { deadline } else { None } });
            }

            self.inner.notify_pending.notify();
        } else {
            let _ = tx.send(Err(RtspError::Closed));
        }

        (
            cseq,
            RtspFuture {
                inner: rx,
                cseq,
                parent: self.inner.clone(),
                timeout: None,
                deadline,
                advisory,
            },
        )
    }

    pub fn request_timeout(&self, req: RtspRequest, timeout_: Duration) -> RtspFuture {
        let (_cseq, fut) = self.queue(req, Some(Instant::now() + timeout_));
        fut
    }

    /// Expired advisory CSeq requests can be cancelled before serialization.
    /// Control and FIFO requests retain their existing send-on-drop semantics.
    pub(crate) fn request_advisory_timeout(&self, req: RtspRequest, timeout: Duration) -> RtspFuture {
        self.queue_inner(req, Some(Instant::now() + timeout), true).1
    }

    pub fn request_until(&self, req: RtspRequest, deadline: Instant) -> RtspFuture {
        let (_cseq, fut) = self.queue(req, Some(deadline));
        fut
    }

    pub fn request(&self, req: RtspRequest) -> RtspFuture {
        let (_cseq, fut) = self.queue(req, None);
        fut
    }
}

impl EventSleeper for RtspQueue {
    async fn sleep(&mut self) -> Option<EventToken> {
        // Allow waking up when drain is marked closed
        event_select!(self.inner.notify_closed.clone())
    }
}

pub struct RtspFuture {
    inner: oneshot::Receiver<RtspResult<ReceivedResponse>>,
    cseq: u32,
    parent: Arc<Inner>,
    deadline: Option<Instant>,
    timeout: Option<Sleep>,
    advisory: bool,
}

impl Future for RtspFuture {
    type Output = RtspResult<RtspResponse>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.poll_received(cx).map(|result| result.map(|(_, response)| response))
    }
}

impl RtspFuture {
    pub(crate) async fn received(self) -> RtspResult<ReceivedResponse> {
        let mut future = std::pin::pin!(self);
        std::future::poll_fn(|cx| future.as_mut().poll_received(cx)).await
    }

    fn poll_received(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<RtspResult<ReceivedResponse>> {
        // SAFETY: `this` is used only for field projection. Once `timeout`
        // contains a `Sleep`, it is never moved out or replaced.
        let this = unsafe { self.get_unchecked_mut() };

        if this.timeout.is_none()
            && let Some(deadline) = this.deadline
        {
            this.timeout.replace(sleep_until(deadline));
        }

        let timed_out = if let Some(timeout) = &mut this.timeout {
            // SAFETY: the timeout remains pinned in the enclosing future.
            unsafe { Pin::new_unchecked(timeout) }.poll(cx).is_ready()
        } else {
            false
        };

        // The poll may be delayed by unrelated actor work. Accept only a response
        // actually delivered before the deadline, regardless of when it is observed.
        match Pin::new(&mut this.inner).poll(cx) {
            Poll::Ready(Ok(Ok((received_at, resp)))) => {
                if this.deadline.is_some_and(|deadline| received_at >= deadline) {
                    return Poll::Ready(Err(RtspError::Timeout));
                }
                return Poll::Ready(Ok((received_at, resp)));
            }
            Poll::Ready(Ok(Err(err))) => return Poll::Ready(Err(err)),
            Poll::Ready(Err(_recv_err)) => return Poll::Ready(Err(RtspError::Closed)),
            Poll::Pending => {}
        }

        if timed_out {
            Poll::Ready(Err(RtspError::Timeout))
        } else {
            Poll::Pending
        }
    }
}

impl Drop for RtspFuture {
    fn drop(&mut self) {
        if self.parent.fifo {
            let mut fifo = self.parent.pending_response_fifo.lock().unwrap();
            if let Some(pos) = fifo.iter().position(|entry| entry.cseq == self.cseq) {
                fifo[pos].sender.take();
                debug!("RTSP: FIFO future for cseq={} dropped, keeping response slot", self.cseq);
            }
        } else {
            let mut pending = self.parent.pending_response.lock().unwrap();
            if pending.remove(&self.cseq).is_some() {
                debug!("RTSP: future for cseq={} dropped, cleaning up", self.cseq);
            }
            drop(pending);
            if self.advisory {
                self.parent.pending_send.lock().unwrap().retain(|entry| entry.request.cseq != Some(self.cseq));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtsp_frame::{HttpStatus, RtspMethod};

    #[tokio::test]
    async fn advisory_timeout_cancels_unsent_request_but_not_dropped_commands() {
        let (queue, mut drain) = RtspQueue::new();
        for _ in 0..3 {
            let (_, advisory) = queue.queue_inner(
                RtspRequest::new(RtspMethod::Post, "/feedback"),
                Some(Instant::now() - Duration::from_millis(1)),
                true,
            );
            assert!(matches!(advisory.await, Err(RtspError::Timeout)));
            assert_eq!(queue.outgoing_size(), 0);
            assert_eq!(queue.size(), 0);
        }
        drop(queue.request(RtspRequest::new(RtspMethod::Post, "/untimed")));
        drop(queue.request_timeout(RtspRequest::new(RtspMethod::Post, "/timed-noresp"), Duration::from_secs(5)));
        assert_eq!(queue.size(), 0);
        assert_eq!(drain.drain().iter().map(|req| req.url.as_ref()).collect::<Vec<_>>(), ["/untimed", "/timed-noresp"]);
    }

    #[tokio::test]
    async fn drain_skips_expired_advisory_even_if_its_future_was_never_polled() {
        let (queue, mut drain) = RtspQueue::new();
        let (_, advisory) = queue.queue_inner(
            RtspRequest::new(RtspMethod::Post, "/feedback"),
            Some(Instant::now() - Duration::from_millis(1)),
            true,
        );
        let control = queue.request(RtspRequest::new(RtspMethod::Setup, "/"));
        let requests = drain.drain();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, RtspMethod::Setup);
        assert_eq!(queue.size(), 1);
        assert!(matches!(advisory.await, Err(RtspError::Timeout)));
        drain.feed(RtspResponse::new(requests[0].cseq, HttpStatus::Ok));
        assert!(control.await.is_ok());
    }

    #[tokio::test]
    async fn response_is_judged_at_receipt_instead_of_actor_poll() {
        let (queue, mut drain) = RtspQueue::new();
        let deadline = Instant::now() - Duration::from_millis(1);
        let (early_seq, early) = queue.queue(RtspRequest::new(RtspMethod::Post, "/feedback"), Some(deadline));
        let (late_seq, late) = queue.queue(RtspRequest::new(RtspMethod::Post, "/feedback"), Some(deadline));
        let _ = drain.drain();
        let received_at = deadline - Duration::from_millis(1);
        drain.feed_at(RtspResponse::new(Some(early_seq), HttpStatus::Ok), received_at);
        drain.feed_at(RtspResponse::new(Some(late_seq), HttpStatus::Ok), deadline + Duration::from_millis(1));
        // Both futures first get polled after their deadline.
        let (actual, response) = early.received().await.unwrap();
        assert_eq!(actual, received_at);
        assert_eq!(response.status, HttpStatus::Ok);
        assert!(matches!(late.await, Err(RtspError::Timeout)));
        assert_eq!(queue.size(), 0);
    }

    #[test]
    fn dropped_fifo_future_is_removed_from_pending_queue() {
        let (queue, _drain) = RtspQueue::fifo();

        let fut = queue.request(RtspRequest::new(RtspMethod::Post, "/command"));
        assert_eq!(queue.size(), 1);
        assert_eq!(queue.outgoing_size(), 1);

        drop(fut);
        assert_eq!(queue.size(), 0);
        assert_eq!(queue.outgoing_size(), 1);
    }

    #[tokio::test]
    async fn dropped_fifo_future_response_does_not_complete_next_request() {
        let (queue, mut drain) = RtspQueue::fifo();

        let stale = queue.request(RtspRequest::new(RtspMethod::Post, "/stale"));
        drop(stale);

        let current = queue.request(RtspRequest::new(RtspMethod::Post, "/command"));
        let sent = drain.drain();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].url.as_ref(), "/stale");
        assert_eq!(sent[1].url.as_ref(), "/command");

        drain.feed(RtspResponse::new(None, HttpStatus::Ok));
        assert_eq!(queue.size(), 1);

        drain.feed(RtspResponse::new(None, HttpStatus::Ok));

        let response = current.await.expect("current FIFO response");
        assert_eq!(response.status, HttpStatus::Ok);
        assert_eq!(queue.size(), 0);
    }
}
