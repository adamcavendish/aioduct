use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::BytesMut;
use http_body::Body;

use crate::error::AioductError;
use crate::mode::{ExecutionMode, SendMode};
use crate::response::ResponseBody;

use super::observation::SseContinuation;
use super::{SseDecoder, SseEvent};

// Shared parsing/reading state; no public Observer type or lifecycle guard.
struct SseCore<B> {
    body: B,
    buf: BytesMut,
    decoder: SseDecoder,
    done: bool,
}

impl<B: Body<Data = bytes::Bytes, Error = AioductError> + Unpin> SseCore<B> {
    fn new(body: B) -> Self {
        Self {
            body,
            buf: BytesMut::new(),
            decoder: SseDecoder::new(),
            done: false,
        }
    }

    fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
        continuation: &mut Option<Box<SseContinuation>>,
    ) -> Poll<Option<Result<SseEvent, AioductError>>> {
        loop {
            let event = if let Some(statistics) = continuation
                .as_mut()
                .and_then(|continuation| continuation.statistics())
            {
                let event = self.decoder.decode_observed(&mut self.buf, statistics);
                statistics.buffered_input_bytes = self.buf.len();
                if matches!(&event, Some(Ok(SseEvent::Message(_)))) {
                    statistics.messages_delivered = statistics.messages_delivered.saturating_add(1);
                }
                event
            } else {
                self.decoder.decode(&mut self.buf)
            };
            if let Some(event) = event {
                if let Err(error) = &event
                    && let Some(continuation) = continuation.as_deref()
                {
                    continuation.error(error);
                }
                return Poll::Ready(Some(event));
            }
            if self.done {
                SseContinuation::end(continuation);
                return Poll::Ready(None);
            }
            match std::task::ready!(Pin::new(&mut self.body).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    // A reliable last-frame fact belongs to HTTP/body, before
                    // SSE parsing/returning buffered messages.
                    if let Some(continuation) = continuation.as_deref_mut()
                        && continuation.observes_body()
                        && self.body.is_end_stream()
                    {
                        continuation.body_complete();
                    }
                    if let Ok(data) = frame.into_data() {
                        self.buf.extend_from_slice(&data);
                        if let Some(statistics) = continuation
                            .as_mut()
                            .and_then(|continuation| continuation.statistics())
                        {
                            statistics.buffered_input_bytes = self.buf.len();
                            statistics.peak_buffered_input_bytes =
                                statistics.peak_buffered_input_bytes.max(self.buf.len());
                        }
                    }
                }
                Some(Err(error)) => {
                    if let Some(continuation) = continuation.as_deref_mut() {
                        continuation.body_error(&error);
                        continuation.error(&error);
                    }
                    return Poll::Ready(Some(Err(error)));
                }
                None => {
                    if let Some(continuation) = continuation.as_deref_mut() {
                        continuation.body_complete();
                    }
                    self.done = true;
                }
            }
        }
    }
}

/// Async iterator over a `text/event-stream` response body, parameterized by
/// [`ExecutionMode`].
///
/// - `SseStream` (default [`SendMode`]) is `Send` and used by poll-based
///   runtimes (`tokio`, `smol`).
/// - `SseStream<LocalMode>` is `!Send` and used by completion-based runtimes
///   (`compio`).
///
/// Obtained via [`Response::into_sse_stream()`](crate::response::Response::into_sse_stream).
pub struct SseStream<M: ExecutionMode = SendMode> {
    core: SseCore<ResponseBody<M>>,
    continuation: Option<Box<SseContinuation>>,
}

/// Future returned by [`SseStream::next`], normally consumed with `.await`.
///
/// - `SseNext<'a>` (default [`SendMode`]) is `Send`.
/// - `SseNext<'a, LocalMode>` is `!Send`:
///
/// ```compile_fail,E0277
/// fn assert_send<T: Send>() {}
/// assert_send::<aioduct::SseNext<'static, aioduct::LocalMode>>();
/// ```
///
/// Fields are private and its layout is not a stable ABI.
#[must_use = "futures do nothing unless polled or awaited"]
pub struct SseNext<'a, M: ExecutionMode = SendMode> {
    stream: &'a mut SseStream<M>,
}

impl<M: ExecutionMode> std::fmt::Debug for SseNext<'_, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SseNext").finish_non_exhaustive()
    }
}

impl<M: ExecutionMode> Future for SseNext<'_, M> {
    type Output = Option<Result<SseEvent, AioductError>>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let stream = &mut *self.get_mut().stream;
        stream.core.poll_next(cx, &mut stream.continuation)
    }
}

impl<M: ExecutionMode> std::fmt::Debug for SseStream<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SseStream").finish()
    }
}

impl<M: ExecutionMode> SseStream<M> {
    pub(crate) fn from_response_body(mut body: ResponseBody<M>) -> Self {
        let continuation = body.take_owner().and_then(SseContinuation::from_owner);
        Self {
            core: SseCore::new(body),
            continuation,
        }
    }

    /// Create a stream with a custom maximum payload size per event.
    /// Pass `0` to disable the limit.
    #[must_use]
    pub fn with_max_payload_size(mut self, max: usize) -> Self {
        self.core.decoder.set_max_payload_size(max);
        self
    }

    /// Returns the next SSE event, or `None` when the stream ends.
    #[allow(clippy::should_implement_trait)] // Async protocol reading, not Iterator.
    pub fn next(&mut self) -> SseNext<'_, M> {
        SseNext { stream: self }
    }
}

#[cfg(test)]
impl SseStream<SendMode> {
    pub(crate) fn new<B: Body<Data = bytes::Bytes, Error = AioductError> + Send + 'static>(
        body: B,
    ) -> Self {
        Self::from_response_body(ResponseBody::from_boxed(crate::body::box_send_body(body)))
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use bytes::{Bytes, BytesMut};
    use http::{HeaderMap, Method, StatusCode, Uri, Version};
    use http_body::{Body, Frame};

    use super::{SseCore, SseDecoder, SseEvent, SseStream};
    use crate::error::AioductError;
    use crate::mode::{ExecutionMode, LocalMode, SendMode};
    use crate::observer::{
        Interest, NoopConnectionObservation, Observer, RequestInfo, RequestObservation,
        RequestObservationHandle, ResponseInfo, ResponseSource, ResponseSseEvent,
        SseStatisticsSnapshot,
    };
    use crate::response::{Response, ResponseBody};

    /// Frame event for SSE stream fuzzing.
    #[derive(Clone, Debug)]
    pub enum FuzzSseFrame {
        Data(Vec<u8>),
        Trailers,
        PendingOnce,
        Error,
    }

    struct ScriptBody {
        frames: VecDeque<FuzzSseFrame>,
        errored: bool,
    }

    impl Body for ScriptBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
            if self.errored {
                return Poll::Ready(None);
            }
            let Some(frame) = self.frames.pop_front() else {
                return Poll::Ready(None);
            };
            match frame {
                FuzzSseFrame::Data(bytes) => Poll::Ready(Some(Ok(Frame::data(Bytes::from(bytes))))),
                FuzzSseFrame::Trailers => {
                    let mut map = HeaderMap::new();
                    map.insert(
                        http::header::HeaderName::from_static("x-sse-trailer"),
                        http::header::HeaderValue::from_static("done"),
                    );
                    Poll::Ready(Some(Ok(Frame::trailers(map))))
                }
                FuzzSseFrame::PendingOnce => Poll::Pending,
                FuzzSseFrame::Error => {
                    self.errored = true;
                    Poll::Ready(Some(Err(AioductError::BodyStream {
                        message: "sse body error".to_owned(),
                    })))
                }
            }
        }

        fn is_end_stream(&self) -> bool {
            self.errored || self.frames.is_empty()
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum DecodedItem {
        Event(SseEvent),
        TooLarge(usize),
        BodyErr,
    }

    fn classify(res: Result<SseEvent, AioductError>) -> DecodedItem {
        match res {
            Ok(ev) => DecodedItem::Event(ev),
            Err(AioductError::SseEventTooLarge { limit_bytes }) => {
                DecodedItem::TooLarge(limit_bytes)
            }
            Err(_) => DecodedItem::BodyErr,
        }
    }

    #[derive(Default)]
    struct SseStatsLog {
        started: usize,
        ended: usize,
        abandoned: usize,
        errors: usize,
        finish_count: usize,
        last_peak: usize,
        last_messages: u64,
        last_retries: u64,
        last_comments: u64,
        expect_stats: bool,
    }

    impl SseStatsLog {
        fn record_stats(&mut self, stats: Option<&SseStatisticsSnapshot>) {
            if !self.expect_stats {
                assert!(
                    stats.is_none(),
                    "statistics must be None when SSE_STATISTICS not requested"
                );
                return;
            }
            assert!(
                stats.is_some(),
                "statistics must be Some when SSE_STATISTICS requested"
            );
            let Some(stats) = stats else {
                return;
            };
            assert!(
                stats.peak_buffered_input_bytes >= self.last_peak,
                "peak_buffered_input_bytes regressed: {} < {}",
                stats.peak_buffered_input_bytes,
                self.last_peak
            );
            assert!(
                stats.peak_buffered_input_bytes >= stats.buffered_input_bytes,
                "peak {} < current buffered {}",
                stats.peak_buffered_input_bytes,
                stats.buffered_input_bytes
            );
            assert!(stats.messages_delivered >= self.last_messages);
            assert!(stats.retry_fields_accepted >= self.last_retries);
            assert!(stats.comment_lines_parsed >= self.last_comments);
            self.last_peak = stats.peak_buffered_input_bytes;
            self.last_messages = stats.messages_delivered;
            self.last_retries = stats.retry_fields_accepted;
            self.last_comments = stats.comment_lines_parsed;
        }
    }

    #[derive(Clone)]
    struct SseRecorder {
        interest: Interest,
        log: Arc<Mutex<SseStatsLog>>,
    }

    impl Observer for SseRecorder {
        type Context = ();
        type Observation = Self;
        type ConnectionObservation = NoopConnectionObservation;

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::EMPTY, NoopConnectionObservation)
        }

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
            (self.interest, self.clone())
        }
    }

    impl RequestObservation for SseRecorder {
        fn on_response_sse(&self, event: ResponseSseEvent<'_>) {
            if let Ok(mut log) = self.log.lock() {
                match event {
                    ResponseSseEvent::Started => log.started += 1,
                    ResponseSseEvent::Error { statistics, .. } => {
                        log.errors += 1;
                        log.record_stats(statistics);
                    }
                    ResponseSseEvent::Ended { statistics } => {
                        log.ended += 1;
                        log.record_stats(statistics);
                    }
                    ResponseSseEvent::Abandoned { statistics } => {
                        log.abandoned += 1;
                        log.record_stats(statistics);
                    }
                }
            }
        }

        fn on_request_finish(&self, _: &crate::observer::RequestFinish<'_>) {
            if let Ok(mut log) = self.log.lock() {
                log.finish_count += 1;
            }
        }
    }

    fn decode_single_chunk(data: &[u8], max_payload_size: usize) -> Vec<DecodedItem> {
        let mut decoder = SseDecoder::with_max_payload_size(max_payload_size);
        let mut buf = BytesMut::from(data);
        let mut out = Vec::new();
        while let Some(res) = decoder.decode(&mut buf) {
            out.push(classify(res));
        }
        out
    }

    /// Drives `SseStream` / `SseCore` in both `SendMode` and `LocalMode`,
    /// unobserved or observed (with `SSE_LIFECYCLE`, `SSE_STATISTICS`, and
    /// `REQUEST_FINISH`), verifying exact parity with single-chunk `SseDecoder`,
    /// monotonic `peak_buffered_input_bytes`, single terminal lifecycle events,
    /// and clean termination after body error or EOF.
    pub fn run_sse_stream_sequence(
        local_mode: bool,
        observed_mode: u8,
        max_payload_size: usize,
        drop_after_events: Option<usize>,
        frames: &[FuzzSseFrame],
    ) {
        if local_mode {
            run_sse_stream_inner::<LocalMode>(
                observed_mode,
                max_payload_size,
                drop_after_events,
                frames,
            );
        } else {
            run_sse_stream_inner::<SendMode>(
                observed_mode,
                max_payload_size,
                drop_after_events,
                frames,
            );
        }
    }

    fn run_sse_stream_inner<M: ExecutionMode>(
        observed_mode: u8,
        max_payload_size: usize,
        drop_after_events: Option<usize>,
        frames: &[FuzzSseFrame],
    ) {
        let has_error = frames.iter().any(|f| matches!(f, FuzzSseFrame::Error));
        let concatenated: Vec<u8> = frames
            .iter()
            .take_while(|f| !matches!(f, FuzzSseFrame::Error))
            .filter_map(|f| match f {
                FuzzSseFrame::Data(d) => Some(d.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect();

        let body = ScriptBody {
            frames: frames.iter().cloned().collect(),
            errored: false,
        };
        let boxed = M::box_send_body(body);
        let uri = Uri::from_static("https://example.com/events");
        let mut resp = Response::<ResponseBody<M>>::from_boxed(http::Response::new(boxed), uri);

        let interest = match observed_mode % 4 {
            0 => Interest::EMPTY,
            1 => Interest::SSE_LIFECYCLE,
            2 => Interest::SSE_LIFECYCLE | Interest::SSE_STATISTICS,
            _ => Interest::REQUEST_FINISH | Interest::SSE_LIFECYCLE | Interest::SSE_STATISTICS,
        };
        let expect_stats = interest.contains(Interest::SSE_STATISTICS);
        let log = Arc::new(Mutex::new(SseStatsLog {
            expect_stats,
            ..Default::default()
        }));

        if !interest.is_empty() {
            let recorder = SseRecorder {
                interest,
                log: Arc::clone(&log),
            };
            let method = Method::GET;
            let req_uri = Uri::from_static("https://example.com/events");
            if let Some(mut handle) = RequestObservationHandle::new(
                &recorder,
                RequestInfo {
                    method: &method,
                    initial_uri: &req_uri,
                },
                None,
            ) {
                handle.observe_headers(ResponseInfo {
                    status: StatusCode::OK,
                    version: Some(Version::HTTP_11),
                    source: ResponseSource::Transport,
                });
                handle.attach_to_response(&mut resp, false);
                drop(handle);
            }
        }

        let mut stream = SseStream::<M>::from_response_body(resp.into_body())
            .with_max_payload_size(max_payload_size);
        let mut cx = Context::from_waker(Waker::noop());
        let mut items = Vec::new();
        let mut delivered_messages = 0u64;
        let mut saw_errors = 0usize;
        let mut saw_eof = false;
        let mut saw_body_err = false;

        for _ in 0..4096 {
            if let Some(limit) = drop_after_events
                && items.len() >= limit
            {
                break;
            }
            let poll_res = {
                let mut next = stream.next();
                Pin::new(&mut next).poll(&mut cx)
            };
            match poll_res {
                Poll::Pending => continue,
                Poll::Ready(None) => {
                    saw_eof = true;
                    // Verify clean repeated `None` after EOF.
                    let mut next = stream.next();
                    assert!(matches!(
                        Pin::new(&mut next).poll(&mut cx),
                        Poll::Ready(None)
                    ));
                    break;
                }
                Poll::Ready(Some(res)) => {
                    if matches!(&res, Ok(SseEvent::Message(_))) {
                        delivered_messages = delivered_messages.saturating_add(1);
                    }
                    if res.is_err() {
                        saw_errors += 1;
                    }
                    let item = classify(res);
                    if item == DecodedItem::BodyErr {
                        saw_body_err = true;
                    }
                    items.push(item);
                    // Wait: after body error, check the next poll cleanly terminates if requested.
                    if saw_body_err && drop_after_events.is_none() {
                        let mut next = stream.next();
                        let after_err = Pin::new(&mut next).poll(&mut cx);
                        assert!(
                            matches!(after_err, Poll::Ready(None)),
                            "expected clean EOF after body error, got {after_err:?}"
                        );
                        saw_eof = true;
                        break;
                    }
                }
            }
        }

        // Verify parity against single-chunk `SseDecoder` when drained without body error.
        if drop_after_events.is_none() && !has_error {
            let expected = decode_single_chunk(&concatenated, max_payload_size);
            assert_eq!(
                items, expected,
                "SseStream chunking mismatch against single-chunk SseDecoder (limit={max_payload_size})"
            );
            assert!(saw_eof);
        } else if !has_error && drop_after_events.is_some() {
            // Prefix parity when dropped early.
            let expected = decode_single_chunk(&concatenated, max_payload_size);
            assert!(
                expected.starts_with(&items),
                "early-dropped SseStream diverged from single-chunk prefix"
            );
        } else if has_error && drop_after_events.is_none() && !saw_body_err {
            // All frames before error should have been decoded normally.
            let expected = decode_single_chunk(&concatenated, max_payload_size);
            assert!(expected.starts_with(&items));
        }

        drop(stream);

        if !interest.is_empty()
            && let Ok(log) = log.lock()
        {
            assert_eq!(log.started, 1, "SSE Started must fire exactly once");
            assert_eq!(
                log.ended + log.abandoned,
                1,
                "SSE Ended ({}) + Abandoned ({}) must equal 1",
                log.ended,
                log.abandoned
            );
            if saw_eof && !saw_body_err {
                assert_eq!(log.ended, 1);
            }
            if drop_after_events.is_some() && !saw_eof {
                assert_eq!(log.abandoned, 1);
            }
            assert_eq!(log.errors, saw_errors);
            if expect_stats {
                assert_eq!(log.last_messages, delivered_messages);
            }
            if interest.contains(Interest::REQUEST_FINISH) {
                assert!(
                    log.finish_count <= 1,
                    "HTTP RequestFinish fired more than once: {}",
                    log.finish_count
                );
                if saw_eof || saw_body_err {
                    assert_eq!(log.finish_count, 1);
                }
            }
        }
    }

    /// Drives `SseCore::poll_next` directly with `SseContinuation` and checks
    /// peak buffer monotonicity on every single step.
    pub fn run_sse_core_observed_stepwise(max_payload_size: usize, frames: &[FuzzSseFrame]) {
        use super::super::observation::SseContinuation;
        use crate::observer::SseStatisticsSnapshot;

        let body = ScriptBody {
            frames: frames.iter().cloned().collect(),
            errored: false,
        };
        let mut core = SseCore::new(body);
        core.decoder.set_max_payload_size(max_payload_size);
        let mut continuation = Some(SseContinuation::with_statistics_for_test(
            SseStatisticsSnapshot::default(),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        let mut last_peak = 0usize;
        let mut delivered = 0u64;

        for _ in 0..4096 {
            let res = core.poll_next(&mut cx, &mut continuation);
            if let Some(stats) = continuation.as_mut().and_then(|c| c.statistics()) {
                assert!(stats.peak_buffered_input_bytes >= last_peak);
                assert!(stats.peak_buffered_input_bytes >= stats.buffered_input_bytes);
                last_peak = stats.peak_buffered_input_bytes;
            }
            match res {
                Poll::Pending => continue,
                Poll::Ready(None) => {
                    assert!(continuation.is_none(), "SseContinuation must drop at EOF");
                    break;
                }
                Poll::Ready(Some(Ok(SseEvent::Message(_)))) => {
                    delivered = delivered.saturating_add(1);
                    if let Some(stats) = continuation.as_mut().and_then(|c| c.statistics()) {
                        assert_eq!(stats.messages_delivered, delivered);
                    }
                }
                Poll::Ready(Some(Ok(SseEvent::Retry(_)))) => {}
                Poll::Ready(Some(Err(AioductError::SseEventTooLarge { .. }))) => {}
                Poll::Ready(Some(Err(_))) => {
                    let after = core.poll_next(&mut cx, &mut continuation);
                    assert!(matches!(after, Poll::Ready(None)));
                    assert!(continuation.is_none());
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observer::SseStatisticsSnapshot;
    use http_body_util::BodyExt;

    #[test]
    fn selected_statistics_saturate_without_changing_protocol_output() {
        let mut continuation = Some(SseContinuation::with_statistics_for_test(
            SseStatisticsSnapshot {
                messages_delivered: u64::MAX,
                comment_lines_parsed: u64::MAX,
                retry_fields_accepted: u64::MAX,
                ..Default::default()
            },
        ));
        let mut core = SseCore::new(send_body(b":comment\nretry: 7\ndata: delivered\n\n"));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            core.poll_next(&mut cx, &mut continuation),
            Poll::Ready(Some(Ok(SseEvent::Retry(7))))
        ));
        assert!(matches!(
            core.poll_next(&mut cx, &mut continuation),
            Poll::Ready(Some(Ok(SseEvent::Message(_))))
        ));
        let stats = continuation.as_mut().unwrap().statistics().unwrap();
        assert_eq!(stats.messages_delivered, u64::MAX);
        assert_eq!(stats.comment_lines_parsed, u64::MAX);
        assert_eq!(stats.retry_fields_accepted, u64::MAX);
    }

    fn send_body(data: &[u8]) -> crate::body::BoxBodySend {
        crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::from(data.to_vec()))
                .map_err(|never| match never {}),
        )
    }

    fn local_body(data: &[u8]) -> crate::response::ResponseBody<crate::mode::LocalMode> {
        crate::response::ResponseBody::<crate::mode::LocalMode>::from_boxed(Box::pin(
            http_body_util::Full::new(bytes::Bytes::from(data.to_vec()))
                .map_err(|never| match never {}),
        ))
    }

    #[tokio::test]
    async fn next_returns_single_event() {
        let body = send_body(b"data: hello\n\n");
        let mut stream = SseStream::new(body);
        let event = stream.next().await.unwrap().unwrap();
        match event {
            SseEvent::Message(m) => assert_eq!(m.data, "hello"),
            _ => panic!("expected message"),
        }
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn next_returns_multiple_events() {
        let body = send_body(b"data: first\n\ndata: second\n\n");
        let mut stream = SseStream::new(body);
        let e1 = stream.next().await.unwrap().unwrap();
        let e2 = stream.next().await.unwrap().unwrap();
        match (&e1, &e2) {
            (SseEvent::Message(m1), SseEvent::Message(m2)) => {
                assert_eq!(m1.data, "first");
                assert_eq!(m2.data, "second");
            }
            _ => panic!("expected two messages"),
        }
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn next_returns_none_on_empty_body() {
        let body = send_body(b"");
        let mut stream = SseStream::new(body);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn next_with_event_type() {
        let body = send_body(b"event: update\ndata: payload\n\n");
        let mut stream = SseStream::new(body);
        let event = stream.next().await.unwrap().unwrap();
        match event {
            SseEvent::Message(m) => {
                assert_eq!(m.event, "update");
                assert_eq!(m.data, "payload");
            }
            _ => panic!("expected message"),
        }
    }

    #[tokio::test]
    async fn done_stays_none() {
        let body = send_body(b"data: x\n\n");
        let mut stream = SseStream::new(body);
        let _ = stream.next().await;
        assert!(stream.next().await.is_none());
        assert!(stream.next().await.is_none());
    }

    #[test]
    fn debug_impl() {
        let body = send_body(b"");
        let mut stream = SseStream::new(body);
        assert!(format!("{stream:?}").contains("SseStream"));
        assert!(format!("{:?}", stream.next()).contains("SseNext"));

        let local = local_body(b"");
        assert!(format!("{local:?}").contains("ResponseBody"));
        let mut local_stream = SseStream::<crate::mode::LocalMode>::from_response_body(local);
        assert!(format!("{local_stream:?}").contains("SseStream"));
        assert!(format!("{:?}", local_stream.next()).contains("SseNext"));
    }

    #[tokio::test]
    async fn with_max_payload_size_works() {
        let body = send_body(b"data: short\n\n");
        let mut stream = SseStream::new(body).with_max_payload_size(1024);
        let event = stream.next().await.unwrap().unwrap();
        match event {
            SseEvent::Message(m) => assert_eq!(m.data, "short"),
            _ => panic!("expected message"),
        }
    }

    #[tokio::test]
    async fn next_propagates_body_error() {
        use bytes::Bytes;
        use http_body::Body;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct ErrorBody;

        impl Body for ErrorBody {
            type Data = Bytes;
            type Error = crate::error::AioductError;

            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
                Poll::Ready(Some(Err(crate::error::AioductError::BodyStream {
                    message: "stream error".into(),
                })))
            }
        }

        let body: crate::body::BoxBodySend = crate::body::box_send_body(ErrorBody);
        let mut stream = SseStream::new(body);
        let result = stream.next().await;
        assert!(result.is_some());
        assert!(result.unwrap().is_err());
    }

    #[tokio::test]
    async fn local_body_stream_works() {
        let body = local_body(b"data: local\n\n");
        let mut stream = SseStream::<crate::mode::LocalMode>::from_response_body(body);
        let event = stream.next().await.unwrap().unwrap();
        match event {
            SseEvent::Message(m) => assert_eq!(m.data, "local"),
            _ => panic!("expected message"),
        }
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn eof_discards_unterminated_event() {
        for raw in [
            &b"data: complete\n\ndata: unterminated"[..],
            &b"data: complete\n\nid: 99\nevent: custom\ndata: unterminated\n"[..],
            &b"data: complete\n\ndata: unterminated\r\n"[..],
        ] {
            let mut send_stream = SseStream::new(send_body(raw));
            let event = send_stream.next().await.unwrap().unwrap();
            assert!(matches!(event, SseEvent::Message(m) if m.data == "complete"));
            assert!(send_stream.next().await.is_none());

            let mut local_stream =
                SseStream::<crate::mode::LocalMode>::from_response_body(local_body(raw));
            let event = local_stream.next().await.unwrap().unwrap();
            assert!(matches!(event, SseEvent::Message(m) if m.data == "complete"));
            assert!(local_stream.next().await.is_none());
        }
    }

    #[tokio::test]
    async fn chunked_stream_handles_empty_frames_split_bom_utf8_and_crlf() {
        use std::collections::VecDeque;

        struct ChunkedBody(VecDeque<bytes::Bytes>);

        impl Body for ChunkedBody {
            type Data = bytes::Bytes;
            type Error = AioductError;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
                match self.0.pop_front() {
                    Some(chunk) => Poll::Ready(Some(Ok(http_body::Frame::data(chunk)))),
                    None => Poll::Ready(None),
                }
            }
        }

        let chunks: Vec<bytes::Bytes> = vec![
            bytes::Bytes::new(),
            bytes::Bytes::from_static(b"\xef"),
            bytes::Bytes::from_static(b"\xbb"),
            bytes::Bytes::from_static(b"\xbf"),
            bytes::Bytes::from_static(b"data: \xf0\x9f"),
            bytes::Bytes::from_static(b"\x9a\x80\r"),
            bytes::Bytes::from_static(b"\ndata: bad-\xff-utf8\r\n\r"),
            bytes::Bytes::from_static(b"\ndata: second\n\n"),
            bytes::Bytes::from_static(b"data: discarded-at-eof\n"),
        ];

        let mut stream = SseStream::new(ChunkedBody(chunks.into()));
        let first = stream.next().await.unwrap().unwrap();
        match first {
            SseEvent::Message(m) => {
                assert_eq!(m.event, "message");
                assert_eq!(m.data, "🚀\nbad-\u{fffd}-utf8");
            }
            other => panic!("expected first message, got {other:?}"),
        }
        let second = stream.next().await.unwrap().unwrap();
        match second {
            SseEvent::Message(m) => {
                assert_eq!(m.event, "message");
                assert_eq!(m.data, "second");
            }
            other => panic!("expected second message, got {other:?}"),
        }
        assert!(stream.next().await.is_none());
    }
}
