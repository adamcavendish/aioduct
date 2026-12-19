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
