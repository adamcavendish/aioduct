//! HTTP request and response body types.
//!
//! This module provides the mode-parameterized [`StreamingBody`] wrapper, the
//! [`RequestBody`] enum (buffered vs streaming), and (on native targets) the
//! `BodyStream` async byte-stream iterator.

#[cfg(not(target_arch = "wasm32"))]
mod stream;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod next_tests;

use std::pin::Pin;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll};

use bytes::Bytes;

use crate::error::AioductError;
use crate::mode::{ExecutionMode, LocalMode, SendMode};

#[cfg(not(target_arch = "wasm32"))]
pub use stream::{BodyNext, BodyStream};

/// The terminal fact observed when a response body continuation ends.
///
/// This is an internal carrier contract. The public observer maps these facts
/// to the request-level finish reason; response and stream types do not expose
/// the observer or its owner.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyEnd {
    Complete,
    Error,
    Abandoned,
    HandedOff,
}

/// Receives terminal facts for a response body continuation.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) trait BodyObserver: Send + Sync + 'static {
    fn on_body_end(&self, end: BodyEnd);

    fn on_response_body(&self, _event: &crate::observer::ResponseBodyEvent<'_>) {}

    fn on_body_error(&self, _error: &AioductError) {
        self.on_body_end(BodyEnd::Error);
    }

    fn sse_interest(&self) -> crate::observer::Interest {
        crate::observer::Interest::EMPTY
    }

    fn timing_precision(&self) -> crate::observer::TimingPrecision {
        crate::observer::TimingPrecision::Coarse
    }

    fn on_response_sse(&self, _event: crate::observer::ResponseSseEvent<'_>) {}

    fn on_response_channel_handoff(
        &self,
        _event: &crate::observer::ResponseChannelHandoffEvent<'_>,
    ) {
    }

    fn on_channel_io(&self, _event: &crate::observer::ChannelIoEvent<'_>) {}
}

/// Private, linear continuation owner.
///
/// Callback references may be shared, but terminal responsibility is moved,
/// never cloned. The owner is only stored inside aioduct carriers.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct ObservationHandle {
    observer: Arc<dyn BodyObserver>,
    terminal: AtomicBool,
    awaiting_handoff: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl ObservationHandle {
    pub(crate) fn channel_receiver(&self) -> Option<Arc<dyn BodyObserver>> {
        self.observer
            .sse_interest()
            .intersects(
                crate::observer::Interest::RESPONSE_CHANNEL_HANDOFF
                    | crate::observer::Interest::CHANNEL_LIFECYCLE,
            )
            .then(|| self.observer.clone())
    }

    pub(crate) fn is_terminal(&self) -> bool {
        self.terminal.load(Ordering::Acquire)
    }

    pub(crate) fn sse_receiver(&self) -> Option<Arc<dyn BodyObserver>> {
        self.observer
            .sse_interest()
            .contains(crate::observer::Interest::SSE_LIFECYCLE)
            .then(|| self.observer.clone())
    }

    pub(crate) fn new(observer: Arc<dyn BodyObserver>) -> Self {
        Self {
            observer,
            terminal: AtomicBool::new(false),
            awaiting_handoff: false,
        }
    }

    pub(crate) fn finish(&self, end: BodyEnd) {
        if end == BodyEnd::Complete && self.awaiting_handoff {
            return;
        }
        if !self.terminal.swap(true, Ordering::AcqRel) {
            self.observer.on_body_end(end);
        }
    }

    pub(crate) fn handoff(&self) {
        self.finish(BodyEnd::HandedOff);
    }

    pub(crate) fn await_handoff(&mut self) {
        self.awaiting_handoff = true;
    }

    pub(crate) fn fail(&self, error: &AioductError) {
        if !self.terminal.swap(true, Ordering::AcqRel) {
            self.observer.on_body_error(error);
        }
    }

    /// Drop an execution-side owner without reporting a response-body fact.
    ///
    /// This is used when the request fails or is cancelled before a response
    /// was handed to the caller. Such an owner is not a consumer-owned body,
    /// so its drop must not look like consumer abandonment.
    pub(crate) fn discard(&self) {
        self.terminal.store(true, Ordering::Release);
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for ObservationHandle {
    fn drop(&mut self) {
        self.finish(BodyEnd::Abandoned);
    }
}

// ── Boxed body types ─────────────────────────────────────────────────────────

/// Internal alias for the `Send` boxed body used across the dispatch, pool,
/// and response pipelines.
pub(crate) type BoxBodySend =
    Pin<Box<dyn http_body::Body<Data = Bytes, Error = AioductError> + Send + 'static>>;

/// Boxed `!Send` body for completion-based runtimes (`compio`).
///
/// Used in the Local execution path where the body may contain `!Send` state
/// (e.g. compio futures). The body is created, polled, and dropped on the
/// same thread — no cross-thread migration occurs.
pub(crate) type BoxBodyLocal =
    Pin<Box<dyn http_body::Body<Data = Bytes, Error = AioductError> + 'static>>;

#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn box_send_body<B>(body: B) -> BoxBodySend
where
    B: http_body::Body<Data = Bytes, Error = AioductError> + Send + 'static,
{
    Box::pin(body)
}

pin_project_lite::pin_project! {
    /// Thin error-mapping adapter that preserves exact `is_end_stream` and
    /// `size_hint` metadata without adding a second heap allocation.
    struct MapErrBody<B> {
        #[pin]
        inner: B,
    }
}

impl<B> http_body::Body for MapErrBody<B>
where
    B: http_body::Body<Data = Bytes>,
    B::Error: Into<AioductError>,
{
    type Data = Bytes;
    type Error = AioductError;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.project()
            .inner
            .poll_frame(cx)
            .map(|opt| opt.map(|res| res.map_err(Into::into)))
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    #[inline]
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// Type-erased streaming request body parameterized by [`ExecutionMode`].
///
/// - `StreamingBody` (default [`SendMode`]) is `Send` (`!Sync`) and wraps any
///   `http_body::Body<Data = Bytes> + Send + 'static` whose error converts into
///   [`AioductError`].
/// - `StreamingBody<LocalMode>` is `!Send` and wraps any
///   `http_body::Body<Data = Bytes> + 'static` (including bodies holding
///   thread-local state such as `Rc` or `compio` futures) whose error converts
///   into [`AioductError`].
///
/// Constructed with [`StreamingBody::new`] for [`SendMode`] or
/// [`StreamingBody::local`] for [`LocalMode`], and used with
/// [`Part::stream`](crate::Part::stream), [`RequestBody::Streaming`], and
/// `RequestBuilder::body_stream`.
pub struct StreamingBody<M: ExecutionMode = SendMode> {
    inner: M::BoxBody,
}

impl<M: ExecutionMode> StreamingBody<M> {
    #[inline]
    pub(crate) fn from_box_body(inner: M::BoxBody) -> Self {
        Self { inner }
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    #[inline]
    pub(crate) fn into_box_body(self) -> M::BoxBody {
        self.inner
    }
}

impl StreamingBody<SendMode> {
    /// Box any `Send` [`http_body::Body`] whose data is [`Bytes`] and whose
    /// error converts into [`AioductError`].
    #[inline]
    pub fn new<B>(body: B) -> Self
    where
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<AioductError>,
    {
        Self {
            inner: Box::pin(MapErrBody { inner: body }),
        }
    }

    /// Create an empty [`SendMode`] streaming body.
    #[inline]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Widen a [`SendMode`] streaming body into a [`LocalMode`] streaming body
    /// without reallocating or re-boxing.
    #[inline]
    pub fn into_local(self) -> StreamingBody<LocalMode> {
        let inner: BoxBodyLocal = self.inner;
        StreamingBody { inner }
    }
}

impl StreamingBody<LocalMode> {
    /// Box any thread-local (`!Send`) [`http_body::Body`] whose data is
    /// [`Bytes`] and whose error converts into [`AioductError`].
    #[inline]
    pub fn local<B>(body: B) -> Self
    where
        B: http_body::Body<Data = Bytes> + 'static,
        B::Error: Into<AioductError>,
    {
        Self {
            inner: Box::pin(MapErrBody { inner: body }),
        }
    }
}

impl From<StreamingBody<SendMode>> for StreamingBody<LocalMode> {
    #[inline]
    fn from(body: StreamingBody<SendMode>) -> Self {
        body.into_local()
    }
}

impl Default for StreamingBody<SendMode> {
    #[inline]
    fn default() -> Self {
        Self {
            inner: <SendMode as crate::mode::sealed::Sealed>::empty_body(),
        }
    }
}

impl<M: ExecutionMode> std::fmt::Debug for StreamingBody<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingBody").finish_non_exhaustive()
    }
}

impl<M: ExecutionMode> http_body::Body for StreamingBody<M> {
    type Data = Bytes;
    type Error = AioductError;

    #[inline]
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    #[inline]
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(not(target_arch = "wasm32"))]
pin_project_lite::pin_project! {
    /// Counts source bytes for low-frequency request-body observation across
    /// both `SendMode` and `LocalMode`. Deliberately reports only source end or
    /// source error, never individual frames or `Pending` polls.
    struct ObservedRequestBody<B> {
        #[pin]
        inner: B,
        observer: crate::observer::AttemptObserver,
        attempt: u64,
        bytes: u64,
        ended: bool,
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<B> ObservedRequestBody<B> {
    fn new(inner: B, observer: crate::observer::AttemptObserver) -> Self {
        let attempt = observer.current_attempt();
        Self {
            inner,
            observer,
            attempt,
            bytes: 0,
            ended: false,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<B> http_body::Body for ObservedRequestBody<B>
where
    B: http_body::Body<Data = Bytes, Error = AioductError>,
{
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        match this.inner.as_mut().poll_frame(cx) {
            std::task::Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    *this.bytes = this.bytes.saturating_add(data.len() as u64);
                }
                if this.inner.is_end_stream() && !*this.ended {
                    *this.ended = true;
                    this.observer.request_body_ended(*this.attempt, *this.bytes);
                }
                std::task::Poll::Ready(Some(Ok(frame)))
            }
            std::task::Poll::Ready(None) => {
                if !*this.ended {
                    *this.ended = true;
                    this.observer.request_body_ended(*this.attempt, *this.bytes);
                }
                std::task::Poll::Ready(None)
            }
            std::task::Poll::Ready(Some(Err(error))) => {
                if !*this.ended {
                    *this.ended = true;
                    this.observer.request_body_failed(*this.attempt, &error);
                }
                std::task::Poll::Ready(Some(Err(error)))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// Mode-specific body-observation seam that boxes [`ObservedRequestBody`] into
/// `SendMode`'s `Send` box or `LocalMode`'s `!Send` box while keeping
/// [`ObservedRequestBody`] private to `body`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) trait ObserveRequestBodyMode: ExecutionMode {
    fn observe_request_body(
        body: Self::BoxBody,
        observer: crate::observer::AttemptObserver,
    ) -> Self::BoxBody;
}

#[cfg(not(target_arch = "wasm32"))]
impl ObserveRequestBodyMode for SendMode {
    #[inline]
    fn observe_request_body(
        body: Self::BoxBody,
        observer: crate::observer::AttemptObserver,
    ) -> Self::BoxBody {
        Box::pin(ObservedRequestBody::new(body, observer))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl ObserveRequestBodyMode for LocalMode {
    #[inline]
    fn observe_request_body(
        body: Self::BoxBody,
        observer: crate::observer::AttemptObserver,
    ) -> Self::BoxBody {
        Box::pin(ObservedRequestBody::new(body, observer))
    }
}

// ── Request body enum ────────────────────────────────────────────────────────

/// HTTP request body, either buffered in memory or streaming.
///
/// Defaults to [`SendMode`]; use `RequestBody<LocalMode>` for `!Send`
/// streaming bodies on completion-based runtimes (`compio`).
pub enum RequestBody<M: ExecutionMode = SendMode> {
    /// Fully buffered body from bytes.
    Buffered(Bytes),
    /// Streaming body producing chunks on demand.
    Streaming(StreamingBody<M>),
}

impl<M: ExecutionMode> std::fmt::Debug for RequestBody<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestBody::Buffered(_) => f.debug_tuple("Buffered").field(&"..").finish(),
            RequestBody::Streaming(_) => f.debug_tuple("Streaming").field(&"..").finish(),
        }
    }
}

impl<M: ExecutionMode> RequestBody<M> {
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn into_box_body(self) -> M::BoxBody {
        match self {
            RequestBody::Buffered(b) => M::full_body(b),
            RequestBody::Streaming(body) => body.into_box_body(),
        }
    }

    /// Clone this body if it is buffered. Returns `None` for streaming bodies.
    pub fn try_clone(&self) -> Option<Self> {
        match self {
            RequestBody::Buffered(b) => Some(RequestBody::Buffered(b.clone())),
            RequestBody::Streaming(_) => None,
        }
    }
}

impl RequestBody<SendMode> {
    /// Widen a [`SendMode`] request body into a [`LocalMode`] request body.
    #[inline]
    pub fn into_local(self) -> RequestBody<LocalMode> {
        match self {
            RequestBody::Buffered(b) => RequestBody::Buffered(b),
            RequestBody::Streaming(body) => RequestBody::Streaming(body.into_local()),
        }
    }
}

impl From<RequestBody<SendMode>> for RequestBody<LocalMode> {
    #[inline]
    fn from(body: RequestBody<SendMode>) -> Self {
        body.into_local()
    }
}

impl<M: ExecutionMode> From<Bytes> for RequestBody<M> {
    fn from(b: Bytes) -> Self {
        RequestBody::Buffered(b)
    }
}

impl<M: ExecutionMode> From<Vec<u8>> for RequestBody<M> {
    fn from(v: Vec<u8>) -> Self {
        RequestBody::Buffered(Bytes::from(v))
    }
}

impl<M: ExecutionMode> From<String> for RequestBody<M> {
    fn from(s: String) -> Self {
        RequestBody::Buffered(Bytes::from(s))
    }
}

impl<M: ExecutionMode> From<&'static str> for RequestBody<M> {
    fn from(s: &'static str) -> Self {
        RequestBody::Buffered(Bytes::from_static(s.as_bytes()))
    }
}

impl<M: ExecutionMode> From<&'static [u8]> for RequestBody<M> {
    fn from(s: &'static [u8]) -> Self {
        RequestBody::Buffered(Bytes::from_static(s))
    }
}

impl<M: ExecutionMode> From<StreamingBody<M>> for RequestBody<M> {
    fn from(body: StreamingBody<M>) -> Self {
        RequestBody::Streaming(body)
    }
}

#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::collections::VecDeque;
    use std::pin::{Pin, pin};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use bytes::Bytes;
    use http::header::{HeaderName, HeaderValue};
    use http::{HeaderMap, Method, Uri};
    use http_body::{Body, Frame, SizeHint};

    use super::{
        BodyEnd, BodyObserver, LocalMode, ObservationHandle, ObserveRequestBodyMode, RequestBody,
        SendMode, StreamingBody,
    };
    use crate::error::AioductError;
    use crate::observer::{
        Interest, NoopConnectionObservation, Observer, RequestBodyEvent, RequestInfo,
        RequestObservation, RequestObservationHandle,
    };

    /// Frame event for request/streaming body fuzzing.
    #[derive(Clone, Debug)]
    pub enum FuzzBodyFrame {
        Data(Vec<u8>),
        Trailers(Vec<(String, String)>),
        PendingOnce,
        Error,
    }

    struct ScriptBody {
        frames: VecDeque<FuzzBodyFrame>,
        remaining_bytes: u64,
        exact_hint: bool,
        errored: bool,
    }

    impl ScriptBody {
        fn new(frames: Vec<FuzzBodyFrame>, exact_hint: bool) -> Self {
            let remaining_bytes = frames
                .iter()
                .filter_map(|f| match f {
                    FuzzBodyFrame::Data(d) => Some(d.len() as u64),
                    _ => None,
                })
                .sum();
            Self {
                frames: frames.into(),
                remaining_bytes,
                exact_hint,
                errored: false,
            }
        }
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
                FuzzBodyFrame::Data(bytes) => {
                    self.remaining_bytes = self.remaining_bytes.saturating_sub(bytes.len() as u64);
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from(bytes)))))
                }
                FuzzBodyFrame::Trailers(pairs) => {
                    let mut map = HeaderMap::new();
                    for (k, v) in pairs {
                        if let (Ok(name), Ok(val)) = (
                            HeaderName::from_bytes(k.as_bytes()),
                            HeaderValue::from_str(&v),
                        ) {
                            map.append(name, val);
                        }
                    }
                    Poll::Ready(Some(Ok(Frame::trailers(map))))
                }
                FuzzBodyFrame::PendingOnce => Poll::Pending,
                FuzzBodyFrame::Error => {
                    self.errored = true;
                    Poll::Ready(Some(Err(AioductError::BodyStream {
                        message: "request body error".to_owned(),
                    })))
                }
            }
        }

        fn is_end_stream(&self) -> bool {
            self.errored || self.frames.is_empty()
        }

        fn size_hint(&self) -> SizeHint {
            let mut hint = SizeHint::new();
            if self.exact_hint {
                hint.set_exact(self.remaining_bytes);
            } else {
                hint.set_lower(0);
                hint.set_upper(self.remaining_bytes.saturating_add(32));
            }
            hint
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum RecordedBodyEvent {
        Ended { attempt: u64, bytes: Option<u64> },
        Failed { attempt: u64 },
    }

    #[derive(Clone, Default)]
    struct RequestBodyRecorder {
        events: Arc<Mutex<Vec<RecordedBodyEvent>>>,
    }

    impl Observer for RequestBodyRecorder {
        type Context = ();
        type Observation = Self;
        type ConnectionObservation = NoopConnectionObservation;

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::EMPTY, NoopConnectionObservation)
        }

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
            (Interest::REQUEST_BODY, self.clone())
        }
    }

    impl RequestObservation for RequestBodyRecorder {
        fn on_request_body(&self, event: &RequestBodyEvent<'_>) {
            if let Ok(mut guard) = self.events.lock() {
                match *event {
                    RequestBodyEvent::Ended { attempt, bytes, .. } => {
                        guard.push(RecordedBodyEvent::Ended { attempt, bytes });
                    }
                    RequestBodyEvent::Failed { attempt, .. } => {
                        guard.push(RecordedBodyEvent::Failed { attempt });
                    }
                }
            }
        }
    }

    fn expected_data_and_trailers(frames: &[FuzzBodyFrame]) -> (Vec<u8>, Option<HeaderMap>, bool) {
        let mut data = Vec::new();
        let mut trailers = None;
        let mut errored = false;
        for f in frames {
            match f {
                FuzzBodyFrame::Data(chunk) => data.extend_from_slice(chunk),
                FuzzBodyFrame::Trailers(pairs) => {
                    let mut map = HeaderMap::new();
                    for (k, v) in pairs {
                        if let (Ok(name), Ok(val)) = (
                            HeaderName::from_bytes(k.as_bytes()),
                            HeaderValue::from_str(v),
                        ) {
                            map.append(name, val);
                        }
                    }
                    trailers = Some(map);
                }
                FuzzBodyFrame::PendingOnce => {}
                FuzzBodyFrame::Error => {
                    errored = true;
                    break;
                }
            }
        }
        (data, trailers, errored)
    }

    /// Exercises `RequestBody`, `StreamingBody` (`SendMode` and `LocalMode`),
    /// `into_local`, `try_clone`, and `ObservedRequestBody` byte accounting and
    /// trailer preservation.
    pub fn run_request_body_sequence(
        local_mode: bool,
        widen_send_to_local: bool,
        exact_hint: bool,
        drop_after_frames: Option<usize>,
        frames: &[FuzzBodyFrame],
    ) {
        // Check `RequestBody::Buffered` contracts and conversions.
        let buffered = RequestBody::<SendMode>::from(Bytes::from_static(b"hello"));
        assert!(format!("{buffered:?}").contains("Buffered"));
        let cloned = buffered.try_clone();
        assert!(matches!(cloned, Some(RequestBody::Buffered(ref b)) if b == &b"hello"[..]));
        let widened = buffered.into_local();
        assert!(matches!(widened, RequestBody::Buffered(ref b) if b == &b"hello"[..]));

        // Check `StreamingBody::empty()` invariants.
        let mut empty = pin!(StreamingBody::<SendMode>::empty());
        assert!(empty.is_end_stream());
        assert_eq!(empty.size_hint().exact(), Some(0));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            empty.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));

        // Check `RequestBody::Streaming::try_clone()` is always `None`.
        let streaming_req = RequestBody::<SendMode>::from(StreamingBody::empty());
        assert!(format!("{streaming_req:?}").contains("Streaming"));
        assert!(streaming_req.try_clone().is_none());

        let (expected_data, expected_trailers, has_error) = expected_data_and_trailers(frames);
        let script = ScriptBody::new(frames.to_vec(), exact_hint);
        let expected_init_end = script.is_end_stream();
        let expected_init_hint = script.size_hint();

        let recorder = RequestBodyRecorder::default();
        let method = Method::POST;
        let uri = Uri::from_static("https://example.com/upload");
        let handle = RequestObservationHandle::new(
            &recorder,
            RequestInfo {
                method: &method,
                initial_uri: &uri,
            },
            None,
        );
        assert!(
            handle.is_some(),
            "expected RequestObservationHandle for REQUEST_BODY"
        );
        let Some(handle) = handle else {
            return;
        };
        let counter = handle.attempt_counter();
        let expected_attempt = counter.as_ref().map_or(0, |c| c.started());
        let attempt_observer = handle.attempt_observer();
        assert!(
            attempt_observer.is_some(),
            "expected AttemptObserver for REQUEST_BODY"
        );
        let Some(attempt_observer) = attempt_observer else {
            return;
        };

        let mut got_data = Vec::new();
        let mut got_trailers = None;
        let mut saw_error = false;
        let mut saw_eof = false;
        let mut ready_frames = 0usize;

        #[allow(clippy::too_many_arguments)]
        fn poll_loop<B: Body<Data = Bytes, Error = AioductError> + ?Sized>(
            mut body: Pin<&mut B>,
            expected_init_end: bool,
            expected_init_hint: &SizeHint,
            drop_after_frames: Option<usize>,
            got_data: &mut Vec<u8>,
            got_trailers: &mut Option<HeaderMap>,
            saw_error: &mut bool,
            saw_eof: &mut bool,
            ready_frames: &mut usize,
        ) {
            let mut cx = Context::from_waker(Waker::noop());
            assert_eq!(body.is_end_stream(), expected_init_end);
            assert_eq!(body.size_hint().lower(), expected_init_hint.lower());
            assert_eq!(body.size_hint().upper(), expected_init_hint.upper());

            for _ in 0..512 {
                if let Some(limit) = drop_after_frames
                    && *ready_frames >= limit
                {
                    break;
                }
                match body.as_mut().poll_frame(&mut cx) {
                    Poll::Pending => continue,
                    Poll::Ready(None) => {
                        *saw_eof = true;
                        break;
                    }
                    Poll::Ready(Some(Ok(frame))) => {
                        *ready_frames += 1;
                        match frame.into_data() {
                            Ok(chunk) => got_data.extend_from_slice(&chunk),
                            Err(frame) => {
                                if let Ok(t) = frame.into_trailers() {
                                    *got_trailers = Some(t);
                                }
                            }
                        }
                    }
                    Poll::Ready(Some(Err(_))) => {
                        *ready_frames += 1;
                        *saw_error = true;
                        // Poll once more to ensure no duplicate failure notification.
                        let _ = body.as_mut().poll_frame(&mut cx);
                        break;
                    }
                }
            }
        }

        if local_mode {
            let boxed = if widen_send_to_local {
                StreamingBody::new(script).into_local().into_box_body()
            } else {
                StreamingBody::local(script).into_box_body()
            };
            let mut observed = LocalMode::observe_request_body(boxed, attempt_observer);
            poll_loop(
                observed.as_mut(),
                expected_init_end,
                &expected_init_hint,
                drop_after_frames,
                &mut got_data,
                &mut got_trailers,
                &mut saw_error,
                &mut saw_eof,
                &mut ready_frames,
            );
            drop(observed);
        } else {
            let boxed = StreamingBody::new(script).into_box_body();
            let mut observed = SendMode::observe_request_body(boxed, attempt_observer);
            poll_loop(
                observed.as_mut(),
                expected_init_end,
                &expected_init_hint,
                drop_after_frames,
                &mut got_data,
                &mut got_trailers,
                &mut saw_error,
                &mut saw_eof,
                &mut ready_frames,
            );
            drop(observed);
        }

        drop(handle);

        let recorded = recorder
            .events
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();

        if drop_after_frames.is_none() {
            if has_error {
                assert!(saw_error, "expected scripted error");
                assert_eq!(
                    recorded,
                    vec![RecordedBodyEvent::Failed {
                        attempt: expected_attempt
                    }]
                );
            } else {
                assert!(saw_eof, "expected EOF");
                assert_eq!(got_data, expected_data);
                assert_eq!(got_trailers, expected_trailers);
                assert_eq!(
                    recorded,
                    vec![RecordedBodyEvent::Ended {
                        attempt: expected_attempt,
                        bytes: Some(expected_data.len() as u64),
                    }]
                );
            }
        } else {
            // Even on early drop, at most one terminal request-body event may fire.
            assert!(
                recorded.len() <= 1,
                "ObservedRequestBody emitted multiple terminal events: {recorded:?}"
            );
            if let Some(RecordedBodyEvent::Ended { bytes, .. }) = recorded.first() {
                assert_eq!(*bytes, Some(got_data.len() as u64));
            }
        }
    }

    /// Verifies `ObservationHandle` delivers at most one terminal fact across
    /// arbitrary sequences of `finish`, `fail`, `handoff`, `await_handoff`,
    /// `discard`, and `Drop`.
    pub fn run_observation_handle_sequence(ops: &[u8]) {
        struct CountingObserver {
            ends: Arc<Mutex<Vec<BodyEnd>>>,
        }
        impl BodyObserver for CountingObserver {
            fn on_body_end(&self, end: BodyEnd) {
                if let Ok(mut g) = self.ends.lock() {
                    g.push(end);
                }
            }
        }
        let ends = Arc::new(Mutex::new(Vec::new()));
        let mut handle = ObservationHandle::new(Arc::new(CountingObserver {
            ends: Arc::clone(&ends),
        }));
        let mut discarded = false;
        let mut emitted = false;
        let mut awaiting_handoff = false;

        for &op in ops.iter().take(32) {
            match op % 5 {
                0 => {
                    handle.await_handoff();
                    awaiting_handoff = true;
                }
                1 => {
                    handle.finish(BodyEnd::Complete);
                    if !discarded && !awaiting_handoff {
                        emitted = true;
                    }
                }
                2 => {
                    handle.handoff();
                    if !discarded {
                        emitted = true;
                    }
                }
                3 => {
                    handle.fail(&AioductError::ReadTimeout);
                    if !discarded {
                        emitted = true;
                    }
                }
                _ => {
                    handle.discard();
                    discarded = true;
                }
            }
            if emitted || discarded {
                assert!(handle.is_terminal());
            }
        }
        drop(handle);

        let recorded_len = ends.lock().map(|g| g.len()).unwrap_or(0);
        if discarded && !emitted {
            assert_eq!(recorded_len, 0);
        } else {
            assert_eq!(recorded_len, 1);
        }
    }
}
