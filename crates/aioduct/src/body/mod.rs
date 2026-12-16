//! HTTP request and response body types.
//!
//! This module provides the mode-parameterized [`StreamingBody`](crate::body::StreamingBody) wrapper, the
//! [`RequestBody`] enum (buffered vs streaming), and (on native targets) the
//! `BodyStream` async byte-stream iterator.

#[cfg(not(target_arch = "wasm32"))]
mod stream;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod next_tests;

use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll};

use bytes::Bytes;

#[cfg(not(target_arch = "wasm32"))]
use std::cell::Cell;
#[cfg(not(target_arch = "wasm32"))]
use std::rc::Rc;

use crate::error::AioductError;
use crate::mode::{ExecutionMode, LocalMode, SendMode};

#[cfg(not(target_arch = "wasm32"))]
pub use stream::{BodyNext, BodyStream};

/// The terminal fact observed when a response body continuation ends.
///
/// This is an internal carrier contract. The public observer maps these facts
/// to the request-level finish reason; response and stream types do not expose
/// the observer or its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyEnd {
    Complete,
    Error,
    Abandoned,
    HandedOff,
}

/// Receives terminal facts for a Send response body continuation.
pub(crate) trait SendBodyObserver: Send + Sync + 'static {
    fn on_body_end(&self, end: BodyEnd);

    fn on_response_body(&self, _event: &crate::observer::ResponseBodyEvent<'_>) {}

    fn on_body_error(&self, _error: &AioductError) {
        self.on_body_end(BodyEnd::Error);
    }

    fn sse_interest(&self) -> crate::observer::Interest {
        crate::observer::Interest::EMPTY
    }

    fn on_response_sse(&self, _event: crate::observer::ResponseSseEvent<'_>) {}

    fn on_response_channel_handoff(
        &self,
        _event: &crate::observer::ResponseChannelHandoffEvent<'_>,
    ) {
    }

    fn on_channel_io(&self, _event: &crate::observer::ChannelIoEvent<'_>) {}
}

/// Private, linear Send-side continuation owner.
///
/// Callback references may be shared, but terminal responsibility is moved,
/// never cloned. The owner is only stored inside aioduct carriers.
pub(crate) struct SendObservationHandle {
    observer: Arc<dyn SendBodyObserver>,
    terminal: AtomicBool,
    awaiting_handoff: bool,
}

impl SendObservationHandle {
    pub(crate) fn channel_receiver(&self) -> Option<Arc<dyn SendBodyObserver>> {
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

    pub(crate) fn sse_receiver(&self) -> Option<Arc<dyn SendBodyObserver>> {
        self.observer
            .sse_interest()
            .contains(crate::observer::Interest::SSE_LIFECYCLE)
            .then(|| self.observer.clone())
    }
    pub(crate) fn new(observer: Arc<dyn SendBodyObserver>) -> Self {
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

impl Drop for SendObservationHandle {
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

/// Observer hooks for low-frequency request-body byte counting and completion.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) trait RequestBodyObserver {
    fn current_attempt(&self) -> u64;
    fn request_body_ended(&self, attempt: u64, bytes: u64);
    fn request_body_failed(&self, attempt: u64, error: &AioductError);
}

#[cfg(not(target_arch = "wasm32"))]
impl RequestBodyObserver for crate::observer::SendAttemptObserver {
    #[inline]
    fn current_attempt(&self) -> u64 {
        crate::observer::SendAttemptObserver::current_attempt(self)
    }

    #[inline]
    fn request_body_ended(&self, attempt: u64, bytes: u64) {
        crate::observer::SendAttemptObserver::request_body_ended(self, attempt, bytes);
    }

    #[inline]
    fn request_body_failed(&self, attempt: u64, error: &AioductError) {
        crate::observer::SendAttemptObserver::request_body_failed(self, attempt, error);
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl RequestBodyObserver for crate::observer::LocalAttemptObserver {
    #[inline]
    fn current_attempt(&self) -> u64 {
        crate::observer::LocalAttemptObserver::current_attempt(self)
    }

    #[inline]
    fn request_body_ended(&self, attempt: u64, bytes: u64) {
        crate::observer::LocalAttemptObserver::request_body_ended(self, attempt, bytes);
    }

    #[inline]
    fn request_body_failed(&self, attempt: u64, error: &AioductError) {
        crate::observer::LocalAttemptObserver::request_body_failed(self, attempt, error);
    }
}

#[cfg(not(target_arch = "wasm32"))]
pin_project_lite::pin_project! {
    /// Counts source bytes for low-frequency request-body observation across
    /// both `SendMode` and `LocalMode`. Deliberately reports only source end or
    /// source error, never individual frames or `Pending` polls.
    pub(crate) struct ObservedRequestBody<B, O> {
        #[pin]
        inner: B,
        observer: O,
        attempt: u64,
        bytes: u64,
        ended: bool,
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<B, O: RequestBodyObserver> ObservedRequestBody<B, O> {
    pub(crate) fn new(inner: B, observer: O) -> Self {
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
impl<B, O> http_body::Body for ObservedRequestBody<B, O>
where
    B: http_body::Body<Data = Bytes, Error = AioductError>,
    O: RequestBodyObserver,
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

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn observe_request_body_send(
    body: BoxBodySend,
    observer: crate::observer::SendAttemptObserver,
) -> BoxBodySend {
    Box::pin(ObservedRequestBody::new(body, observer))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn observe_request_body_local(
    body: BoxBodyLocal,
    observer: crate::observer::LocalAttemptObserver,
) -> BoxBodyLocal {
    Box::pin(ObservedRequestBody::new(body, observer))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) type LocalBodyEnd = BodyEnd;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) trait LocalBodyObserver: 'static {
    fn on_body_end(&self, end: LocalBodyEnd);

    fn on_response_body(&self, _event: &crate::observer::ResponseBodyEvent<'_>) {}

    fn on_body_error(&self, _error: &AioductError) {
        self.on_body_end(LocalBodyEnd::Error);
    }

    fn sse_interest(&self) -> crate::observer::Interest {
        crate::observer::Interest::EMPTY
    }

    fn on_response_sse(&self, _event: crate::observer::ResponseSseEvent<'_>) {}

    fn on_response_channel_handoff(
        &self,
        _event: &crate::observer::ResponseChannelHandoffEvent<'_>,
    ) {
    }

    fn on_channel_io(&self, _event: &crate::observer::ChannelIoEvent<'_>) {}
}

#[cfg(all(test, feature = "compio", not(target_arch = "wasm32")))]
struct NoopLocalBodyObserver;

#[cfg(all(test, feature = "compio", not(target_arch = "wasm32")))]
impl LocalBodyObserver for NoopLocalBodyObserver {
    fn on_body_end(&self, _end: LocalBodyEnd) {}
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct LocalObservationHandle {
    observer: Rc<dyn LocalBodyObserver>,
    terminal: Cell<bool>,
    awaiting_handoff: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl LocalObservationHandle {
    pub(crate) fn channel_receiver(&self) -> Option<Rc<dyn LocalBodyObserver>> {
        self.observer
            .sse_interest()
            .intersects(
                crate::observer::Interest::RESPONSE_CHANNEL_HANDOFF
                    | crate::observer::Interest::CHANNEL_LIFECYCLE,
            )
            .then(|| self.observer.clone())
    }

    pub(crate) fn is_terminal(&self) -> bool {
        self.terminal.get()
    }

    pub(crate) fn sse_receiver(&self) -> Option<Rc<dyn LocalBodyObserver>> {
        self.observer
            .sse_interest()
            .contains(crate::observer::Interest::SSE_LIFECYCLE)
            .then(|| self.observer.clone())
    }

    pub(crate) fn new(observer: Rc<dyn LocalBodyObserver>) -> Self {
        Self {
            observer,
            terminal: Cell::new(false),
            awaiting_handoff: false,
        }
    }

    pub(crate) fn finish(&self, end: LocalBodyEnd) {
        if end == BodyEnd::Complete && self.awaiting_handoff {
            return;
        }
        if !self.terminal.replace(true) {
            self.observer.on_body_end(end);
        }
    }

    pub(crate) fn handoff(&self) {
        self.finish(LocalBodyEnd::HandedOff);
    }

    pub(crate) fn await_handoff(&mut self) {
        self.awaiting_handoff = true;
    }

    pub(crate) fn fail(&self, error: &AioductError) {
        if !self.terminal.replace(true) {
            self.observer.on_body_error(error);
        }
    }

    /// See [`SendObservationHandle::discard`].
    pub(crate) fn discard(&self) {
        self.terminal.set(true);
    }

    #[cfg(all(test, feature = "compio"))]
    pub(crate) fn new_for_test() -> Self {
        Self::new(Rc::new(NoopLocalBodyObserver))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for LocalObservationHandle {
    fn drop(&mut self) {
        self.finish(LocalBodyEnd::Abandoned);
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
