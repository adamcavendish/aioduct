//! Private Quinn adapter for the upstream `h3` transport traits.
//!
//! Portions are derived from `h3-quinn` 0.0.10. See the repository's
//! `THIRD_PARTY_LICENSES.md` for the applicable notice.

use std::collections::HashMap;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::future::Future;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::task::{Context, Poll};

#[cfg(all(feature = "http3", feature = "rustls"))]
use bytes::{Buf, Bytes};
#[cfg(all(feature = "http3", feature = "rustls"))]
use futures_util::ready;
#[cfg(all(feature = "http3", feature = "rustls"))]
use futures_util::stream::{self, Stream, StreamExt as _};
#[cfg(all(feature = "http3", feature = "rustls"))]
use h3::error::Code;
#[cfg(all(feature = "http3", feature = "rustls"))]
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
#[cfg(all(feature = "http3", feature = "rustls"))]
use quinn::{AcceptBi, AcceptUni, OpenBi, OpenUni, ReadError, VarInt};

use super::admission::Admission;
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::admission::Opening;
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::endpoint::ConnectionOwner;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::h3_uni_stream::{UniStreamTypeSniffer, is_push_stream_type};

#[cfg(all(feature = "http3", feature = "rustls"))]
type BoxStreamSync<'a, T> = Pin<Box<dyn Stream<Item = T> + Send + Sync + 'a>>;
#[cfg(all(feature = "http3", feature = "rustls"))]
type StopFuture = Pin<
    Box<dyn Future<Output = Result<Option<VarInt>, quinn::StoppedError>> + Send + Sync + 'static>,
>;

struct RegistryState<S, C> {
    entries: Mutex<HashMap<u64, S>>,
    // h3 keeps the transport opener private. Its synchronous SendRequest
    // clone clones our OpenStreams once, under ownership::Sender's lock.
    next_request: parking_lot::Mutex<Option<C>>,
    admission: Admission,
    now: fn() -> std::time::Instant,
}

/// Zero-dependency core registry backing `RequestStreamRegistry` and the
/// zero-TLS fuzz harness.
pub(super) struct StreamRegistry<S, C> {
    state: Arc<RegistryState<S, C>>,
}

impl<S, C> Clone for StreamRegistry<S, C> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
        }
    }
}

impl<S, C> StreamRegistry<S, C> {
    pub(super) fn with_clock(now: fn() -> std::time::Instant) -> Self {
        Self {
            state: Arc::new(RegistryState {
                entries: Mutex::new(HashMap::new()),
                next_request: parking_lot::Mutex::new(None),
                admission: Admission::default(),
                now,
            }),
        }
    }

    pub(super) fn clock(&self) -> fn() -> std::time::Instant {
        self.state.now
    }

    #[cfg(any(all(test, feature = "tokio"), feature = "__fuzz"))]
    pub(super) fn active(&self) -> usize {
        self.entries().len()
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<u64, S>> {
        self.state
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn admission(&self) -> &Admission {
        &self.state.admission
    }

    pub(super) fn set_next_context(&self, context: C) {
        *self.state.next_request.lock() = Some(context);
    }

    pub(super) fn take_next_context(&self) -> Option<C> {
        self.state.next_request.lock().take()
    }

    #[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test))]
    pub(super) fn next_context_is_none(&self) -> bool {
        self.state.next_request.lock().is_none()
    }

    pub(super) fn insert(&self, id: u64, state: S) -> StreamRegistration<S, C> {
        let previous = self.entries().insert(id, state);
        debug_assert!(previous.is_none(), "duplicate HTTP/3 request stream id");
        StreamRegistration {
            id,
            registry: self.clone(),
        }
    }

    pub(super) fn take_id(&self, id: u64) -> Option<S> {
        self.entries().remove(&id)
    }

    fn remove(&self, id: u64) {
        self.entries().remove(&id);
    }
}

pub(super) struct StreamRegistration<S, C> {
    id: u64,
    registry: StreamRegistry<S, C>,
}

impl<S, C> Drop for StreamRegistration<S, C> {
    fn drop(&mut self) {
        self.registry.remove(self.id);
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Clone, Default)]
pub(super) struct RequestContext {
    pub(super) lease: Option<Arc<crate::pool::H3Lease>>,
    pub(super) progress: Option<WriteProgress>,
    pub(super) retry: Option<crate::client::RetryDispatch>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Clone)]
pub(super) struct RequestStreamRegistry(StreamRegistry<RequestStreamState, RequestContext>);

#[cfg(all(feature = "http3", feature = "rustls"))]
impl RequestStreamRegistry {
    fn with_clock(now: fn() -> std::time::Instant) -> Self {
        Self(StreamRegistry::with_clock(now))
    }

    fn clock(&self) -> fn() -> std::time::Instant {
        self.0.clock()
    }

    #[cfg(all(test, feature = "tokio"))]
    pub(super) fn active(&self) -> usize {
        self.0.active()
    }

    pub(super) fn admission(&self) -> &Admission {
        self.0.admission()
    }

    pub(super) fn clone_sender(
        &self,
        sender: &super::H3SendRequest,
        context: RequestContext,
    ) -> super::H3SendRequest {
        if context.lease.is_none() && context.progress.is_none() && context.retry.is_none() {
            return sender.clone();
        }
        self.0.set_next_context(context);
        let cloned = sender.clone();
        debug_assert!(
            self.0.next_context_is_none(),
            "h3 must clone the request opener"
        );
        cloned
    }

    fn register(
        &self,
        stream: &quinn::SendStream,
        write_progress: WriteProgress,
        connection_owner: ConnectionOwner,
    ) -> StreamRegistration<RequestStreamState, RequestContext> {
        let id: u64 = stream.id().into();
        self.0.insert(
            id,
            RequestStreamState {
                stopped: Box::pin(stream.stopped()),
                write_progress,
                _connection_owner: connection_owner,
            },
        )
    }

    pub(super) fn take(&self, id: StreamId) -> Option<RequestStreamState> {
        self.0.take_id(id.into_inner())
    }
}

#[derive(Clone)]
pub(super) struct WriteProgress(Arc<RequestWrites>);

struct RequestWrites {
    bytes: AtomicU64,
    now: fn() -> std::time::Instant,
    first_headers: std::sync::OnceLock<std::time::Instant>,
}

impl WriteProgress {
    pub(super) fn with_clock(now: fn() -> std::time::Instant) -> Self {
        Self(Arc::new(RequestWrites {
            bytes: AtomicU64::new(0),
            now,
            first_headers: std::sync::OnceLock::new(),
        }))
    }

    pub(super) fn record(&self, written: usize) {
        self.0.bytes.fetch_add(written as u64, Ordering::Release);
    }

    #[cfg(feature = "__fuzz")]
    pub(super) fn record_first_headers(&self) -> std::time::Instant {
        *self.0.first_headers.get_or_init(self.0.now)
    }

    #[cfg(feature = "__fuzz")]
    pub(super) fn first_headers(&self) -> Option<std::time::Instant> {
        self.0.first_headers.get().copied()
    }

    pub(super) fn load(&self) -> u64 {
        self.0.bytes.load(Ordering::Acquire)
    }
}

#[cfg(all(test, feature = "http3", feature = "rustls"))]
impl Default for WriteProgress {
    fn default() -> Self {
        Self::with_clock(std::time::Instant::now)
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) struct RequestStreamState {
    stopped: StopFuture,
    write_progress: WriteProgress,
    // A stopped() future has its own Quinn handle, even after stream split.
    _connection_owner: ConnectionOwner,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl RequestStreamState {
    pub(super) fn first_headers_write(&self) -> Option<std::time::Instant> {
        self.write_progress.0.first_headers.get().copied()
    }

    pub(super) fn write_progress(&self) -> WriteProgress {
        self.write_progress.clone()
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Future for RequestStreamState {
    type Output = Result<Option<VarInt>, quinn::StoppedError>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        self.stopped.as_mut().poll(context)
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) struct Connection {
    connection: quinn::Connection,
    request_streams: RequestStreamRegistry,
    incoming_bidi: BoxStreamSync<'static, <AcceptBi<'static> as Future>::Output>,
    admission: Opening,
    opening_bidi: Option<BoxStreamSync<'static, <OpenBi<'static> as Future>::Output>>,
    incoming_uni: BoxStreamSync<'static, <AcceptUni<'static> as Future>::Output>,
    opening_uni: Option<BoxStreamSync<'static, <OpenUni<'static> as Future>::Output>>,
    // Keep last in each raw adapter so its native owners drop before the receipt.
    connection_owner: ConnectionOwner,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Connection {
    pub(super) fn new(
        tracked: &super::endpoint::Connection,
        now: fn() -> std::time::Instant,
    ) -> Self {
        let connection = (**tracked).clone();
        let connection_owner = tracked.owner.clone();
        let request_streams = RequestStreamRegistry::with_clock(now);
        Self {
            admission: request_streams.admission().opening(),
            connection: connection.clone(),
            request_streams,
            incoming_bidi: Box::pin(stream::unfold(connection.clone(), |connection| async {
                Some((connection.accept_bi().await, connection))
            })),
            opening_bidi: None,
            incoming_uni: Box::pin(stream::unfold(connection.clone(), |connection| async {
                Some((connection.accept_uni().await, connection))
            })),
            opening_uni: None,
            connection_owner,
        }
    }

    pub(super) fn request_streams(&self) -> RequestStreamRegistry {
        self.request_streams.clone()
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B: Buf> quic::Connection<B> for Connection {
    type RecvStream = RecvStream;
    type OpenStreams = OpenStreams;

    fn poll_accept_bidi(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        //= references/rfc/rfc9114.txt#section-6.1
        //# Clients MUST treat
        //# receipt of a server-initiated bidirectional stream as a connection
        //# error of type H3_STREAM_CREATION_ERROR unless such an extension has
        //# been negotiated.
        let Some(incoming) = ready!(self.incoming_bidi.poll_next_unpin(context)) else {
            return Poll::Ready(Err(ConnectionErrorIncoming::InternalError(
                "HTTP/3 bidirectional accept stream ended".to_owned(),
            )));
        };
        let (send, recv) = incoming.map_err(convert_connection_error)?;
        Poll::Ready(Ok(BidiStream {
            send: SendStream::new(send, false, self.connection_owner.clone()),
            recv: RecvStream::new(recv, false, self.connection_owner.clone()),
        }))
    }

    fn poll_accept_recv(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let Some(incoming) = ready!(self.incoming_uni.poll_next_unpin(context)) else {
            return Poll::Ready(Err(ConnectionErrorIncoming::InternalError(
                "HTTP/3 unidirectional accept stream ended".to_owned(),
            )));
        };
        let recv = incoming.map_err(convert_connection_error)?;
        Poll::Ready(Ok(RecvStream::new_incoming_uni(
            recv,
            self.connection.clone(),
            self.connection_owner.clone(),
        )))
    }

    fn opener(&self) -> Self::OpenStreams {
        OpenStreams {
            connection: self.connection.clone(),
            request_streams: self.request_streams.clone(),
            context: RequestContext::default(),
            admission: self.request_streams.admission().opening(),
            opening_bidi: None,
            opening_uni: None,
            connection_owner: self.connection_owner.clone(),
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B: Buf> quic::OpenStreams<B> for Connection {
    type SendStream = SendStream<B>;
    type BidiStream = BidiStream<B>;

    fn poll_open_bidi(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        poll_open_bidi(
            &self.connection,
            &self.request_streams,
            &mut self.opening_bidi,
            &mut self.admission,
            &RequestContext::default(),
            &self.connection_owner,
            context,
        )
    }

    fn poll_open_send(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        poll_open_send(
            &self.connection,
            &mut self.opening_uni,
            &self.connection_owner,
            context,
        )
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.connection.close(quinn_varint(code.value()), reason);
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) struct OpenStreams {
    connection: quinn::Connection,
    request_streams: RequestStreamRegistry,
    context: RequestContext,
    admission: Opening,
    opening_bidi: Option<BoxStreamSync<'static, <OpenBi<'static> as Future>::Output>>,
    opening_uni: Option<BoxStreamSync<'static, <OpenUni<'static> as Future>::Output>>,
    connection_owner: ConnectionOwner,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B: Buf> quic::OpenStreams<B> for OpenStreams {
    type SendStream = SendStream<B>;
    type BidiStream = BidiStream<B>;

    fn poll_open_bidi(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        poll_open_bidi(
            &self.connection,
            &self.request_streams,
            &mut self.opening_bidi,
            &mut self.admission,
            &self.context,
            &self.connection_owner,
            context,
        )
    }

    fn poll_open_send(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        poll_open_send(
            &self.connection,
            &mut self.opening_uni,
            &self.connection_owner,
            context,
        )
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.connection.close(quinn_varint(code.value()), reason);
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Clone for OpenStreams {
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
            request_streams: self.request_streams.clone(),
            context: self
                .request_streams
                .0
                .take_next_context()
                .unwrap_or_else(|| self.context.clone()),
            admission: self.request_streams.admission().opening(),
            opening_bidi: None,
            opening_uni: None,
            connection_owner: self.connection_owner.clone(),
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn poll_open_bidi<B: Buf>(
    connection: &quinn::Connection,
    request_streams: &RequestStreamRegistry,
    opening: &mut Option<BoxStreamSync<'static, <OpenBi<'static> as Future>::Output>>,
    admission: &mut Opening,
    request: &RequestContext,
    connection_owner: &ConnectionOwner,
    context: &mut Context<'_>,
) -> Poll<Result<BidiStream<B>, StreamErrorIncoming>> {
    let streams = opening.get_or_insert_with(|| {
        Box::pin(stream::unfold(connection.clone(), |connection| async {
            Some((connection.open_bi().await, connection))
        }))
    });
    let Some(opened) = ready!(
        admission
            .poll(context, |cx| streams.poll_next_unpin(cx))
            .map_err(unsent)?
    ) else {
        return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: ConnectionErrorIncoming::InternalError(
                "HTTP/3 bidirectional open stream ended".to_owned(),
            ),
        }));
    };
    let (send, recv) = opened.map_err(|error| unsent(super::lifecycle::transport_cause(error)))?;
    if let Some(lease) = &request.lease {
        lease.opened();
    }
    Poll::Ready(Ok(BidiStream {
        send: SendStream::new_request(
            send,
            request_streams,
            request
                .progress
                .clone()
                .unwrap_or_else(|| WriteProgress::with_clock(request_streams.clock())),
            request.retry.clone(),
            connection_owner.clone(),
        ),
        recv: RecvStream::new(recv, true, connection_owner.clone()),
    }))
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn poll_open_send<B: Buf>(
    connection: &quinn::Connection,
    opening: &mut Option<BoxStreamSync<'static, <OpenUni<'static> as Future>::Output>>,
    connection_owner: &ConnectionOwner,
    context: &mut Context<'_>,
) -> Poll<Result<SendStream<B>, StreamErrorIncoming>> {
    let streams = opening.get_or_insert_with(|| {
        Box::pin(stream::unfold(connection.clone(), |connection| async {
            Some((connection.open_uni().await, connection))
        }))
    });
    let Some(opened) = ready!(streams.poll_next_unpin(context)) else {
        return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: ConnectionErrorIncoming::InternalError(
                "HTTP/3 unidirectional open stream ended".to_owned(),
            ),
        }));
    };
    let send = opened.map_err(|error| StreamErrorIncoming::ConnectionErrorIncoming {
        connection_error: convert_connection_error(error),
    })?;
    Poll::Ready(Ok(SendStream::new(send, false, connection_owner.clone())))
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) struct BidiStream<B: Buf> {
    send: SendStream<B>,
    recv: RecvStream,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B: Buf> quic::BidiStream<B> for BidiStream<B> {
    type SendStream = SendStream<B>;
    type RecvStream = RecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B: Buf> quic::RecvStream for BidiStream<B> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(context)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B: Buf> quic::SendStream<B> for BidiStream<B> {
    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(context)
    }

    fn poll_finish(&mut self, context: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(context)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B: Buf> quic::SendStreamUnframed<B> for BidiStream<B> {
    fn poll_send<D: Buf>(
        &mut self,
        context: &mut Context<'_>,
        buffer: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.send.poll_send(context, buffer)
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Debug, thiserror::Error)]
#[error("HTTP/3 server opened a push stream without a client MAX_PUSH_ID (H3_ID_ERROR)")]
pub(super) struct UnexpectedPushStreamError;

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) struct RecvStream {
    stream: quinn::RecvStream,
    cancel_on_drop: bool,
    closed: bool,
    uni_type: UniStreamTypeSniffer,
    // Released as soon as the unidirectional stream type is decoded; declared
    // before `_connection_owner` so native handles drop before the receipt.
    connection: Option<quinn::Connection>,
    _connection_owner: ConnectionOwner,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl RecvStream {
    fn new(
        stream: quinn::RecvStream,
        cancel_on_drop: bool,
        connection_owner: ConnectionOwner,
    ) -> Self {
        Self {
            stream,
            cancel_on_drop,
            closed: false,
            uni_type: UniStreamTypeSniffer::off(),
            connection: None,
            _connection_owner: connection_owner,
        }
    }

    fn new_incoming_uni(
        stream: quinn::RecvStream,
        connection: quinn::Connection,
        connection_owner: ConnectionOwner,
    ) -> Self {
        //= references/rfc/rfc9114.txt#section-6.2.1
        //# If the first frame of the control stream is any other frame
        //# type, this MUST be treated as a connection error of type
        //# H3_MISSING_SETTINGS.  Only one control stream per peer is permitted;
        //# receipt of a second stream claiming to be a control stream MUST be
        //# treated as a connection error of type H3_STREAM_CREATION_ERROR.  The
        //# sender MUST NOT close the control stream, and the receiver MUST NOT
        //# request that the sender close the control stream.  If either control
        //# stream is closed at any point, this MUST be treated as a connection
        //# error of type H3_CLOSED_CRITICAL_STREAM.
        Self {
            stream,
            cancel_on_drop: false,
            closed: false,
            uni_type: UniStreamTypeSniffer::reading(),
            connection: Some(connection),
            _connection_owner: connection_owner,
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Drop for RecvStream {
    fn drop(&mut self) {
        if self.cancel_on_drop && !self.closed {
            let _ = self
                .stream
                .stop(quinn_varint(Code::H3_REQUEST_CANCELLED.value()));
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        // Quinn documents `read_chunk` as cancellation-safe. Polling a fresh
        // borrowing future keeps the stream available for synchronous
        // STOP_SENDING when the response body is dropped.
        let read = self.stream.read_chunk(usize::MAX, true);
        let mut read = std::pin::pin!(read);
        match ready!(read.as_mut().poll(context)) {
            Ok(Some(chunk)) => {
                if let Some(stream_type) = self.uni_type.observe(&chunk.bytes) {
                    let connection = self.connection.take();
                    //= references/rfc/rfc9114.txt#section-4.6
                    //# A client MUST treat receipt of a push stream as a connection
                    //# error of type H3_ID_ERROR when no MAX_PUSH_ID frame has been sent or
                    //# when the stream references a push ID that is greater than the maximum
                    //# push ID.
                    if is_push_stream_type(stream_type) {
                        if let Some(connection) = connection {
                            connection.close(
                                quinn_varint(Code::H3_ID_ERROR.value()),
                                b"unexpected push stream",
                            );
                        }
                        self.closed = true;
                        return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                            connection_error: ConnectionErrorIncoming::Undefined(Arc::new(
                                UnexpectedPushStreamError,
                            )),
                        }));
                    }
                    //= references/rfc/rfc9114.txt#section-6.2
                    //# Recipients of unknown stream types MUST
                    //# either abort reading of the stream or discard incoming data without
                    //# further processing.  If reading is aborted, the recipient SHOULD use
                    //# the H3_STREAM_CREATION_ERROR error code or a reserved error code
                    //# (Section 8.1).  The recipient MUST NOT consider unknown stream types
                    //# to be a connection error of any kind.
                }
                Poll::Ready(Ok(Some(chunk.bytes)))
            }
            Ok(None) => {
                //= references/rfc/rfc9114.txt#section-6.2
                //# A receiver MUST tolerate unidirectional streams being
                //# closed or reset prior to the reception of the unidirectional stream
                //# header.
                self.connection = None;
                self.closed = true;
                Poll::Ready(Ok(None))
            }
            Err(error) => {
                self.connection = None;
                self.closed = true;
                Poll::Ready(Err(convert_read_error(error)))
            }
        }
    }

    fn stop_sending(&mut self, error_code: u64) {
        if self.closed {
            return;
        }
        self.closed = true;
        let _ = self.stream.stop(quinn_varint(error_code));
    }

    fn recv_id(&self) -> StreamId {
        h3_stream_id(self.stream.id())
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) struct SendStream<B: Buf> {
    stream: quinn::SendStream,
    writing: Option<WriteBuf<B>>,
    write_progress: Option<WriteProgress>,
    first_write: Option<(Opening, Option<crate::client::RetryDispatch>)>,
    cancel_on_drop: bool,
    closed: bool,
    _registration: Option<StreamRegistration<RequestStreamState, RequestContext>>,
    _connection_owner: ConnectionOwner,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B: Buf> SendStream<B> {
    fn new(
        stream: quinn::SendStream,
        cancel_on_drop: bool,
        connection_owner: ConnectionOwner,
    ) -> Self {
        Self {
            stream,
            writing: None,
            write_progress: None,
            first_write: None,
            cancel_on_drop,
            closed: false,
            _registration: None,
            _connection_owner: connection_owner,
        }
    }

    fn new_request(
        stream: quinn::SendStream,
        registry: &RequestStreamRegistry,
        write_progress: WriteProgress,
        retry: Option<crate::client::RetryDispatch>,
        connection_owner: ConnectionOwner,
    ) -> Self {
        let registration =
            registry.register(&stream, write_progress.clone(), connection_owner.clone());
        Self {
            stream,
            writing: None,
            write_progress: Some(write_progress),
            first_write: Some((registry.admission().opening(), retry)),
            cancel_on_drop: true,
            closed: false,
            _registration: Some(registration),
            _connection_owner: connection_owner,
        }
    }
}

// Only errors issued by this opening or its zero-byte write carry this
// witness. h3 propagates Unknown to the caller without caching it on the connection.
#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct Unsent(pub(super) crate::HttpProtocolError);

#[cfg(all(feature = "http3", feature = "rustls"))]
fn unsent(cause: crate::HttpProtocolError) -> StreamErrorIncoming {
    StreamErrorIncoming::Unknown(Box::new(Unsent(cause)))
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn poll_write(
    stream: &mut quinn::SendStream,
    first: &mut Option<(Opening, Option<crate::client::RetryDispatch>)>,
    progress: Option<&WriteProgress>,
    cx: &mut Context<'_>,
    data: &[u8],
) -> Poll<Result<usize, StreamErrorIncoming>> {
    let mut write = |cx: &mut Context<'_>| Pin::new(&mut *stream).poll_write(cx, data);
    let written = if let Some((gate, _)) = first {
        match ready!(gate.poll(cx, write).map_err(unsent)?) {
            Ok(n) => n,
            Err(quinn::WriteError::ConnectionLost(cause)) => {
                return Poll::Ready(Err(unsent(super::lifecycle::transport_cause(cause))));
            }
            Err(error) => return Poll::Ready(Err(convert_write_error(error))),
        }
    } else {
        ready!(write(cx)).map_err(convert_write_error)?
    };
    if written > 0 {
        if let Some((_, retry)) = first.take() {
            if let Some(progress) = progress {
                progress.0.first_headers.get_or_init(progress.0.now);
            }
            if let Some(retry) = retry {
                retry.submitted();
            }
        }
        if let Some(progress) = progress {
            progress.record(written);
        }
    } else if !data.is_empty() {
        return Poll::Ready(Err(write_zero()));
    }
    Poll::Ready(Ok(written))
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B: Buf> Drop for SendStream<B> {
    fn drop(&mut self) {
        if self.cancel_on_drop && !self.closed {
            let _ = self
                .stream
                .reset(quinn_varint(Code::H3_REQUEST_CANCELLED.value()));
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B: Buf> quic::SendStream<B> for SendStream<B> {
    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(data) = self.writing.as_mut() {
            while data.has_remaining() {
                let written = ready!(poll_write(
                    &mut self.stream,
                    &mut self.first_write,
                    self.write_progress.as_ref(),
                    context,
                    data.chunk()
                ))?;
                data.advance(written);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn poll_finish(&mut self, context: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        ready!(quic::SendStream::poll_ready(self, context))?;
        let result = self
            .stream
            .finish()
            .map_err(|error| StreamErrorIncoming::Unknown(Box::new(error)));
        if result.is_ok() {
            self.closed = true;
        }
        Poll::Ready(result)
    }

    fn reset(&mut self, reset_code: u64) {
        if self.closed {
            return;
        }
        self.closed = true;
        let _ = self.stream.reset(quinn_varint(reset_code));
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "HTTP/3 send_data called before the stream became ready".to_owned(),
                ),
            });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn send_id(&self) -> StreamId {
        h3_stream_id(self.stream.id())
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B: Buf> quic::SendStreamUnframed<B> for SendStream<B> {
    fn poll_send<D: Buf>(
        &mut self,
        context: &mut Context<'_>,
        buffer: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        if self.writing.is_some() {
            return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "HTTP/3 unframed write started before the stream became ready".to_owned(),
                ),
            }));
        }
        let written = ready!(poll_write(
            &mut self.stream,
            &mut self.first_write,
            self.write_progress.as_ref(),
            context,
            buffer.chunk()
        ))?;
        buffer.advance(written);
        Poll::Ready(Ok(written))
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) fn convert_connection_error(error: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => {
            ConnectionErrorIncoming::ApplicationClose {
                error_code: close.error_code.into(),
            }
        }
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        error => ConnectionErrorIncoming::Undefined(Arc::new(error)),
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn convert_read_error(error: ReadError) -> StreamErrorIncoming {
    match error {
        ReadError::Reset(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        ReadError::ConnectionLost(error) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: convert_connection_error(error),
        },
        error => StreamErrorIncoming::Unknown(Box::new(error)),
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn convert_write_error(error: quinn::WriteError) -> StreamErrorIncoming {
    match error {
        quinn::WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        quinn::WriteError::ConnectionLost(error) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: convert_connection_error(error),
        },
        error => StreamErrorIncoming::Unknown(Box::new(error)),
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn quinn_varint(value: u64) -> VarInt {
    VarInt::from_u64(value).unwrap_or(VarInt::MAX)
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[allow(clippy::expect_used)]
fn h3_stream_id(id: quinn::StreamId) -> StreamId {
    let id: u64 = id.into();
    id.try_into()
        .expect("Quinn stream IDs are always valid h3 stream IDs")
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn write_zero() -> StreamErrorIncoming {
    StreamErrorIncoming::Unknown(Box::new(std::io::Error::new(
        std::io::ErrorKind::WriteZero,
        "HTTP/3 transport accepted no request bytes",
    )))
}
