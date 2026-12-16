//! Private Quinn adapter for the upstream `h3` transport traits.
//!
//! Portions are derived from `h3-quinn` 0.0.10. See the repository's
//! `THIRD_PARTY_LICENSES.md` for the applicable notice.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use futures_util::ready;
use futures_util::stream::{self, Stream, StreamExt as _};
use h3::error::{Code, StreamError};

use super::admission::{Admission, Opening};
use super::endpoint::ConnectionOwner;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn::{AcceptBi, AcceptUni, OpenBi, OpenUni, ReadError, VarInt};

type BoxStreamSync<'a, T> = Pin<Box<dyn Stream<Item = T> + Send + Sync + 'a>>;
type StopFuture = Pin<
    Box<dyn Future<Output = Result<Option<VarInt>, quinn::StoppedError>> + Send + Sync + 'static>,
>;

#[derive(Default)]
struct Requests {
    entries: Mutex<HashMap<u64, RequestStreamState>>,
    // h3 keeps the transport opener private. Its synchronous SendRequest
    // clone clones our OpenStreams once, under ownership::Sender's lock.
    next_request: parking_lot::Mutex<Option<RequestContext>>,
    admission: Admission,
}

#[derive(Clone, Default)]
pub(super) struct RequestContext {
    pub(super) lease: Option<Arc<crate::pool::H3Lease>>,
    pub(super) progress: Option<WriteProgress>,
    pub(super) retry: Option<crate::client::RetryDispatch>,
}

#[derive(Clone, Default)]
pub(super) struct RequestStreamRegistry {
    state: Arc<Requests>,
}

impl RequestStreamRegistry {
    #[cfg(all(test, feature = "tokio"))]
    pub(super) fn active(&self) -> usize {
        self.entries().len()
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<u64, RequestStreamState>> {
        self.state
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn admission(&self) -> &Admission {
        &self.state.admission
    }

    pub(super) fn clone_sender(
        &self,
        sender: &super::H3SendRequest,
        context: RequestContext,
    ) -> super::H3SendRequest {
        if context.lease.is_none() && context.progress.is_none() && context.retry.is_none() {
            return sender.clone();
        }
        *self.state.next_request.lock() = Some(context);
        let cloned = sender.clone();
        debug_assert!(
            self.state.next_request.lock().is_none(),
            "h3 must clone the request opener"
        );
        cloned
    }

    fn register(
        &self,
        stream: &quinn::SendStream,
        write_progress: WriteProgress,
        connection_owner: ConnectionOwner,
    ) -> RequestStreamRegistration {
        let id: u64 = stream.id().into();
        let previous = self.entries().insert(
            id,
            RequestStreamState {
                stopped: Box::pin(stream.stopped()),
                write_progress,
                _connection_owner: connection_owner,
            },
        );
        debug_assert!(previous.is_none(), "duplicate HTTP/3 request stream id");
        RequestStreamRegistration {
            id,
            registry: self.clone(),
        }
    }

    pub(super) fn take(&self, id: StreamId) -> Option<RequestStreamState> {
        self.entries().remove(&id.into_inner())
    }

    fn remove(&self, id: u64) {
        self.entries().remove(&id);
    }
}

struct RequestStreamRegistration {
    id: u64,
    registry: RequestStreamRegistry,
}

impl Drop for RequestStreamRegistration {
    fn drop(&mut self) {
        self.registry.remove(self.id);
    }
}

#[derive(Clone, Default)]
pub(super) struct WriteProgress(Arc<RequestWrites>);

#[derive(Default)]
struct RequestWrites {
    bytes: AtomicU64,
    first_headers: std::sync::OnceLock<std::time::Instant>,
}

impl WriteProgress {
    fn record(&self, written: usize) {
        self.0.bytes.fetch_add(written as u64, Ordering::Release);
    }

    pub(super) fn load(&self) -> u64 {
        self.0.bytes.load(Ordering::Acquire)
    }
}

pub(super) struct RequestStreamState {
    stopped: StopFuture,
    write_progress: WriteProgress,
    // A stopped() future has its own Quinn handle, even after stream split.
    _connection_owner: ConnectionOwner,
}

impl RequestStreamState {
    pub(super) fn first_headers_write(&self) -> Option<std::time::Instant> {
        self.write_progress.0.first_headers.get().copied()
    }

    pub(super) fn write_progress(&self) -> WriteProgress {
        self.write_progress.clone()
    }
}

impl Future for RequestStreamState {
    type Output = Result<Option<VarInt>, quinn::StoppedError>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        self.stopped.as_mut().poll(context)
    }
}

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

impl Connection {
    pub(super) fn new(tracked: &super::endpoint::Connection) -> Self {
        let connection = (**tracked).clone();
        let connection_owner = tracked.owner.clone();
        let request_streams = RequestStreamRegistry::default();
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

pub(crate) struct OpenStreams {
    connection: quinn::Connection,
    request_streams: RequestStreamRegistry,
    context: RequestContext,
    admission: Opening,
    opening_bidi: Option<BoxStreamSync<'static, <OpenBi<'static> as Future>::Output>>,
    opening_uni: Option<BoxStreamSync<'static, <OpenUni<'static> as Future>::Output>>,
    connection_owner: ConnectionOwner,
}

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

impl Clone for OpenStreams {
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
            request_streams: self.request_streams.clone(),
            context: self
                .request_streams
                .state
                .next_request
                .lock()
                .take()
                .unwrap_or_else(|| self.context.clone()),
            admission: self.request_streams.admission().opening(),
            opening_bidi: None,
            opening_uni: None,
            connection_owner: self.connection_owner.clone(),
        }
    }
}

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
    let (send, recv) = opened.map_err(|error| {
        unsent(StreamError::ConnectionError(
            super::lifecycle::transport_cause(error),
        ))
    })?;
    if let Some(lease) = &request.lease {
        lease.opened();
    }
    Poll::Ready(Ok(BidiStream {
        send: SendStream::new_request(
            send,
            request_streams,
            request.progress.clone().unwrap_or_default(),
            request.retry.clone(),
            connection_owner.clone(),
        ),
        recv: RecvStream::new(recv, true, connection_owner.clone()),
    }))
}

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

pub(crate) struct BidiStream<B: Buf> {
    send: SendStream<B>,
    recv: RecvStream,
}

impl<B: Buf> quic::BidiStream<B> for BidiStream<B> {
    type SendStream = SendStream<B>;
    type RecvStream = RecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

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

impl<B: Buf> quic::SendStreamUnframed<B> for BidiStream<B> {
    fn poll_send<D: Buf>(
        &mut self,
        context: &mut Context<'_>,
        buffer: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.send.poll_send(context, buffer)
    }
}

#[derive(Debug)]
struct UnexpectedPushStreamError;

impl std::fmt::Display for UnexpectedPushStreamError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "HTTP/3 server opened a push stream without a client MAX_PUSH_ID (H3_ID_ERROR)",
        )
    }
}

impl std::error::Error for UnexpectedPushStreamError {}

/// Peeks the leading QUIC variable-length stream type on peer-initiated
/// unidirectional streams without consuming bytes from `h3`.
enum UniStreamTypeSniffer {
    Off,
    Reading { buf: [u8; 8], len: usize },
    Done,
}

impl UniStreamTypeSniffer {
    fn observe(&mut self, chunk: &[u8]) -> Option<u64> {
        let Self::Reading { buf, len } = self else {
            return None;
        };
        if chunk.is_empty() {
            return None;
        }
        let first = if *len == 0 { chunk[0] } else { buf[0] };
        let needed = 1usize << (first >> 6);
        let take = (needed - *len).min(chunk.len());
        buf[*len..*len + take].copy_from_slice(&chunk[..take]);
        *len += take;
        if *len < needed {
            return None;
        }
        let mut value = u64::from(buf[0] & 0x3f);
        for &byte in &buf[1..needed] {
            value = (value << 8) | u64::from(byte);
        }
        *self = Self::Done;
        Some(value)
    }
}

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
            uni_type: UniStreamTypeSniffer::Off,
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
            uni_type: UniStreamTypeSniffer::Reading {
                buf: [0; 8],
                len: 0,
            },
            connection: Some(connection),
            _connection_owner: connection_owner,
        }
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        if self.cancel_on_drop && !self.closed {
            let _ = self
                .stream
                .stop(quinn_varint(Code::H3_REQUEST_CANCELLED.value()));
        }
    }
}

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
                    if stream_type == 0x01 {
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

pub(crate) struct SendStream<B: Buf> {
    stream: quinn::SendStream,
    writing: Option<WriteBuf<B>>,
    write_progress: Option<WriteProgress>,
    first_write: Option<(Opening, Option<crate::client::RetryDispatch>)>,
    cancel_on_drop: bool,
    closed: bool,
    _registration: Option<RequestStreamRegistration>,
    _connection_owner: ConnectionOwner,
}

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
#[derive(Debug)]
pub(super) struct Unsent(pub(super) StreamError);

impl std::fmt::Display for Unsent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Unsent {}

fn unsent(cause: StreamError) -> StreamErrorIncoming {
    StreamErrorIncoming::Unknown(Box::new(Unsent(cause)))
}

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
                return Poll::Ready(Err(unsent(StreamError::ConnectionError(
                    super::lifecycle::transport_cause(cause),
                ))));
            }
            Err(error) => return Poll::Ready(Err(convert_write_error(error))),
        }
    } else {
        ready!(write(cx)).map_err(convert_write_error)?
    };
    if written > 0 {
        if let Some((_, retry)) = first.take() {
            if let Some(progress) = progress {
                progress
                    .0
                    .first_headers
                    .get_or_init(std::time::Instant::now);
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

impl<B: Buf> Drop for SendStream<B> {
    fn drop(&mut self) {
        if self.cancel_on_drop && !self.closed {
            let _ = self
                .stream
                .reset(quinn_varint(Code::H3_REQUEST_CANCELLED.value()));
        }
    }
}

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

fn convert_read_error(error: ReadError) -> StreamErrorIncoming {
    match error {
        ReadError::Reset(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        ReadError::ConnectionLost(error) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: convert_connection_error(error),
        },
        ReadError::IllegalOrderedRead => StreamErrorIncoming::Unknown(Box::new(
            std::io::Error::other("HTTP/3 adapter encountered an illegal ordered read"),
        )),
        error => StreamErrorIncoming::Unknown(Box::new(error)),
    }
}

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

fn quinn_varint(value: u64) -> VarInt {
    VarInt::from_u64(value).unwrap_or(VarInt::MAX)
}

#[allow(clippy::expect_used)]
fn h3_stream_id(id: quinn::StreamId) -> StreamId {
    let id: u64 = id.into();
    id.try_into()
        .expect("Quinn stream IDs are always valid h3 stream IDs")
}

fn write_zero() -> StreamErrorIncoming {
    StreamErrorIncoming::Unknown(Box::new(std::io::Error::new(
        std::io::ErrorKind::WriteZero,
        "HTTP/3 transport accepted no request bytes",
    )))
}
