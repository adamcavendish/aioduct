//! Native HTTP/3 client connection, driver, and bidirectional request streams
//! built directly on pure Sans-IO [`crate::h3_proto`] over `quinn::Connection`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

/// Tracks per-request wire bytes accepted by QUIC and the monotonic timestamp
/// of the first accepted `HEADERS` byte (for zero-write recovery, upload
/// `write_timeout` progress, and `Alt-Svc` response age).
#[derive(Clone)]
pub(super) struct WriteProgress(Arc<RequestWrites>);

struct RequestWrites {
    bytes: AtomicU64,
    now: fn() -> Instant,
    first_headers: OnceLock<Instant>,
}

impl WriteProgress {
    pub(super) fn with_clock(now: fn() -> Instant) -> Self {
        Self(Arc::new(RequestWrites {
            bytes: AtomicU64::new(0),
            now,
            first_headers: OnceLock::new(),
        }))
    }

    pub(super) fn record(&self, written: usize) {
        self.0.bytes.fetch_add(written as u64, Ordering::Release);
    }

    pub(super) fn record_first_headers(&self) -> Instant {
        *self.0.first_headers.get_or_init(self.0.now)
    }

    pub(super) fn first_headers(&self) -> Option<Instant> {
        self.0.first_headers.get().copied()
    }

    pub(super) fn load(&self) -> u64 {
        self.0.bytes.load(Ordering::Acquire)
    }
}

#[cfg(all(test, feature = "http3", feature = "rustls"))]
impl Default for WriteProgress {
    fn default() -> Self {
        Self::with_clock(Instant::now)
    }
}

#[cfg(all(test, feature = "tokio", feature = "http3", feature = "rustls"))]
pub(super) use native::OpenRejection;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) use native::{
    H3ClientDriver, H3ClientSender, H3RequestRecvStream, H3RequestSendStream, OpenedRequest,
    StoppedWatcher, StreamWriteRejection,
};

#[cfg(all(feature = "http3", feature = "rustls"))]
mod native {
    use std::future::Future;
    use std::pin::Pin;
    #[cfg(all(test, feature = "tokio"))]
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::task::{Context, Poll, Waker};
    use std::time::Instant;

    use bytes::Bytes;
    use futures_util::ready;
    use futures_util::stream::{self, Stream, StreamExt as _};
    use http::Method;
    use quinn::{AcceptBi, AcceptUni, ReadError, VarInt, WriteError};

    use crate::error::AioductError;
    use crate::h3_proto::control::{
        ControlEvent, ControlStreamState, MAX_IGNORED_UNI_STREAMS, PeerUniStreams,
        UniStreamDecision, UniStreamHeaderDecoder,
    };
    use crate::h3_proto::error::{H3ConnectionClose, H3ErrorCode, H3StreamRejection};
    use crate::h3_proto::frame::encode_data_header;
    use crate::h3_proto::qpack::{DecoderStreamValidator, EncoderStreamValidator};
    use crate::h3_proto::settings::{LocalSettings, PeerSettings};
    use crate::h3_proto::stream::{ResponseEvent, ResponseStream};
    use crate::h3_transport::admission::Admission;
    use crate::h3_transport::control_sync::{ControlSync, ControlSyncPollGuard, SignalEvent};
    use crate::h3_transport::driver::DriverTermination;
    use crate::h3_transport::endpoint::{Connection as TrackedConnection, ConnectionOwner};
    use crate::h3_transport::error::{
        from_quinn_connection_error, from_quinn_stopped_error, map_h3_stream_reset,
    };
    use crate::h3_transport::lifecycle::quinn_cause;
    use crate::h3_transport::request::resolve_goaway_promotion;
    use crate::{HttpProtocolError, PeerOrigin};

    use super::WriteProgress;

    type BoxStreamSync<'a, T> = Pin<Box<dyn Stream<Item = T> + Send + Sync + 'a>>;
    type StopFuture = Pin<
        Box<
            dyn Future<Output = Result<Option<VarInt>, quinn::StoppedError>>
                + Send
                + Sync
                + 'static,
        >,
    >;
    type ClosedFuture =
        Pin<Box<dyn Future<Output = quinn::ConnectionError> + Send + Sync + 'static>>;
    type NotifyFuture = Pin<Box<dyn Future<Output = ()> + Send + Sync + 'static>>;

    /// Sentinel stored in `SharedState::goaway_id` when no peer `GOAWAY` has
    /// been received yet (`u64::MAX` is outside the 62-bit QUIC varint range).
    const NO_GOAWAY_ID: u64 = u64::MAX;

    /// Maximum peer uni-stream accepts / chunk reads performed in one live
    /// `H3ClientDriver::poll_drive` call before self-waking and yielding
    /// `Admission`'s mutex and executor turn (RFC 9114 §10.5).
    const MAX_DRIVER_STEPS_PER_POLL: usize = 32;

    /// Maximum peer uni-stream accepts / chunk reads performed during a
    /// terminal teardown drain so a malicious peer cannot spin `poll_inner`
    /// indefinitely while `Admission`'s mutex is held.
    const MAX_TERMINAL_DRAIN_STEPS: usize = 256;

    /// Hard cap on simultaneously open unclassified peer unidirectional streams
    /// (at most 3 critical streams + `MAX_IGNORED_UNI_STREAMS` unknown/aborted
    /// streams can legally exist without push support, RFC 9114 §§6.2, 10.5).
    const MAX_PENDING_UNI_STREAMS: usize = (MAX_IGNORED_UNI_STREAMS as usize) + 3;

    /// Outcome of one bounded driver uni-stream drain step.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum DrainStatus {
        Quiescent,
        MoreWork,
    }

    impl DrainStatus {
        #[inline]
        fn combine(&mut self, other: Self) {
            if other == Self::MoreWork {
                *self = Self::MoreWork;
            }
        }
    }

    /// Outcome of polling [`H3ClientDriver::poll_inner`].
    enum DriverPoll {
        Pending(DrainStatus),
        Closed(HttpProtocolError),
    }

    struct SenderKeepAlive {
        event: Arc<SignalEvent>,
    }

    impl Drop for SenderKeepAlive {
        fn drop(&mut self) {
            self.event.signal();
        }
    }

    #[cfg(all(test, feature = "tokio"))]
    struct ActiveStreamGuard(Arc<AtomicUsize>);

    #[cfg(all(test, feature = "tokio"))]
    impl ActiveStreamGuard {
        fn acquire(counter: &Arc<AtomicUsize>) -> Self {
            counter.fetch_add(1, Ordering::SeqCst);
            Self(Arc::clone(counter))
        }
    }

    #[cfg(all(test, feature = "tokio"))]
    impl Drop for ActiveStreamGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    struct SharedState {
        // Declare native Quinn handle BEFORE `_owner` so `quinn::Connection`
        // drops before the endpoint's disposal receipt fires.
        connection: quinn::Connection,
        _owner: ConnectionOwner,
        admission: Admission,
        control_sync: ControlSync,
        peer_settings: parking_lot::Mutex<PeerSettings>,
        local_max_field_section_size: u64,
        goaway_id: AtomicU64,
        opened_request_streams: AtomicU64,
        local_close: OnceLock<HttpProtocolError>,
        now: fn() -> Instant,
        #[cfg(all(test, feature = "tokio"))]
        active_streams: Arc<AtomicUsize>,
        #[cfg(all(test, any(feature = "tokio", feature = "smol")))]
        peer_settings_ready: Arc<SignalEvent>,
    }

    impl SharedState {
        fn peer_max_field_section_size(&self) -> Option<u64> {
            self.peer_settings.lock().max_field_section_size
        }

        fn record_goaway(&self, last_stream_id: u64) {
            let mut current = self.goaway_id.load(Ordering::Acquire);
            while last_stream_id < current {
                match self.goaway_id.compare_exchange_weak(
                    current,
                    last_stream_id,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => current = actual,
                }
            }
        }

        fn goaway_id(&self) -> Option<u64> {
            let id = self.goaway_id.load(Ordering::Acquire);
            (id != NO_GOAWAY_ID).then_some(id)
        }

        fn is_ready(&self) -> bool {
            !self.admission.is_closed() && self.connection.close_reason().is_none()
        }

        /// Persist a local protocol-triggered QUIC connection close BEFORE
        /// closing Quinn so `H3ClientDriver` and sibling streams observe the
        /// exact protocol error instead of `QuicClosed::LocallyClosed`. Only
        /// the winning caller closes Quinn so wire and local codes stay
        /// consistent under concurrent closes.
        fn close_with(&self, close: H3ConnectionClose) -> HttpProtocolError {
            let code = close.code;
            let reason = close.reason.clone();
            let proto = close.into_protocol_error();
            if self.local_close.set(proto.clone()).is_ok() {
                self.connection
                    .close(quinn_varint(code.value()), reason.as_bytes());
                proto
            } else {
                self.local_close.get().cloned().unwrap_or(proto)
            }
        }

        fn prefer_local_close(&self, fallback: HttpProtocolError) -> HttpProtocolError {
            if let Some(local) = self.local_close.get() {
                let fallback_is_local_close = matches!(
                    fallback,
                    HttpProtocolError::QuicClosed {
                        kind: crate::QuicCloseKind::LocallyClosed,
                        ..
                    }
                );
                let fallback_is_remote_fatal = matches!(
                    fallback,
                    HttpProtocolError::Http3Connection {
                        origin: PeerOrigin::Remote,
                        ..
                    } if !fallback.is_h3_no_error_equivalent()
                );
                if fallback_is_local_close
                    || (!local.is_h3_no_error_equivalent() && !fallback_is_remote_fatal)
                {
                    return local.clone();
                }
            }
            fallback
        }

        fn resolve_connection_error(&self, err: quinn::ConnectionError) -> HttpProtocolError {
            self.prefer_local_close(from_quinn_connection_error(err))
        }

        fn map_read_error(&self, error: ReadError) -> HttpProtocolError {
            match error {
                ReadError::Reset(code) => map_h3_stream_reset(code.into_inner()),
                ReadError::ConnectionLost(cause) => self.resolve_connection_error(cause),
                other => HttpProtocolError::Http3Stream {
                    code: None,
                    message: other.to_string(),
                },
            }
        }

        fn map_write_error(&self, error: WriteError) -> HttpProtocolError {
            match error {
                WriteError::Stopped(code) => map_h3_stream_reset(code.into_inner()),
                WriteError::ConnectionLost(cause) => self.resolve_connection_error(cause),
                other => HttpProtocolError::Http3Stream {
                    code: None,
                    message: other.to_string(),
                },
            }
        }

        /// Synchronize with `H3ClientDriver` when a graceful close or stream
        /// reset may have arrived alongside a peer `GOAWAY`, promoting to
        /// `HttpProtocolError::Http3GoAway { last_stream_id }` when `stream_id`
        /// (or any unopened/unsent stream when `stream_id` is `None`) is excluded.
        async fn promote_goaway_if_excluded(
            &self,
            mapped: HttpProtocolError,
            stream_id: Option<u64>,
        ) -> HttpProtocolError {
            match resolve_goaway_promotion(
                &mapped,
                stream_id,
                &self.control_sync,
                || self.goaway_id(),
                || {
                    if let Some(local) = self.local_close.get()
                        && !local.is_h3_no_error_equivalent()
                    {
                        return Some(local.clone());
                    }
                    self.connection
                        .close_reason()
                        .map(|reason| self.resolve_connection_error(reason))
                },
                |proto| {
                    (proto.is_h3_connection_unusable() || self.connection.close_reason().is_some())
                        && self.local_close.get().is_none()
                },
            )
            .await
            {
                Some(promoted) => promoted,
                None => mapped,
            }
        }
    }

    /// Control-flow rejection returned when opening an HTTP/3 request stream.
    #[derive(Debug)]
    pub(in crate::h3_transport) enum OpenRejection {
        /// Guaranteed zero wire bytes were accepted by QUIC; the caller may
        /// recover the original `Request<BoxBodySend>` intact when the error is
        /// eligible.
        Unsent(HttpProtocolError),
        /// At least one byte may have reached QUIC (or the peer reset the stream).
        Failed(HttpProtocolError),
    }

    impl OpenRejection {
        pub(in crate::h3_transport) fn into_error(self) -> HttpProtocolError {
            match self {
                Self::Unsent(error) | Self::Failed(error) => error,
            }
        }
    }

    /// Opened HTTP/3 bidirectional request stream after the full `HEADERS`
    /// frame has been written to QUIC.
    pub(in crate::h3_transport) struct OpenedRequest {
        pub(in crate::h3_transport) send: H3RequestSendStream,
        pub(in crate::h3_transport) stopped: StoppedWatcher,
        pub(in crate::h3_transport) recv: H3RequestRecvStream,
        pub(in crate::h3_transport) stream_id: u64,
        pub(in crate::h3_transport) first_headers: Option<Instant>,
    }

    /// Cloneable HTTP/3 client sender handle backed directly by
    /// `quinn::Connection` and `h3_proto`.
    #[derive(Clone)]
    pub(crate) struct H3ClientSender {
        shared: Arc<SharedState>,
        _keep_alive: Arc<SenderKeepAlive>,
    }

    impl H3ClientSender {
        pub(in crate::h3_transport) fn is_ready(&self) -> bool {
            self.shared.is_ready()
        }

        pub(in crate::h3_transport) fn admission(&self) -> &Admission {
            &self.shared.admission
        }

        pub(in crate::h3_transport) fn control_sync(&self) -> ControlSync {
            self.shared.control_sync.clone()
        }

        pub(in crate::h3_transport) fn peer_max_field_section_size(&self) -> Option<u64> {
            self.shared.peer_max_field_section_size()
        }

        pub(in crate::h3_transport) fn resolve_driver_termination(
            &self,
            outcome: Arc<DriverTermination>,
        ) -> HttpProtocolError {
            self.shared.prefer_local_close(quinn_cause(outcome))
        }

        #[cfg(all(test, feature = "tokio"))]
        pub(in crate::h3_transport) fn active_streams_counter(&self) -> Arc<AtomicUsize> {
            Arc::clone(&self.shared.active_streams)
        }

        #[cfg(all(test, any(feature = "tokio", feature = "smol")))]
        pub(in crate::h3_transport) fn peer_settings_ready(&self) -> Arc<SignalEvent> {
            Arc::clone(&self.shared.peer_settings_ready)
        }

        #[cfg(all(test, feature = "tokio"))]
        pub(in crate::h3_transport) fn record_local_protocol_close_for_test(
            &self,
            close: H3ConnectionClose,
        ) -> HttpProtocolError {
            self.shared.close_with(close)
        }

        /// Open a QUIC bidirectional request stream under `Admission` and write
        /// the complete QPACK-encoded `HEADERS` frame (`wire_frame`), tracking
        /// exact zero-write proof and first-byte timestamps.
        pub(in crate::h3_transport) async fn open_request(
            &self,
            wire_frame: Bytes,
            method: Method,
            lease: Option<Arc<crate::pool::H3Lease>>,
            retry: Option<crate::client::RetryDispatch>,
            submitted_stream_id: Option<Arc<AtomicU64>>,
        ) -> Result<OpenedRequest, OpenRejection> {
            let mut opening = self.shared.admission.opening();
            let connection = self.shared.connection.clone();
            let (send, recv) = {
                let mut open_bi = std::pin::pin!(connection.open_bi());
                let opened = std::future::poll_fn(|cx| {
                    match opening.poll(cx, |cx| open_bi.as_mut().poll(cx)) {
                        Ok(Poll::Ready(res)) => Poll::Ready(Ok(res)),
                        Ok(Poll::Pending) => Poll::Pending,
                        Err(cause) => Poll::Ready(Err(cause)),
                    }
                })
                .await;
                let opened = match opened {
                    Ok(res) => res,
                    Err(cause) => {
                        let resolved = self.shared.promote_goaway_if_excluded(cause, None).await;
                        return Err(OpenRejection::Unsent(resolved));
                    }
                };
                match opened {
                    Ok(pair) => pair,
                    Err(err) => {
                        let mapped = self.shared.resolve_connection_error(err);
                        let resolved = self.shared.promote_goaway_if_excluded(mapped, None).await;
                        return Err(OpenRejection::Unsent(resolved));
                    }
                }
            };

            self.shared
                .opened_request_streams
                .fetch_add(1, Ordering::AcqRel);
            let stream_id: u64 = send.id().into();
            if let Some(lease) = &lease {
                lease.opened();
            }

            // Guard resets/stops the stream if this future is cancelled
            // mid-HEADERS write (for example on DispatchDeadline expiry or drop).
            let mut guard = OpenStreamGuard {
                parts: Some(OpenStreamParts {
                    send,
                    recv,
                    #[cfg(all(test, feature = "tokio"))]
                    active: ActiveStreamGuard::acquire(&self.shared.active_streams),
                }),
            };

            // Byte 0 of `wire_frame` is gated atomically under `Admission`'s
            // mutex inside `write_request_headers_frame`, enforcing `Terminal`
            // causes (such as `H3_VERSION_FALLBACK` or a local protocol error)
            // ahead of `GOAWAY` without racing `H3ClientDriver::poll_drive`.
            let write_progress = WriteProgress::with_clock(self.shared.now);
            if let Some(parts) = guard.parts.as_mut() {
                self.write_request_headers_frame(
                    &mut parts.send,
                    &wire_frame,
                    stream_id,
                    &write_progress,
                    retry,
                    submitted_stream_id,
                )
                .await?;
            }

            let Some(OpenStreamParts {
                send,
                recv,
                #[cfg(all(test, feature = "tokio"))]
                active,
            }) = guard.parts.take()
            else {
                return Err(OpenRejection::Failed(HttpProtocolError::Http3Stream {
                    code: None,
                    message: "HTTP/3 open stream guard missing stream handles".to_owned(),
                }));
            };
            let first_headers = write_progress.first_headers();
            let stopped: StopFuture = Box::pin(send.stopped());

            Ok(OpenedRequest {
                send: H3RequestSendStream {
                    stream: send,
                    write_progress,
                    closed: false,
                    shared: Arc::clone(&self.shared),
                },
                stopped: StoppedWatcher {
                    stopped,
                    #[cfg(all(test, feature = "tokio"))]
                    _active: active,
                    shared: Arc::clone(&self.shared),
                },
                recv: H3RequestRecvStream {
                    stream: recv,
                    proto: ResponseStream::new(method, self.shared.local_max_field_section_size),
                    pending: Bytes::new(),
                    eof: false,
                    closed: false,
                    shared: Arc::clone(&self.shared),
                },
                stream_id,
                first_headers,
            })
        }

        async fn write_request_headers_frame(
            &self,
            send: &mut quinn::SendStream,
            wire_frame: &[u8],
            stream_id: u64,
            write_progress: &WriteProgress,
            mut retry: Option<crate::client::RetryDispatch>,
            submitted_stream_id: Option<Arc<AtomicU64>>,
        ) -> Result<(), OpenRejection> {
            enum OpenWriteOutcome {
                Immediate(OpenRejection),
                UnsentAdmission(HttpProtocolError),
                UnsentConnectionLost(quinn::ConnectionError),
                UnsentWriteError(WriteError),
                NeedsGoawayCheck(WriteError),
            }

            let mut written_total = 0usize;
            let mut first_gate = Some(self.shared.admission.opening());

            while written_total < wire_frame.len() {
                let chunk = &wire_frame[written_total..];
                let write_outcome = std::future::poll_fn(|cx| {
                    let mut write =
                        |cx: &mut Context<'_>| Pin::new(&mut *send).poll_write(cx, chunk);
                    let written = if let Some(gate) = first_gate.as_mut() {
                        match ready!(
                            gate.poll(cx, write)
                                .map_err(OpenWriteOutcome::UnsentAdmission)?
                        ) {
                            Ok(n) => n,
                            Err(WriteError::ConnectionLost(cause)) => {
                                return Poll::Ready(Err(OpenWriteOutcome::UnsentConnectionLost(
                                    cause,
                                )));
                            }
                            Err(error) => {
                                return Poll::Ready(Err(OpenWriteOutcome::UnsentWriteError(error)));
                            }
                        }
                    } else {
                        match ready!(write(cx)) {
                            Ok(n) => n,
                            Err(error) => {
                                return Poll::Ready(Err(OpenWriteOutcome::NeedsGoawayCheck(error)));
                            }
                        }
                    };
                    if written == 0 {
                        Poll::Ready(Err(OpenWriteOutcome::Immediate(OpenRejection::Failed(
                            HttpProtocolError::Http3Stream {
                                code: None,
                                message: "HTTP/3 transport accepted no request bytes".to_owned(),
                            },
                        ))))
                    } else {
                        Poll::Ready(Ok(written))
                    }
                })
                .await;

                let written = match write_outcome {
                    Ok(n) => n,
                    Err(OpenWriteOutcome::Immediate(failure)) => return Err(failure),
                    Err(OpenWriteOutcome::UnsentAdmission(cause)) => {
                        let resolved = self.shared.promote_goaway_if_excluded(cause, None).await;
                        return Err(OpenRejection::Unsent(resolved));
                    }
                    Err(OpenWriteOutcome::UnsentConnectionLost(cause)) => {
                        let mapped = self.shared.resolve_connection_error(cause);
                        let resolved = self.shared.promote_goaway_if_excluded(mapped, None).await;
                        return Err(OpenRejection::Unsent(resolved));
                    }
                    Err(OpenWriteOutcome::UnsentWriteError(error)) => {
                        let mapped = self.shared.map_write_error(error);
                        let resolved = self.shared.promote_goaway_if_excluded(mapped, None).await;
                        return Err(OpenRejection::Unsent(resolved));
                    }
                    Err(OpenWriteOutcome::NeedsGoawayCheck(error)) => {
                        let mapped = self.shared.map_write_error(error);
                        let resolved = self
                            .shared
                            .promote_goaway_if_excluded(mapped, Some(stream_id))
                            .await;
                        return Err(OpenRejection::Failed(resolved));
                    }
                };

                if first_gate.take().is_some() {
                    if let Some(submitted) = &submitted_stream_id {
                        submitted.store(stream_id, Ordering::Release);
                    }
                    write_progress.record_first_headers();
                    if let Some(retry) = retry.take() {
                        retry.submitted();
                    }
                }
                write_progress.record(written);
                written_total += written;
            }
            Ok(())
        }
    }

    struct OpenStreamParts {
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        #[cfg(all(test, feature = "tokio"))]
        active: ActiveStreamGuard,
    }

    struct OpenStreamGuard {
        parts: Option<OpenStreamParts>,
    }

    impl Drop for OpenStreamGuard {
        fn drop(&mut self) {
            let code = quinn_varint(H3ErrorCode::H3_REQUEST_CANCELLED.value());
            if let Some(mut parts) = self.parts.take() {
                let _ = parts.send.reset(code);
                let _ = parts.recv.stop(code);
                #[cfg(all(test, feature = "tokio"))]
                drop(parts.active);
            }
        }
    }

    /// Outgoing half of an HTTP/3 request stream.
    pub(in crate::h3_transport) struct H3RequestSendStream {
        stream: quinn::SendStream,
        write_progress: WriteProgress,
        closed: bool,
        // Keep last so `stream` drops before `shared`'s endpoint receipt.
        shared: Arc<SharedState>,
    }

    impl H3RequestSendStream {
        pub(in crate::h3_transport) fn write_progress(&self) -> WriteProgress {
            self.write_progress.clone()
        }

        /// Encode and write one non-empty HTTP/3 `DATA` frame (`0x00` + length +
        /// payload bytes) directly into QUIC without copying `data`.
        pub(in crate::h3_transport) async fn send_data(
            &mut self,
            data: Bytes,
        ) -> Result<(), StreamWriteRejection> {
            if data.is_empty() {
                return Ok(());
            }
            let Some((header, header_len)) = encode_data_header(data.len() as u64) else {
                return Err(StreamWriteRejection::Transport(
                    HttpProtocolError::Http3Stream {
                        code: None,
                        message: "HTTP/3 DATA frame length exceeds QUIC varint limit".to_owned(),
                    },
                ));
            };
            self.write_slice(&header[..header_len]).await?;
            self.write_slice(&data).await
        }

        async fn write_slice(&mut self, mut slice: &[u8]) -> Result<(), StreamWriteRejection> {
            while !slice.is_empty() {
                let written = std::future::poll_fn(|cx| {
                    match ready!(Pin::new(&mut self.stream).poll_write(cx, slice)) {
                        Ok(0) => Poll::Ready(Err(StreamWriteRejection::Transport(
                            HttpProtocolError::Http3Stream {
                                code: None,
                                message: "HTTP/3 transport accepted no request bytes".to_owned(),
                            },
                        ))),
                        Ok(n) => Poll::Ready(Ok(n)),
                        Err(WriteError::Stopped(code)) => Poll::Ready(Err(
                            StreamWriteRejection::PeerStopped(H3ErrorCode(code.into_inner())),
                        )),
                        Err(error) => Poll::Ready(Err(StreamWriteRejection::Transport(
                            self.shared.map_write_error(error),
                        ))),
                    }
                })
                .await?;
                self.write_progress.record(written);
                slice = &slice[written..];
            }
            Ok(())
        }

        /// Send clean QUIC `FIN` on the request stream (RFC 9114 §4.1).
        pub(in crate::h3_transport) fn finish(&mut self) -> Result<(), StreamWriteRejection> {
            if self.closed {
                return Ok(());
            }
            match self.stream.finish() {
                Ok(()) => {
                    self.closed = true;
                    Ok(())
                }
                Err(error) => Err(StreamWriteRejection::Transport(
                    HttpProtocolError::Http3Stream {
                        code: None,
                        message: error.to_string(),
                    },
                )),
            }
        }

        /// Reset the outgoing request stream with `code`.
        pub(in crate::h3_transport) fn reset(&mut self, code: H3ErrorCode) {
            if self.closed {
                return;
            }
            self.closed = true;
            let _ = self.stream.reset(quinn_varint(code.value()));
        }
    }

    impl Drop for H3RequestSendStream {
        fn drop(&mut self) {
            if !self.closed {
                let _ = self
                    .stream
                    .reset(quinn_varint(H3ErrorCode::H3_REQUEST_CANCELLED.value()));
            }
        }
    }

    /// Owns the `quinn::SendStream::stopped()` future alongside the connection
    /// receipt so the upload task can race writes against peer `STOP_SENDING`
    /// and wait for final QUIC delivery ACK after `SendStream` finishes.
    pub(in crate::h3_transport) struct StoppedWatcher {
        stopped: StopFuture,
        #[cfg(all(test, feature = "tokio"))]
        _active: ActiveStreamGuard,
        // Keep last so `stopped` drops before `shared`'s endpoint receipt.
        shared: Arc<SharedState>,
    }

    impl StoppedWatcher {
        pub(in crate::h3_transport) fn resolve_error(
            &self,
            error: quinn::StoppedError,
        ) -> HttpProtocolError {
            match error {
                quinn::StoppedError::ConnectionLost(cause) => {
                    self.shared.resolve_connection_error(cause)
                }
                other => from_quinn_stopped_error(other),
            }
        }
    }

    impl Future for StoppedWatcher {
        type Output = Result<Option<VarInt>, quinn::StoppedError>;

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            self.stopped.as_mut().poll(cx)
        }
    }

    /// Control-flow rejection returned when writing outgoing HTTP/3 request data.
    pub(in crate::h3_transport) enum StreamWriteRejection {
        PeerStopped(H3ErrorCode),
        Transport(HttpProtocolError),
    }

    /// Incoming half of an HTTP/3 request stream backed directly by
    /// `quinn::RecvStream` and pure Sans-IO [`ResponseStream`].
    pub(in crate::h3_transport) struct H3RequestRecvStream {
        stream: quinn::RecvStream,
        proto: ResponseStream,
        pending: Bytes,
        eof: bool,
        closed: bool,
        // Keep last so `stream` drops before `shared`'s endpoint receipt.
        shared: Arc<SharedState>,
    }

    impl H3RequestRecvStream {
        pub(in crate::h3_transport) fn stop_sending(&mut self, code: H3ErrorCode) {
            if self.closed {
                return;
            }
            self.closed = true;
            let _ = self.stream.stop(quinn_varint(code.value()));
        }

        fn handle_rejection(&mut self, rejection: H3StreamRejection) -> AioductError {
            self.eof = true;
            self.pending.clear();
            match rejection {
                H3StreamRejection::Connection(close) => {
                    self.closed = true;
                    return AioductError::HttpProtocol(self.shared.close_with(close));
                }
                H3StreamRejection::Stream { code, .. } => {
                    self.stop_sending(code);
                }
                H3StreamRejection::BodyFraming(_) => {
                    self.stop_sending(H3ErrorCode::H3_MESSAGE_ERROR);
                }
                H3StreamRejection::HeaderTooLarge { .. } => {
                    self.stop_sending(H3ErrorCode::H3_REQUEST_CANCELLED);
                }
            }
            rejection.into_aioduct_error()
        }

        /// Poll the next decoded [`ResponseEvent`] (`Interim`, `Head`, `Data`,
        /// `Trailers`), returning `Ok(None)` on clean end-of-stream.
        pub(in crate::h3_transport) fn poll_next_event(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<Result<Option<ResponseEvent>, AioductError>> {
            loop {
                if !self.pending.is_empty() {
                    match self.proto.decode_next(&mut self.pending) {
                        Ok(Some(event)) => return Poll::Ready(Ok(Some(event))),
                        Ok(None) => {}
                        Err(rejection) => {
                            return Poll::Ready(Err(self.handle_rejection(rejection)));
                        }
                    }
                }
                if self.eof {
                    return Poll::Ready(Ok(None));
                }
                // Quinn documents `read_chunk` as cancellation-safe.
                match ready!(poll_read_chunk(&mut self.stream, cx)) {
                    Ok(Some(chunk)) => {
                        self.pending = chunk.bytes;
                    }
                    Ok(None) => {
                        self.eof = true;
                        self.closed = true;
                        return match self.proto.finish() {
                            Ok(()) => Poll::Ready(Ok(None)),
                            Err(rejection) => Poll::Ready(Err(self.handle_rejection(rejection))),
                        };
                    }
                    Err(error) => {
                        self.eof = true;
                        self.closed = true;
                        return Poll::Ready(Err(AioductError::HttpProtocol(
                            self.shared.map_read_error(error),
                        )));
                    }
                }
            }
        }
    }

    impl Drop for H3RequestRecvStream {
        fn drop(&mut self) {
            if !self.closed {
                let _ = self
                    .stream
                    .stop(quinn_varint(H3ErrorCode::H3_REQUEST_CANCELLED.value()));
            }
        }
    }

    /// Owns the client's outgoing HTTP/3 control stream and guarantees QUIC is
    /// closed with `H3_NO_ERROR` BEFORE `quinn::SendStream::drop` runs so an
    /// abandoned setup or retired driver never transmits `STREAM(FIN)` on the
    /// critical control stream (RFC 9114 §6.2.1).
    struct ControlSendGuard {
        stream: quinn::SendStream,
        connection: quinn::Connection,
    }

    impl Drop for ControlSendGuard {
        fn drop(&mut self) {
            if self.connection.close_reason().is_none() {
                self.connection.close(
                    quinn_varint(H3ErrorCode::H3_NO_ERROR.value()),
                    b"HTTP/3 control stream closed",
                );
            }
        }
    }

    /// Connection-level HTTP/3 driver monitoring incoming bidirectional streams,
    /// peer unidirectional control and QPACK streams, outgoing control stream
    /// closure, sender keep-alive drop, and QUIC connection closure.
    pub(in crate::h3_transport) struct H3ClientDriver {
        // Keep native Quinn streams/futures declared before `shared` (which owns
        // `ConnectionOwner`) so every native QUIC handle drops before the receipt.
        // Held open for the connection lifetime per RFC 9114 §6.2.1.
        _ctrl_send: ControlSendGuard,
        ctrl_send_stopped: StopFuture,
        incoming_bidi: BoxStreamSync<'static, <AcceptBi<'static> as Future>::Output>,
        incoming_uni: BoxStreamSync<'static, <AcceptUni<'static> as Future>::Output>,
        pending_uni: Vec<(quinn::RecvStream, UniStreamHeaderDecoder)>,
        peer_control: Option<(quinn::RecvStream, ControlStreamState)>,
        peer_qpack_encoder: Option<(quinn::RecvStream, EncoderStreamValidator)>,
        peer_qpack_decoder: Option<(quinn::RecvStream, DecoderStreamValidator)>,
        peer_uni_streams: PeerUniStreams,
        connection_closed: ClosedFuture,
        all_senders_dropped: NotifyFuture,
        shared: Arc<SharedState>,
    }

    impl H3ClientDriver {
        /// Open and send the client HTTP/3 control stream preface (`0x00` +
        /// `SETTINGS`), returning `(H3ClientDriver, H3ClientSender)` without
        /// waiting for the server's `SETTINGS` frame (RFC 9114 §§6.2.1, 7.2.4).
        ///
        /// Callers must drive the returned `H3ClientDriver` concurrently (as
        /// `PreparedH3Connection::activate` does) before sending requests whose
        /// failures may synchronize with peer `GOAWAY` via `ControlSync`.
        pub(in crate::h3_transport) async fn new(
            tracked: &TrackedConnection,
            max_field_section_size: u64,
            now: fn() -> Instant,
        ) -> Result<(Self, H3ClientSender), HttpProtocolError> {
            // Declare `owner` BEFORE `connection` so locals drop in reverse
            // order (`connection` drops before `owner`) on early return or drop.
            let owner = tracked.owner.clone();
            let connection = (**tracked).clone();

            let mut ctrl_send = ControlSendGuard {
                stream: connection
                    .open_uni()
                    .await
                    .map_err(from_quinn_connection_error)?,
                connection: connection.clone(),
            };
            let preface = LocalSettings {
                max_field_section_size,
            }
            .encode_control_stream_preface();

            let mut offset = 0usize;
            while offset < preface.len() {
                let chunk = &preface[offset..];
                let written = std::future::poll_fn(|cx| {
                    Pin::new(&mut ctrl_send.stream).poll_write(cx, chunk)
                })
                .await
                .map_err(|err| match err {
                    WriteError::ConnectionLost(cause) => from_quinn_connection_error(cause),
                    WriteError::Stopped(_) => {
                        let close = H3ConnectionClose::closed_critical_stream(
                            "peer sent STOP_SENDING on client control stream during setup",
                        );
                        connection.close(quinn_varint(close.code.value()), close.reason.as_bytes());
                        close.into_protocol_error()
                    }
                    other => HttpProtocolError::Http3Connection {
                        origin: PeerOrigin::Local,
                        code: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                        message: other.to_string(),
                    },
                })?;
                if written == 0 {
                    return Err(HttpProtocolError::Http3Connection {
                        origin: PeerOrigin::Local,
                        code: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                        message: "HTTP/3 control stream accepted zero bytes during setup"
                            .to_owned(),
                    });
                }
                offset += written;
            }

            let ctrl_send_stopped: StopFuture = Box::pin(ctrl_send.stream.stopped());
            let sender_drop = Arc::new(SignalEvent::new());
            let wait_drop = Arc::clone(&sender_drop);
            let shared = Arc::new(SharedState {
                connection: connection.clone(),
                _owner: owner,
                admission: Admission::default(),
                control_sync: ControlSync::default(),
                peer_settings: parking_lot::Mutex::new(PeerSettings::default()),
                local_max_field_section_size: max_field_section_size,
                goaway_id: AtomicU64::new(NO_GOAWAY_ID),
                opened_request_streams: AtomicU64::new(0),
                local_close: OnceLock::new(),
                now,
                #[cfg(all(test, feature = "tokio"))]
                active_streams: Arc::new(AtomicUsize::new(0)),
                #[cfg(all(test, any(feature = "tokio", feature = "smol")))]
                peer_settings_ready: Arc::new(SignalEvent::new()),
            });
            let sender = H3ClientSender {
                shared: Arc::clone(&shared),
                _keep_alive: Arc::new(SenderKeepAlive { event: sender_drop }),
            };
            let closed_conn = connection.clone();
            let driver = Self {
                _ctrl_send: ctrl_send,
                ctrl_send_stopped,
                incoming_bidi: Box::pin(stream::unfold(connection.clone(), |conn| async {
                    Some((conn.accept_bi().await, conn))
                })),
                incoming_uni: Box::pin(stream::unfold(connection, |conn| async {
                    Some((conn.accept_uni().await, conn))
                })),
                pending_uni: Vec::new(),
                peer_control: None,
                peer_qpack_encoder: None,
                peer_qpack_decoder: None,
                peer_uni_streams: PeerUniStreams::default(),
                connection_closed: Box::pin(async move { closed_conn.closed().await }),
                all_senders_dropped: Box::pin(async move { wait_drop.wait().await }),
                shared,
            };
            Ok((driver, sender))
        }

        /// Drive the HTTP/3 connection inside `Admission::drive` so `GOAWAY`
        /// and terminal connection closures are atomically ordered against
        /// opening request streams (RFC 9114 §5.2).
        ///
        /// On `Poll::Ready(_)`, `ControlSync` waiters stay deferred until the
        /// caller runs `outcome.finish(result)` and drops `self`, guaranteeing
        /// both `admission.goaway_id()` and `lifecycle.cause()` are published
        /// before waiters resume.
        pub(in crate::h3_transport) fn poll_drive(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<HttpProtocolError> {
            let shared = Arc::clone(&self.shared);
            let guard = ControlSyncPollGuard::new(&shared.control_sync, cx.waker());
            let admission = self.shared.admission.clone();
            let mut drain_status = DrainStatus::Quiescent;
            let poll = admission.drive(|| {
                let poll = match self.poll_inner(cx) {
                    DriverPoll::Pending(status) => {
                        drain_status = status;
                        Poll::Pending
                    }
                    DriverPoll::Closed(cause) => Poll::Ready(cause),
                };
                (poll, self.shared.goaway_id())
            });
            if poll.is_ready() {
                guard.defer_until_driver_drop();
            } else if drain_status == DrainStatus::MoreWork {
                guard.defer_more_work(cx.waker());
            } else {
                guard.complete_pending(cx.waker());
            }
            poll
        }

        /// Perform one bounded, non-blocking drain of already-buffered peer
        /// unidirectional streams and transition `Admission` to `Terminal`
        /// atomically without waking `ControlSync` waiters early.
        ///
        /// Called when `TaskGroup` cancels the driver or Quinn's endpoint
        /// reports termination before `poll_drive` finishes, so buffered peer
        /// `GOAWAY`, control/QPACK protocol violations, and any previously
        /// recorded `local_close` (such as `H3_FRAME_ERROR`) are preserved and
        /// `admission_closed()` never hangs. `ControlSync` waiters wake on
        /// `H3ClientDriver::drop` after `outcome.finish(cause)` publishes
        /// `lifecycle.cause()`.
        pub(in crate::h3_transport) fn finalize_terminal(
            &mut self,
            fallback: HttpProtocolError,
        ) -> HttpProtocolError {
            let admission = self.shared.admission.clone();
            let mut cx = Context::from_waker(Waker::noop());
            match admission.drive(|| {
                let cause = match self.drain_terminal_peer_uni(&mut cx) {
                    Err(proto_err) => proto_err,
                    Ok(()) => self.shared.prefer_local_close(fallback),
                };
                (Poll::Ready(cause), self.shared.goaway_id())
            }) {
                Poll::Ready(cause) => cause,
                Poll::Pending => {
                    self.shared
                        .prefer_local_close(HttpProtocolError::Http3Connection {
                            origin: PeerOrigin::Local,
                            code: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                            message: "HTTP/3 terminal driver finalization returned pending"
                                .to_owned(),
                        })
                }
            }
        }

        /// Close `Admission` with `fallback` (preferring any persisted
        /// `local_close`) without polling Quinn streams—used only when
        /// `ActivatedDriver::drop` runs during an active stack unwind.
        pub(in crate::h3_transport) fn close_admission_without_drain(
            &mut self,
            fallback: HttpProtocolError,
        ) -> HttpProtocolError {
            let admission = self.shared.admission.clone();
            let cause = self.shared.prefer_local_close(fallback);
            match admission.drive(|| (Poll::Ready(cause.clone()), self.shared.goaway_id())) {
                Poll::Ready(resolved) => resolved,
                Poll::Pending => cause,
            }
        }

        fn drain_peer_uni(
            &mut self,
            cx: &mut Context<'_>,
            connection_lost: &mut Option<quinn::ConnectionError>,
            max_steps: usize,
        ) -> Result<DrainStatus, HttpProtocolError> {
            let mut budget = max_steps;
            let mut status = DrainStatus::Quiescent;
            let sub_cap = (max_steps / 2).max(1);

            // 1. Prioritize an already-open peer control stream with a fair
            //    sub-budget so a burst on control cannot starve `pending_uni`,
            //    `incoming_uni`, or QPACK streams, while ensuring GOAWAY /
            //    SETTINGS are read ahead of new uni-stream floods.
            let mut ctrl_budget = budget.min(sub_cap);
            let ctrl_start = ctrl_budget;
            status.combine(poll_critical_uni_stream(
                cx,
                &self.shared,
                &mut self.peer_control,
                connection_lost,
                &mut ctrl_budget,
            )?);
            budget = budget.saturating_sub(ctrl_start - ctrl_budget);

            // 2. Drain already-accepted unclassified uni streams BEFORE
            //    accepting more so a burst of new uni streams cannot starve
            //    stream-type classification (RFC 9114 §10.5), using a fair
            //    sub-budget so Step 3 still gets to accept incoming uni streams.
            let mut pending_budget = budget.min(sub_cap);
            let pending_start = pending_budget;
            status.combine(self.poll_pending_uni(cx, connection_lost, &mut pending_budget)?);
            budget = budget.saturating_sub(pending_start - pending_budget);

            // 3. Accept newly opened peer uni streams up to a fair sub-budget,
            //    enforcing a hard concurrent unclassified cap (`MAX_PENDING_UNI_STREAMS`)
            //    so silent 0-byte uni streams cannot grow `pending_uni` unboundedly.
            let mut accept_budget = budget.min(sub_cap);
            if accept_budget == 0 {
                // `incoming_uni` was not polled this turn, so schedule another
                // pass instead of risking a parked `stream::unfold` without an
                // active Quinn `AcceptUni` waker.
                status = DrainStatus::MoreWork;
            }
            let accept_start = accept_budget;
            while accept_budget > 0 {
                match self.incoming_uni.poll_next_unpin(cx) {
                    Poll::Pending => break,
                    Poll::Ready(Some(Ok(recv))) => {
                        if self.pending_uni.len() >= MAX_PENDING_UNI_STREAMS {
                            return Err(self.shared.close_with(H3ConnectionClose::excessive_load(
                                "peer exceeded maximum concurrent unclassified HTTP/3 unidirectional streams",
                            )));
                        }
                        self.pending_uni.push((recv, UniStreamHeaderDecoder::new()));
                        accept_budget = accept_budget.saturating_sub(1);
                        if accept_budget == 0 {
                            status = DrainStatus::MoreWork;
                        }
                    }
                    Poll::Ready(Some(Err(err))) => {
                        connection_lost.get_or_insert(err);
                        break;
                    }
                    Poll::Ready(None) => {
                        return Err(HttpProtocolError::Http3Connection {
                            origin: PeerOrigin::Local,
                            code: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                            message: "HTTP/3 unidirectional accept stream ended".to_owned(),
                        });
                    }
                }
            }
            budget = budget.saturating_sub(accept_start - accept_budget);

            // 4. Classify newly accepted streams and drain any newly attached
            //    control or QPACK critical streams.
            status.combine(self.poll_pending_uni(cx, connection_lost, &mut budget)?);
            status.combine(poll_critical_uni_stream(
                cx,
                &self.shared,
                &mut self.peer_control,
                connection_lost,
                &mut budget,
            )?);
            status.combine(poll_critical_uni_stream(
                cx,
                &self.shared,
                &mut self.peer_qpack_encoder,
                connection_lost,
                &mut budget,
            )?);
            status.combine(poll_critical_uni_stream(
                cx,
                &self.shared,
                &mut self.peer_qpack_decoder,
                connection_lost,
                &mut budget,
            )?);
            Ok(status)
        }

        fn drain_terminal_peer_uni(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Result<(), HttpProtocolError> {
            let _ = self.drain_peer_uni(cx, &mut None, MAX_TERMINAL_DRAIN_STEPS)?;
            Ok(())
        }

        fn poll_inner(&mut self, cx: &mut Context<'_>) -> DriverPoll {
            let mut connection_lost: Option<quinn::ConnectionError> = None;

            // 1. Accept and drain peer unidirectional streams (control + QPACK)
            //    BEFORE returning on ConnectionLost so a GOAWAY frame coalesced
            //    with or sent right before CONNECTION_CLOSE is always observed
            //    (RFC 9114 §§5.2, 5.3).
            let uni_status =
                match self.drain_peer_uni(cx, &mut connection_lost, MAX_DRIVER_STEPS_PER_POLL) {
                    Ok(status) => status,
                    Err(err) => return DriverPoll::Closed(err),
                };

            if let Some(err) = connection_lost {
                // Connection is already terminal: always run one bounded
                // terminal uni drain to close any TOCTOU window where a
                // coalesced GOAWAY + CONNECTION_CLOSE arrived between Step 4's
                // control-stream poll and QPACK-stream poll.
                if let Err(proto_err) = self.drain_terminal_peer_uni(cx) {
                    return DriverPoll::Closed(proto_err);
                }
                return DriverPoll::Closed(self.shared.resolve_connection_error(err));
            }

            // 2. Outgoing client control stream must never be stopped by peer (RFC 9114 §6.2.1).
            //= references/rfc/rfc9114.txt#section-6.2.1
            //# The
            //# sender MUST NOT close the control stream, and the receiver MUST NOT
            //# request that the sender close the control stream.
            if let Poll::Ready(stopped) = self.ctrl_send_stopped.as_mut().poll(cx) {
                // Re-drain peer uni streams (bounded) to close any TOCTOU window
                // where a coalesced GOAWAY + CONNECTION_CLOSE arrived after step 1.
                if let Err(err) = self.drain_terminal_peer_uni(cx) {
                    return DriverPoll::Closed(err);
                }
                return DriverPoll::Closed(match stopped {
                    Ok(Some(_)) | Ok(None) => {
                        self.shared
                            .close_with(H3ConnectionClose::closed_critical_stream(
                                "peer stopped client HTTP/3 control stream",
                            ))
                    }
                    Err(quinn::StoppedError::ConnectionLost(err)) => {
                        self.shared.resolve_connection_error(err)
                    }
                    Err(quinn::StoppedError::ZeroRttRejected) => {
                        HttpProtocolError::Http3Connection {
                            origin: PeerOrigin::Local,
                            code: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                            message: "0-RTT rejected on control stream".to_owned(),
                        }
                    }
                });
            }

            // 3. Server-initiated bidirectional streams are forbidden for clients (RFC 9114 §6.1).
            if let Poll::Ready(incoming) = self.incoming_bidi.poll_next_unpin(cx) {
                if let Err(err) = self.drain_terminal_peer_uni(cx) {
                    return DriverPoll::Closed(err);
                }
                return DriverPoll::Closed(match incoming {
                    Some(Ok(_)) => {
                        //= references/rfc/rfc9114.txt#section-6.1
                        //# Clients MUST treat
                        //# receipt of a server-initiated bidirectional stream as a connection
                        //# error of type H3_STREAM_CREATION_ERROR unless such an extension has
                        //# been negotiated.
                        self.shared.close_with(H3ConnectionClose::stream_creation(
                            "peer opened server-initiated bidirectional stream",
                        ))
                    }
                    Some(Err(err)) => self.shared.resolve_connection_error(err),
                    None => HttpProtocolError::Http3Connection {
                        origin: PeerOrigin::Local,
                        code: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                        message: "HTTP/3 bidirectional accept stream ended".to_owned(),
                    },
                });
            }

            // 4. Observe QUIC connection closure (idle timeout, peer close, reset).
            if let Poll::Ready(err) = self.connection_closed.as_mut().poll(cx) {
                if let Err(proto_err) = self.drain_terminal_peer_uni(cx) {
                    return DriverPoll::Closed(proto_err);
                }
                return DriverPoll::Closed(self.shared.resolve_connection_error(err));
            }

            // 5. When the pool and every active upload/response drop their
            //    sender handles, close QUIC cleanly with H3_NO_ERROR (preserving
            //    any previously recorded local protocol close).
            if self.all_senders_dropped.as_mut().poll(cx).is_ready() {
                if let Err(proto_err) = self.drain_terminal_peer_uni(cx) {
                    return DriverPoll::Closed(proto_err);
                }
                if let Some(local) = self.shared.local_close.get() {
                    return DriverPoll::Closed(local.clone());
                }
                if let Some(reason) = self.shared.connection.close_reason() {
                    return DriverPoll::Closed(self.shared.resolve_connection_error(reason));
                }
                return DriverPoll::Closed(self.shared.close_with(H3ConnectionClose::new(
                    H3ErrorCode::H3_NO_ERROR,
                    "HTTP/3 connection closed cleanly",
                )));
            }

            DriverPoll::Pending(uni_status)
        }

        fn poll_pending_uni(
            &mut self,
            cx: &mut Context<'_>,
            connection_lost: &mut Option<quinn::ConnectionError>,
            budget: &mut usize,
        ) -> Result<DrainStatus, HttpProtocolError> {
            let mut idx = 0usize;
            while idx < self.pending_uni.len() {
                if *budget == 0 {
                    return Ok(DrainStatus::MoreWork);
                }
                match poll_read_chunk(&mut self.pending_uni[idx].0, cx) {
                    Poll::Pending => {
                        idx += 1;
                    }
                    Poll::Ready(Ok(None)) | Poll::Ready(Err(ReadError::Reset(_))) => {
                        //= references/rfc/rfc9114.txt#section-6.2
                        //# A receiver MUST tolerate unidirectional streams being
                        //# closed or reset prior to the reception of the unidirectional stream
                        //# header.
                        self.pending_uni.swap_remove(idx);
                        *budget = budget.saturating_sub(1);
                        if let Err(close) = self.peer_uni_streams.record_aborted_before_type() {
                            return Err(self.shared.close_with(close));
                        }
                    }
                    Poll::Ready(Err(ReadError::ConnectionLost(err))) => {
                        connection_lost.get_or_insert(err);
                        self.pending_uni.swap_remove(idx);
                        *budget = budget.saturating_sub(1);
                    }
                    Poll::Ready(Err(error)) => {
                        return Err(map_driver_read_error(error));
                    }
                    Poll::Ready(Ok(Some(chunk))) => {
                        *budget = budget.saturating_sub(1);
                        let mut bytes = chunk.bytes;
                        let kind = self.pending_uni[idx].1.decode(&mut bytes);
                        let Some(kind) = kind else {
                            // Incomplete stream-type varint; keep polling this stream.
                            continue;
                        };
                        let (mut recv, _) = self.pending_uni.swap_remove(idx);
                        match self.peer_uni_streams.accept(kind) {
                            Err(close) => return Err(self.shared.close_with(close)),
                            Ok(UniStreamDecision::Ignore) => {
                                let _ = recv.stop(quinn_varint(
                                    H3ErrorCode::H3_STREAM_CREATION_ERROR.value(),
                                ));
                            }
                            Ok(UniStreamDecision::Control) => {
                                attach_critical_uni_stream(
                                    &self.shared,
                                    &mut self.peer_control,
                                    recv,
                                    ControlStreamState::new(),
                                    bytes,
                                )?;
                            }
                            Ok(UniStreamDecision::QpackEncoder) => {
                                attach_critical_uni_stream(
                                    &self.shared,
                                    &mut self.peer_qpack_encoder,
                                    recv,
                                    EncoderStreamValidator::default(),
                                    bytes,
                                )?;
                            }
                            Ok(UniStreamDecision::QpackDecoder) => {
                                attach_critical_uni_stream(
                                    &self.shared,
                                    &mut self.peer_qpack_decoder,
                                    recv,
                                    DecoderStreamValidator::default(),
                                    bytes,
                                )?;
                            }
                        }
                    }
                }
            }
            Ok(DrainStatus::Quiescent)
        }
    }

    impl Drop for H3ClientDriver {
        fn drop(&mut self) {
            self.shared.control_sync.finish();
        }
    }

    trait CriticalUniStream {
        fn on_chunk(&mut self, shared: &SharedState, bytes: Bytes)
        -> Result<(), HttpProtocolError>;
        fn on_eof(&self) -> H3ConnectionClose;
    }

    impl CriticalUniStream for ControlStreamState {
        fn on_chunk(
            &mut self,
            shared: &SharedState,
            bytes: Bytes,
        ) -> Result<(), HttpProtocolError> {
            apply_control_bytes(shared, self, bytes)
        }

        fn on_eof(&self) -> H3ConnectionClose {
            Self::on_eof(self)
        }
    }

    impl CriticalUniStream for EncoderStreamValidator {
        fn on_chunk(
            &mut self,
            shared: &SharedState,
            bytes: Bytes,
        ) -> Result<(), HttpProtocolError> {
            self.feed(&bytes).map_err(|close| shared.close_with(close))
        }

        fn on_eof(&self) -> H3ConnectionClose {
            Self::on_eof(self)
        }
    }

    impl CriticalUniStream for DecoderStreamValidator {
        fn on_chunk(
            &mut self,
            shared: &SharedState,
            bytes: Bytes,
        ) -> Result<(), HttpProtocolError> {
            let opened = shared.opened_request_streams.load(Ordering::Acquire);
            self.feed_with_opened_streams(&bytes, opened)
                .map_err(|close| shared.close_with(close))
        }

        fn on_eof(&self) -> H3ConnectionClose {
            Self::on_eof(self)
        }
    }

    fn poll_read_chunk(
        recv: &mut quinn::RecvStream,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<quinn::Chunk>, ReadError>> {
        let read = recv.read_chunk(usize::MAX, true);
        let mut read = std::pin::pin!(read);
        read.as_mut().poll(cx)
    }

    fn attach_critical_uni_stream<S: CriticalUniStream>(
        shared: &SharedState,
        slot: &mut Option<(quinn::RecvStream, S)>,
        recv: quinn::RecvStream,
        mut state: S,
        initial_bytes: Bytes,
    ) -> Result<(), HttpProtocolError> {
        if !initial_bytes.is_empty() {
            state.on_chunk(shared, initial_bytes)?;
        }
        *slot = Some((recv, state));
        Ok(())
    }

    fn poll_critical_uni_stream<S: CriticalUniStream>(
        cx: &mut Context<'_>,
        shared: &SharedState,
        slot: &mut Option<(quinn::RecvStream, S)>,
        connection_lost: &mut Option<quinn::ConnectionError>,
        budget: &mut usize,
    ) -> Result<DrainStatus, HttpProtocolError> {
        loop {
            if *budget == 0 {
                return Ok(if slot.is_some() {
                    DrainStatus::MoreWork
                } else {
                    DrainStatus::Quiescent
                });
            }
            let Some((recv, state)) = slot.as_mut() else {
                return Ok(DrainStatus::Quiescent);
            };
            match poll_read_chunk(recv, cx) {
                Poll::Pending => return Ok(DrainStatus::Quiescent),
                Poll::Ready(Ok(Some(chunk))) => {
                    *budget = budget.saturating_sub(1);
                    state.on_chunk(shared, chunk.bytes)?;
                }
                Poll::Ready(Ok(None)) | Poll::Ready(Err(ReadError::Reset(_))) => {
                    return Err(shared.close_with(state.on_eof()));
                }
                Poll::Ready(Err(ReadError::ConnectionLost(err))) => {
                    connection_lost.get_or_insert(err);
                    return Ok(DrainStatus::Quiescent);
                }
                Poll::Ready(Err(error)) => return Err(map_driver_read_error(error)),
            }
        }
    }

    fn apply_control_bytes(
        shared: &SharedState,
        state: &mut ControlStreamState,
        bytes: Bytes,
    ) -> Result<(), HttpProtocolError> {
        let mut events = Vec::new();
        state
            .feed(bytes, &mut events)
            .map_err(|close| shared.close_with(close))?;
        for event in events {
            match event {
                ControlEvent::Settings(settings) => {
                    *shared.peer_settings.lock() = settings;
                    #[cfg(all(test, any(feature = "tokio", feature = "smol")))]
                    shared.peer_settings_ready.signal();
                }
                ControlEvent::GoAway { last_stream_id } => {
                    shared.record_goaway(last_stream_id);
                }
            }
        }
        Ok(())
    }

    fn map_driver_read_error(error: ReadError) -> HttpProtocolError {
        match error {
            ReadError::ConnectionLost(cause) => from_quinn_connection_error(cause),
            other => HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                message: format!("HTTP/3 critical unidirectional stream read failed: {other}"),
            },
        }
    }

    fn quinn_varint(value: u64) -> VarInt {
        VarInt::from_u64(value).unwrap_or(VarInt::MAX)
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn map_driver_read_error_marks_connection_unusable() {
            let err = super::map_driver_read_error(quinn::ReadError::ClosedStream);
            assert!(err.is_h3_connection_unusable());
            assert_eq!(
                err.h3_error_code(),
                Some(crate::HttpProtocolError::H3_INTERNAL_ERROR)
            );
            let lost = super::map_driver_read_error(quinn::ReadError::ConnectionLost(
                quinn::ConnectionError::LocallyClosed,
            ));
            assert!(lost.is_h3_connection_unusable());
        }
    }
}
