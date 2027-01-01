//! Native HTTP/3 client connection, driver, and bidirectional request streams
//! built directly on pure Sans-IO [`crate::h3_proto`] over [`crate::quic`].

#[cfg(all(feature = "http3", feature = "rustls"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use crate::clock::MonoClock;
use crate::core::time::MonoTime;

/// Sentinel stored in `RequestWrites::submitted_stream_id` while zero
/// request-header bytes have been accepted by QUIC (`u64::MAX` is outside the
/// 62-bit QUIC varint stream-ID range).
#[cfg(all(feature = "http3", feature = "rustls"))]
const NO_SUBMITTED_STREAM: u64 = u64::MAX;

/// Tracks per-request wire bytes accepted by QUIC, the monotonic timestamp of
/// the first accepted `HEADERS` byte, and per-exchange opening/interim flags
/// (for zero-write recovery, upload `write_timeout` progress, 1xx interim
/// observation, and `Alt-Svc` response age).
#[derive(Clone)]
pub(super) struct WriteProgress(Arc<RequestWrites>);

struct RequestWrites {
    bytes: AtomicU64,
    clock: MonoClock,
    first_headers: OnceLock<MonoTime>,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    submitted_stream_id: AtomicU64,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    headers_write_started: AtomicBool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    saw_interim: AtomicBool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    zero_rtt_rejected: AtomicBool,
}

impl WriteProgress {
    pub(super) fn with_clock(clock: MonoClock) -> Self {
        Self(Arc::new(RequestWrites {
            bytes: AtomicU64::new(0),
            clock,
            first_headers: OnceLock::new(),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            submitted_stream_id: AtomicU64::new(NO_SUBMITTED_STREAM),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            headers_write_started: AtomicBool::new(false),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            saw_interim: AtomicBool::new(false),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            zero_rtt_rejected: AtomicBool::new(false),
        }))
    }

    pub(super) fn record(&self, written: usize) {
        self.0.bytes.fetch_add(written as u64, Ordering::Release);
    }

    pub(super) fn record_first_headers(&self) -> MonoTime {
        *self.0.first_headers.get_or_init(|| self.0.clock.now())
    }

    pub(super) fn first_headers(&self) -> Option<MonoTime> {
        self.0.first_headers.get().copied()
    }

    pub(super) fn load(&self) -> u64 {
        self.0.bytes.load(Ordering::Acquire)
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn mark_headers_write_started(&self) {
        self.0.headers_write_started.store(true, Ordering::Release);
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn headers_write_started(&self) -> bool {
        self.0.headers_write_started.load(Ordering::Acquire)
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn record_submitted_stream_id(&self, stream_id: u64) {
        self.0
            .submitted_stream_id
            .store(stream_id, Ordering::Release);
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn submitted_stream_id(&self) -> Option<u64> {
        let raw = self.0.submitted_stream_id.load(Ordering::Acquire);
        (raw != NO_SUBMITTED_STREAM).then_some(raw)
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn mark_saw_interim(&self) {
        self.0.saw_interim.store(true, Ordering::Release);
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn saw_interim(&self) -> bool {
        self.0.saw_interim.load(Ordering::Acquire)
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn mark_zero_rtt_rejected(&self) {
        self.0.zero_rtt_rejected.store(true, Ordering::Release);
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn was_zero_rtt_rejected(&self) -> bool {
        self.0.zero_rtt_rejected.load(Ordering::Acquire)
    }
}

#[cfg(all(test, feature = "http3", feature = "rustls"))]
impl Default for WriteProgress {
    fn default() -> Self {
        Self::with_clock(MonoClock::system())
    }
}

/// Sentinel stored when no peer `GOAWAY` has been received yet (`u64::MAX` is
/// outside the 62-bit QUIC varint range).
#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
pub(super) const NO_GOAWAY_ID: u64 = u64::MAX;

/// Atomically lower `slot` to `last_stream_id` if it is strictly smaller.
#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
pub(super) fn record_goaway_min(slot: &AtomicU64, last_stream_id: u64) {
    let mut current = slot.load(Ordering::Acquire);
    while last_stream_id < current {
        match slot.compare_exchange_weak(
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

/// Prefer a persisted local HTTP/3 close cause over a fallback QUIC close
/// error without masking a remote fatal HTTP/3 connection error.
#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
pub(super) fn prefer_local_close_cause(
    local: Option<&crate::HttpProtocolError>,
    fallback: crate::HttpProtocolError,
) -> crate::HttpProtocolError {
    if let Some(local) = local {
        let fallback_is_local_close = matches!(
            fallback,
            crate::HttpProtocolError::QuicClosed {
                kind: crate::QuicCloseKind::LocallyClosed,
                ..
            }
        );
        let fallback_is_remote_fatal = matches!(
            fallback,
            crate::HttpProtocolError::Http3Connection {
                origin: crate::PeerOrigin::Remote,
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

/// Control-flow rejection returned when opening an HTTP/3 request stream.
#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
#[derive(Debug)]
pub(in crate::h3_transport) enum OpenRejection {
    /// Guaranteed zero wire bytes were accepted by QUIC; the caller may
    /// recover the original `Request<BoxBodySend>` intact when the error is
    /// eligible.
    Unsent(crate::HttpProtocolError),
    /// At least one byte may have reached QUIC (or the peer reset the stream).
    Failed(crate::HttpProtocolError),
    /// Writing the outgoing `HEADERS` frame stalled beyond `write_timeout`.
    WriteTimeout,
    /// The server rejected QUIC 0-RTT early data on this request stream; the
    /// connection remains open at 1-RTT and the request may be retried once.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    ZeroRttRejected,
}

#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
impl OpenRejection {
    pub(in crate::h3_transport) fn into_error(self) -> crate::AioductError {
        match self {
            Self::Unsent(error) | Self::Failed(error) => crate::AioductError::HttpProtocol(error),
            Self::WriteTimeout => crate::AioductError::WriteTimeout,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            Self::ZeroRttRejected => {
                crate::AioductError::HttpProtocol(crate::HttpProtocolError::Http3Stream {
                    code: None,
                    message: "HTTP/3 0-RTT early data rejected by peer".to_owned(),
                })
            }
        }
    }
}

/// Negotiated peer RFC 9220 `SETTINGS_ENABLE_CONNECT_PROTOCOL` capability.
#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::h3_transport) enum H3ConnectProtocolState {
    /// Peer explicitly advertised `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`.
    Enabled,
    /// Peer sent `SETTINGS` with `SETTINGS_ENABLE_CONNECT_PROTOCOL = 0` or omitted it.
    Disabled,
    /// Connection closed or errored before valid peer `SETTINGS` arrived.
    Closed,
}

#[cfg(all(
    test,
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
pub(super) use native::ActiveStreamGuard;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) use native::{
    H3ClientDriver, H3ClientSender, H3RequestRecvStream, H3RequestSendStream, OpenedRequest,
    StoppedWatcher, StreamWriteRejection, ZeroRttDriverConfig,
};

#[cfg(all(feature = "http3", feature = "rustls"))]
mod native {
    use std::future::Future;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::task::{Context, Poll, Waker};

    use bytes::Bytes;
    use futures_util::ready;
    use http::Method;
    use quinn_proto::{ConnectionError, VarInt};
    use rustls::pki_types::CertificateDer;

    use crate::clock::MonoClock;
    use crate::core::time::MonoTime;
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
    use crate::h3_transport::error::{from_quic_connection_error, map_h3_stream_reset};
    use crate::h3_transport::handshake::{check_h3_alpn, verify_h3_alpn};
    use crate::h3_transport::lifecycle::established_driver_cause;
    use crate::h3_transport::request::resolve_goaway_promotion;
    use crate::h3_transport::zero_rtt::{ZeroRttKey, ZeroRttStore};
    use crate::quic::driver_state::DriverTermination;
    use crate::quic::{
        FinishRejection, QuicAcceptBi, QuicAcceptUni, QuicClosed, QuicConnection, QuicRecvStream,
        QuicSendStream, QuicStopped, QuicZeroRttAccepted, ReadRejection, StoppedRejection,
        WriteRejection,
    };
    use crate::{HttpProtocolError, PeerOrigin};

    use super::{
        H3ConnectProtocolState, NO_GOAWAY_ID, OpenRejection, WriteProgress,
        prefer_local_close_cause, record_goaway_min,
    };

    type NotifyFuture = Pin<Box<dyn Future<Output = ()> + Send + Sync + 'static>>;

    /// Sentinel stored in `SharedState::goaway_id` when no peer `GOAWAY` has
    /// been received yet (`u64::MAX` is outside the 62-bit QUIC varint range).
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

    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    pub(in crate::h3_transport) struct ActiveStreamGuard(Arc<AtomicUsize>);

    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    impl ActiveStreamGuard {
        fn acquire(counter: &Arc<AtomicUsize>) -> Self {
            counter.fetch_add(1, Ordering::SeqCst);
            Self(Arc::clone(counter))
        }
    }

    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    impl Drop for ActiveStreamGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Configuration passed to [`H3ClientDriver::new_with_zero_rtt`] for
    /// persisting learned `PeerSettings` and supervising 0-RTT confirmation,
    /// control-stream recovery, and RFC 9114 §7.2.4.2 / RFC 9204 §3.2.3
    /// compatibility checks.
    pub(in crate::h3_transport) struct ZeroRttDriverConfig {
        pub(in crate::h3_transport) store: Arc<ZeroRttStore>,
        pub(in crate::h3_transport) key: ZeroRttKey,
        pub(in crate::h3_transport) conn_gen: u64,
        pub(in crate::h3_transport) remote_addr: SocketAddr,
        /// `Some((remembered, accepted))` when the QUIC connection entered 0-RTT;
        /// `None` on a 1-RTT connection that still populates `store` on `SETTINGS`.
        pub(in crate::h3_transport) active: Option<(PeerSettings, QuicZeroRttAccepted)>,
    }

    fn should_invalidate_zero_rtt_on_error(
        err: &ConnectionError,
        proto: &HttpProtocolError,
    ) -> bool {
        proto.is_tls()
            || matches!(
                err,
                ConnectionError::TransportError(t)
                    if t.code == quinn_proto::TransportErrorCode::PROTOCOL_VIOLATION
            )
    }

    struct SharedState {
        connection: QuicConnection,
        admission: Admission,
        control_sync: ControlSync,
        sender_count: AtomicUsize,
        sender_drop: SignalEvent,
        peer_settings: parking_lot::Mutex<PeerSettings>,
        local_max_field_section_size: u64,
        goaway_id: AtomicU64,
        opened_request_streams: AtomicU64,
        opened_0rtt_request_streams: AtomicU64,
        local_close: OnceLock<HttpProtocolError>,
        handshake_ready: OnceLock<Result<bool, HttpProtocolError>>,
        handshake_ready_event: SignalEvent,
        connect_protocol: OnceLock<H3ConnectProtocolState>,
        peer_settings_event: SignalEvent,
        clock: MonoClock,
        #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
        active_streams: Arc<AtomicUsize>,
    }

    impl SharedState {
        fn opened_request_streams_total(&self) -> u64 {
            self.opened_request_streams
                .load(Ordering::Acquire)
                .max(self.opened_0rtt_request_streams.load(Ordering::Acquire))
        }

        fn resolve_handshake_ready(&self, result: Result<bool, HttpProtocolError>) {
            let _ = self.handshake_ready.set(result);
            self.handshake_ready_event.signal();
        }

        fn resolve_peer_settings(&self, state: H3ConnectProtocolState) {
            let _ = self.connect_protocol.set(state);
            self.peer_settings_event.signal();
        }

        fn peer_max_field_section_size(&self) -> Option<u64> {
            self.peer_settings.lock().max_field_section_size
        }

        fn record_goaway(&self, last_stream_id: u64) {
            record_goaway_min(&self.goaway_id, last_stream_id);
        }

        fn goaway_id(&self) -> Option<u64> {
            let id = self.goaway_id.load(Ordering::Acquire);
            (id != NO_GOAWAY_ID).then_some(id)
        }

        fn is_ready(&self) -> bool {
            !self.admission.is_closed() && self.connection.close_reason().is_none()
        }

        /// Persist a local protocol-triggered QUIC connection close BEFORE
        /// closing QUIC so `H3ClientDriver` and sibling streams observe the
        /// exact protocol error instead of `QuicClosed::LocallyClosed`. Only
        /// the winning caller closes QUIC so wire and local codes stay
        /// consistent under concurrent closes.
        fn close_with(&self, close: H3ConnectionClose) -> HttpProtocolError {
            let code = close.code;
            let reason = close.reason.clone();
            let proto = close.into_protocol_error();
            if self.local_close.set(proto.clone()).is_ok() {
                self.connection
                    .close(quic_varint(code.value()), reason.as_bytes());
                proto
            } else {
                self.local_close.get().cloned().unwrap_or(proto)
            }
        }

        fn prefer_local_close(&self, fallback: HttpProtocolError) -> HttpProtocolError {
            prefer_local_close_cause(self.local_close.get(), fallback)
        }

        fn resolve_connection_error(&self, err: ConnectionError) -> HttpProtocolError {
            self.prefer_local_close(from_quic_connection_error(err))
        }

        fn map_read_rejection(&self, error: ReadRejection) -> HttpProtocolError {
            match error {
                ReadRejection::Reset(code) => map_h3_stream_reset(code.into_inner()),
                ReadRejection::ConnectionLost(cause) => self.resolve_connection_error(cause),
                ReadRejection::ClosedStream => HttpProtocolError::Http3Stream {
                    code: None,
                    message: "closed stream".to_owned(),
                },
                ReadRejection::ZeroRttRejected => HttpProtocolError::Http3Stream {
                    code: None,
                    message: "HTTP/3 0-RTT early data rejected by peer".to_owned(),
                },
            }
        }

        fn map_write_rejection(&self, error: WriteRejection) -> HttpProtocolError {
            match error {
                WriteRejection::Stopped(code) => map_h3_stream_reset(code.into_inner()),
                WriteRejection::ConnectionLost(cause) => self.resolve_connection_error(cause),
                WriteRejection::ClosedStream => HttpProtocolError::Http3Stream {
                    code: None,
                    message: "closed stream".to_owned(),
                },
                WriteRejection::ZeroRttRejected => HttpProtocolError::Http3Stream {
                    code: None,
                    message: "HTTP/3 0-RTT early data rejected by peer".to_owned(),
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

    /// Opened HTTP/3 bidirectional request stream after the full `HEADERS`
    /// frame has been written to QUIC.
    pub(in crate::h3_transport) struct OpenedRequest {
        pub(in crate::h3_transport) send: H3RequestSendStream,
        pub(in crate::h3_transport) stopped: StoppedWatcher,
        pub(in crate::h3_transport) recv: H3RequestRecvStream,
        pub(in crate::h3_transport) stream_id: u64,
        pub(in crate::h3_transport) first_headers: Option<MonoTime>,
        pub(in crate::h3_transport) sent_in_early_data: bool,
    }

    /// Cloneable HTTP/3 client sender handle backed directly by
    /// [`QuicConnection`] and `h3_proto`.
    pub(crate) struct H3ClientSender {
        shared: Arc<SharedState>,
    }

    impl Clone for H3ClientSender {
        fn clone(&self) -> Self {
            self.shared.sender_count.fetch_add(1, Ordering::Relaxed);
            Self {
                shared: Arc::clone(&self.shared),
            }
        }
    }

    impl Drop for H3ClientSender {
        fn drop(&mut self) {
            if self.shared.sender_count.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.shared.sender_drop.signal();
            }
        }
    }

    impl H3ClientSender {
        fn shared(&self) -> &SharedState {
            &self.shared
        }

        pub(in crate::h3_transport) fn clock(&self) -> MonoClock {
            self.shared.clock
        }

        pub(in crate::h3_transport) fn is_ready(&self) -> bool {
            self.shared().is_ready()
        }

        pub(in crate::h3_transport) fn admission(&self) -> &Admission {
            &self.shared().admission
        }

        pub(in crate::h3_transport) fn control_sync(&self) -> ControlSync {
            self.shared().control_sync.clone()
        }

        pub(in crate::h3_transport) fn peer_max_field_section_size(&self) -> Option<u64> {
            self.shared().peer_max_field_section_size()
        }

        pub(in crate::h3_transport) fn is_quic_connected(&self) -> bool {
            self.shared.connection.is_connected()
        }

        pub(in crate::h3_transport) fn wait_quic_connected(&self) -> QuicZeroRttAccepted {
            self.shared.connection.zero_rtt_accepted()
        }

        pub(in crate::h3_transport) fn peer_certificates(
            &self,
        ) -> Option<Vec<CertificateDer<'static>>> {
            self.shared.connection.peer_certificates()
        }

        /// Wait until 1-RTT QUIC confirmation, `h3` ALPN verification, any
        /// rejected-0-RTT control-stream recovery, and one control-stream drain
        /// pass have completed.
        ///
        /// Returns `Ok(true)` if 0-RTT was accepted, `Ok(false)` if 0-RTT was
        /// rejected (or not used) and the 1-RTT control stream is ready, or
        /// `Err(cause)` if handshake/ALPN/0-RTT-SETTINGS validation failed.
        pub(in crate::h3_transport) async fn wait_1rtt_ready(
            &self,
        ) -> Result<bool, HttpProtocolError> {
            self.shared.handshake_ready_event.wait().await;
            let ready = self
                .shared
                .handshake_ready
                .get()
                .cloned()
                .unwrap_or_else(|| {
                    Err(self
                        .shared
                        .local_close
                        .get()
                        .cloned()
                        .unwrap_or_else(crate::h3_transport::lifecycle::driver_lost))
                })?;
            // Drain any already-buffered peer `SETTINGS` frame so post-0-RTT
            // compatibility errors (RFC 9114 §7.2.4.2, RFC 9204 §3.2.3) surface
            // immediately before publishing the connection or returning headers.
            self.shared.control_sync.sync().await;
            if let Some(local) = self.shared.local_close.get() {
                return Err(local.clone());
            }
            Ok(ready)
        }

        pub(in crate::h3_transport) fn resolve_driver_termination(
            &self,
            outcome: &DriverTermination,
        ) -> HttpProtocolError {
            self.shared().prefer_local_close(established_driver_cause(
                outcome,
                self.shared().connection.close_reason(),
            ))
        }

        /// Wait until the peer's initial `SETTINGS` frame has been processed
        /// (or the connection closes), returning whether the peer advertised
        /// `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` (RFC 9220 §3).
        pub(in crate::h3_transport) async fn wait_connect_protocol(
            &self,
        ) -> H3ConnectProtocolState {
            if let Some(state) = self.shared.connect_protocol.get().copied() {
                return state;
            }
            self.shared.peer_settings_event.wait().await;
            self.shared
                .connect_protocol
                .get()
                .copied()
                .unwrap_or(H3ConnectProtocolState::Closed)
        }

        #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
        pub(in crate::h3_transport) fn active_streams_counter(&self) -> Arc<AtomicUsize> {
            Arc::clone(&self.shared().active_streams)
        }

        #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
        pub(in crate::h3_transport) async fn wait_peer_settings(&self) {
            self.shared.peer_settings_event.wait().await;
        }

        #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
        pub(in crate::h3_transport) fn record_local_protocol_close_for_test(
            &self,
            close: H3ConnectionClose,
        ) -> HttpProtocolError {
            self.shared().close_with(close)
        }

        /// Open a QUIC bidirectional request stream under `Admission` and write
        /// the complete QPACK-encoded `HEADERS` frame (`wire_frame`), tracking
        /// exact zero-write proof and first-byte timestamps.
        pub(in crate::h3_transport) async fn open_request(
            &self,
            wire_frame: Bytes,
            method: Method,
            lease: Option<&crate::pool::H3Lease>,
            retry: Option<crate::client::RetryDispatch>,
            write_progress: Option<WriteProgress>,
        ) -> Result<OpenedRequest, OpenRejection> {
            let shared = self.shared();
            let mut opening = shared.admission.opening();
            let connection = shared.connection.clone();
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
                        let resolved = shared.promote_goaway_if_excluded(cause, None).await;
                        return Err(OpenRejection::Unsent(resolved));
                    }
                };
                match opened {
                    Ok(pair) => pair,
                    Err(err) => {
                        let mapped = shared.resolve_connection_error(err);
                        let resolved = shared.promote_goaway_if_excluded(mapped, None).await;
                        return Err(OpenRejection::Unsent(resolved));
                    }
                }
            };

            let stream_id: u64 = send.id().into();
            let sent_in_early_data = send.is_0rtt();
            let opened_count = (stream_id / 4).saturating_add(1);
            if sent_in_early_data {
                shared
                    .opened_0rtt_request_streams
                    .fetch_max(opened_count, Ordering::AcqRel);
            } else {
                shared
                    .opened_request_streams
                    .fetch_max(opened_count, Ordering::AcqRel);
            }
            if let Some(lease) = lease {
                lease.opened();
            }

            // Guard resets/stops the stream if this future is cancelled
            // mid-HEADERS write (for example on DispatchDeadline expiry or drop).
            let mut guard = OpenStreamGuard {
                parts: Some(OpenStreamParts {
                    send,
                    recv,
                    #[cfg(all(
                        test,
                        any(feature = "tokio", feature = "smol", feature = "compio")
                    ))]
                    active: ActiveStreamGuard::acquire(&shared.active_streams),
                }),
            };

            // Byte 0 of `wire_frame` is gated atomically under `Admission`'s
            // mutex inside `write_request_headers_frame`, enforcing `Terminal`
            // causes (such as `H3_VERSION_FALLBACK` or a local protocol error)
            // ahead of `GOAWAY` without racing `H3ClientDriver::poll_drive`.
            let write_progress =
                write_progress.unwrap_or_else(|| WriteProgress::with_clock(shared.clock));
            if let Some(parts) = guard.parts.as_mut()
                && let Err(rejection) = self
                    .write_request_headers_frame(
                        &mut parts.send,
                        &wire_frame,
                        stream_id,
                        &write_progress,
                        retry,
                    )
                    .await
            {
                if matches!(rejection, OpenRejection::ZeroRttRejected) {
                    write_progress.mark_zero_rtt_rejected();
                    if let Some(lease) = lease {
                        lease.zero_rtt_rejected();
                    }
                }
                return Err(rejection);
            }

            let Some(OpenStreamParts {
                send,
                recv,
                #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
                active,
            }) = guard.parts.take()
            else {
                return Err(OpenRejection::Failed(HttpProtocolError::Http3Stream {
                    code: None,
                    message: "HTTP/3 open stream guard missing stream handles".to_owned(),
                }));
            };
            let first_headers = write_progress.first_headers();
            let stopped = send.stopped();

            Ok(OpenedRequest {
                send: H3RequestSendStream {
                    stream: send,
                    write_progress,
                    closed: false,
                    shared: Arc::clone(&self.shared),
                },
                stopped: StoppedWatcher {
                    stopped,
                    #[cfg(all(
                        test,
                        any(feature = "tokio", feature = "smol", feature = "compio")
                    ))]
                    _active: active,
                    shared: Arc::clone(&self.shared),
                },
                recv: H3RequestRecvStream {
                    stream: recv,
                    proto: ResponseStream::new(method, shared.local_max_field_section_size),
                    pending: Bytes::new(),
                    eof: false,
                    closed: false,
                    zero_rtt_rejected: false,
                    shared: Arc::clone(&self.shared),
                },
                stream_id,
                first_headers,
                sent_in_early_data,
            })
        }

        async fn write_request_headers_frame(
            &self,
            send: &mut QuicSendStream,
            wire_frame: &[u8],
            stream_id: u64,
            write_progress: &WriteProgress,
            mut retry: Option<crate::client::RetryDispatch>,
        ) -> Result<(), OpenRejection> {
            enum OpenWriteOutcome {
                Immediate(OpenRejection),
                UnsentAdmission(HttpProtocolError),
                UnsentConnectionLost(ConnectionError),
                UnsentWriteRejection(WriteRejection),
                NeedsGoawayCheck(WriteRejection),
            }

            let shared = self.shared();
            write_progress.mark_headers_write_started();

            let mut written_total = 0usize;
            let mut first_gate = Some(shared.admission.opening());

            while written_total < wire_frame.len() {
                let chunk = &wire_frame[written_total..];
                let write_outcome = std::future::poll_fn(|cx| {
                    let mut write =
                        |cx: &mut Context<'_>| Pin::new(&mut *send).poll_write(cx, chunk);
                    let write_poll = if let Some(gate) = first_gate.as_mut() {
                        match gate
                            .poll(cx, write)
                            .map_err(OpenWriteOutcome::UnsentAdmission)?
                        {
                            Poll::Ready(Ok(n)) => Poll::Ready(n),
                            Poll::Ready(Err(WriteRejection::ZeroRttRejected)) => {
                                return Poll::Ready(Err(OpenWriteOutcome::Immediate(
                                    OpenRejection::ZeroRttRejected,
                                )));
                            }
                            Poll::Ready(Err(WriteRejection::ConnectionLost(cause))) => {
                                return Poll::Ready(Err(OpenWriteOutcome::UnsentConnectionLost(
                                    cause,
                                )));
                            }
                            Poll::Ready(Err(error)) => {
                                return Poll::Ready(Err(OpenWriteOutcome::UnsentWriteRejection(
                                    error,
                                )));
                            }
                            Poll::Pending => Poll::Pending,
                        }
                    } else {
                        match write(cx) {
                            Poll::Ready(Ok(n)) => Poll::Ready(n),
                            Poll::Ready(Err(WriteRejection::ZeroRttRejected)) => {
                                return Poll::Ready(Err(OpenWriteOutcome::Immediate(
                                    OpenRejection::ZeroRttRejected,
                                )));
                            }
                            Poll::Ready(Err(error)) => {
                                return Poll::Ready(Err(OpenWriteOutcome::NeedsGoawayCheck(error)));
                            }
                            Poll::Pending => Poll::Pending,
                        }
                    };
                    match write_poll {
                        Poll::Ready(0) => Poll::Ready(Err(OpenWriteOutcome::Immediate(
                            OpenRejection::Failed(HttpProtocolError::Http3Stream {
                                code: None,
                                message: "HTTP/3 transport accepted no request bytes".to_owned(),
                            }),
                        ))),
                        Poll::Ready(written) => Poll::Ready(Ok(written)),
                        Poll::Pending => Poll::Pending,
                    }
                })
                .await;

                let written = match write_outcome {
                    Ok(n) => n,
                    Err(OpenWriteOutcome::Immediate(failure)) => return Err(failure),
                    Err(OpenWriteOutcome::UnsentAdmission(cause)) => {
                        let resolved = shared.promote_goaway_if_excluded(cause, None).await;
                        return Err(OpenRejection::Unsent(resolved));
                    }
                    Err(OpenWriteOutcome::UnsentConnectionLost(cause)) => {
                        let mapped = shared.resolve_connection_error(cause);
                        let resolved = shared.promote_goaway_if_excluded(mapped, None).await;
                        return Err(OpenRejection::Unsent(resolved));
                    }
                    Err(OpenWriteOutcome::UnsentWriteRejection(error)) => {
                        let mapped = shared.map_write_rejection(error);
                        let resolved = shared.promote_goaway_if_excluded(mapped, None).await;
                        return Err(OpenRejection::Unsent(resolved));
                    }
                    Err(OpenWriteOutcome::NeedsGoawayCheck(error)) => {
                        let mapped = shared.map_write_rejection(error);
                        let resolved = shared
                            .promote_goaway_if_excluded(mapped, Some(stream_id))
                            .await;
                        return Err(OpenRejection::Failed(resolved));
                    }
                };

                if first_gate.take().is_some() {
                    write_progress.record_submitted_stream_id(stream_id);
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
        send: QuicSendStream,
        recv: QuicRecvStream,
        #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
        active: ActiveStreamGuard,
    }

    struct OpenStreamGuard {
        parts: Option<OpenStreamParts>,
    }

    impl Drop for OpenStreamGuard {
        fn drop(&mut self) {
            let code = quic_varint(H3ErrorCode::H3_REQUEST_CANCELLED.value());
            if let Some(mut parts) = self.parts.take() {
                let _ = parts.send.reset(code);
                let _ = parts.recv.stop(code);
                #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
                drop(parts.active);
            }
        }
    }

    /// Outgoing half of an HTTP/3 request stream.
    pub(in crate::h3_transport) struct H3RequestSendStream {
        stream: QuicSendStream,
        write_progress: WriteProgress,
        closed: bool,
        shared: Arc<SharedState>,
    }

    impl H3RequestSendStream {
        pub(in crate::h3_transport) fn write_progress(&self) -> WriteProgress {
            self.write_progress.clone()
        }

        pub(in crate::h3_transport) fn peer_max_field_section_size(&self) -> Option<u64> {
            self.shared.peer_max_field_section_size()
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

        /// Write a pre-encoded trailing HTTP/3 `HEADERS` frame (`0x01` + length
        /// + QPACK payload) directly into QUIC (RFC 9114 §4.1).
        pub(in crate::h3_transport) async fn send_trailers(
            &mut self,
            wire_frame: Bytes,
        ) -> Result<(), StreamWriteRejection> {
            self.write_slice(&wire_frame).await
        }

        /// Poll-write pre-framed wire bytes into the outgoing QUIC stream,
        /// updating [`WriteProgress`] on accepted bytes.
        pub(in crate::h3_transport) fn poll_write_raw(
            &mut self,
            cx: &mut Context<'_>,
            slice: &[u8],
        ) -> Poll<Result<usize, StreamWriteRejection>> {
            if slice.is_empty() {
                return Poll::Ready(Ok(0));
            }
            match ready!(Pin::new(&mut self.stream).poll_write(cx, slice)) {
                Ok(0) => Poll::Ready(Err(StreamWriteRejection::Transport(
                    HttpProtocolError::Http3Stream {
                        code: None,
                        message: "HTTP/3 transport accepted no request bytes".to_owned(),
                    },
                ))),
                Ok(n) => {
                    self.write_progress.record(n);
                    Poll::Ready(Ok(n))
                }
                Err(WriteRejection::Stopped(code)) => Poll::Ready(Err(
                    StreamWriteRejection::PeerStopped(H3ErrorCode(code.into_inner())),
                )),
                Err(WriteRejection::ZeroRttRejected) => {
                    Poll::Ready(Err(StreamWriteRejection::ZeroRttRejected))
                }
                Err(error) => Poll::Ready(Err(StreamWriteRejection::Transport(
                    self.shared.map_write_rejection(error),
                ))),
            }
        }

        pub(in crate::h3_transport) fn is_closed(&self) -> bool {
            self.closed
        }

        async fn write_slice(&mut self, mut slice: &[u8]) -> Result<(), StreamWriteRejection> {
            while !slice.is_empty() {
                let written = std::future::poll_fn(|cx| self.poll_write_raw(cx, slice)).await?;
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
                Err(FinishRejection::Stopped(code)) => Err(StreamWriteRejection::PeerStopped(
                    H3ErrorCode(code.into_inner()),
                )),
                Err(FinishRejection::ZeroRttRejected) => {
                    self.closed = true;
                    Err(StreamWriteRejection::ZeroRttRejected)
                }
                Err(FinishRejection::ClosedStream) => {
                    self.closed = true;
                    Err(StreamWriteRejection::Transport(
                        HttpProtocolError::Http3Stream {
                            code: None,
                            message: "closed stream".to_owned(),
                        },
                    ))
                }
            }
        }

        /// Reset the outgoing request stream with `code`.
        pub(in crate::h3_transport) fn reset(&mut self, code: H3ErrorCode) {
            if self.closed {
                return;
            }
            self.closed = true;
            let _ = self.stream.reset(quic_varint(code.value()));
        }
    }

    impl Drop for H3RequestSendStream {
        fn drop(&mut self) {
            if !self.closed {
                let _ = self
                    .stream
                    .reset(quic_varint(H3ErrorCode::H3_REQUEST_CANCELLED.value()));
            }
        }
    }

    /// Owns the [`QuicStopped`] future alongside the connection receipt so the
    /// upload task can race writes against peer `STOP_SENDING` and wait for
    /// final QUIC delivery ACK after `QuicSendStream` finishes.
    pub(in crate::h3_transport) struct StoppedWatcher {
        stopped: QuicStopped,
        #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
        _active: ActiveStreamGuard,
        shared: Arc<SharedState>,
    }

    impl StoppedWatcher {
        pub(in crate::h3_transport) fn resolve_error(
            &self,
            cause: ConnectionError,
        ) -> HttpProtocolError {
            self.shared.resolve_connection_error(cause)
        }

        #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
        pub(in crate::h3_transport) fn into_active_guard(self) -> ActiveStreamGuard {
            self._active
        }
    }

    impl Future for StoppedWatcher {
        type Output = Result<Option<VarInt>, StoppedRejection>;

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            Pin::new(&mut self.stopped).poll(cx)
        }
    }

    /// Control-flow rejection returned when writing outgoing HTTP/3 request data.
    pub(in crate::h3_transport) enum StreamWriteRejection {
        PeerStopped(H3ErrorCode),
        Transport(HttpProtocolError),
        ZeroRttRejected,
    }

    /// Incoming half of an HTTP/3 request stream backed directly by
    /// [`QuicRecvStream`] and pure Sans-IO [`ResponseStream`].
    pub(in crate::h3_transport) struct H3RequestRecvStream {
        stream: QuicRecvStream,
        proto: ResponseStream,
        pending: Bytes,
        eof: bool,
        closed: bool,
        zero_rtt_rejected: bool,
        shared: Arc<SharedState>,
    }

    impl H3RequestRecvStream {
        pub(in crate::h3_transport) fn was_zero_rtt_rejected(&self) -> bool {
            self.zero_rtt_rejected
        }

        pub(in crate::h3_transport) fn quic_stats(&self) -> crate::QuicConnectionStats {
            crate::QuicConnectionStats::from_quinn(self.shared.connection.stats())
        }

        pub(in crate::h3_transport) fn stop_sending(&mut self, code: H3ErrorCode) {
            if self.closed {
                return;
            }
            self.closed = true;
            let _ = self.stream.stop(quic_varint(code.value()));
        }

        pub(in crate::h3_transport) fn remaining_body_len(&self) -> Option<u64> {
            if self.eof {
                Some(0)
            } else {
                self.proto.remaining_body_len()
            }
        }

        pub(in crate::h3_transport) fn expects_no_body(&self) -> bool {
            self.eof || self.proto.expects_no_body()
        }

        pub(in crate::h3_transport) fn forbids_body_and_trailers(&self) -> bool {
            self.proto.forbids_body_and_trailers()
        }

        pub(in crate::h3_transport) fn is_tunnel_active(&self) -> bool {
            self.proto.is_tunnel_active()
        }

        /// Non-blocking opportunistic poll using a noop waker, used to detect
        /// already-buffered clean EOF on zero-body responses without blocking
        /// or disturbing an active reader waker.
        pub(in crate::h3_transport) fn try_poll_next_event(
            &mut self,
        ) -> Poll<Result<Option<ResponseEvent>, AioductError>> {
            let mut cx = Context::from_waker(Waker::noop());
            self.poll_next_event(&mut cx)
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
                // `QuicRecvStream::poll_read_chunk` is cancellation-safe.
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
                    Err(ReadRejection::ZeroRttRejected) => {
                        self.eof = true;
                        self.closed = true;
                        self.zero_rtt_rejected = true;
                        return Poll::Ready(Err(AioductError::HttpProtocol(
                            self.shared
                                .map_read_rejection(ReadRejection::ZeroRttRejected),
                        )));
                    }
                    Err(error) => {
                        self.eof = true;
                        self.closed = true;
                        return Poll::Ready(Err(AioductError::HttpProtocol(
                            self.shared.map_read_rejection(error),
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
                    .stop(quic_varint(H3ErrorCode::H3_REQUEST_CANCELLED.value()));
            }
        }
    }

    /// Owns the client's outgoing HTTP/3 control stream and guarantees QUIC is
    /// closed with `H3_NO_ERROR` BEFORE [`QuicSendStream::drop`] runs so an
    /// abandoned setup or retired driver never transmits `STREAM(FIN)` on the
    /// critical control stream (RFC 9114 §6.2.1).
    struct ControlSendGuard {
        stream: QuicSendStream,
        connection: QuicConnection,
    }

    impl ControlSendGuard {
        /// Swap in a replacement 1-RTT control stream after 0-RTT rejection
        /// without firing `ControlSendGuard::drop` on the healthy 1-RTT
        /// connection.
        fn replace_stream(&mut self, stream: QuicSendStream) {
            self.stream = stream;
        }
    }

    impl Drop for ControlSendGuard {
        fn drop(&mut self) {
            if self.connection.close_reason().is_none() {
                self.connection.close(
                    quic_varint(H3ErrorCode::H3_NO_ERROR.value()),
                    b"HTTP/3 control stream closed",
                );
            }
        }
    }

    enum ControlReopenStage {
        Opening(crate::quic::QuicOpenUni),
        Writing {
            stream: QuicSendStream,
            preface: Bytes,
            offset: usize,
        },
    }

    enum ZeroRttPhase {
        /// 1-RTT connection (or already recovered to 1-RTT): record peer `SETTINGS`.
        OneRtt,
        /// 0-RTT handshake in progress; awaiting `QuicZeroRttAccepted`.
        Pending {
            remembered: PeerSettings,
            accepted: QuicZeroRttAccepted,
            received_settings: Option<PeerSettings>,
            /// Whether `H3DriverIo::_ctrl_send` was opened during 0-RTT.
            /// If QUIC rejected 0-RTT before `open_uni()` ran during setup,
            /// `_ctrl_send` is already a valid 1-RTT control stream and MUST
            /// NOT be replaced or closed (RFC 9114 §6.2.1).
            ctrl_is_0rtt: bool,
        },
        /// 0-RTT accepted and ALPN verified; awaiting peer `SETTINGS` to verify
        /// RFC 9114 §7.2.4.2 and RFC 9204 §3.2.3 compatibility.
        AcceptedAwaitingSettings { remembered: PeerSettings },
        /// 0-RTT rejected and ALPN verified; reopening the 1-RTT client control
        /// stream (`StreamId(2)`) and re-sending `LocalSettings`.
        ReopeningControl(ControlReopenStage),
        /// 0-RTT validation or 1-RTT control recovery has completed.
        Resolved,
    }

    struct ZeroRttTracker {
        store: Arc<ZeroRttStore>,
        key: ZeroRttKey,
        conn_gen: u64,
        remote_addr: SocketAddr,
        phase: ZeroRttPhase,
    }

    impl ZeroRttTracker {
        fn is_reopening_control(&self) -> bool {
            matches!(self.phase, ZeroRttPhase::ReopeningControl(_))
        }

        fn on_peer_settings(
            &mut self,
            shared: &SharedState,
            received: PeerSettings,
        ) -> Result<(), HttpProtocolError> {
            match &mut self.phase {
                ZeroRttPhase::OneRtt
                | ZeroRttPhase::ReopeningControl(_)
                | ZeroRttPhase::Resolved => {
                    *shared.peer_settings.lock() = received;
                    self.store.record_peer_settings(
                        &self.key,
                        self.conn_gen,
                        received,
                        self.remote_addr,
                    );
                    Ok(())
                }
                ZeroRttPhase::Pending {
                    received_settings, ..
                } => {
                    *shared.peer_settings.lock() = received;
                    *received_settings = Some(received);
                    Ok(())
                }
                ZeroRttPhase::AcceptedAwaitingSettings { remembered } => {
                    if let Err(close) =
                        PeerSettings::validate_zero_rtt_compatibility(*remembered, received)
                    {
                        self.store.invalidate(&self.key);
                        let proto = shared.close_with(close);
                        shared.resolve_handshake_ready(Err(proto.clone()));
                        return Err(proto);
                    }
                    *shared.peer_settings.lock() = received;
                    self.store.record_peer_settings(
                        &self.key,
                        self.conn_gen,
                        received,
                        self.remote_addr,
                    );
                    self.phase = ZeroRttPhase::Resolved;
                    shared.resolve_handshake_ready(Ok(true));
                    Ok(())
                }
            }
        }
    }

    /// Mutable QUIC/HTTP/3 I/O state owned exclusively by [`H3ClientDriver`],
    /// separated from `shared` so `poll_drive` and teardown can borrow
    /// `&self.shared` and `&mut self.io` simultaneously without cloning `Arc`s.
    struct H3DriverIo {
        // Held open for the connection lifetime per RFC 9114 §6.2.1.
        _ctrl_send: ControlSendGuard,
        ctrl_send_stopped: QuicStopped,
        incoming_bidi: QuicAcceptBi,
        incoming_uni: QuicAcceptUni,
        pending_uni: Vec<(QuicRecvStream, UniStreamHeaderDecoder)>,
        peer_control: Option<(QuicRecvStream, ControlStreamState)>,
        peer_qpack_encoder: Option<(QuicRecvStream, EncoderStreamValidator)>,
        peer_qpack_decoder: Option<(QuicRecvStream, DecoderStreamValidator)>,
        peer_uni_streams: PeerUniStreams,
        connection_closed: QuicClosed,
        all_senders_dropped: NotifyFuture,
        zero_rtt: Option<ZeroRttTracker>,
    }

    /// Connection-level HTTP/3 supervisor monitoring incoming bidirectional
    /// streams, peer unidirectional control and QPACK streams, outgoing control
    /// stream closure, sender keep-alive drop, and QUIC connection closure.
    ///
    /// Attached directly onto [`QuicConnection`]'s single background driver task
    /// in production so each HTTP/3 connection runs one unified async task.
    pub(in crate::h3_transport) struct H3ClientDriver {
        io: H3DriverIo,
        shared: Arc<SharedState>,
    }

    impl H3ClientDriver {
        /// Open and send the client HTTP/3 control stream preface (`0x00` +
        /// `SETTINGS`), returning `(H3ClientDriver, H3ClientSender)` without
        /// waiting for the server's `SETTINGS` frame (RFC 9114 §§6.2.1, 7.2.4).
        #[cfg(all(test, any(feature = "tokio", feature = "smol")))]
        pub(in crate::h3_transport) async fn new(
            connection: &QuicConnection,
            max_field_section_size: u64,
            clock: MonoClock,
        ) -> Result<(Self, H3ClientSender), HttpProtocolError> {
            Self::new_with_zero_rtt(connection, max_field_section_size, clock, None).await
        }

        /// Open and send the client HTTP/3 control stream preface with optional
        /// 0-RTT supervision and peer `SETTINGS` persistence.
        pub(in crate::h3_transport) async fn new_with_zero_rtt(
            connection: &QuicConnection,
            max_field_section_size: u64,
            clock: MonoClock,
            zero_rtt_config: Option<ZeroRttDriverConfig>,
        ) -> Result<(Self, H3ClientSender), HttpProtocolError> {
            let connection = connection.clone();
            let preface = LocalSettings {
                max_field_section_size,
            }
            .encode_control_stream_preface();

            let mut zero_rtt_config = zero_rtt_config;
            let map_setup_conn_err = |err: ConnectionError, cfg: Option<&ZeroRttDriverConfig>| {
                let proto = from_quic_connection_error(err.clone());
                if let Some(cfg) = cfg
                    && should_invalidate_zero_rtt_on_error(&err, &proto)
                {
                    cfg.store.invalidate(&cfg.key);
                }
                proto
            };

            let mut ctrl_send = ControlSendGuard {
                stream: connection
                    .open_uni()
                    .await
                    .map_err(|err| map_setup_conn_err(err, zero_rtt_config.as_ref()))?,
                connection: connection.clone(),
            };

            let mut rejected_during_setup = false;
            loop {
                let mut offset = 0usize;
                let mut rejected = false;
                while offset < preface.len() {
                    let chunk = &preface[offset..];
                    match std::future::poll_fn(|cx| {
                        Pin::new(&mut ctrl_send.stream).poll_write(cx, chunk)
                    })
                    .await
                    {
                        Ok(0) => {
                            return Err(HttpProtocolError::Http3Connection {
                                origin: PeerOrigin::Local,
                                code: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                                message: "HTTP/3 control stream accepted zero bytes during setup"
                                    .to_owned(),
                            });
                        }
                        Ok(written) => offset += written,
                        Err(WriteRejection::ZeroRttRejected) if !rejected_during_setup => {
                            rejected = true;
                            break;
                        }
                        Err(WriteRejection::ConnectionLost(cause)) => {
                            return Err(map_setup_conn_err(cause, zero_rtt_config.as_ref()));
                        }
                        Err(WriteRejection::Stopped(_)) => {
                            let close = H3ConnectionClose::closed_critical_stream(
                                "peer sent STOP_SENDING on client control stream during setup",
                            );
                            connection
                                .close(quic_varint(close.code.value()), close.reason.as_bytes());
                            return Err(close.into_protocol_error());
                        }
                        Err(WriteRejection::ClosedStream | WriteRejection::ZeroRttRejected) => {
                            return Err(HttpProtocolError::Http3Connection {
                                origin: PeerOrigin::Local,
                                code: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                                message: "HTTP/3 control stream closed during setup".to_owned(),
                            });
                        }
                    }
                }
                if !rejected {
                    break;
                }
                rejected_during_setup = true;
                if let Some(cfg) = zero_rtt_config.as_mut() {
                    if let Some((_, accepted)) = cfg.active.take() {
                        match accepted.await {
                            Ok(_) => {}
                            Err(err) => return Err(map_setup_conn_err(err, Some(cfg))),
                        }
                    }
                    if let Err(proto) = verify_h3_alpn(&connection) {
                        cfg.store.invalidate(&cfg.key);
                        return Err(proto);
                    }
                    cfg.store
                        .clear_stale_sessions_before(&cfg.key, cfg.conn_gen);
                } else {
                    verify_h3_alpn(&connection)?;
                }
                let replacement = connection
                    .open_uni()
                    .await
                    .map_err(|err| map_setup_conn_err(err, zero_rtt_config.as_ref()))?;
                ctrl_send.replace_stream(replacement);
            }

            let ctrl_is_0rtt = ctrl_send.stream.is_0rtt();
            let ctrl_send_stopped = ctrl_send.stream.stopped();

            let (initial_peer_settings, is_active_0rtt, zero_rtt) = match zero_rtt_config {
                Some(ZeroRttDriverConfig {
                    store,
                    key,
                    conn_gen,
                    remote_addr,
                    active: Some((remembered, accepted)),
                }) => (
                    remembered,
                    true,
                    Some(ZeroRttTracker {
                        store,
                        key,
                        conn_gen,
                        remote_addr,
                        phase: ZeroRttPhase::Pending {
                            remembered,
                            accepted,
                            received_settings: None,
                            ctrl_is_0rtt,
                        },
                    }),
                ),
                Some(ZeroRttDriverConfig {
                    store,
                    key,
                    conn_gen,
                    remote_addr,
                    active: None,
                }) => (
                    PeerSettings::default(),
                    false,
                    Some(ZeroRttTracker {
                        store,
                        key,
                        conn_gen,
                        remote_addr,
                        phase: ZeroRttPhase::OneRtt,
                    }),
                ),
                None => (PeerSettings::default(), false, None),
            };

            let handshake_ready = OnceLock::new();
            let handshake_ready_event = SignalEvent::new();
            if !is_active_0rtt {
                let _ = handshake_ready.set(Ok(false));
                handshake_ready_event.signal();
            }

            let shared = Arc::new(SharedState {
                connection: connection.clone(),
                admission: Admission::default(),
                control_sync: ControlSync::default(),
                sender_count: AtomicUsize::new(1),
                sender_drop: SignalEvent::new(),
                peer_settings: parking_lot::Mutex::new(initial_peer_settings),
                local_max_field_section_size: max_field_section_size,
                goaway_id: AtomicU64::new(NO_GOAWAY_ID),
                opened_request_streams: AtomicU64::new(0),
                opened_0rtt_request_streams: AtomicU64::new(0),
                local_close: OnceLock::new(),
                handshake_ready,
                handshake_ready_event,
                connect_protocol: OnceLock::new(),
                peer_settings_event: SignalEvent::new(),
                clock,
                #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
                active_streams: Arc::new(AtomicUsize::new(0)),
            });
            let wait_shared = Arc::clone(&shared);
            let sender = H3ClientSender {
                shared: Arc::clone(&shared),
            };
            let driver = Self {
                io: H3DriverIo {
                    _ctrl_send: ctrl_send,
                    ctrl_send_stopped,
                    incoming_bidi: connection.accept_bi(),
                    incoming_uni: connection.accept_uni(),
                    pending_uni: Vec::new(),
                    peer_control: None,
                    peer_qpack_encoder: None,
                    peer_qpack_decoder: None,
                    peer_uni_streams: PeerUniStreams::default(),
                    connection_closed: connection.closed(),
                    all_senders_dropped: Box::pin(
                        async move { wait_shared.sender_drop.wait().await },
                    ),
                    zero_rtt,
                },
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
            let shared = &self.shared;
            let io = &mut self.io;
            let guard = ControlSyncPollGuard::new(&shared.control_sync, cx.waker());
            let mut drain_status = DrainStatus::Quiescent;
            let poll = shared.admission.drive(|| {
                let poll = match io.poll_inner(shared, cx) {
                    DriverPoll::Pending(status) => {
                        drain_status = status;
                        Poll::Pending
                    }
                    DriverPoll::Closed(cause) => {
                        shared.resolve_peer_settings(H3ConnectProtocolState::Closed);
                        Poll::Ready(cause)
                    }
                };
                (poll, shared.goaway_id())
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
        /// Called when `TaskGroup` cancels the driver or the QUIC endpoint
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
            let shared = &self.shared;
            let io = &mut self.io;
            let mut cx = Context::from_waker(Waker::noop());
            let cause = match shared.admission.drive(|| {
                let cause = match io.drain_terminal_peer_uni(shared, &mut cx) {
                    Err(proto_err) => proto_err,
                    Ok(()) => shared.prefer_local_close(fallback),
                };
                (Poll::Ready(cause), shared.goaway_id())
            }) {
                Poll::Ready(cause) => cause,
                Poll::Pending => shared.prefer_local_close(HttpProtocolError::Http3Connection {
                    origin: PeerOrigin::Local,
                    code: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                    message: "HTTP/3 terminal driver finalization returned pending".to_owned(),
                }),
            };
            shared.resolve_handshake_ready(Err(cause.clone()));
            shared.resolve_peer_settings(H3ConnectProtocolState::Closed);
            cause
        }

        /// Close `Admission` with `fallback` (preferring any persisted
        /// `local_close`) without polling QUIC streams—used only when
        /// `ActivatedDriver::drop` runs during an active stack unwind.
        pub(in crate::h3_transport) fn close_admission_without_drain(
            &mut self,
            fallback: HttpProtocolError,
        ) -> HttpProtocolError {
            let shared = &self.shared;
            let cause = shared.prefer_local_close(fallback);
            let resolved = match shared
                .admission
                .drive(|| (Poll::Ready(cause.clone()), shared.goaway_id()))
            {
                Poll::Ready(resolved) => resolved,
                Poll::Pending => cause,
            };
            shared.resolve_handshake_ready(Err(resolved.clone()));
            shared.resolve_peer_settings(H3ConnectProtocolState::Closed);
            resolved
        }
    }

    impl H3DriverIo {
        fn poll_zero_rtt(
            &mut self,
            shared: &SharedState,
            cx: &mut Context<'_>,
        ) -> Result<(), HttpProtocolError> {
            loop {
                let Some(tracker) = self.zero_rtt.as_mut() else {
                    return Ok(());
                };
                match &mut tracker.phase {
                    ZeroRttPhase::OneRtt
                    | ZeroRttPhase::AcceptedAwaitingSettings { .. }
                    | ZeroRttPhase::Resolved => return Ok(()),
                    ZeroRttPhase::Pending {
                        remembered,
                        accepted,
                        received_settings,
                        ctrl_is_0rtt,
                    } => {
                        let accepted_result = match Pin::new(accepted).poll(cx) {
                            Poll::Pending => return Ok(()),
                            Poll::Ready(res) => res,
                        };
                        let remembered = *remembered;
                        let received_settings = *received_settings;
                        let ctrl_is_0rtt = *ctrl_is_0rtt;
                        let accepted = match accepted_result {
                            Ok(accepted) => accepted,
                            Err(err) => {
                                let proto = shared.resolve_connection_error(err.clone());
                                if should_invalidate_zero_rtt_on_error(&err, &proto) {
                                    tracker.store.invalidate(&tracker.key);
                                }
                                shared.resolve_handshake_ready(Err(proto.clone()));
                                return Err(proto);
                            }
                        };
                        if let Err(close) = check_h3_alpn(&shared.connection) {
                            tracker.store.invalidate(&tracker.key);
                            let proto = shared.close_with(close);
                            shared.resolve_handshake_ready(Err(proto.clone()));
                            return Err(proto);
                        }
                        if accepted {
                            let early_opened =
                                shared.opened_0rtt_request_streams.load(Ordering::Acquire);
                            shared
                                .opened_request_streams
                                .fetch_max(early_opened, Ordering::AcqRel);
                            if let Some(received) = received_settings {
                                if let Err(close) = PeerSettings::validate_zero_rtt_compatibility(
                                    remembered, received,
                                ) {
                                    tracker.store.invalidate(&tracker.key);
                                    let proto = shared.close_with(close);
                                    shared.resolve_handshake_ready(Err(proto.clone()));
                                    return Err(proto);
                                }
                                tracker.store.record_peer_settings(
                                    &tracker.key,
                                    tracker.conn_gen,
                                    received,
                                    tracker.remote_addr,
                                );
                                tracker.phase = ZeroRttPhase::Resolved;
                                shared.resolve_handshake_ready(Ok(true));
                            } else {
                                tracker.phase =
                                    ZeroRttPhase::AcceptedAwaitingSettings { remembered };
                            }
                            return Ok(());
                        }
                        // 0-RTT rejected: discard 0-RTT stream count without
                        // clobbering any 1-RTT request stream opened after
                        // `Event::Connected`.
                        shared
                            .opened_0rtt_request_streams
                            .store(0, Ordering::Release);
                        if let Some(received) = received_settings {
                            *shared.peer_settings.lock() = received;
                            tracker.store.record_peer_settings(
                                &tracker.key,
                                tracker.conn_gen,
                                received,
                                tracker.remote_addr,
                            );
                        } else {
                            *shared.peer_settings.lock() = PeerSettings::default();
                            tracker
                                .store
                                .clear_stale_sessions_before(&tracker.key, tracker.conn_gen);
                        }
                        if !ctrl_is_0rtt {
                            // QUIC rejected 0-RTT before `open_uni()` ran in
                            // `new_with_zero_rtt`, so `_ctrl_send` is already a
                            // valid 1-RTT control stream; do not open a second
                            // one or close the existing stream (RFC 9114 §6.2.1).
                            tracker.phase = ZeroRttPhase::Resolved;
                            shared.resolve_handshake_ready(Ok(false));
                            return Ok(());
                        }
                        // RFC 8470 §4 / RFC 9114 §6.2.1: 0-RTT streams were
                        // discarded by QUIC; reopen the client control stream
                        // on 1-RTT before allowing 1-RTT request retries.
                        tracker.phase = ZeroRttPhase::ReopeningControl(
                            ControlReopenStage::Opening(shared.connection.open_uni()),
                        );
                        // Immediately poll `open_uni` in this turn.
                    }
                    ZeroRttPhase::ReopeningControl(stage) => match stage {
                        ControlReopenStage::Opening(open_uni) => {
                            match Pin::new(open_uni).poll(cx) {
                                Poll::Pending => return Ok(()),
                                Poll::Ready(Ok(stream)) => {
                                    let preface = LocalSettings {
                                        max_field_section_size: shared.local_max_field_section_size,
                                    }
                                    .encode_control_stream_preface();
                                    *stage = ControlReopenStage::Writing {
                                        stream,
                                        preface,
                                        offset: 0,
                                    };
                                }
                                Poll::Ready(Err(err)) => {
                                    let proto = shared.resolve_connection_error(err);
                                    shared.resolve_handshake_ready(Err(proto.clone()));
                                    return Err(proto);
                                }
                            }
                        }
                        ControlReopenStage::Writing {
                            stream,
                            preface,
                            offset,
                        } => {
                            while *offset < preface.len() {
                                let chunk = &preface[*offset..];
                                match Pin::new(&mut *stream).poll_write(cx, chunk) {
                                    Poll::Pending => return Ok(()),
                                    Poll::Ready(Ok(0)) => {
                                        let proto = shared.close_with(H3ConnectionClose::new(
                                            H3ErrorCode::H3_INTERNAL_ERROR,
                                            "HTTP/3 1-RTT control stream accepted zero bytes after 0-RTT rejection",
                                        ));
                                        shared.resolve_handshake_ready(Err(proto.clone()));
                                        return Err(proto);
                                    }
                                    Poll::Ready(Ok(n)) => *offset += n,
                                    Poll::Ready(Err(WriteRejection::ConnectionLost(cause))) => {
                                        let proto = shared.resolve_connection_error(cause);
                                        shared.resolve_handshake_ready(Err(proto.clone()));
                                        return Err(proto);
                                    }
                                    Poll::Ready(Err(WriteRejection::Stopped(_))) => {
                                        let proto = shared.close_with(
                                            H3ConnectionClose::closed_critical_stream(
                                                "peer stopped 1-RTT HTTP/3 control stream during 0-RTT recovery",
                                            ),
                                        );
                                        shared.resolve_handshake_ready(Err(proto.clone()));
                                        return Err(proto);
                                    }
                                    Poll::Ready(Err(
                                        WriteRejection::ClosedStream
                                        | WriteRejection::ZeroRttRejected,
                                    )) => {
                                        let proto = shared.close_with(H3ConnectionClose::new(
                                            H3ErrorCode::H3_INTERNAL_ERROR,
                                            "HTTP/3 1-RTT control stream closed during 0-RTT recovery",
                                        ));
                                        shared.resolve_handshake_ready(Err(proto.clone()));
                                        return Err(proto);
                                    }
                                }
                            }
                            let ZeroRttPhase::ReopeningControl(ControlReopenStage::Writing {
                                stream,
                                ..
                            }) = std::mem::replace(&mut tracker.phase, ZeroRttPhase::Resolved)
                            else {
                                unreachable!("just matched ReopeningControl::Writing")
                            };
                            self._ctrl_send.replace_stream(stream);
                            self.ctrl_send_stopped = self._ctrl_send.stream.stopped();
                            shared.resolve_handshake_ready(Ok(false));
                            return Ok(());
                        }
                    },
                }
            }
        }

        fn drain_peer_uni(
            &mut self,
            shared: &SharedState,
            cx: &mut Context<'_>,
            connection_lost: &mut Option<ConnectionError>,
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
                shared,
                &mut self.zero_rtt,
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
            status.combine(self.poll_pending_uni(
                shared,
                cx,
                connection_lost,
                &mut pending_budget,
            )?);
            budget = budget.saturating_sub(pending_start - pending_budget);

            // 3. Accept newly opened peer uni streams up to a fair sub-budget,
            //    enforcing a hard concurrent unclassified cap (`MAX_PENDING_UNI_STREAMS`)
            //    so silent 0-byte uni streams cannot grow `pending_uni` unboundedly.
            let mut accept_budget = budget.min(sub_cap);
            if accept_budget == 0 {
                // `incoming_uni` was not polled this turn, so schedule another
                // pass so newly opened peer streams are accepted promptly.
                status = DrainStatus::MoreWork;
            }
            let accept_start = accept_budget;
            while accept_budget > 0 {
                match self.incoming_uni.poll_accept(cx) {
                    Poll::Pending => break,
                    Poll::Ready(Ok(recv)) => {
                        if self.pending_uni.len() >= MAX_PENDING_UNI_STREAMS {
                            return Err(shared.close_with(H3ConnectionClose::excessive_load(
                                "peer exceeded maximum concurrent unclassified HTTP/3 unidirectional streams",
                            )));
                        }
                        self.pending_uni.push((recv, UniStreamHeaderDecoder::new()));
                        accept_budget = accept_budget.saturating_sub(1);
                        if accept_budget == 0 {
                            status = DrainStatus::MoreWork;
                        }
                    }
                    Poll::Ready(Err(err)) => {
                        connection_lost.get_or_insert(err);
                        break;
                    }
                }
            }
            budget = budget.saturating_sub(accept_start - accept_budget);

            // 4. Classify newly accepted streams and drain any newly attached
            //    control or QPACK critical streams.
            status.combine(self.poll_pending_uni(shared, cx, connection_lost, &mut budget)?);
            status.combine(poll_critical_uni_stream(
                cx,
                shared,
                &mut self.zero_rtt,
                &mut self.peer_control,
                connection_lost,
                &mut budget,
            )?);
            status.combine(poll_critical_uni_stream(
                cx,
                shared,
                &mut self.zero_rtt,
                &mut self.peer_qpack_encoder,
                connection_lost,
                &mut budget,
            )?);
            status.combine(poll_critical_uni_stream(
                cx,
                shared,
                &mut self.zero_rtt,
                &mut self.peer_qpack_decoder,
                connection_lost,
                &mut budget,
            )?);
            Ok(status)
        }

        fn drain_terminal_peer_uni(
            &mut self,
            shared: &SharedState,
            cx: &mut Context<'_>,
        ) -> Result<(), HttpProtocolError> {
            let _ = self.drain_peer_uni(shared, cx, &mut None, MAX_TERMINAL_DRAIN_STEPS)?;
            Ok(())
        }

        fn poll_inner(&mut self, shared: &SharedState, cx: &mut Context<'_>) -> DriverPoll {
            let mut connection_lost: Option<ConnectionError> = None;

            // 0. Advance 0-RTT confirmation, ALPN check, and 1-RTT control
            //    stream recovery BEFORE polling `drain_peer_uni` and
            //    `ctrl_send_stopped` so a rejected 0-RTT control stream is
            //    reopened instead of misclassified as `H3_CLOSED_CRITICAL_STREAM`
            //    and incoming peer `SETTINGS` see the resolved 0-RTT outcome.
            if let Err(err) = self.poll_zero_rtt(shared, cx) {
                return DriverPoll::Closed(err);
            }

            // 1. Accept and drain peer unidirectional streams (control + QPACK)
            //    BEFORE returning on ConnectionLost so a GOAWAY frame coalesced
            //    with or sent right before CONNECTION_CLOSE is always observed
            //    (RFC 9114 §§5.2, 5.3).
            let uni_status = match self.drain_peer_uni(
                shared,
                cx,
                &mut connection_lost,
                MAX_DRIVER_STEPS_PER_POLL,
            ) {
                Ok(status) => status,
                Err(err) => {
                    shared.resolve_handshake_ready(Err(err.clone()));
                    return DriverPoll::Closed(err);
                }
            };

            if let Some(err) = connection_lost {
                // Connection is already terminal: always run one bounded
                // terminal uni drain to close any TOCTOU window where a
                // coalesced GOAWAY + CONNECTION_CLOSE arrived between Step 4's
                // control-stream poll and QPACK-stream poll.
                if let Err(proto_err) = self.drain_terminal_peer_uni(shared, cx) {
                    shared.resolve_handshake_ready(Err(proto_err.clone()));
                    return DriverPoll::Closed(proto_err);
                }
                let cause = shared.resolve_connection_error(err);
                shared.resolve_handshake_ready(Err(cause.clone()));
                return DriverPoll::Closed(cause);
            }

            // 2. Outgoing client control stream must never be stopped by peer (RFC 9114 §6.2.1).
            //= references/rfc/rfc9114.txt#section-6.2.1
            //# The
            //# sender MUST NOT close the control stream, and the receiver MUST NOT
            //# request that the sender close the control stream.
            if !self
                .zero_rtt
                .as_ref()
                .is_some_and(ZeroRttTracker::is_reopening_control)
                && let Poll::Ready(stopped) = Pin::new(&mut self.ctrl_send_stopped).poll(cx)
            {
                match stopped {
                    Err(StoppedRejection::ZeroRttRejected) => {
                        // The 0-RTT control stream was rejected by QUIC; `poll_zero_rtt`
                        // replaces it on 1-RTT without closing the connection.
                    }
                    Ok(Some(_)) | Ok(None) => {
                        // Re-drain peer uni streams (bounded) to close any TOCTOU window
                        // where a coalesced GOAWAY + CONNECTION_CLOSE arrived after step 1.
                        if let Err(err) = self.drain_terminal_peer_uni(shared, cx) {
                            shared.resolve_handshake_ready(Err(err.clone()));
                            return DriverPoll::Closed(err);
                        }
                        let cause = shared.close_with(H3ConnectionClose::closed_critical_stream(
                            "peer stopped client HTTP/3 control stream",
                        ));
                        shared.resolve_handshake_ready(Err(cause.clone()));
                        return DriverPoll::Closed(cause);
                    }
                    Err(StoppedRejection::ConnectionLost(err)) => {
                        if let Err(proto_err) = self.drain_terminal_peer_uni(shared, cx) {
                            shared.resolve_handshake_ready(Err(proto_err.clone()));
                            return DriverPoll::Closed(proto_err);
                        }
                        let cause = shared.resolve_connection_error(err);
                        shared.resolve_handshake_ready(Err(cause.clone()));
                        return DriverPoll::Closed(cause);
                    }
                }
            }

            // 3. Server-initiated bidirectional streams are forbidden for clients (RFC 9114 §6.1).
            if let Poll::Ready(incoming) = self.incoming_bidi.poll_accept(cx) {
                if let Err(err) = self.drain_terminal_peer_uni(shared, cx) {
                    shared.resolve_handshake_ready(Err(err.clone()));
                    return DriverPoll::Closed(err);
                }
                let cause = match incoming {
                    Ok(_) => {
                        //= references/rfc/rfc9114.txt#section-6.1
                        //# Clients MUST treat
                        //# receipt of a server-initiated bidirectional stream as a connection
                        //# error of type H3_STREAM_CREATION_ERROR unless such an extension has
                        //# been negotiated.
                        shared.close_with(H3ConnectionClose::stream_creation(
                            "peer opened server-initiated bidirectional stream",
                        ))
                    }
                    Err(err) => shared.resolve_connection_error(err),
                };
                shared.resolve_handshake_ready(Err(cause.clone()));
                return DriverPoll::Closed(cause);
            }

            // 4. Observe QUIC connection closure (idle timeout, peer close, reset).
            if let Poll::Ready(err) = Pin::new(&mut self.connection_closed).poll(cx) {
                if let Err(proto_err) = self.drain_terminal_peer_uni(shared, cx) {
                    shared.resolve_handshake_ready(Err(proto_err.clone()));
                    return DriverPoll::Closed(proto_err);
                }
                let cause = shared.resolve_connection_error(err);
                shared.resolve_handshake_ready(Err(cause.clone()));
                return DriverPoll::Closed(cause);
            }

            // 5. When the pool and every active upload/response drop their
            //    sender handles, close QUIC cleanly with H3_NO_ERROR (preserving
            //    any previously recorded local protocol close). Defer while the
            //    QUIC driver is actively flushing a finite outgoing burst so
            //    already-queued FIN/RESET_STREAM/STOP_SENDING frames hit the
            //    wire before closing QUIC.
            if !shared.connection.tx_flush_in_progress()
                && self.all_senders_dropped.as_mut().poll(cx).is_ready()
            {
                if let Err(proto_err) = self.drain_terminal_peer_uni(shared, cx) {
                    shared.resolve_handshake_ready(Err(proto_err.clone()));
                    return DriverPoll::Closed(proto_err);
                }
                let cause = if let Some(local) = shared.local_close.get() {
                    local.clone()
                } else if let Some(reason) = shared.connection.close_reason() {
                    shared.resolve_connection_error(reason)
                } else {
                    shared.close_with(H3ConnectionClose::new(
                        H3ErrorCode::H3_NO_ERROR,
                        "HTTP/3 connection closed cleanly",
                    ))
                };
                shared.resolve_handshake_ready(Err(cause.clone()));
                return DriverPoll::Closed(cause);
            }

            DriverPoll::Pending(uni_status)
        }

        fn poll_pending_uni(
            &mut self,
            shared: &SharedState,
            cx: &mut Context<'_>,
            connection_lost: &mut Option<ConnectionError>,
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
                    Poll::Ready(Ok(None)) | Poll::Ready(Err(ReadRejection::Reset(_))) => {
                        //= references/rfc/rfc9114.txt#section-6.2
                        //# A receiver MUST tolerate unidirectional streams being
                        //# closed or reset prior to the reception of the unidirectional stream
                        //# header.
                        self.pending_uni.swap_remove(idx);
                        *budget = budget.saturating_sub(1);
                        if let Err(close) = self.peer_uni_streams.record_aborted_before_type() {
                            return Err(shared.close_with(close));
                        }
                    }
                    Poll::Ready(Err(ReadRejection::ConnectionLost(err))) => {
                        connection_lost.get_or_insert(err);
                        self.pending_uni.swap_remove(idx);
                        *budget = budget.saturating_sub(1);
                    }
                    Poll::Ready(Err(error)) => {
                        return Err(map_driver_read_rejection(error));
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
                            Err(close) => return Err(shared.close_with(close)),
                            Ok(UniStreamDecision::Ignore) => {
                                let _ = recv.stop(quic_varint(
                                    H3ErrorCode::H3_STREAM_CREATION_ERROR.value(),
                                ));
                            }
                            Ok(UniStreamDecision::Control) => {
                                attach_critical_uni_stream(
                                    shared,
                                    &mut self.zero_rtt,
                                    &mut self.peer_control,
                                    recv,
                                    ControlStreamState::new(),
                                    bytes,
                                )?;
                            }
                            Ok(UniStreamDecision::QpackEncoder) => {
                                attach_critical_uni_stream(
                                    shared,
                                    &mut self.zero_rtt,
                                    &mut self.peer_qpack_encoder,
                                    recv,
                                    EncoderStreamValidator::default(),
                                    bytes,
                                )?;
                            }
                            Ok(UniStreamDecision::QpackDecoder) => {
                                attach_critical_uni_stream(
                                    shared,
                                    &mut self.zero_rtt,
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
            self.shared.resolve_handshake_ready(Err(self
                .shared
                .local_close
                .get()
                .cloned()
                .unwrap_or_else(crate::h3_transport::lifecycle::driver_lost)));
            self.shared
                .resolve_peer_settings(H3ConnectProtocolState::Closed);
            self.shared.control_sync.finish();
        }
    }

    trait CriticalUniStream {
        fn on_chunk(
            &mut self,
            shared: &SharedState,
            zero_rtt: &mut Option<ZeroRttTracker>,
            bytes: Bytes,
        ) -> Result<(), HttpProtocolError>;
        fn on_eof(&self) -> H3ConnectionClose;
    }

    impl CriticalUniStream for ControlStreamState {
        fn on_chunk(
            &mut self,
            shared: &SharedState,
            zero_rtt: &mut Option<ZeroRttTracker>,
            bytes: Bytes,
        ) -> Result<(), HttpProtocolError> {
            apply_control_bytes(shared, zero_rtt, self, bytes)
        }

        fn on_eof(&self) -> H3ConnectionClose {
            Self::on_eof(self)
        }
    }

    impl CriticalUniStream for EncoderStreamValidator {
        fn on_chunk(
            &mut self,
            shared: &SharedState,
            _zero_rtt: &mut Option<ZeroRttTracker>,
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
            _zero_rtt: &mut Option<ZeroRttTracker>,
            bytes: Bytes,
        ) -> Result<(), HttpProtocolError> {
            let opened = shared.opened_request_streams_total();
            self.feed_with_opened_streams(&bytes, opened)
                .map_err(|close| shared.close_with(close))
        }

        fn on_eof(&self) -> H3ConnectionClose {
            Self::on_eof(self)
        }
    }

    fn poll_read_chunk(
        recv: &mut QuicRecvStream,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<crate::quic::QuicChunk>, ReadRejection>> {
        recv.poll_read_chunk(cx, usize::MAX)
    }

    fn attach_critical_uni_stream<S: CriticalUniStream>(
        shared: &SharedState,
        zero_rtt: &mut Option<ZeroRttTracker>,
        slot: &mut Option<(QuicRecvStream, S)>,
        recv: QuicRecvStream,
        mut state: S,
        initial_bytes: Bytes,
    ) -> Result<(), HttpProtocolError> {
        if !initial_bytes.is_empty() {
            state.on_chunk(shared, zero_rtt, initial_bytes)?;
        }
        *slot = Some((recv, state));
        Ok(())
    }

    fn poll_critical_uni_stream<S: CriticalUniStream>(
        cx: &mut Context<'_>,
        shared: &SharedState,
        zero_rtt: &mut Option<ZeroRttTracker>,
        slot: &mut Option<(QuicRecvStream, S)>,
        connection_lost: &mut Option<ConnectionError>,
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
                    state.on_chunk(shared, zero_rtt, chunk.bytes)?;
                }
                Poll::Ready(Ok(None)) | Poll::Ready(Err(ReadRejection::Reset(_))) => {
                    return Err(shared.close_with(state.on_eof()));
                }
                Poll::Ready(Err(ReadRejection::ConnectionLost(err))) => {
                    connection_lost.get_or_insert(err);
                    return Ok(DrainStatus::Quiescent);
                }
                Poll::Ready(Err(error)) => return Err(map_driver_read_rejection(error)),
            }
        }
    }

    fn apply_control_bytes(
        shared: &SharedState,
        zero_rtt: &mut Option<ZeroRttTracker>,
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
                    if let Some(tracker) = zero_rtt.as_mut() {
                        tracker.on_peer_settings(shared, settings)?;
                    } else {
                        *shared.peer_settings.lock() = settings;
                    }
                    shared.resolve_peer_settings(if settings.enable_connect_protocol {
                        H3ConnectProtocolState::Enabled
                    } else {
                        H3ConnectProtocolState::Disabled
                    });
                }
                ControlEvent::GoAway { last_stream_id } => {
                    shared.record_goaway(last_stream_id);
                }
            }
        }
        Ok(())
    }

    fn map_driver_read_rejection(error: ReadRejection) -> HttpProtocolError {
        match error {
            ReadRejection::ConnectionLost(cause) => from_quic_connection_error(cause),
            ReadRejection::Reset(code) => HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                message: format!(
                    "HTTP/3 critical unidirectional stream read failed: reset ({code})"
                ),
            },
            ReadRejection::ClosedStream | ReadRejection::ZeroRttRejected => {
                HttpProtocolError::Http3Connection {
                    origin: PeerOrigin::Local,
                    code: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                    message: "HTTP/3 critical unidirectional stream read failed: closed stream"
                        .to_owned(),
                }
            }
        }
    }

    fn quic_varint(value: u64) -> VarInt {
        VarInt::from_u64(value).unwrap_or(VarInt::MAX)
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn map_driver_read_rejection_marks_connection_unusable() {
            let err = super::map_driver_read_rejection(super::ReadRejection::ClosedStream);
            assert!(err.is_h3_connection_unusable());
            assert_eq!(
                err.h3_error_code(),
                Some(crate::HttpProtocolError::H3_INTERNAL_ERROR)
            );
            let lost = super::map_driver_read_rejection(super::ReadRejection::ConnectionLost(
                super::ConnectionError::LocallyClosed,
            ));
            assert!(lost.is_h3_connection_unusable());
        }

        #[test]
        fn write_progress_latches_first_headers_on_virtual_monoclock_across_huge_jumps() {
            use std::cell::Cell;
            use std::time::Duration;

            use crate::clock::MonoClock;
            use crate::core::time::MonoTime;

            thread_local! {
                static NOW: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
            }
            fn read_now() -> MonoTime {
                NOW.with(Cell::get)
            }

            NOW.with(|t| t.set(MonoTime::ZERO.plus(Duration::from_secs(7))));
            let progress =
                super::super::WriteProgress::with_clock(MonoClock::from_mono_fn(read_now));
            assert_eq!(progress.first_headers(), None);

            let first = progress.record_first_headers();
            assert_eq!(first, MonoTime::ZERO.plus(Duration::from_secs(7)));

            // Even a `Duration::MAX` jump never panics and keeps the latched
            // first-headers timestamp unchanged.
            NOW.with(|t| t.set(MonoTime::ZERO.saturating_add(Duration::MAX)));
            assert_eq!(progress.record_first_headers(), first);
            assert_eq!(progress.first_headers(), Some(first));
        }
    }
}
