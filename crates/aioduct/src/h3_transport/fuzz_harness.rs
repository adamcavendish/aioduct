//! Zero-TLS, deterministic fuzz harness for `h3_transport` lifecycle state machines.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body::{Body, Frame};

use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::h3_proto::error::{H3ConnectionClose, H3ErrorCode, H3StreamRejection};
use crate::h3_proto::headers::{decode_response_headers, response_forbids_content};
use crate::h3_proto::qpack::{Indexing, encode_empty_prefix, encode_field_line};
use crate::quic::driver_state::{
    Driver, DriverReason, DriverRole, DriverTermination, HandleOwner, MappedConnectionClose,
    SocketOperation, should_record_io,
};
use crate::runtime::task_group::TaskGroup;
use crate::{
    HttpProtocolError, HttpProtocolVersion, PeerOrigin, QuicCloseKind, QuicConnectErrorKind,
    QuicDriverErrorKind,
};

use super::admission::Admission;
use super::connection::{
    NO_GOAWAY_ID, OpenRejection, WriteProgress, prefer_local_close_cause, record_goaway_min,
};
use super::error::{
    from_driver_termination, from_quic_connection_error, map_connection_error,
    map_h3_remote_closing, map_h3_stream_reset, map_quic_connect_error,
};
use super::handshake::{
    HandshakeFailure, classify, connect_error_mapped, driver_can_explain_mapped, identity_failure,
    retryable,
};
use super::lifecycle::{
    Lifecycle, connection_error, driver_lost, established_driver_cause, h3_close_code,
    normalize_close_cause, pool_retired, prefer_driver_cause, setup_driver_cause,
    until_driver_ends,
};
use super::ownership::{Opened, Opening, OwnerSender, RequestOwners};
use super::request::{
    H3Operation, H3ReplayEvidence, H3SendOutcome, can_promote_to_goaway,
    can_recover_opening_request, connection_is_unusable, downgrade_error_after_interim,
    h3_protocol_error, is_endpoint_failure, is_graceful_goaway_companion, prefer_driver_error,
    replay_evidence, should_replace_with_driver_cause,
};
use super::request_open::OpeningBody;
use super::response::{ResponseBody, ResponseOwners, closed_error};
use crate::h3_proto::control::{
    ControlEvent, ControlStreamState, PeerUniStreams, UniStreamDecision, UniStreamHeaderDecoder,
    UniStreamKind,
};
use crate::h3_proto::headers::encode_request_headers;
use crate::h3_proto::qpack::{DecoderStreamValidator, EncoderStreamValidator};
use crate::h3_proto::settings::LocalSettings;
use crate::h3_proto::stream::{ResponseEvent, ResponseStream};

#[cfg(not(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
)))]
#[derive(Default)]
struct DriverConnection(Mutex<Option<MappedConnectionClose>>);

#[cfg(not(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
)))]
impl DriverConnection {
    fn close_reason(&self) -> Option<DriverReason> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

thread_local! {
    static VIRTUAL_OFFSET_NS: AtomicU64 = const { AtomicU64::new(0) };
}

fn virtual_mono_now() -> MonoTime {
    let nanos = VIRTUAL_OFFSET_NS.with(|offset| offset.load(Ordering::Acquire));
    MonoTime::ZERO.saturating_add(Duration::from_nanos(nanos))
}

fn advance_virtual_clock(delta_ns: u64) {
    VIRTUAL_OFFSET_NS.with(|offset| {
        let current = offset.load(Ordering::Acquire);
        offset.store(current.saturating_add(delta_ns), Ordering::Release);
    });
}

fn reset_virtual_clock() {
    VIRTUAL_OFFSET_NS.with(|offset| offset.store(0, Ordering::Release));
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct ReentrantWake {
    owners: RequestOwners,
    cause: HttpProtocolError,
    count: Arc<WakeCount>,
    closed: Arc<Mutex<Option<HttpProtocolError>>>,
    fired: AtomicBool,
}

impl Wake for ReentrantWake {
    fn wake(self: Arc<Self>) {
        self.count.0.fetch_add(1, Ordering::SeqCst);
        if !self.fired.swap(true, Ordering::SeqCst) {
            self.closed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert_with(|| self.cause.clone());
            self.owners.close(self.cause.clone());
        }
    }
}

/// Synthetic `HttpProtocolError` selector for structured fuzzing.
#[derive(Clone, Debug)]
pub enum FuzzProtocolCause {
    Http3GoAway,
    Http3StreamReset {
        code: u64,
    },
    Http3Connection {
        remote: bool,
        code: Option<u64>,
        message: String,
    },
    Http3Stream {
        message: String,
    },
    HeaderTooLargeHttp3,
    TimeoutHttp3,
    ProtocolHttp3,
    QuicConnect(u8),
    QuicTransport {
        remote: bool,
        error_code: u64,
        frame_type: Option<String>,
        reason: String,
    },
    QuicClosed(u8),
    QuicDriverIo {
        kind: u8,
        os_code: Option<i32>,
        endpoint_lost: bool,
    },
    QuicDriverProtocol {
        endpoint_lost: bool,
    },
    QuicDriverStopped {
        endpoint_lost: bool,
    },
    NonH3ConnectionClosed,
    NonH3Io(u8),
}

/// Synthetic `quinn_proto::ConnectionError` projection for zero-TLS fuzzing.
#[derive(Clone, Debug)]
pub enum FuzzConnError {
    TimedOut,
    ApplicationClosed {
        code: u64,
        reason: Vec<u8>,
    },
    TransportError {
        code: u64,
        frame_type: Option<String>,
        reason: String,
    },
    ConnectionClosed {
        code: u64,
        frame_type: Option<String>,
        reason: Vec<u8>,
    },
    Reset,
    VersionMismatch,
    LocallyClosed,
    CidsExhausted,
}

/// Synthetic `DriverTermination` selector for zero-TLS fuzzing.
#[derive(Clone, Debug)]
pub enum FuzzDriverExit {
    Finished(Option<FuzzConnError>),
    Io { kind: u8, os_code: Option<i32> },
    EndpointLost(Box<FuzzDriverExit>),
    Stopped,
}

/// Operations for `ownership.rs` (`RequestOwners`, `Opening`, `OwnerSender`).
#[derive(Clone, Debug)]
pub enum FuzzOwnershipOp {
    SpawnOpening {
        ready_after_polls: u8,
        value: u32,
        reentrant_close_on_drop: bool,
    },
    PollOpening {
        index: u8,
        reentrant_wake: bool,
    },
    DropOpening {
        index: u8,
    },
    DropOpened {
        index: u8,
    },
    RegisterSender {
        closing: bool,
        conn_error: bool,
    },
    CheckSender {
        index: u8,
        toggle_closing: bool,
        toggle_conn_error: bool,
    },
    DropSender {
        index: u8,
    },
    Close(FuzzProtocolCause),
}

/// Scripted frame emitted by a mock response body.
#[derive(Clone, Debug)]
pub enum FuzzResponseFrame {
    Data(Vec<u8>),
    Trailers(Vec<(String, String)>),
    Pending,
    UnusableError(FuzzProtocolCause),
    AppError,
    Eof,
}

/// Operations for `response.rs` (`ResponseOwners`, `ResponseBody`).
#[derive(Clone, Debug)]
pub enum FuzzResponseOp {
    Register {
        frames: Vec<FuzzResponseFrame>,
        reentrant_close_on_drop: bool,
    },
    Poll {
        index: u8,
        reentrant_wake: bool,
    },
    DropBody {
        index: u8,
    },
    Close(FuzzProtocolCause),
}

/// Operations for `quic/driver_state.rs` (`Driver`, `HandleOwner`, `SocketOperation`).
#[derive(Clone, Debug)]
pub enum FuzzDriverOp {
    RecordEndpoint(FuzzDriverExit),
    RecordConn {
        index: u8,
        exit: FuzzDriverExit,
    },
    RememberClose {
        index: u8,
        reason: Option<FuzzConnError>,
    },
    SetConnClose {
        index: u8,
        reason: Option<FuzzConnError>,
    },
    DropConnRef {
        index: u8,
    },
    FinishConn {
        index: u8,
    },
    FinishEndpoint,
    MarkDisposed {
        endpoint: bool,
        index: u8,
    },
    DropHandleOwner {
        index: u8,
    },
    CheckSocketOp {
        is_endpoint: bool,
        op: u8,
        kind: u8,
    },
}

/// Operations for `lifecycle.rs` (`Lifecycle::terminate_with`).
#[derive(Clone, Debug)]
pub enum FuzzLifecycleOp {
    RegisterOpening,
    RegisterResponse,
    RecordDriver(FuzzDriverExit),
    RetireByPool,
    SetConnectionClose(Option<FuzzConnError>),
    Terminate(FuzzProtocolCause),
    PollOpening,
    PollResponse,
}

/// Operations for `connection.rs` (`WriteProgress`) and `admission.rs` (`Admission`).
#[derive(Clone, Debug)]
pub enum FuzzRegistryOp {
    RecordWrite { amount: usize, advance_ns: u64 },
    RecordFirstHeaders { advance_ns: u64 },
    RecordGoaway { id: u64 },
    DriveAdmission { goaway: bool, terminal: bool },
    PollGate,
}

/// Operations for `request_open.rs` (`OpeningBody`).
#[derive(Clone, Debug)]
pub enum FuzzOpeningBodyOp {
    Prepare {
        method_idx: u8,
        header_name: String,
        header_value: String,
        with_return_channel: bool,
    },
    InspectHead,
    Discard,
    IntoBody,
    Drop,
}

/// Operations for the deterministic zero-TLS in-memory HTTP/3 connection &
/// stream double connecting `connection.rs`, `request.rs`, `request_open.rs`,
/// `admission.rs`, `lifecycle.rs`, `ownership.rs`, `response.rs`, and `h3_proto`.
#[derive(Clone, Debug)]
pub enum FuzzInMemConnOp {
    AcceptUni {
        bytes: Vec<u8>,
    },
    FeedPendingUni {
        index: u8,
        chunk: Vec<u8>,
    },
    AbortPendingUni {
        index: u8,
    },
    FeedControl {
        chunk: Vec<u8>,
    },
    FeedQpackEncoder {
        chunk: Vec<u8>,
    },
    FeedQpackDecoder {
        chunk: Vec<u8>,
    },
    OpenRequest {
        method_idx: u8,
        peer_max_hdr: Option<u64>,
        first_byte_written: bool,
    },
    FeedResponse {
        index: u8,
        chunk: Vec<u8>,
    },
    FinishResponse {
        index: u8,
    },
    FailStream {
        index: u8,
        cause: FuzzProtocolCause,
    },
    CloseConnection {
        local: bool,
        cause: FuzzProtocolCause,
    },
    DrivePoll,
}

fn io_kind_from_byte(kind: u8) -> io::ErrorKind {
    match kind % 10 {
        0 => io::ErrorKind::ConnectionRefused,
        1 => io::ErrorKind::NetworkUnreachable,
        2 => io::ErrorKind::HostUnreachable,
        3 => io::ErrorKind::ConnectionReset,
        4 => io::ErrorKind::BrokenPipe,
        5 => io::ErrorKind::TimedOut,
        6 => io::ErrorKind::WouldBlock,
        7 => io::ErrorKind::PermissionDenied,
        8 => io::ErrorKind::AddrNotAvailable,
        _ => io::ErrorKind::Other,
    }
}

fn connect_kind_from_byte(kind: u8) -> QuicConnectErrorKind {
    match kind % 6 {
        0 => QuicConnectErrorKind::EndpointStopping,
        1 => QuicConnectErrorKind::CidsExhausted,
        2 => QuicConnectErrorKind::InvalidServerName,
        3 => QuicConnectErrorKind::InvalidRemoteAddress,
        4 => QuicConnectErrorKind::NoDefaultClientConfig,
        _ => QuicConnectErrorKind::UnsupportedVersion,
    }
}

fn close_kind_from_byte(kind: u8) -> QuicCloseKind {
    match kind % 4 {
        0 => QuicCloseKind::Reset,
        1 => QuicCloseKind::VersionMismatch,
        2 => QuicCloseKind::LocallyClosed,
        _ => QuicCloseKind::CidsExhausted,
    }
}

fn operation_from_byte(op: u8) -> H3Operation {
    match op % 6 {
        0 => H3Operation::OpenRequest,
        1 => H3Operation::SendData,
        2 => H3Operation::SendTrailers,
        3 => H3Operation::FinishUpload,
        4 => H3Operation::ReceiveResponse,
        _ => H3Operation::ReceiveData,
    }
}

fn build_protocol(spec: &FuzzProtocolCause) -> HttpProtocolError {
    match spec {
        FuzzProtocolCause::Http3GoAway => map_h3_remote_closing(0),
        FuzzProtocolCause::Http3StreamReset { code } => HttpProtocolError::Http3StreamReset {
            code: *code,
            message: format!("reset 0x{code:x}"),
        },
        FuzzProtocolCause::Http3Connection {
            remote,
            code,
            message,
        } => HttpProtocolError::Http3Connection {
            origin: if *remote {
                PeerOrigin::Remote
            } else {
                PeerOrigin::Local
            },
            code: *code,
            message: message.clone(),
        },
        FuzzProtocolCause::Http3Stream { message } => HttpProtocolError::Http3Stream {
            code: None,
            message: message.clone(),
        },
        FuzzProtocolCause::HeaderTooLargeHttp3 => HttpProtocolError::HeaderTooLarge {
            version: Some(HttpProtocolVersion::Http3),
            message: "header block size 2048 exceeds maximum 1024".to_owned(),
        },
        FuzzProtocolCause::TimeoutHttp3 => HttpProtocolError::Timeout {
            version: Some(HttpProtocolVersion::Http3),
            message: "timed out".to_owned(),
        },
        FuzzProtocolCause::ProtocolHttp3 => HttpProtocolError::Protocol {
            version: Some(HttpProtocolVersion::Http3),
            message: "protocol violation".to_owned(),
        },
        FuzzProtocolCause::QuicConnect(kind) => {
            map_quic_connect_error(connect_kind_from_byte(*kind), "connect failed".to_owned())
        }
        FuzzProtocolCause::QuicTransport {
            remote,
            error_code,
            frame_type,
            reason,
        } => HttpProtocolError::QuicTransport {
            origin: if *remote {
                PeerOrigin::Remote
            } else {
                PeerOrigin::Local
            },
            error_code: *error_code,
            frame_type: frame_type.clone(),
            reason: reason.clone(),
        },
        FuzzProtocolCause::QuicClosed(kind) => HttpProtocolError::QuicClosed {
            kind: close_kind_from_byte(*kind),
            message: "closed".to_owned(),
        },
        FuzzProtocolCause::QuicDriverIo {
            kind,
            os_code,
            endpoint_lost,
        } => HttpProtocolError::QuicDriver {
            kind: QuicDriverErrorKind::Io {
                kind: io_kind_from_byte(*kind),
                os_code: *os_code,
            },
            endpoint_lost: *endpoint_lost,
            message: "driver io".to_owned(),
        },
        FuzzProtocolCause::QuicDriverProtocol { endpoint_lost } => HttpProtocolError::QuicDriver {
            kind: QuicDriverErrorKind::Protocol,
            endpoint_lost: *endpoint_lost,
            message: "driver protocol".to_owned(),
        },
        FuzzProtocolCause::QuicDriverStopped { endpoint_lost } => HttpProtocolError::QuicDriver {
            kind: QuicDriverErrorKind::Stopped,
            endpoint_lost: *endpoint_lost,
            message: "driver stopped".to_owned(),
        },
        FuzzProtocolCause::NonH3ConnectionClosed => HttpProtocolError::ConnectionClosed {
            message: "h1 closed".to_owned(),
        },
        FuzzProtocolCause::NonH3Io(kind) => HttpProtocolError::Io {
            kind: io_kind_from_byte(*kind),
            os_code: None,
            message: "tcp io".to_owned(),
        },
    }
}

fn build_conn_error(spec: &FuzzConnError) -> MappedConnectionClose {
    match spec {
        FuzzConnError::TimedOut => MappedConnectionClose::TimedOut,
        FuzzConnError::ApplicationClosed { code, reason } => {
            MappedConnectionClose::ApplicationClosed {
                code: *code,
                reason: Bytes::copy_from_slice(reason),
            }
        }
        FuzzConnError::TransportError {
            code,
            frame_type,
            reason,
        } => MappedConnectionClose::TransportError {
            code: *code,
            frame_type: frame_type.clone(),
            reason: reason.clone(),
        },
        FuzzConnError::ConnectionClosed {
            code,
            frame_type,
            reason,
        } => MappedConnectionClose::ConnectionClosed {
            code: *code,
            frame_type: frame_type.clone(),
            reason: Bytes::copy_from_slice(reason),
        },
        FuzzConnError::Reset => MappedConnectionClose::Reset,
        FuzzConnError::VersionMismatch => MappedConnectionClose::VersionMismatch,
        FuzzConnError::LocallyClosed => MappedConnectionClose::LocallyClosed,
        FuzzConnError::CidsExhausted => MappedConnectionClose::CidsExhausted,
    }
}

fn to_driver_reason(mapped: &MappedConnectionClose) -> Option<DriverReason> {
    #[cfg(not(all(
        not(target_arch = "wasm32"),
        any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
    )))]
    {
        Some(mapped.clone())
    }
    #[cfg(all(
        not(target_arch = "wasm32"),
        any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
    ))]
    {
        match mapped {
            MappedConnectionClose::TimedOut => Some(quinn_proto::ConnectionError::TimedOut),
            MappedConnectionClose::ApplicationClosed { code, reason } => Some(
                quinn_proto::ConnectionError::ApplicationClosed(quinn_proto::ApplicationClose {
                    error_code: quinn_proto::VarInt::from_u64(*code)
                        .unwrap_or(quinn_proto::VarInt::MAX),
                    reason: reason.clone(),
                }),
            ),
            MappedConnectionClose::Reset => Some(quinn_proto::ConnectionError::Reset),
            MappedConnectionClose::VersionMismatch => {
                Some(quinn_proto::ConnectionError::VersionMismatch)
            }
            MappedConnectionClose::LocallyClosed => {
                Some(quinn_proto::ConnectionError::LocallyClosed)
            }
            MappedConnectionClose::CidsExhausted => {
                Some(quinn_proto::ConnectionError::CidsExhausted)
            }
            MappedConnectionClose::TransportError { .. }
            | MappedConnectionClose::ConnectionClosed { .. } => None,
        }
    }
}

fn build_driver_exit(spec: &FuzzDriverExit, depth: usize) -> DriverTermination {
    if depth >= 4 {
        return DriverTermination::Stopped;
    }
    match spec {
        FuzzDriverExit::Finished(reason) => DriverTermination::Finished(
            reason
                .as_ref()
                .map(build_conn_error)
                .and_then(|mapped| to_driver_reason(&mapped)),
        ),
        FuzzDriverExit::Io { kind, os_code } => {
            let err = match os_code {
                Some(code) => io::Error::from_raw_os_error(*code),
                None => io::Error::from(io_kind_from_byte(*kind)),
            };
            DriverTermination::Io(err)
        }
        FuzzDriverExit::EndpointLost(inner) => {
            DriverTermination::EndpointLost(Arc::new(build_driver_exit(inner, depth + 1)))
        }
        FuzzDriverExit::Stopped => DriverTermination::Stopped,
    }
}

type OnDropClose = (
    RequestOwners,
    HttpProtocolError,
    Arc<Mutex<Option<HttpProtocolError>>>,
);

struct ScriptFuture {
    remaining_pending: u8,
    value: u32,
    polled: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
    on_drop_close: Option<OnDropClose>,
}

impl Future for ScriptFuture {
    type Output = u32;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u32> {
        self.polled.fetch_add(1, Ordering::SeqCst);
        if self.remaining_pending > 0 {
            self.remaining_pending -= 1;
            Poll::Pending
        } else {
            Poll::Ready(self.value)
        }
    }
}

impl Drop for ScriptFuture {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
        if let Some((owners, cause, expected)) = self.on_drop_close.take() {
            assert!(owners.active() >= 1);
            expected
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert_with(|| cause.clone());
            owners.close(cause);
        }
    }
}

struct FakeSender {
    closing: AtomicBool,
    conn_error: AtomicBool,
    dropped: Arc<AtomicUsize>,
}

impl Drop for FakeSender {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

struct OpeningSlot {
    opening: Opening<ScriptFuture>,
    expected_value: u32,
    polled: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
    wakes: Arc<WakeCount>,
    closed_before_register: bool,
    terminal: bool,
}

struct SenderSlot {
    sender: OwnerSender<FakeSender>,
    dropped: Arc<AtomicUsize>,
    closing: Arc<AtomicBool>,
    conn_error: Arc<AtomicBool>,
    closed_before_register: bool,
}

/// Fuzz `ownership.rs` (`RequestOwners`, `Opening`, `Opened`, `OwnerSender`).
pub fn run_ownership_sequence(ops: &[FuzzOwnershipOp]) {
    let owners = RequestOwners::default();
    let mut openings: Vec<OpeningSlot> = Vec::new();
    let mut handoffs: Vec<Opened<u32>> = Vec::new();
    let mut senders: Vec<SenderSlot> = Vec::new();
    let expected_cause: Arc<Mutex<Option<HttpProtocolError>>> = Arc::default();

    for op in ops {
        match op {
            FuzzOwnershipOp::SpawnOpening {
                ready_after_polls,
                value,
                reentrant_close_on_drop,
            } => {
                let polled = Arc::new(AtomicUsize::new(0));
                let dropped = Arc::new(AtomicUsize::new(0));
                let was_closed = expected_cause
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some();
                let on_drop_close = (*reentrant_close_on_drop).then(|| {
                    (
                        owners.clone(),
                        HttpProtocolError::Http3Stream {
                            code: None,
                            message: "reentrant close".to_owned(),
                        },
                        expected_cause.clone(),
                    )
                });
                let fut = ScriptFuture {
                    remaining_pending: *ready_after_polls,
                    value: *value,
                    polled: polled.clone(),
                    dropped: dropped.clone(),
                    on_drop_close,
                };
                let opening = owners.opening(fut);
                if was_closed {
                    assert_eq!(dropped.load(Ordering::SeqCst), 1);
                    assert_eq!(polled.load(Ordering::SeqCst), 0);
                }
                openings.push(OpeningSlot {
                    opening,
                    expected_value: *value,
                    polled,
                    dropped,
                    wakes: Arc::new(WakeCount::default()),
                    closed_before_register: was_closed,
                    terminal: false,
                });
            }
            FuzzOwnershipOp::PollOpening {
                index,
                reentrant_wake,
            } => {
                if openings.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % openings.len();
                let slot = &mut openings[idx];
                let waker = if *reentrant_wake {
                    let cause = HttpProtocolError::QuicClosed {
                        kind: QuicCloseKind::LocallyClosed,
                        message: "wake close".to_owned(),
                    };
                    Waker::from(Arc::new(ReentrantWake {
                        owners: owners.clone(),
                        cause,
                        count: slot.wakes.clone(),
                        closed: expected_cause.clone(),
                        fired: AtomicBool::new(false),
                    }))
                } else {
                    Waker::from(slot.wakes.clone())
                };
                let mut cx = Context::from_waker(&waker);
                if slot.terminal {
                    continue;
                }
                match Pin::new(&mut slot.opening).poll(&mut cx) {
                    Poll::Pending => {
                        assert!(slot.polled.load(Ordering::SeqCst) > 0);
                        assert!(
                            expected_cause
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .is_none()
                        );
                    }
                    Poll::Ready(Ok(opened)) => {
                        assert!(!slot.closed_before_register);
                        assert_eq!(opened.value, slot.expected_value);
                        assert!(opened.registration.is_some());
                        assert_eq!(slot.dropped.load(Ordering::SeqCst), 1);
                        slot.terminal = true;
                        handoffs.push(opened);
                    }
                    Poll::Ready(Err(err)) => {
                        assert_eq!(slot.dropped.load(Ordering::SeqCst), 1);
                        if let Some(expected) = expected_cause
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .as_ref()
                        {
                            assert_eq!(err.http_protocol(), Some(expected));
                        }
                        slot.terminal = true;
                    }
                }
            }
            FuzzOwnershipOp::DropOpening { index } => {
                if openings.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % openings.len();
                let slot = openings.remove(idx);
                let had_reentrant = expected_cause
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_none()
                    && slot.dropped.load(Ordering::SeqCst) == 0;
                drop(slot.opening);
                assert_eq!(slot.dropped.load(Ordering::SeqCst), 1);
                if had_reentrant && owners.active() == 0 && !handoffs.is_empty() {
                    unreachable!("dropped handoff registration unexpectedly");
                }
            }
            FuzzOwnershipOp::DropOpened { index } => {
                if handoffs.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % handoffs.len();
                drop(handoffs.remove(idx));
            }
            FuzzOwnershipOp::RegisterSender {
                closing,
                conn_error,
            } => {
                let dropped = Arc::new(AtomicUsize::new(0));
                let closing_flag = Arc::new(AtomicBool::new(*closing));
                let err_flag = Arc::new(AtomicBool::new(*conn_error));
                let was_closed = expected_cause
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some();
                let sender = owners.sender_handle(FakeSender {
                    closing: AtomicBool::new(*closing),
                    conn_error: AtomicBool::new(*conn_error),
                    dropped: dropped.clone(),
                });
                if was_closed {
                    assert_eq!(dropped.load(Ordering::SeqCst), 1);
                }
                senders.push(SenderSlot {
                    sender,
                    dropped,
                    closing: closing_flag,
                    conn_error: err_flag,
                    closed_before_register: was_closed,
                });
            }
            FuzzOwnershipOp::CheckSender {
                index,
                toggle_closing,
                toggle_conn_error,
            } => {
                if senders.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % senders.len();
                let slot = &senders[idx];
                let closed = expected_cause
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
                    || slot.dropped.load(Ordering::SeqCst) > 0;
                let ready = slot.sender.is_ready_with(|s| {
                    if *toggle_closing {
                        let next = !s.closing.load(Ordering::SeqCst);
                        s.closing.store(next, Ordering::SeqCst);
                        slot.closing.store(next, Ordering::SeqCst);
                    }
                    if *toggle_conn_error {
                        let next = !s.conn_error.load(Ordering::SeqCst);
                        s.conn_error.store(next, Ordering::SeqCst);
                        slot.conn_error.store(next, Ordering::SeqCst);
                    }
                    !s.closing.load(Ordering::SeqCst) && !s.conn_error.load(Ordering::SeqCst)
                });
                if closed {
                    assert!(!ready);
                    let Err(err) = slot.sender.clone_with(|_| 1u8) else {
                        unreachable!("closed sender must return error");
                    };
                    if let Some(expected) = expected_cause
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                    {
                        assert_eq!(err.http_protocol(), Some(expected));
                    }
                } else {
                    let expected_ready = !slot.closing.load(Ordering::SeqCst)
                        && !slot.conn_error.load(Ordering::SeqCst);
                    assert_eq!(ready, expected_ready);
                    assert_eq!(slot.sender.clone_with(|_| 42u8), Ok(42u8));
                    assert!(!slot.closed_before_register);
                }
            }
            FuzzOwnershipOp::DropSender { index } => {
                if senders.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % senders.len();
                drop(senders.remove(idx));
            }
            FuzzOwnershipOp::Close(cause_spec) => {
                let cause = build_protocol(cause_spec);
                expected_cause
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_or_insert_with(|| cause.clone());
                owners.close(cause);
                for slot in &openings {
                    assert_eq!(slot.dropped.load(Ordering::SeqCst), 1);
                }
                for slot in &senders {
                    assert_eq!(slot.dropped.load(Ordering::SeqCst), 1);
                }
                assert_eq!(owners.active(), handoffs.len());
            }
        }
    }

    drop(openings);
    drop(handoffs);
    drop(senders);
    assert_eq!(owners.active(), 0);
}

struct ScriptBody {
    frames: VecDeque<FuzzResponseFrame>,
    dropped: Arc<AtomicBool>,
    on_drop_close: Option<(ResponseOwners, HttpProtocolError, Arc<AtomicBool>)>,
}

impl Body for ScriptBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
        let Some(next) = self.frames.pop_front() else {
            return Poll::Ready(None);
        };
        match next {
            FuzzResponseFrame::Data(bytes) => {
                Poll::Ready(Some(Ok(Frame::data(Bytes::from(bytes)))))
            }
            FuzzResponseFrame::Trailers(pairs) => {
                let mut map = HeaderMap::new();
                for (k, v) in pairs {
                    if let (Ok(name), Ok(val)) = (
                        HeaderName::from_bytes(k.as_bytes()),
                        HeaderValue::from_bytes(v.as_bytes()),
                    ) {
                        map.append(name, val);
                    }
                }
                Poll::Ready(Some(Ok(Frame::trailers(map))))
            }
            FuzzResponseFrame::Pending => Poll::Pending,
            FuzzResponseFrame::UnusableError(spec) => {
                Poll::Ready(Some(Err(AioductError::HttpProtocol(build_protocol(&spec)))))
            }
            FuzzResponseFrame::AppError => {
                Poll::Ready(Some(Err(AioductError::Unsupported("app error".to_owned()))))
            }
            FuzzResponseFrame::Eof => Poll::Ready(None),
        }
    }
}

impl Drop for ScriptBody {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
        if let Some((owners, cause, closed)) = self.on_drop_close.take() {
            assert!(owners.active() >= 1);
            closed.store(true, Ordering::SeqCst);
            owners.close(cause);
        }
    }
}

struct ResponseWake {
    owners: ResponseOwners,
    cause: HttpProtocolError,
    fired: AtomicBool,
    closed: Arc<AtomicBool>,
    count: Arc<WakeCount>,
}

impl Wake for ResponseWake {
    fn wake(self: Arc<Self>) {
        self.count.0.fetch_add(1, Ordering::SeqCst);
        if !self.fired.swap(true, Ordering::SeqCst) {
            self.closed.store(true, Ordering::SeqCst);
            self.owners.close(self.cause.clone());
        }
    }
}

struct ResponseSlot {
    body: ResponseBody<ScriptBody>,
    dropped: Arc<AtomicBool>,
    wakes: Arc<WakeCount>,
    finished: bool,
}

/// Fuzz `response.rs` (`ResponseOwners` and `ResponseBody` snapshot/revocation).
pub fn run_response_sequence(ops: &[FuzzResponseOp]) {
    let owners = ResponseOwners::default();
    let mut bodies: Vec<ResponseSlot> = Vec::new();
    let closed = Arc::new(AtomicBool::new(false));

    for op in ops {
        match op {
            FuzzResponseOp::Register {
                frames,
                reentrant_close_on_drop,
            } => {
                let dropped = Arc::new(AtomicBool::new(false));
                let on_drop_close = (*reentrant_close_on_drop).then(|| {
                    (
                        owners.clone(),
                        HttpProtocolError::Http3Stream {
                            code: None,
                            message: "reentrant response close".to_owned(),
                        },
                        closed.clone(),
                    )
                });
                let body = owners.register(ScriptBody {
                    frames: frames.iter().cloned().collect(),
                    dropped: dropped.clone(),
                    on_drop_close,
                });
                if closed.load(Ordering::SeqCst) {
                    assert!(dropped.load(Ordering::SeqCst));
                }
                bodies.push(ResponseSlot {
                    body,
                    dropped,
                    wakes: Arc::new(WakeCount::default()),
                    finished: false,
                });
            }
            FuzzResponseOp::Poll {
                index,
                reentrant_wake,
            } => {
                if bodies.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % bodies.len();
                let slot = &mut bodies[idx];
                let waker = if *reentrant_wake {
                    Waker::from(Arc::new(ResponseWake {
                        owners: owners.clone(),
                        cause: driver_lost(),
                        fired: AtomicBool::new(false),
                        closed: closed.clone(),
                        count: slot.wakes.clone(),
                    }))
                } else {
                    Waker::from(slot.wakes.clone())
                };
                let mut cx = Context::from_waker(&waker);
                match Pin::new(&mut slot.body).poll_frame(&mut cx) {
                    Poll::Ready(Some(Ok(_))) => {}
                    Poll::Ready(Some(Err(_))) => {
                        assert!(!slot.finished);
                        slot.finished = true;
                        // Subsequent poll after error must yield None.
                        assert!(matches!(
                            Pin::new(&mut slot.body).poll_frame(&mut cx),
                            Poll::Ready(None)
                        ));
                    }
                    Poll::Ready(None) => {
                        slot.finished = true;
                    }
                    Poll::Pending => {}
                }
            }
            FuzzResponseOp::DropBody { index } => {
                if bodies.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % bodies.len();
                let slot = bodies.remove(idx);
                drop(slot.body);
                assert!(slot.dropped.load(Ordering::SeqCst));
            }
            FuzzResponseOp::Close(spec) => {
                closed.store(true, Ordering::SeqCst);
                owners.close(build_protocol(spec));
                for slot in &bodies {
                    assert!(slot.dropped.load(Ordering::SeqCst));
                }
                assert_eq!(owners.active(), 0);
            }
        }
    }

    drop(bodies);
    assert_eq!(owners.active(), 0);

    // Verify closed_error always prefixes ReceiveData.
    let err = closed_error(driver_lost());
    assert!(err.to_string().contains("receive response data"));
}

/// Fuzz production `h3_proto::headers` response head validation
/// (`response_forbids_content`, `decode_response_headers`).
pub fn check_response_head_validation(method_idx: u8, status_code: u16, headers: &HeaderMap) {
    let method = match method_idx % 5 {
        0 => Method::GET,
        1 => Method::HEAD,
        2 => Method::POST,
        3 => Method::OPTIONS,
        _ => Method::DELETE,
    };
    let Ok(status) = StatusCode::from_u16(status_code) else {
        return;
    };
    let forbids = response_forbids_content(&method, status);
    assert_eq!(
        forbids,
        method == Method::HEAD
            || status.is_informational()
            || matches!(
                status,
                StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
            )
    );
    let mut payload = Vec::new();
    encode_empty_prefix(&mut payload);
    encode_field_line(
        &mut payload,
        b":status",
        status.as_str().as_bytes(),
        Indexing::Default,
    );
    for (name, value) in headers {
        let indexing = if value.is_sensitive() {
            Indexing::NeverIndexed
        } else {
            Indexing::Default
        };
        encode_field_line(
            &mut payload,
            name.as_str().as_bytes(),
            value.as_bytes(),
            indexing,
        );
    }
    if let Ok(decoded) = decode_response_headers(&payload, &method, 64 * 1024)
        && forbids
    {
        assert_eq!(decoded.expected_body_len, Some(0));
    }
}

/// Fuzz `quic/driver_state.rs` (`Driver`, `DriverTermination`, `HandleOwner`, `should_record_io`).
pub fn run_driver_sequence(ops: &[FuzzDriverOp]) {
    let endpoint = Driver::endpoint();
    #[cfg(not(all(
        not(target_arch = "wasm32"),
        any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
    )))]
    let mut conns: Vec<(Driver, Option<Arc<DriverConnection>>, Option<HandleOwner>)> = (0..4)
        .map(|_| {
            let conn_driver = endpoint.connection();
            let conn = Arc::new(DriverConnection::default());
            let owner = HandleOwner {
                driver: conn_driver.clone(),
            };
            (conn_driver, Some(conn), Some(owner))
        })
        .collect();
    #[cfg(all(
        not(target_arch = "wasm32"),
        any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
    ))]
    let mut conns: Vec<(Driver, (), Option<HandleOwner>)> = (0..4)
        .map(|_| {
            let conn_driver = endpoint.connection();
            let owner = HandleOwner {
                driver: conn_driver.clone(),
            };
            (conn_driver, (), Some(owner))
        })
        .collect();
    let mut endpoint_exit_recorded = false;
    let mut endpoint_exit_is_finished = false;
    let mut conn_has_direct_exit = [false; 4];

    for op in ops {
        match op {
            FuzzDriverOp::RecordEndpoint(exit) => {
                let term = build_driver_exit(exit, 0);
                let is_fin = matches!(term, DriverTermination::Finished(_));
                if !endpoint_exit_recorded {
                    endpoint_exit_recorded = true;
                    endpoint_exit_is_finished = is_fin;
                }
                endpoint.record_for_test(term);
                assert!(endpoint.outcome().is_some());
            }
            FuzzDriverOp::RecordConn { index, exit } => {
                let idx = (*index as usize) % conns.len();
                let term = build_driver_exit(exit, 0);
                let had = conns[idx].0.outcome().is_some();
                if !had {
                    conn_has_direct_exit[idx] = true;
                }
                conns[idx].0.record_for_test(term);
                assert!(conns[idx].0.outcome().is_some());
            }
            FuzzDriverOp::RememberClose { index, reason } => {
                let idx = (*index as usize) % conns.len();
                conns[idx].0.remember_close_reason(
                    reason
                        .as_ref()
                        .map(build_conn_error)
                        .and_then(|mapped| to_driver_reason(&mapped)),
                );
            }
            FuzzDriverOp::SetConnClose { index, reason } => {
                #[cfg(not(all(
                    not(target_arch = "wasm32"),
                    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
                )))]
                {
                    let idx = (*index as usize) % conns.len();
                    if let Some(conn) = &conns[idx].1 {
                        *conn.0.lock().unwrap_or_else(|e| e.into_inner()) =
                            reason.as_ref().map(build_conn_error);
                    }
                }
                #[cfg(all(
                    not(target_arch = "wasm32"),
                    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
                ))]
                let _ = (index, reason);
            }
            FuzzDriverOp::DropConnRef { index } => {
                #[cfg(not(all(
                    not(target_arch = "wasm32"),
                    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
                )))]
                {
                    let idx = (*index as usize) % conns.len();
                    conns[idx].1 = None;
                }
                #[cfg(all(
                    not(target_arch = "wasm32"),
                    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
                ))]
                let _ = index;
            }
            FuzzDriverOp::FinishConn { index } => {
                let idx = (*index as usize) % conns.len();
                let before = conns[idx].0.outcome();
                #[cfg(not(all(
                    not(target_arch = "wasm32"),
                    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
                )))]
                let reason = conns[idx]
                    .1
                    .as_deref()
                    .and_then(DriverConnection::close_reason);
                #[cfg(all(
                    not(target_arch = "wasm32"),
                    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
                ))]
                let reason = None;
                conns[idx].0.record_finished(reason);
                let Some(after) = conns[idx].0.outcome() else {
                    unreachable!("finish must set outcome");
                };
                if let Some(before) = before {
                    assert!(Arc::ptr_eq(&before, &after));
                } else if !(endpoint_exit_recorded && !endpoint_exit_is_finished) {
                    conn_has_direct_exit[idx] = true;
                }
                if endpoint_exit_recorded
                    && !endpoint_exit_is_finished
                    && !conn_has_direct_exit[idx]
                {
                    assert!(matches!(*after, DriverTermination::EndpointLost(_)));
                }
            }
            FuzzDriverOp::FinishEndpoint => {
                let before = endpoint.outcome();
                endpoint.record_finished(None);
                endpoint_exit_recorded = true;
                if before.is_none() {
                    endpoint_exit_is_finished = true;
                }
                assert!(endpoint.outcome().is_some());
            }
            FuzzDriverOp::MarkDisposed {
                endpoint: is_ep,
                index,
            } => {
                if *is_ep {
                    endpoint.mark_disposed();
                    let waker = Waker::noop();
                    let mut cx = Context::from_waker(waker);
                    assert!(
                        Pin::new(&mut Box::pin(endpoint.disposed()))
                            .poll(&mut cx)
                            .is_ready()
                    );
                } else {
                    let idx = (*index as usize) % conns.len();
                    conns[idx].0.mark_disposed();
                    let waker = Waker::noop();
                    let mut cx = Context::from_waker(waker);
                    assert!(
                        Pin::new(&mut Box::pin(conns[idx].0.disposed()))
                            .poll(&mut cx)
                            .is_ready()
                    );
                }
            }
            FuzzDriverOp::DropHandleOwner { index } => {
                let idx = (*index as usize) % conns.len();
                if conns[idx].2.take().is_some() {
                    let waker = Waker::noop();
                    let mut cx = Context::from_waker(waker);
                    assert!(
                        Pin::new(&mut Box::pin(conns[idx].0.handles_disposed()))
                            .poll(&mut cx)
                            .is_ready()
                    );
                }
            }
            FuzzDriverOp::CheckSocketOp {
                is_endpoint,
                op,
                kind,
            } => {
                let sock_op = if op % 2 == 0 {
                    SocketOperation::Send
                } else {
                    SocketOperation::Receive
                };
                let io_kind = io_kind_from_byte(*kind);
                let role = if *is_endpoint {
                    DriverRole::Endpoint
                } else {
                    DriverRole::Connection
                };
                let record = should_record_io(role, sock_op, io_kind);
                if sock_op == SocketOperation::Send && io_kind == io::ErrorKind::WouldBlock {
                    assert!(!record);
                }
                if sock_op == SocketOperation::Receive && io_kind == io::ErrorKind::ConnectionReset
                {
                    assert!(!record);
                }
                if *is_endpoint && sock_op != SocketOperation::Receive {
                    assert!(!record);
                }
                if !*is_endpoint && sock_op == SocketOperation::Receive {
                    assert!(!record);
                }
            }
        }
    }

    // Verify endpoint Finished does not fabricate EndpointLost for untouched conns.
    if endpoint_exit_recorded && endpoint_exit_is_finished {
        for (i, (driver, _, _)) in conns.iter().enumerate() {
            if !conn_has_direct_exit[i]
                && let Some(exit) = driver.outcome()
            {
                assert!(!matches!(*exit, DriverTermination::EndpointLost(_)));
            }
        }
    }
    drop(conns);
}

/// Fuzz `lifecycle.rs` (`Lifecycle::terminate_with`, `normalize_close_cause`, `h3_close_code`).
pub fn run_lifecycle_sequence(ops: &[FuzzLifecycleOp]) {
    let endpoint = Driver::endpoint();
    let driver = endpoint.connection();
    let tasks = TaskGroup::default();
    let lifecycle = Lifecycle::new(driver.clone(), tasks.clone());
    let conn_close = Arc::new(Mutex::new(None::<MappedConnectionClose>));
    let mut openings: Vec<Opening<ScriptFuture>> = Vec::new();
    let mut responses: Vec<ResponseBody<ScriptBody>> = Vec::new();
    let mut first_cause: Option<HttpProtocolError> = None;
    let mut close_code_recorded: Option<u32> = None;

    for op in ops {
        match op {
            FuzzLifecycleOp::RegisterOpening => {
                openings.push(lifecycle.requests.opening(ScriptFuture {
                    remaining_pending: 2,
                    value: 7,
                    polled: Arc::new(AtomicUsize::new(0)),
                    dropped: Arc::new(AtomicUsize::new(0)),
                    on_drop_close: None,
                }));
            }
            FuzzLifecycleOp::RegisterResponse => {
                responses.push(lifecycle.responses.register(ScriptBody {
                    frames: VecDeque::from([
                        FuzzResponseFrame::Data(b"ok".to_vec()),
                        FuzzResponseFrame::Pending,
                    ]),
                    dropped: Arc::new(AtomicBool::new(false)),
                    on_drop_close: None,
                }));
            }
            FuzzLifecycleOp::RecordDriver(exit) => {
                driver.record_for_test(build_driver_exit(exit, 0));
            }
            FuzzLifecycleOp::RetireByPool => {
                let was_closing = tasks.is_closing();
                tasks.retire();
                assert!(tasks.is_closing());
                if !was_closing {
                    assert!(tasks.retired_by_pool());
                }
            }
            FuzzLifecycleOp::SetConnectionClose(reason) => {
                *conn_close.lock().unwrap_or_else(|e| e.into_inner()) =
                    reason.as_ref().map(build_conn_error);
            }
            FuzzLifecycleOp::Terminate(spec) => {
                let raw_cause = build_protocol(spec);
                let had_reason = conn_close
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .and_then(to_driver_reason)
                    .is_some();
                let resulting = lifecycle.terminate_with(
                    raw_cause,
                    || {
                        conn_close
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .as_ref()
                            .and_then(to_driver_reason)
                    },
                    |code| {
                        close_code_recorded = Some(code);
                        *conn_close.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(MappedConnectionClose::LocallyClosed);
                    },
                );
                assert!(tasks.is_closing());
                assert_eq!(lifecycle.cause(), Some(resulting.clone()));
                if let Some(prev) = &first_cause {
                    assert_eq!(&resulting, prev);
                } else {
                    first_cause = Some(resulting.clone());
                    if !had_reason {
                        let expected_code = if resulting.is_h3_no_error_equivalent() {
                            0x100
                        } else {
                            0x102
                        };
                        assert_eq!(close_code_recorded, Some(expected_code));
                    }
                }
                assert_eq!(lifecycle.requests.active(), 0);
                assert_eq!(lifecycle.responses.active(), 0);
            }
            FuzzLifecycleOp::PollOpening => {
                if let Some(op) = openings.first_mut() {
                    let _ = Pin::new(op).poll(&mut Context::from_waker(Waker::noop()));
                }
            }
            FuzzLifecycleOp::PollResponse => {
                if let Some(resp) = responses.first_mut() {
                    let _ = Pin::new(resp).poll_frame(&mut Context::from_waker(Waker::noop()));
                }
            }
        }
    }

    drop(openings);
    drop(responses);
    assert_eq!(lifecycle.requests.active(), 0);
    assert_eq!(lifecycle.responses.active(), 0);
}

/// Fuzz pure `lifecycle.rs`, `error.rs`, `handshake.rs`, and `request.rs` rules.
#[allow(clippy::too_many_arguments)]
pub fn check_lifecycle_error_handshake_and_request(
    cause_spec: &FuzzProtocolCause,
    conn_error_spec: &FuzzConnError,
    exit_spec: &FuzzDriverExit,
    op_byte: u8,
    retired_by_pool: bool,
    actual_hdr: usize,
    max_hdr: usize,
    reason_text: &str,
) {
    let cause = build_protocol(cause_spec);
    let conn_err = build_conn_error(conn_error_spec);
    let exit = Arc::new(build_driver_exit(exit_spec, 0));
    let op = operation_from_byte(op_byte);

    // 1. error.rs mappings
    let mapped_conn = map_connection_error(conn_err.clone());
    assert_eq!(mapped_conn.clone(), mapped_conn);
    let _ = format!("{mapped_conn:?} {mapped_conn}");

    let mapped_exit = from_driver_termination(&exit);
    let expect_ep_lost = matches!(*exit, DriverTermination::EndpointLost(_));
    if let HttpProtocolError::QuicDriver { endpoint_lost, .. } = mapped_exit {
        assert_eq!(endpoint_lost, expect_ep_lost);
    }

    let _ = H3ConnectionClose::new(
        H3ErrorCode::H3_GENERAL_PROTOCOL_ERROR,
        reason_text.to_owned(),
    )
    .into_protocol_error();
    let _ = H3ConnectionClose::new(H3ErrorCode::H3_NO_ERROR, "").into_protocol_error();
    let _ = H3ConnectionClose::new(H3ErrorCode::H3_INTERNAL_ERROR, reason_text.to_owned())
        .into_protocol_error();
    let _ = map_h3_stream_reset(0x10b);
    let _ = H3StreamRejection::HeaderTooLarge {
        actual_size: actual_hdr as u64,
        max_size: max_hdr as u64,
    }
    .into_aioduct_error();
    let _ = H3StreamRejection::message_error(reason_text.to_owned()).into_aioduct_error();

    // 2. lifecycle.rs pure precedence & close code
    let code = h3_close_code(&cause);
    assert!(code == 0x100 || code == 0x102);
    assert_eq!(code == 0x100, cause.is_h3_no_error_equivalent());

    let driver = Driver::endpoint();
    driver.record_for_test(build_driver_exit(exit_spec, 0));
    let normalized = normalize_close_cause(cause.clone(), &driver, retired_by_pool);
    let preferred = prefer_driver_cause(cause.clone(), &driver);
    if matches!(*exit, DriverTermination::Finished(_)) {
        assert_eq!(preferred, cause);
    }
    if retired_by_pool
        && matches!(
            preferred,
            HttpProtocolError::QuicClosed {
                kind: QuicCloseKind::LocallyClosed,
                ..
            }
        )
    {
        assert_eq!(normalized, pool_retired());
    }

    let driver_reason = to_driver_reason(&conn_err);
    let setup = setup_driver_cause(exit.clone(), driver_reason.clone());
    if let Some(reason) = driver_reason.clone()
        && !driver_can_explain_mapped(&conn_err)
    {
        assert_eq!(setup, from_quic_connection_error(reason));
    }
    let established = established_driver_cause(exit.clone(), driver_reason.clone());
    if let Some(reason) = driver_reason
        && matches!(
            conn_err,
            MappedConnectionClose::ApplicationClosed { .. }
                | MappedConnectionClose::TimedOut
                | MappedConnectionClose::VersionMismatch
        )
    {
        assert_eq!(established, from_quic_connection_error(reason));
    }

    // until_driver_ends must let Finished(None) wait for the inner future.
    let ep = Driver::endpoint();
    ep.record_for_test(DriverTermination::Finished(None));
    let mut fut = Box::pin(until_driver_ends(&ep, async { 99u8 }));
    let res = Pin::new(&mut fut).poll(&mut Context::from_waker(Waker::noop()));
    assert!(matches!(res, Poll::Ready(Ok(99u8))));

    // 3. handshake.rs classification
    let ai_err = connection_error(cause.clone());
    let h_fail = classify(&ai_err);
    assert_eq!(retryable(&ai_err), h_fail != HandshakeFailure::Fatal);
    let wrapped = AioductError::Context {
        url: Some(Box::new(http::Uri::from_static("https://example.com/"))),
        remote_addr: None,
        source: Box::new(ai_err.clone()),
    };
    assert_eq!(
        classify(&wrapped) == HandshakeFailure::Fatal,
        h_fail == HandshakeFailure::Fatal
    );
    assert_eq!(identity_failure(&ai_err), identity_failure(&wrapped));
    if matches!(
        cause,
        HttpProtocolError::QuicTransport {
            origin: PeerOrigin::Remote,
            ..
        }
    ) {
        assert!(!identity_failure(&ai_err));
    }

    let ce = connect_error_mapped(conn_err.clone(), Some(exit.clone()));
    let _ = retryable(&ce);
    let _ = identity_failure(&ce);
    if matches!(
        conn_err,
        MappedConnectionClose::VersionMismatch
            | MappedConnectionClose::ApplicationClosed { .. }
            | MappedConnectionClose::ConnectionClosed { .. }
    ) && !matches!(
        conn_err,
        MappedConnectionClose::ConnectionClosed { code: 2, .. }
    ) {
        assert_eq!(ce.http_protocol(), Some(&mapped_conn));
    }

    // 4. request.rs classifiers & prefix idempotence
    let ev = replay_evidence(&ai_err);
    match &cause {
        HttpProtocolError::Http3StreamReset {
            code: HttpProtocolError::H3_REQUEST_REJECTED,
            ..
        }
        | HttpProtocolError::Http3GoAway { .. } => {
            assert_eq!(ev, Some(H3ReplayEvidence::ProvenUnprocessed))
        }
        HttpProtocolError::Http3StreamReset {
            code: HttpProtocolError::H3_VERSION_FALLBACK,
            ..
        }
        | HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Remote,
            code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
            ..
        } => assert_eq!(ev, Some(H3ReplayEvidence::VersionFallback)),
        other if other.is_h3_or_quic() => assert_eq!(ev, Some(H3ReplayEvidence::Ambiguous)),
        _ => assert_eq!(ev, None),
    }

    assert_eq!(
        connection_is_unusable(&ai_err),
        cause.is_h3_connection_unusable()
    );
    assert_eq!(is_endpoint_failure(&ai_err), cause.is_h3_endpoint_failure());
    let _ = cause.is_h3_recoverable_close();
    let _ = cause.is_h3_eligible_opening_error();

    let prefixed_once = h3_protocol_error(op, cause.clone());
    let prefixed_twice = match &prefixed_once {
        AioductError::HttpProtocol(p) => h3_protocol_error(op, p.clone()),
        _ => unreachable!(),
    };
    assert_eq!(prefixed_once, prefixed_twice);

    // QuicTransport reason stays verbatim after operation prefixing.
    if matches!(cause, HttpProtocolError::QuicTransport { .. }) {
        assert_eq!(prefixed_once.http_protocol(), Some(&cause));
    }

    let lifecycle = Lifecycle::new(driver, TaskGroup::default());
    let _ = prefer_driver_error(op, ai_err.clone(), &lifecycle);

    // 5. Rewritten request.rs & connection.rs pure decision helpers.
    let promotes = can_promote_to_goaway(&cause);
    assert_eq!(
        promotes,
        is_graceful_goaway_companion(&cause)
            || matches!(
                cause,
                HttpProtocolError::Http3StreamReset { code, .. }
                    if code != HttpProtocolError::H3_REQUEST_REJECTED
                        && code != HttpProtocolError::H3_VERSION_FALLBACK
            )
    );
    let other_cause = map_connection_error(conn_err.clone());
    let _ = should_replace_with_driver_cause(&cause, &other_cause);
    let goaway_proto = map_h3_remote_closing(4);
    assert!(!should_replace_with_driver_cause(
        &goaway_proto,
        &HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Remote,
            code: Some(HttpProtocolError::H3_NO_ERROR),
            message: "graceful".to_owned(),
        }
    ));
    assert!(should_replace_with_driver_cause(
        &goaway_proto,
        &HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Remote,
            code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
            message: "fallback".to_owned(),
        }
    ));
    let local_frame_err = H3ConnectionClose::frame_error("truncated").into_protocol_error();
    assert!(!should_replace_with_driver_cause(
        &local_frame_err,
        &HttpProtocolError::Timeout {
            version: Some(HttpProtocolVersion::Http3),
            message: "idle".to_owned(),
        }
    ));

    assert_eq!(
        can_recover_opening_request(None, &cause),
        cause.is_h3_eligible_opening_error()
    );
    assert_eq!(
        can_recover_opening_request(Some(4), &cause),
        matches!(
            cause,
            HttpProtocolError::Http3GoAway { .. }
                | HttpProtocolError::Http3StreamReset {
                    code: HttpProtocolError::H3_REQUEST_REJECTED,
                    ..
                }
        )
    );

    let downgraded = downgrade_error_after_interim(ai_err.clone());
    match &cause {
        HttpProtocolError::Http3StreamReset {
            code: HttpProtocolError::H3_REQUEST_REJECTED,
            ..
        } => {
            assert!(matches!(
                downgraded.http_protocol(),
                Some(HttpProtocolError::Http3AmbiguousRejection {
                    code: HttpProtocolError::H3_REQUEST_REJECTED,
                    ..
                })
            ));
        }
        HttpProtocolError::Http3GoAway { .. } => {
            assert!(matches!(
                downgraded.http_protocol(),
                Some(HttpProtocolError::Http3Connection {
                    origin: PeerOrigin::Remote,
                    code: Some(HttpProtocolError::H3_NO_ERROR),
                    ..
                })
            ));
        }
        _ => assert_eq!(downgraded, ai_err),
    }

    let chosen_close = prefer_local_close_cause(Some(&cause), other_cause.clone());
    if matches!(
        other_cause,
        HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::LocallyClosed,
            ..
        }
    ) {
        assert_eq!(chosen_close, cause);
    }
    assert_eq!(
        prefer_local_close_cause(None, other_cause.clone()),
        other_cause
    );
    assert_eq!(
        OpenRejection::Unsent(cause.clone()).into_error(),
        OpenRejection::Failed(cause.clone()).into_error()
    );
    assert!(matches!(
        OpenRejection::WriteTimeout.into_error(),
        crate::AioductError::WriteTimeout
    ));

    assert_eq!(
        H3SendOutcome::<crate::body::BoxBodySend>::Failed(ai_err.clone()).into_error(),
        ai_err
    );
    let recovered = H3SendOutcome::Recovered {
        error: ai_err.clone(),
        request: Box::new(http::Request::new(crate::body::box_send_body(ScriptBody {
            frames: VecDeque::new(),
            dropped: Arc::new(AtomicBool::new(false)),
            on_drop_close: None,
        }))),
    };
    if let H3SendOutcome::Recovered { request, .. } = &recovered {
        assert_eq!(request.method(), http::Method::GET);
    }
    assert!(format!("{recovered:?}").contains("Recovered"));
    assert_eq!(recovered.into_error(), ai_err);
    assert!(!op.to_string().is_empty());
}

/// Fuzz `connection.rs` (`WriteProgress`, `record_goaway_min`) and `admission.rs` (`Admission`).
pub fn run_stream_registry_sequence(ops: &[FuzzRegistryOp]) {
    reset_virtual_clock();
    let admission = Admission::default();
    let progress = WriteProgress::with_clock(MonoClock::from_mono_fn(virtual_mono_now));
    let goaway_slot = AtomicU64::new(NO_GOAWAY_ID);
    let mut expected_goaway = NO_GOAWAY_ID;
    let mut expected_bytes: u64 = 0;
    let mut expected_first_headers: Option<MonoTime> = None;
    let mut gate = admission.opening();
    let mut admission_closed = false;
    let mut next_goaway: u64 = 1024;

    for op in ops {
        match op {
            FuzzRegistryOp::RecordWrite { amount, advance_ns } => {
                advance_virtual_clock(*advance_ns);
                progress.record(*amount);
                expected_bytes = expected_bytes.wrapping_add(*amount as u64);
                assert_eq!(progress.load(), expected_bytes);
            }
            FuzzRegistryOp::RecordFirstHeaders { advance_ns } => {
                advance_virtual_clock(*advance_ns);
                let ts = progress.record_first_headers();
                let expected = *expected_first_headers.get_or_insert(ts);
                assert_eq!(ts, expected);
                assert_eq!(progress.first_headers(), Some(expected));
            }
            FuzzRegistryOp::RecordGoaway { id } => {
                record_goaway_min(&goaway_slot, *id);
                expected_goaway = expected_goaway.min(*id);
                assert_eq!(goaway_slot.load(Ordering::Acquire), expected_goaway);
            }
            FuzzRegistryOp::DriveAdmission { goaway, terminal } => {
                let goaway_id = goaway.then(|| {
                    next_goaway = next_goaway.saturating_sub(4);
                    next_goaway
                });
                let _ = admission.drive(|| {
                    if *terminal {
                        (Poll::Ready(driver_lost()), goaway_id)
                    } else {
                        (Poll::Pending, goaway_id)
                    }
                });
                if *goaway || *terminal {
                    admission_closed = true;
                }
            }
            FuzzRegistryOp::PollGate => {
                let mut cx = Context::from_waker(Waker::noop());
                let res = gate.poll(&mut cx, |_| Poll::<()>::Pending);
                if admission_closed {
                    assert!(res.is_err());
                } else {
                    assert!(res.is_ok());
                }
            }
        }
    }

    drop(gate);
    assert_eq!(admission.total_listeners(), 0);
}

/// Fuzz `request_open.rs` (`OpeningBody`) ownership and return-receipt invariants.
pub fn run_opening_body_sequence(ops: &[FuzzOpeningBodyOp]) {
    type ReturnRx =
        futures_channel::oneshot::Receiver<Box<http::Request<crate::body::BoxBodySend>>>;
    struct Entry {
        opening: OpeningBody,
        return_rx: Option<ReturnRx>,
        expected_method: Method,
        expected_hdr: Option<HeaderName>,
    }
    let mut current: Option<Entry> = None;

    for op in ops {
        match op {
            FuzzOpeningBodyOp::Prepare {
                method_idx,
                header_name,
                header_value,
                with_return_channel,
            } => {
                let method = match method_idx % 4 {
                    0 => Method::GET,
                    1 => Method::POST,
                    2 => Method::PUT,
                    _ => Method::HEAD,
                };
                let mut builder = http::Request::builder()
                    .method(method.clone())
                    .uri("https://example.test/item");
                let expected_hdr = if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(header_name.as_bytes()),
                    HeaderValue::from_bytes(header_value.as_bytes()),
                ) {
                    builder = builder.header(name.clone(), val);
                    Some(name)
                } else {
                    None
                };
                let body = crate::body::box_send_body(ScriptBody {
                    frames: VecDeque::from([FuzzResponseFrame::Data(b"body".to_vec())]),
                    dropped: Arc::new(AtomicBool::new(false)),
                    on_drop_close: None,
                });
                let Ok(req) = builder.body(body) else {
                    continue;
                };
                let (tx, return_rx) = if *with_return_channel {
                    let (t, r) = futures_channel::oneshot::channel();
                    (Some(t), Some(r))
                } else {
                    (None, None)
                };
                current = Some(Entry {
                    opening: OpeningBody::prepare(req, tx),
                    return_rx,
                    expected_method: method,
                    expected_hdr,
                });
            }
            FuzzOpeningBodyOp::InspectHead => {
                if let Some(entry) = current.as_ref() {
                    let head = entry.opening.head();
                    assert!(head.is_some());
                    if let Some(parts) = head {
                        assert_eq!(parts.method, entry.expected_method);
                        if let Some(hdr) = &entry.expected_hdr {
                            assert!(parts.headers.contains_key(hdr));
                        }
                    }
                }
            }
            FuzzOpeningBodyOp::Discard => {
                if let Some(mut entry) = current.take() {
                    entry.opening.discard();
                    assert!(entry.opening.head().is_none());
                    drop(entry.opening);
                    if let Some(rx) = entry.return_rx.as_mut() {
                        assert!(matches!(rx.try_recv(), Err(_) | Ok(None)));
                    }
                }
            }
            FuzzOpeningBodyOp::IntoBody => {
                if let Some(mut entry) = current.take() {
                    assert!(entry.opening.into_body().is_some());
                    if let Some(rx) = entry.return_rx.as_mut() {
                        assert!(matches!(rx.try_recv(), Err(_) | Ok(None)));
                    }
                }
            }
            FuzzOpeningBodyOp::Drop => {
                if let Some(mut entry) = current.take() {
                    drop(entry.opening);
                    if let Some(rx) = entry.return_rx.as_mut() {
                        let Ok(Some(returned)) = rx.try_recv() else {
                            unreachable!(
                                "dropped unprepared OpeningBody with return channel must return request"
                            );
                        };
                        assert_eq!(returned.method(), entry.expected_method);
                        if let Some(hdr) = &entry.expected_hdr {
                            assert!(returned.headers().contains_key(hdr));
                        }
                    }
                }
            }
        }
    }
    drop(current);
}

struct InMemStream {
    stream_id: u64,
    first_byte_written: bool,
    saw_interim: bool,
    recv: ResponseStream,
    write_progress: WriteProgress,
    opening_body: Option<OpeningBody>,
    return_rx:
        Option<futures_channel::oneshot::Receiver<Box<http::Request<crate::body::BoxBodySend>>>>,
    done: bool,
}

/// Deterministic, zero-TLS in-memory HTTP/3 connection and stream double
/// exercising `connection.rs`, `request.rs`, `request_open.rs`, `admission.rs`,
/// `lifecycle.rs`, and `h3_proto` with bounded poll rounds and clean teardown.
pub fn run_in_memory_h3_connection_sequence(ops: &[FuzzInMemConnOp]) {
    reset_virtual_clock();
    let endpoint = Driver::endpoint();
    let quinn = endpoint.connection();
    let tasks = TaskGroup::default();
    let lifecycle = Lifecycle::new(quinn.clone(), tasks);
    let admission = Admission::default();
    let goaway_slot = AtomicU64::new(NO_GOAWAY_ID);
    let mut local_close: Option<HttpProtocolError> = None;
    let mut conn_closed: Option<HttpProtocolError> = None;
    let mut peer_uni = PeerUniStreams::default();
    let mut pending_uni: Vec<(UniStreamHeaderDecoder, Bytes)> = Vec::new();
    let mut peer_control: Option<ControlStreamState> = None;
    let mut peer_enc: Option<EncoderStreamValidator> = None;
    let mut peer_dec: Option<DecoderStreamValidator> = None;
    let mut opened_streams: u64 = 0;
    let mut next_stream_id: u64 = 0;
    let mut streams: Vec<InMemStream> = Vec::new();
    let mut peer_max_hdr: Option<u64> = None;

    // Emit local settings preface once and verify it parses as Control stream.
    let mut local_preface = LocalSettings::default().encode_control_stream_preface();
    let mut hdr_dec = UniStreamHeaderDecoder::new();
    assert_eq!(
        hdr_dec.decode(&mut local_preface),
        Some(UniStreamKind::Control)
    );

    let record_close = |local: bool,
                        cause: HttpProtocolError,
                        local_close: &mut Option<HttpProtocolError>,
                        conn_closed: &mut Option<HttpProtocolError>,
                        lifecycle: &Lifecycle| {
        if local {
            local_close.get_or_insert_with(|| cause.clone());
        }
        let resolved = prefer_local_close_cause(local_close.as_ref(), cause);
        conn_closed.get_or_insert_with(|| resolved.clone());
        let _ = lifecycle.terminate_with(resolved, || None, |_| {});
    };

    for op in ops.iter().take(48) {
        match op {
            FuzzInMemConnOp::AcceptUni { bytes } => {
                if pending_uni.len() >= 16 {
                    continue;
                }
                let mut dec = UniStreamHeaderDecoder::new();
                let mut buf = Bytes::copy_from_slice(&bytes[..bytes.len().min(64)]);
                if let Some(kind) = dec.decode(&mut buf) {
                    match peer_uni.accept(kind) {
                        Err(close) => {
                            record_close(
                                true,
                                close.into_protocol_error(),
                                &mut local_close,
                                &mut conn_closed,
                                &lifecycle,
                            );
                        }
                        Ok(UniStreamDecision::Ignore) => {}
                        Ok(UniStreamDecision::Control) => {
                            let mut ctrl = ControlStreamState::new();
                            let mut events = Vec::new();
                            if !buf.is_empty() {
                                if let Err(close) = ctrl.feed(buf, &mut events) {
                                    record_close(
                                        true,
                                        close.into_protocol_error(),
                                        &mut local_close,
                                        &mut conn_closed,
                                        &lifecycle,
                                    );
                                }
                                for ev in events {
                                    match ev {
                                        ControlEvent::Settings(s) => {
                                            peer_max_hdr = s.max_field_section_size;
                                        }
                                        ControlEvent::GoAway { last_stream_id } => {
                                            record_goaway_min(&goaway_slot, last_stream_id);
                                        }
                                    }
                                }
                            }
                            peer_control = Some(ctrl);
                        }
                        Ok(UniStreamDecision::QpackEncoder) => {
                            let mut enc = EncoderStreamValidator::default();
                            if !buf.is_empty()
                                && let Err(close) = enc.feed(&buf)
                            {
                                record_close(
                                    true,
                                    close.into_protocol_error(),
                                    &mut local_close,
                                    &mut conn_closed,
                                    &lifecycle,
                                );
                            }
                            peer_enc = Some(enc);
                        }
                        Ok(UniStreamDecision::QpackDecoder) => {
                            let mut dec_val = DecoderStreamValidator::default();
                            if !buf.is_empty()
                                && let Err(close) =
                                    dec_val.feed_with_opened_streams(&buf, opened_streams)
                            {
                                record_close(
                                    true,
                                    close.into_protocol_error(),
                                    &mut local_close,
                                    &mut conn_closed,
                                    &lifecycle,
                                );
                            }
                            peer_dec = Some(dec_val);
                        }
                    }
                } else {
                    pending_uni.push((dec, buf));
                }
            }
            FuzzInMemConnOp::FeedPendingUni { index, chunk } => {
                if pending_uni.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % pending_uni.len();
                let mut buf = Bytes::copy_from_slice(&chunk[..chunk.len().min(64)]);
                if let Some(kind) = pending_uni[idx].0.decode(&mut buf) {
                    pending_uni.swap_remove(idx);
                    if let Err(close) = peer_uni.accept(kind) {
                        record_close(
                            true,
                            close.into_protocol_error(),
                            &mut local_close,
                            &mut conn_closed,
                            &lifecycle,
                        );
                    }
                }
            }
            FuzzInMemConnOp::AbortPendingUni { index } => {
                if pending_uni.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % pending_uni.len();
                pending_uni.swap_remove(idx);
                if let Err(close) = peer_uni.record_aborted_before_type() {
                    record_close(
                        true,
                        close.into_protocol_error(),
                        &mut local_close,
                        &mut conn_closed,
                        &lifecycle,
                    );
                }
            }
            FuzzInMemConnOp::FeedControl { chunk } => {
                if let Some(ctrl) = peer_control.as_mut() {
                    let mut events = Vec::new();
                    match ctrl.feed(
                        Bytes::copy_from_slice(&chunk[..chunk.len().min(128)]),
                        &mut events,
                    ) {
                        Ok(()) => {
                            for ev in events {
                                match ev {
                                    ControlEvent::Settings(s) => {
                                        peer_max_hdr = s.max_field_section_size;
                                    }
                                    ControlEvent::GoAway { last_stream_id } => {
                                        record_goaway_min(&goaway_slot, last_stream_id);
                                    }
                                }
                            }
                        }
                        Err(close) => record_close(
                            true,
                            close.into_protocol_error(),
                            &mut local_close,
                            &mut conn_closed,
                            &lifecycle,
                        ),
                    }
                }
            }
            FuzzInMemConnOp::FeedQpackEncoder { chunk } => {
                if let Some(enc) = peer_enc.as_mut()
                    && let Err(close) = enc.feed(&chunk[..chunk.len().min(64)])
                {
                    record_close(
                        true,
                        close.into_protocol_error(),
                        &mut local_close,
                        &mut conn_closed,
                        &lifecycle,
                    );
                }
            }
            FuzzInMemConnOp::FeedQpackDecoder { chunk } => {
                if let Some(dec_val) = peer_dec.as_mut()
                    && let Err(close) = dec_val
                        .feed_with_opened_streams(&chunk[..chunk.len().min(64)], opened_streams)
                {
                    record_close(
                        true,
                        close.into_protocol_error(),
                        &mut local_close,
                        &mut conn_closed,
                        &lifecycle,
                    );
                }
            }
            FuzzInMemConnOp::OpenRequest {
                method_idx,
                peer_max_hdr: override_cap,
                first_byte_written,
            } => {
                if streams.len() >= 8 {
                    continue;
                }
                let method = match method_idx % 4 {
                    0 => Method::GET,
                    1 => Method::HEAD,
                    2 => Method::POST,
                    _ => Method::OPTIONS,
                };
                let uri = http::Uri::from_static("https://example.test/api");
                let cap = override_cap.or(peer_max_hdr);
                let headers = HeaderMap::new();
                let Ok(req) = http::Request::builder()
                    .method(method.clone())
                    .uri(uri.clone())
                    .body(crate::body::box_send_body(ScriptBody {
                        frames: VecDeque::new(),
                        dropped: Arc::new(AtomicBool::new(false)),
                        on_drop_close: None,
                    }))
                else {
                    continue;
                };
                let (tx, rx) = futures_channel::oneshot::channel();
                let mut opening_body = OpeningBody::prepare(req, Some(tx));
                let encoded = encode_request_headers(&method, &uri, &headers, Some(0), cap);
                if encoded.is_err() {
                    opening_body.discard();
                    continue;
                }
                let mut gate = admission.opening();
                let mut cx = Context::from_waker(Waker::noop());
                let gated = gate.poll(&mut cx, |_| Poll::Ready(()));
                drop(gate);
                if let Err(cause) = gated {
                    assert!(
                        can_recover_opening_request(None, &cause)
                            || !cause.is_h3_eligible_opening_error()
                    );
                    drop(opening_body);
                    continue;
                }
                let stream_id = next_stream_id;
                next_stream_id = next_stream_id.saturating_add(4);
                opened_streams = opened_streams.saturating_add(1);
                let progress = WriteProgress::with_clock(MonoClock::from_mono_fn(virtual_mono_now));
                let mut stored_opening = Some(opening_body);
                if *first_byte_written {
                    let _ = progress.record_first_headers();
                    progress.record(1);
                    if let Some(ob) = stored_opening.take() {
                        let _ = ob.into_body();
                    }
                }
                streams.push(InMemStream {
                    stream_id,
                    first_byte_written: *first_byte_written,
                    saw_interim: false,
                    recv: ResponseStream::new(method, 16 * 1024),
                    write_progress: progress,
                    opening_body: stored_opening,
                    return_rx: Some(rx),
                    done: false,
                });
            }
            FuzzInMemConnOp::FeedResponse { index, chunk } => {
                if streams.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % streams.len();
                let st = &mut streams[idx];
                if st.done {
                    continue;
                }
                let mut bytes = Bytes::copy_from_slice(&chunk[..chunk.len().min(128)]);
                for _ in 0..16 {
                    match st.recv.decode_next(&mut bytes) {
                        Ok(Some(ResponseEvent::Interim(_))) => st.saw_interim = true,
                        Ok(Some(ResponseEvent::Head(_)))
                        | Ok(Some(ResponseEvent::Data(_)))
                        | Ok(Some(ResponseEvent::Trailers(_))) => {}
                        Ok(None) => break,
                        Err(H3StreamRejection::Connection(close)) => {
                            st.done = true;
                            record_close(
                                true,
                                close.into_protocol_error(),
                                &mut local_close,
                                &mut conn_closed,
                                &lifecycle,
                            );
                            break;
                        }
                        Err(_) => {
                            st.done = true;
                            break;
                        }
                    }
                }
            }
            FuzzInMemConnOp::FinishResponse { index } => {
                if streams.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % streams.len();
                let st = &mut streams[idx];
                if st.done {
                    continue;
                }
                st.done = true;
                if let Err(H3StreamRejection::Connection(close)) = st.recv.finish() {
                    record_close(
                        true,
                        close.into_protocol_error(),
                        &mut local_close,
                        &mut conn_closed,
                        &lifecycle,
                    );
                }
            }
            FuzzInMemConnOp::FailStream { index, cause } => {
                if streams.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % streams.len();
                let st = &mut streams[idx];
                st.done = true;
                let proto = build_protocol(cause);
                let sid = st.first_byte_written.then_some(st.stream_id);
                let _ = can_recover_opening_request(sid, &proto);
                let _ = can_promote_to_goaway(&proto);
                let ai_err = h3_protocol_error(H3Operation::ReceiveResponse, proto);
                if st.saw_interim {
                    let downgraded = downgrade_error_after_interim(ai_err);
                    assert!(
                        replay_evidence(&downgraded) != Some(H3ReplayEvidence::ProvenUnprocessed)
                    );
                } else {
                    let _ = prefer_driver_error(H3Operation::ReceiveResponse, ai_err, &lifecycle);
                }
                let _ = st.write_progress.load();
                drop(st.opening_body.take());
                let _ = st.return_rx.take();
            }
            FuzzInMemConnOp::CloseConnection { local, cause } => {
                record_close(
                    *local,
                    build_protocol(cause),
                    &mut local_close,
                    &mut conn_closed,
                    &lifecycle,
                );
            }
            FuzzInMemConnOp::DrivePoll => {
                let raw_goaway = goaway_slot.load(Ordering::Acquire);
                let goaway_opt = (raw_goaway != NO_GOAWAY_ID).then_some(raw_goaway);
                let closed = conn_closed.clone();
                let _ = admission.drive(|| match closed {
                    Some(err) => (Poll::Ready(err), goaway_opt),
                    None => (Poll::Pending, goaway_opt),
                });
            }
        }
    }

    drop(streams);
    drop(pending_uni);
    assert_eq!(admission.total_listeners(), 0);
    assert_eq!(lifecycle.requests.active(), 0);
    assert_eq!(lifecycle.responses.active(), 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_closed_varint_clamped_driver_cause_matches_expected() {
        let cause = FuzzProtocolCause::QuicClosed(0);
        for exit in [FuzzDriverExit::Stopped, FuzzDriverExit::Finished(None)] {
            for code in [u64::MAX, 1u64 << 62, (1u64 << 62) - 1, 0x100] {
                let conn_err = FuzzConnError::ApplicationClosed {
                    code,
                    reason: b"endpoint driver future was dropped".to_vec(),
                };
                check_lifecycle_error_handshake_and_request(
                    &cause, &conn_err, &exit, 0, false, 0, 0, "",
                );
            }
        }
    }
}
