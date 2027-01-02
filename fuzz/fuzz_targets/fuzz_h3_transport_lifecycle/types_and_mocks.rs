use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Wake;
use std::time::Duration;

use aioduct::__fuzz::clock::MonoTime;
use aioduct::__fuzz::h3_transport::error::{map_h3_remote_closing, map_quic_connect_error};
use aioduct::__fuzz::h3_transport::ownership::RequestOwners;
use aioduct::__fuzz::h3_transport::request::H3Operation;
use aioduct::__fuzz::quic::driver_state::{DriverReason, DriverTermination, MappedConnectionClose};
use aioduct::{
    HttpProtocolError, HttpProtocolVersion, PeerOrigin, QuicCloseKind, QuicConnectErrorKind,
    QuicDriverErrorKind,
};
use bytes::Bytes;

thread_local! {
    static VIRTUAL_OFFSET_NS: AtomicU64 = const { AtomicU64::new(0) };
}

pub(crate) fn virtual_mono_now() -> MonoTime {
    let nanos = VIRTUAL_OFFSET_NS.with(|offset| offset.load(Ordering::Acquire));
    MonoTime::ZERO.saturating_add(Duration::from_nanos(nanos))
}

pub(crate) fn advance_virtual_clock(delta_ns: u64) {
    VIRTUAL_OFFSET_NS.with(|offset| {
        let current = offset.load(Ordering::Acquire);
        offset.store(current.saturating_add(delta_ns), Ordering::Release);
    });
}

pub(crate) fn reset_virtual_clock() {
    VIRTUAL_OFFSET_NS.with(|offset| offset.store(0, Ordering::Release));
}

#[derive(Default)]
pub(crate) struct WakeCount(pub(crate) AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

pub(crate) struct ReentrantWake {
    pub(crate) owners: RequestOwners,
    pub(crate) cause: HttpProtocolError,
    pub(crate) count: Arc<WakeCount>,
    pub(crate) closed: Arc<Mutex<Option<HttpProtocolError>>>,
    pub(crate) fired: AtomicBool,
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

pub(crate) fn io_kind_from_byte(kind: u8) -> io::ErrorKind {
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

pub(crate) fn connect_kind_from_byte(kind: u8) -> QuicConnectErrorKind {
    match kind % 6 {
        0 => QuicConnectErrorKind::EndpointStopping,
        1 => QuicConnectErrorKind::CidsExhausted,
        2 => QuicConnectErrorKind::InvalidServerName,
        3 => QuicConnectErrorKind::InvalidRemoteAddress,
        4 => QuicConnectErrorKind::NoDefaultClientConfig,
        _ => QuicConnectErrorKind::UnsupportedVersion,
    }
}

pub(crate) fn close_kind_from_byte(kind: u8) -> QuicCloseKind {
    match kind % 4 {
        0 => QuicCloseKind::Reset,
        1 => QuicCloseKind::VersionMismatch,
        2 => QuicCloseKind::LocallyClosed,
        _ => QuicCloseKind::CidsExhausted,
    }
}

pub(crate) fn operation_from_byte(op: u8) -> H3Operation {
    match op % 6 {
        0 => H3Operation::OpenRequest,
        1 => H3Operation::SendData,
        2 => H3Operation::SendTrailers,
        3 => H3Operation::FinishUpload,
        4 => H3Operation::ReceiveResponse,
        _ => H3Operation::ReceiveData,
    }
}

pub(crate) fn build_protocol(spec: &FuzzProtocolCause) -> HttpProtocolError {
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

pub(crate) fn build_conn_error(spec: &FuzzConnError) -> MappedConnectionClose {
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

pub(crate) fn to_driver_reason(mapped: &MappedConnectionClose) -> Option<DriverReason> {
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
        MappedConnectionClose::LocallyClosed => Some(quinn_proto::ConnectionError::LocallyClosed),
        MappedConnectionClose::CidsExhausted => Some(quinn_proto::ConnectionError::CidsExhausted),
        MappedConnectionClose::TransportError { .. }
        | MappedConnectionClose::ConnectionClosed { .. } => None,
    }
}

pub(crate) fn build_driver_exit(spec: &FuzzDriverExit, depth: usize) -> DriverTermination {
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
