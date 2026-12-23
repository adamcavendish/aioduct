//! Zero-TLS, deterministic fuzz harness for `h3_transport` lifecycle state machines.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode};
use http_body::{Body, Frame};

#[cfg(not(all(feature = "http3", feature = "rustls")))]
use super::driver::DriverConnection;
use super::driver::{Driver, DriverReason, DriverTermination, HandleOwner, SocketOperation};
use super::error::{
    MappedConnectionError, from_driver_termination, map_connection_error, map_h3_header_too_big,
    map_h3_internal_error, map_h3_local_application, map_h3_remote_application,
    map_h3_remote_closing, map_h3_stream_error_code, map_h3_stream_reset, map_quic_connect_error,
};
use super::handshake::{
    HandshakeFailure, classify, connect_error_mapped, driver_can_explain_mapped, identity_failure,
    retryable,
};
use super::lifecycle::{
    Lifecycle, connection_error, driver_lost, failed_driver_cause, h3_close_code,
    normalize_close_cause, pool_retired, prefer_quinn_cause, setup_driver_cause, until_quinn_ends,
};
use super::ownership::{Opened, Opening, OwnerSender, RequestOwners};
use super::quinn_adapter::{StreamRegistration, StreamRegistry, WriteProgress};
use super::request::{
    H3Operation, H3ReplayEvidence, H3SendOutcome, connection_is_unusable, h3_protocol_error,
    is_endpoint_failure, prefer_driver_error, replay_evidence,
};
use super::response::{
    ResponseBody, ResponseOwners, closed_error, response_forbids_content, validate_response_head,
};
use crate::error::AioductError;
use crate::runtime::task_group::TaskGroup;
use crate::{
    HttpProtocolError, HttpProtocolVersion, PeerOrigin, QuicCloseKind, QuicConnectErrorKind,
    QuicDriverErrorKind,
};

thread_local! {
    static VIRTUAL_OFFSET_NS: AtomicU64 = const { AtomicU64::new(0) };
    static BASE_INSTANT: Instant = Instant::now();
}

fn virtual_now() -> Instant {
    BASE_INSTANT.with(|base| {
        let nanos = VIRTUAL_OFFSET_NS.with(|offset| offset.load(Ordering::Acquire));
        *base + Duration::from_nanos(nanos)
    })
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

/// Synthetic `quinn::ConnectionError` projection for zero-TLS fuzzing.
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

/// Operations for `driver.rs` (`Driver`, `HandleOwner`, `SocketOperation`).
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

/// Operations for `quinn_adapter.rs` (`StreamRegistry`, `WriteProgress`).
#[derive(Clone, Debug)]
pub enum FuzzRegistryOp {
    Insert { id: u64 },
    Take { id: u64 },
    DropReg { index: u8 },
    SetContext(u32),
    TakeContext,
    RecordWrite { amount: usize, advance_ns: u64 },
    RecordFirstHeaders { advance_ns: u64 },
    DriveAdmission { goaway: bool, terminal: bool },
    PollGate,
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
        2 => H3Operation::FinishUpload,
        3 => H3Operation::ReceiveResponse,
        4 => H3Operation::ReceiveData,
        _ => H3Operation::ReceiveTrailers,
    }
}

fn build_protocol(spec: &FuzzProtocolCause) -> HttpProtocolError {
    match spec {
        FuzzProtocolCause::Http3GoAway => map_h3_remote_closing(),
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
            message: message.clone(),
        },
        FuzzProtocolCause::HeaderTooLargeHttp3 => map_h3_header_too_big(2048, 1024),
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

fn build_conn_error(spec: &FuzzConnError) -> MappedConnectionError {
    match spec {
        FuzzConnError::TimedOut => MappedConnectionError::TimedOut,
        FuzzConnError::ApplicationClosed { code, reason } => {
            MappedConnectionError::ApplicationClosed {
                code: *code,
                reason: Bytes::copy_from_slice(reason),
            }
        }
        FuzzConnError::TransportError {
            code,
            frame_type,
            reason,
        } => MappedConnectionError::TransportError {
            code: *code,
            frame_type: frame_type.clone(),
            reason: reason.clone(),
        },
        FuzzConnError::ConnectionClosed {
            code,
            frame_type,
            reason,
        } => MappedConnectionError::ConnectionClosed {
            code: *code,
            frame_type: frame_type.clone(),
            reason: Bytes::copy_from_slice(reason),
        },
        FuzzConnError::Reset => MappedConnectionError::Reset,
        FuzzConnError::VersionMismatch => MappedConnectionError::VersionMismatch,
        FuzzConnError::LocallyClosed => MappedConnectionError::LocallyClosed,
        FuzzConnError::CidsExhausted => MappedConnectionError::CidsExhausted,
    }
}

fn to_driver_reason(mapped: &MappedConnectionError) -> Option<DriverReason> {
    #[cfg(not(all(feature = "http3", feature = "rustls")))]
    {
        Some(mapped.clone())
    }
    #[cfg(all(feature = "http3", feature = "rustls"))]
    {
        match mapped {
            MappedConnectionError::TimedOut => Some(quinn::ConnectionError::TimedOut),
            MappedConnectionError::ApplicationClosed { code, reason } => Some(
                quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                    error_code: quinn::VarInt::from_u64(*code).unwrap_or(quinn::VarInt::MAX),
                    reason: reason.clone(),
                }),
            ),
            MappedConnectionError::Reset => Some(quinn::ConnectionError::Reset),
            MappedConnectionError::VersionMismatch => Some(quinn::ConnectionError::VersionMismatch),
            MappedConnectionError::LocallyClosed => Some(quinn::ConnectionError::LocallyClosed),
            MappedConnectionError::CidsExhausted => Some(quinn::ConnectionError::CidsExhausted),
            MappedConnectionError::TransportError { .. }
            | MappedConnectionError::ConnectionClosed { .. } => None,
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
            DriverTermination::Io(Arc::new(err))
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

/// Fuzz `response.rs` head validation (`response_forbids_content`, `validate_response_head`).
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
    let mut response = Response::new(());
    *response.status_mut() = status;
    *response.headers_mut() = headers.clone();
    let forbids = response_forbids_content(&method, status);
    assert_eq!(
        forbids,
        method == Method::HEAD
            || matches!(
                status,
                StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
            )
    );
    let result = validate_response_head(&method, &mut response);
    if let Ok(expected_len) = result
        && forbids
    {
        assert_eq!(expected_len, Some(0));
    }
}

/// Fuzz `driver.rs` (`Driver`, `DriverTermination`, `HandleOwner`, `should_record_io`).
pub fn run_driver_sequence(ops: &[FuzzDriverOp]) {
    let endpoint = Driver::endpoint();
    #[cfg(not(all(feature = "http3", feature = "rustls")))]
    let mut conns: Vec<(Driver, Option<Arc<DriverConnection>>, Option<HandleOwner>)> = (0..4)
        .map(|_| {
            let conn_driver = endpoint.connection();
            let conn = Arc::new(DriverConnection::default());
            conn_driver.established(&conn);
            let owner = HandleOwner {
                driver: conn_driver.clone(),
            };
            (conn_driver, Some(conn), Some(owner))
        })
        .collect();
    #[cfg(all(feature = "http3", feature = "rustls"))]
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
                endpoint.notify_changed_for_fuzz();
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
                conns[idx].0.notify_changed_for_fuzz();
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
                #[cfg(not(all(feature = "http3", feature = "rustls")))]
                {
                    let idx = (*index as usize) % conns.len();
                    if let Some(conn) = &conns[idx].1 {
                        *conn.0.lock().unwrap_or_else(|e| e.into_inner()) =
                            reason.as_ref().map(build_conn_error);
                    }
                }
                #[cfg(all(feature = "http3", feature = "rustls"))]
                let _ = (index, reason);
            }
            FuzzDriverOp::DropConnRef { index } => {
                #[cfg(not(all(feature = "http3", feature = "rustls")))]
                {
                    let idx = (*index as usize) % conns.len();
                    conns[idx].1 = None;
                }
                #[cfg(all(feature = "http3", feature = "rustls"))]
                let _ = index;
            }
            FuzzDriverOp::FinishConn { index } => {
                let idx = (*index as usize) % conns.len();
                let before = conns[idx].0.outcome();
                conns[idx].0.finish_for_fuzz();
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
                endpoint.finish_for_fuzz();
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
                    endpoint.mark_disposed_for_fuzz();
                    let waker = Waker::noop();
                    let mut cx = Context::from_waker(waker);
                    assert!(
                        Pin::new(&mut Box::pin(endpoint.disposed()))
                            .poll(&mut cx)
                            .is_ready()
                    );
                } else {
                    let idx = (*index as usize) % conns.len();
                    conns[idx].0.mark_disposed_for_fuzz();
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
                let sock_op = match op % 3 {
                    0 => SocketOperation::Send,
                    1 => SocketOperation::Writable,
                    _ => SocketOperation::Receive,
                };
                let io_kind = io_kind_from_byte(*kind);
                let record = super::driver::should_record_io(*is_endpoint, sock_op, io_kind);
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
    let quinn = endpoint.connection();
    let tasks = TaskGroup::default();
    let lifecycle = Lifecycle::new(quinn.clone(), tasks.clone());
    let conn_close = Arc::new(Mutex::new(None::<MappedConnectionError>));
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
                quinn.record_for_test(build_driver_exit(exit, 0));
                quinn.notify_changed_for_fuzz();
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
                            Some(MappedConnectionError::LocallyClosed);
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

    let _ = map_h3_local_application(0x101, "H3_GENERAL_PROTOCOL_ERROR", reason_text.to_owned());
    let _ = map_h3_remote_application(0x100, "H3_NO_ERROR");
    let _ = map_h3_internal_error(reason_text.to_owned());
    let _ = map_h3_stream_reset(0x10b, "H3_REQUEST_REJECTED");
    let _ = map_h3_header_too_big(actual_hdr as u64, max_hdr as u64);
    let _ = map_h3_stream_error_code("H3_MESSAGE_ERROR", reason_text.to_owned());

    // 2. lifecycle.rs pure precedence & close code
    let code = h3_close_code(&cause);
    assert!(code == 0x100 || code == 0x102);
    assert_eq!(code == 0x100, cause.is_h3_no_error_equivalent());

    let driver = Driver::endpoint();
    driver.record_for_test(build_driver_exit(exit_spec, 0));
    let normalized = normalize_close_cause(cause.clone(), &driver, retired_by_pool);
    let preferred = prefer_quinn_cause(cause.clone(), &driver);
    if matches!(*exit, DriverTermination::Finished(_)) {
        assert_eq!(preferred, cause);
        assert!(failed_driver_cause(&driver).is_none());
    } else {
        assert!(failed_driver_cause(&driver).is_some());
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

    let setup = setup_driver_cause(exit.clone(), to_driver_reason(&conn_err));
    if let Some(reason) = to_driver_reason(&conn_err)
        && !driver_can_explain_mapped(&conn_err, &exit)
    {
        let _ = reason;
        assert_eq!(setup, mapped_conn);
    }

    // until_quinn_ends must let Finished(None) wait for the inner future.
    let ep = Driver::endpoint();
    ep.record_for_test(DriverTermination::Finished(None));
    let mut fut = Box::pin(until_quinn_ends(&ep, async { 99u8 }));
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
        MappedConnectionError::VersionMismatch
            | MappedConnectionError::ApplicationClosed { .. }
            | MappedConnectionError::ConnectionClosed { .. }
    ) && !matches!(
        conn_err,
        MappedConnectionError::ConnectionClosed { code: 2, .. }
    ) {
        assert_eq!(ce.http_protocol(), Some(&mapped_conn));
    }

    // 4. request.rs classifiers & prefix idempotence
    let ev = replay_evidence(&ai_err);
    match &cause {
        HttpProtocolError::Http3StreamReset {
            code: HttpProtocolError::H3_REQUEST_REJECTED,
            ..
        } => assert_eq!(ev, Some(H3ReplayEvidence::ProvenUnprocessed)),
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
    assert_eq!(H3SendOutcome::Failed(ai_err.clone()).into_error(), ai_err);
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

/// Fuzz `quinn_adapter.rs` (`StreamRegistry`, `StreamRegistration`, `WriteProgress`, `Admission`).
pub fn run_stream_registry_sequence(ops: &[FuzzRegistryOp]) {
    reset_virtual_clock();
    let registry: StreamRegistry<u64, u32> = StreamRegistry::with_clock(virtual_now);
    let _ = (registry.clock())();
    let progress = WriteProgress::with_clock(virtual_now);
    let mut expected_bytes: u64 = 0;
    let mut expected_first_headers: Option<Instant> = None;
    let mut regs: Vec<(u64, StreamRegistration<u64, u32>)> = Vec::new();
    let mut live_ids: HashSet<u64> = HashSet::new();
    let mut expected_model: HashMap<u64, u64> = HashMap::new();
    let mut expected_ctx: Option<u32> = None;
    let mut gate = registry.admission().opening();
    let mut admission_closed = false;

    for op in ops {
        match op {
            FuzzRegistryOp::Insert { id } => {
                if !live_ids.contains(id) {
                    let reg = registry.insert(*id, *id ^ 0x55aa);
                    live_ids.insert(*id);
                    expected_model.insert(*id, *id ^ 0x55aa);
                    regs.push((*id, reg));
                }
            }
            FuzzRegistryOp::Take { id } => {
                let actual = registry.take_id(*id);
                let expected = expected_model.remove(id);
                assert_eq!(actual, expected);
                // Second take must always be None.
                assert_eq!(registry.take_id(*id), None);
            }
            FuzzRegistryOp::DropReg { index } => {
                if regs.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % regs.len();
                let (id, reg) = regs.remove(idx);
                drop(reg);
                live_ids.remove(&id);
                expected_model.remove(&id);
            }
            FuzzRegistryOp::SetContext(val) => {
                registry.set_next_context(*val);
                expected_ctx = Some(*val);
                assert!(!registry.next_context_is_none());
            }
            FuzzRegistryOp::TakeContext => {
                assert_eq!(registry.take_next_context(), expected_ctx.take());
                assert!(registry.next_context_is_none());
            }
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
            FuzzRegistryOp::DriveAdmission { goaway, terminal } => {
                let _ = registry.admission().drive(|| {
                    if *terminal {
                        (Poll::Ready(driver_lost()), *goaway)
                    } else {
                        (Poll::Pending, *goaway)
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
        assert_eq!(registry.active(), expected_model.len());
    }

    drop(gate);
    drop(regs);
    assert_eq!(registry.active(), 0);
    assert_eq!(registry.admission().total_listeners(), 0);
}
