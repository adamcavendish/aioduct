//! Deterministic fuzz harnesses for `upgrade/{mod,driver,local_handoff,managed,observation}.rs`.
//!
//! Uses in-memory fault-injecting duplex I/O, a minimal thread-local `RuntimePoll`
//! executor, and recording observers — zero OS sockets, zero wall-clock sleeps,
//! zero threads, and zero `unwrap`/`expect`/`panic`.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use futures_channel::oneshot;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Empty};
use hyper::rt::{Read, Write};

use super::driver::PendingUpgradeSend;
use super::local_handoff::{LocalH1Handoff, active_claims_for_fuzz};
use super::managed::ManagedIo;
use super::observation::{Channel, Handoff, HandoffMetadata, HandoffRequest, io_error};
use super::{PendingUpgrade, RawUpgraded, Upgraded};
use crate::body::{BodyEnd, BodyObserver, BoxBodyLocal};
use crate::error::AioductError;
use crate::mode::{LocalMode, SendMode};
use crate::observer::{
    ChannelDetachReason, ChannelHandoffMode, ChannelIoEvent, ChannelIoOperation,
    ConnectionAssociation, Interest, NoopConnectionObservation, Observer, RequestFinish,
    RequestFinishReason, RequestInfo, RequestObservation, RequestObservationHandle,
    ResponseChannelHandoffEvent, ResponseInfo, ResponseSource,
};
use crate::pool::ActiveStreamPermit;
use crate::response::{Response, ResponseBody};
use crate::runtime::task_group::TaskGroup;
use crate::runtime::{RuntimeCompletion, RuntimePoll};

const MAX_OPS: usize = 48;
const MAX_PAYLOAD: usize = 512;
const MAX_BUFFER_CAP: usize = 256;
const MAX_POLL_STEPS: usize = 16;

// ── Shared fuzz input specs ──────────────────────────────────────────────────

/// Fault-injection script parameters for an in-memory mock duplex stream.
#[derive(Clone, Debug)]
pub struct FuzzMockIoConfig {
    /// Bytes returned by reads before reaching EOF.
    pub read_data: Vec<u8>,
    /// Maximum bytes delivered per `poll_read` call (`0` treated as unbounded).
    pub read_chunk_cap: usize,
    /// Maximum bytes accepted per `poll_write` call (`0` treated as unbounded).
    pub write_chunk_cap: usize,
    /// Number of reads that return `Poll::Pending` before succeeding.
    pub read_pending_mask: u16,
    /// Number of writes that return `Poll::Pending` before succeeding.
    pub write_pending_mask: u16,
    /// Error injected once at the corresponding read step (if set).
    pub read_error_at: Option<(u8, u8)>,
    /// Error injected once at the corresponding write step (if set).
    pub write_error_at: Option<(u8, u8)>,
    /// Error injected on the first flush (if set).
    pub flush_error: Option<u8>,
    /// Error injected on the first shutdown (if set).
    pub shutdown_error: Option<u8>,
    /// Return `Pending` on first flush.
    pub flush_pending_once: bool,
    /// Return `Pending` on first shutdown.
    pub shutdown_pending_once: bool,
}

/// Stream I/O operation executed against an upgraded or managed handle.
#[derive(Clone, Debug)]
pub enum FuzzStreamOp {
    /// Poll `hyper::rt::Read` into a buffer of the requested size.
    Read {
        /// Requested buffer capacity in bytes.
        cap: u16,
    },
    /// Poll `hyper::rt::Write` with the given bytes.
    Write {
        /// Bytes to write.
        data: Vec<u8>,
    },
    /// Poll `hyper::rt::Write::poll_flush`.
    Flush,
    /// Poll `hyper::rt::Write::poll_shutdown`.
    Shutdown,
    /// Advance the mock driver / owner future one step.
    StepDriver,
    /// Close the owning `TaskGroup`.
    CloseGroup,
    /// Drop the driver / owner future early.
    DropDriver,
    /// Detach channel observation via `Upgraded::into_inner`.
    IntoInner,
    /// Drop the `Upgraded` or `RawUpgraded` handle.
    DropHandle,
}

/// Ordering scenario for `LocalH1Handoff`.
#[derive(Clone, Debug)]
pub enum FuzzHandoffSpec {
    /// `finish_headers(true)` before `driver_finished()`, then claim.
    HeadersBeforeDriver,
    /// `driver_finished()` before `finish_headers(true)`, then claim.
    DriverBeforeHeaders,
    /// `finish_headers(false)` after `driver_finished()` (ordinary response).
    OrdinaryAfterDriver,
    /// Drop `LocalH1Handoff` before `finish_headers` resolves.
    DropHandoffEarly,
    /// Drop `LocalUpgrade` after `finish_headers(true)` without claiming.
    DropUpgradeUnclaimed,
    /// Drop the claim future while waiting for driver acknowledgement.
    DropClaimWhileWaiting,
    /// Close `TaskGroup` before `claim()` finishes.
    CloseGroupBeforeClaim,
    /// `deliver()` runs with `read_buf` already drained across small reads.
    DirectManagedIo,
}

/// Track 0 scenario: `local_handoff.rs` + `managed.rs`.
#[derive(Clone, Debug)]
pub struct FuzzLocalHandoffScenario {
    /// Handoff sequencing mode.
    pub spec: FuzzHandoffSpec,
    /// Buffered prefix bytes delivered ahead of live reads.
    pub buffered_prefix: Vec<u8>,
    /// Use a zero-length slice of a larger `Bytes` backing allocation.
    pub empty_slice_backing: bool,
    /// Underlying mock I/O configuration.
    pub io: FuzzMockIoConfig,
    /// Sequence of operations to run on the handle and driver.
    pub ops: Vec<FuzzStreamOp>,
    /// Use real Hyper H1 `without_shutdown()` handshake for `Parts`.
    pub use_hyper_h1: bool,
    /// Deliver the H1 `101` response in small chunks (when `use_hyper_h1` is set).
    pub response_chunk_size: u8,
}

/// Driver / drop-order operation for Track 1.
#[derive(Clone, Debug)]
pub enum FuzzDriverOp {
    /// Run the `DropProbeIo` drop-order check on `Upgraded<LocalMode>`.
    CheckLocalDropOrder {
        /// Raw observer `Interest` bitmask.
        interest_bits: u32,
        /// Detach via `into_inner` before dropping.
        into_inner: bool,
        /// Drive both read EOF and write shutdown before dropping.
        end_both_directions: bool,
        /// Buffered prefix bytes queued ahead of live reads.
        buffered_prefix: Vec<u8>,
    },
    /// Run a real in-memory HTTP/1.1 `101` upgrade in `SendMode` or `LocalMode`.
    RunH1Upgrade {
        /// Run `LocalMode` (`true`) or `SendMode` (`false`).
        local_mode: bool,
        /// Raw observer `Interest` bitmask.
        interest_bits: u32,
        /// Response `Upgrade` header bytes.
        upgrade_header: Vec<u8>,
        /// Buffered prefix bytes trailing the `101` header block.
        buffered_prefix: Vec<u8>,
        /// Mock duplex stream configuration.
        io: FuzzMockIoConfig,
        /// Stream operations executed after upgrade resolves.
        ops: Vec<FuzzStreamOp>,
        /// Drop the upgrade future after its first poll.
        drop_future_after_first_poll: bool,
        /// Omit `HandoffMetadata` from the response.
        skip_handoff_metadata: bool,
    },
    /// Pass `PendingUpgrade::H1Local` into `SendMode::on_upgrade`.
    MismatchH1LocalOnSend {
        /// Raw observer `Interest` bitmask.
        interest_bits: u32,
    },
    /// Pass `PendingUpgrade::H1Send` into `LocalMode::on_upgrade_local`.
    CrossModeH1SendOnLocal {
        /// Raw observer `Interest` bitmask.
        interest_bits: u32,
        /// Drop the `oneshot::Sender` before claiming.
        drop_sender_early: bool,
        /// Close the owning `TaskGroup` before claiming.
        close_group_early: bool,
    },
    /// Call `on_upgrade` / `on_upgrade_local` with `None` and no `OnUpgrade` extension.
    MissingUpgradeHandle {
        /// Run `LocalMode` (`true`) or `SendMode` (`false`).
        local_mode: bool,
        /// Raw observer `Interest` bitmask.
        interest_bits: u32,
    },
    /// Format `Debug` for `Upgraded` and `RawUpgraded` and verify detachment.
    DebugAndDetach {
        /// Raw observer `Interest` bitmask.
        interest_bits: u32,
        /// Call `into_inner` before dropping.
        call_into_inner: bool,
    },
}

/// Track 1 scenario: `driver.rs` + `mod.rs` + drop ordering.
#[derive(Clone, Debug)]
pub struct FuzzDriverScenario {
    /// Operations to execute.
    pub ops: Vec<FuzzDriverOp>,
}

/// Track 2 scenario: real in-memory Hyper H2 Extended CONNECT / plain CONNECT upgrade.
#[derive(Clone, Debug)]
pub struct FuzzH2ConnectScenario {
    /// Drive `on_upgrade_local` (`true`) or `on_upgrade` (`false`).
    pub local_mode: bool,
    /// Optional `:protocol` pseudo-header value (e.g. `"websocket"`). `None` for plain CONNECT.
    pub protocol: Option<String>,
    /// Server `SETTINGS_ENABLE_CONNECT_PROTOCOL` mode (`0` = omit, `1` = 0, `2` = 1).
    pub server_connect_setting: u8,
    /// Status code sent by the mock H2 server in `HEADERS`.
    pub response_status: u16,
    /// Whether the server sets `END_STREAM` on the `HEADERS` frame.
    pub headers_end_stream: bool,
    /// Optional DATA frames pushed by the server on stream 1.
    pub server_data_chunks: Vec<Vec<u8>>,
    /// Send `END_STREAM` on final server DATA frame.
    pub data_end_stream: bool,
    /// Send `RST_STREAM` with the given error code after headers/data.
    pub rst_stream_code: Option<u32>,
    /// Send `GOAWAY` with the given error code after headers/data.
    pub goaway_code: Option<u32>,
    /// Drop `PendingUpgrade::H2` without calling `on_upgrade` / `on_upgrade_local`.
    pub drop_unclaimed: bool,
    /// Drop the `on_upgrade` future after its first poll while pending.
    pub cancel_after_first_poll: bool,
    /// Observer `Interest` bitmask.
    pub interest_bits: u32,
    /// Underlying stream chunk cap (0 = unbounded).
    pub read_chunk_cap: usize,
    /// Operations executed after upgrade resolution.
    pub ops: Vec<FuzzStreamOp>,
}

/// Operation on a `Handoff` state machine in Track 3.
#[derive(Clone, Debug)]
pub enum FuzzHandoffOp {
    /// Call `Handoff::resolved`.
    Resolved,
    /// Call `Handoff::failed` (at most once).
    Failed {
        /// Selector for synthesized `io::ErrorKind`.
        error_kind: u8,
    },
    /// Call `Handoff::succeeded` (consumes handoff).
    Succeeded,
    /// Drop the handoff.
    Drop,
}

/// Operation on a `Channel` state machine in Track 3.
#[derive(Clone, Debug)]
pub enum FuzzChannelOp {
    /// Call `Channel::read(available, delivered)`.
    Read {
        /// Caller buffer capacity in bytes.
        available: u16,
        /// Bytes delivered (clamped to `available`).
        delivered: u16,
    },
    /// Call `Channel::written(accepted)`.
    Written {
        /// Bytes accepted by the writer.
        accepted: u16,
    },
    /// Call `Channel::shutdown()`.
    Shutdown,
    /// Call `observation::io_error(op, io::Error)` and verify allocation preservation.
    IoError {
        /// Selector for `ChannelIoOperation`.
        op_kind: u8,
        /// Selector for synthesized `io::ErrorKind`.
        error_kind: u8,
    },
    /// Call `Channel::detach(IntoInner | Dropped)`.
    Detach {
        /// Use `IntoInner` (`true`) or `Dropped` (`false`).
        into_inner: bool,
    },
    /// Drop the `Channel`.
    Drop,
}

/// Track 3 scenario: `observation.rs` + `RequestObservationHandle` integration.
#[derive(Clone, Debug)]
pub struct FuzzObservationScenario {
    /// Raw `Interest` bitmask (masked to valid bits).
    pub interest_bits: u32,
    /// Request method selector.
    pub method_kind: u8,
    /// HTTP version selector.
    pub version_kind: u8,
    /// Response status code (`100..=599`).
    pub status: u16,
    /// `Connection` header values attached to the request.
    pub connection_headers: Vec<Vec<u8>>,
    /// Optional `Upgrade` header attached to the request.
    pub request_upgrade_header: Option<Vec<u8>>,
    /// Optional `Upgrade` header attached to the response.
    pub response_upgrade_header: Option<Vec<u8>>,
    /// Optional `crate::http2::Protocol` attached to the request.
    pub request_protocol: Option<String>,
    /// Start counters near `u64::MAX` to exercise saturation.
    pub near_max_counters: bool,
    /// Handoff operations.
    pub handoff_ops: Vec<FuzzHandoffOp>,
    /// Channel operations.
    pub channel_ops: Vec<FuzzChannelOp>,
    /// Run integrated `Response::upgrade()` cancellation/failure ordering checks.
    pub check_response_integration: bool,
}

// ── Minimal deterministic RuntimePoll (zero OS threads / zero sleeps) ────────

type BoxSendTask = Pin<Box<dyn Future<Output = ()> + Send>>;

std::thread_local! {
    static SEND_TASKS: std::cell::RefCell<VecDeque<BoxSendTask>> = const { std::cell::RefCell::new(VecDeque::new()) };
}

struct FuzzPollRuntime;

impl RuntimeCompletion for FuzzPollRuntime {
    type Mode = SendMode;
    type Sleep = Pin<Box<dyn Future<Output = ()> + Send>>;

    fn sleep(_duration: Duration) -> Self::Sleep {
        Box::pin(std::future::ready(()))
    }

    fn sleep_until(_deadline: Instant) -> Self::Sleep {
        Box::pin(std::future::ready(()))
    }

    fn now() -> Instant {
        Instant::now()
    }

    fn system_time() -> std::time::SystemTime {
        std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        let mut fut = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..MAX_POLL_STEPS {
            if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return Ok(out);
            }
            drain_send_tasks();
        }
        Err(AioductError::Unsupported(
            "fuzz runtime block_on exceeded poll budget".to_owned(),
        ))
    }
}

impl RuntimePoll for FuzzPollRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        SEND_TASKS.with_borrow_mut(|q| q.push_back(Box::pin(future)));
    }
}

fn drain_send_tasks() {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..MAX_POLL_STEPS {
        let count = SEND_TASKS.with_borrow(VecDeque::len);
        if count == 0 {
            break;
        }
        for _ in 0..count {
            let Some(mut task) = SEND_TASKS.with_borrow_mut(VecDeque::pop_front) else {
                break;
            };
            if task.as_mut().poll(&mut cx).is_pending() {
                SEND_TASKS.with_borrow_mut(|q| q.push_back(task));
            }
        }
    }
}

fn clear_send_tasks() {
    SEND_TASKS.with_borrow_mut(VecDeque::clear);
}

// ── Tracking Waker ───────────────────────────────────────────────────────────

struct WakeCounter(AtomicUsize);

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

fn tracking_waker() -> (Arc<WakeCounter>, Waker) {
    let counter = Arc::new(WakeCounter(AtomicUsize::new(0)));
    let waker = Waker::from(counter.clone());
    (counter, waker)
}

// ── Fault-injecting in-memory duplex MockIo ──────────────────────────────────

fn io_error_from_byte(code: u8) -> io::Error {
    let kind = match code % 6 {
        0 => io::ErrorKind::ConnectionReset,
        1 => io::ErrorKind::BrokenPipe,
        2 => io::ErrorKind::ConnectionAborted,
        3 => io::ErrorKind::UnexpectedEof,
        4 => io::ErrorKind::TimedOut,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, format!("fuzz-io-{code}"))
}

struct MockIoState {
    read_data: VecDeque<u8>,
    read_chunk_cap: usize,
    write_chunk_cap: usize,
    read_pending_mask: u16,
    write_pending_mask: u16,
    read_error_at: Option<(u8, u8)>,
    write_error_at: Option<(u8, u8)>,
    flush_error: Option<u8>,
    shutdown_error: Option<u8>,
    flush_pending_once: bool,
    shutdown_pending_once: bool,
    read_calls: u8,
    write_calls: u8,
    written: Vec<u8>,
    flushed: bool,
    shutdown: bool,
    eof_delivered: bool,
    drops: usize,
}

#[derive(Clone)]
struct MockIo(Arc<Mutex<MockIoState>>);

impl MockIo {
    fn new(config: &FuzzMockIoConfig) -> Self {
        let len = config.read_data.len().min(MAX_PAYLOAD);
        let mut data = VecDeque::with_capacity(len);
        data.extend(&config.read_data[..len]);
        Self(Arc::new(Mutex::new(MockIoState {
            read_data: data,
            read_chunk_cap: config.read_chunk_cap,
            write_chunk_cap: config.write_chunk_cap,
            read_pending_mask: config.read_pending_mask,
            write_pending_mask: config.write_pending_mask,
            read_error_at: config.read_error_at,
            write_error_at: config.write_error_at,
            flush_error: config.flush_error,
            shutdown_error: config.shutdown_error,
            flush_pending_once: config.flush_pending_once,
            shutdown_pending_once: config.shutdown_pending_once,
            read_calls: 0,
            write_calls: 0,
            written: Vec::new(),
            flushed: false,
            shutdown: false,
            eof_delivered: false,
            drops: 0,
        })))
    }

    fn from_bytes(bytes: &[u8], read_chunk_cap: usize) -> Self {
        Self::new(&FuzzMockIoConfig {
            read_data: bytes.to_vec(),
            read_chunk_cap,
            write_chunk_cap: 0,
            read_pending_mask: 0,
            write_pending_mask: 0,
            read_error_at: None,
            write_error_at: None,
            flush_error: None,
            shutdown_error: None,
            flush_pending_once: false,
            shutdown_pending_once: false,
        })
    }

    fn push_read(&self, bytes: &[u8]) {
        if let Ok(mut s) = self.0.lock() {
            s.read_data.extend(bytes);
        }
    }

    fn written(&self) -> Vec<u8> {
        self.0.lock().map(|s| s.written.clone()).unwrap_or_default()
    }

    fn drop_count(&self) -> usize {
        self.0.lock().map(|s| s.drops).unwrap_or(0)
    }

    fn handle(&self) -> MockIoHandle {
        MockIoHandle(self.0.clone())
    }
}

struct MockIoHandle(Arc<Mutex<MockIoState>>);

impl Drop for MockIoHandle {
    fn drop(&mut self) {
        if let Ok(mut s) = self.0.lock() {
            s.drops += 1;
        }
    }
}

impl hyper::rt::Read for MockIoHandle {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let Ok(mut s) = self.0.lock() else {
            return Poll::Ready(Err(io::Error::other("poisoned")));
        };
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let call = s.read_calls;
        s.read_calls = s.read_calls.wrapping_add(1);
        if call < 16 && (s.read_pending_mask & (1u16 << call)) != 0 {
            s.read_pending_mask &= !(1u16 << call);
            return Poll::Pending;
        }
        if let Some((at, code)) = s.read_error_at
            && call == at
        {
            s.read_error_at = None;
            return Poll::Ready(Err(io_error_from_byte(code)));
        }
        if s.read_data.is_empty() {
            s.eof_delivered = true;
            return Poll::Ready(Ok(()));
        }
        let cap = if s.read_chunk_cap == 0 {
            buf.remaining()
        } else {
            buf.remaining().min(s.read_chunk_cap)
        };
        let to_copy = s.read_data.len().min(cap);
        let chunk: Vec<u8> = s.read_data.drain(..to_copy).collect();
        buf.put_slice(&chunk);
        Poll::Ready(Ok(()))
    }
}

impl hyper::rt::Write for MockIoHandle {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Ok(mut s) = self.0.lock() else {
            return Poll::Ready(Err(io::Error::other("poisoned")));
        };
        let call = s.write_calls;
        s.write_calls = s.write_calls.wrapping_add(1);
        if call < 16 && (s.write_pending_mask & (1u16 << call)) != 0 {
            s.write_pending_mask &= !(1u16 << call);
            return Poll::Pending;
        }
        if let Some((at, code)) = s.write_error_at
            && call == at
        {
            s.write_error_at = None;
            return Poll::Ready(Err(io_error_from_byte(code)));
        }
        let accepted = if s.write_chunk_cap == 0 {
            buf.len()
        } else {
            buf.len().min(s.write_chunk_cap)
        };
        s.written.extend_from_slice(&buf[..accepted]);
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Ok(mut s) = self.0.lock() else {
            return Poll::Ready(Err(io::Error::other("poisoned")));
        };
        if s.flush_pending_once {
            s.flush_pending_once = false;
            return Poll::Pending;
        }
        if let Some(code) = s.flush_error.take() {
            return Poll::Ready(Err(io_error_from_byte(code)));
        }
        s.flushed = true;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Ok(mut s) = self.0.lock() else {
            return Poll::Ready(Err(io::Error::other("poisoned")));
        };
        if s.shutdown_pending_once {
            s.shutdown_pending_once = false;
            return Poll::Pending;
        }
        if let Some(code) = s.shutdown_error.take() {
            return Poll::Ready(Err(io_error_from_byte(code)));
        }
        s.shutdown = true;
        Poll::Ready(Ok(()))
    }
}

// ── Recording Observer & BodyObserver ────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
enum RecordedEvent {
    HandoffStarted {
        mode: ChannelHandoffMode,
        status: StatusCode,
    },
    HandoffSucceeded {
        mode: ChannelHandoffMode,
        status: StatusCode,
        protocol: Option<String>,
    },
    HandoffFailed {
        mode: ChannelHandoffMode,
        status: StatusCode,
    },
    HandoffCancelled {
        mode: ChannelHandoffMode,
        status: StatusCode,
    },
    ChannelReadEof {
        read_bytes: Option<u64>,
    },
    ChannelWriteShutdown {
        write_bytes: Option<u64>,
    },
    ChannelIoError {
        op: ChannelIoOperation,
        read_bytes: Option<u64>,
        write_bytes: Option<u64>,
    },
    ChannelDetached {
        reason: ChannelDetachReason,
        read_eof: bool,
        write_shutdown: bool,
        read_bytes: Option<u64>,
        write_bytes: Option<u64>,
    },
    HttpFinishAbandoned,
    HttpFinishFailed,
    HttpFinishHandoff,
    HttpFinishOther,
}

#[derive(Clone)]
struct RecordingObserver {
    interest: Interest,
    events: Arc<Mutex<Vec<RecordedEvent>>>,
}

const ALL_INTERESTS: &[Interest] = &[
    Interest::REQUEST_START,
    Interest::RESPONSE_HEADERS,
    Interest::REQUEST_FINISH,
    Interest::ATTEMPT,
    Interest::CONNECTION_ACQUISITION,
    Interest::REQUEST_BODY,
    Interest::RESPONSE_BODY,
    Interest::RESPONSE_BODY_BYTES,
    Interest::SSE_LIFECYCLE,
    Interest::RESPONSE_CHANNEL_HANDOFF,
    Interest::CHANNEL_LIFECYCLE,
    Interest::SSE_STATISTICS,
    Interest::CHANNEL_BYTES,
    Interest::CONNECTION_LIFECYCLE,
    Interest::CONNECTION_ESTABLISHMENT,
];

fn interest_from_raw_bits(raw_bits: u32) -> Interest {
    let mut interest = Interest::EMPTY;
    for (idx, bit) in ALL_INTERESTS.iter().enumerate() {
        if (raw_bits & (1u32 << idx)) != 0 {
            interest = interest.union(*bit);
        }
    }
    interest
}

fn interest_from_bits(raw_bits: u32) -> Interest {
    let mut interest = interest_from_raw_bits(raw_bits);
    if interest.contains(Interest::RESPONSE_BODY_BYTES) {
        interest = interest.union(Interest::RESPONSE_BODY);
    }
    if interest.contains(Interest::RESPONSE_BODY) {
        interest = interest.union(Interest::REQUEST_FINISH);
    }
    if interest.contains(Interest::SSE_STATISTICS) {
        interest = interest.union(Interest::SSE_LIFECYCLE);
    }
    if interest.contains(Interest::CHANNEL_BYTES) {
        interest = interest.union(Interest::CHANNEL_LIFECYCLE);
    }
    interest
}

impl RecordingObserver {
    fn new(raw_bits: u32) -> Self {
        let interest = interest_from_raw_bits(raw_bits);
        Self {
            interest,
            events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn effective_interest(&self) -> Interest {
        let mut eff = self.interest;
        if eff.contains(Interest::RESPONSE_BODY_BYTES) {
            eff = eff.union(Interest::RESPONSE_BODY);
        }
        if eff.contains(Interest::RESPONSE_BODY) {
            eff = eff.union(Interest::REQUEST_FINISH);
        }
        if eff.contains(Interest::SSE_STATISTICS) {
            eff = eff.union(Interest::SSE_LIFECYCLE);
        }
        if eff.contains(Interest::CHANNEL_BYTES) {
            eff = eff.union(Interest::CHANNEL_LIFECYCLE);
        }
        eff
    }

    fn events(&self) -> Vec<RecordedEvent> {
        self.events.lock().map(|v| v.clone()).unwrap_or_default()
    }

    fn detach_count(&self) -> usize {
        self.events()
            .into_iter()
            .filter(|e| matches!(e, RecordedEvent::ChannelDetached { .. }))
            .count()
    }

    fn check_interest_gating(&self) {
        let eff = self.effective_interest();
        let events = self.events();
        let has_handoff = eff.contains(Interest::RESPONSE_CHANNEL_HANDOFF);
        let has_channel = eff.contains(Interest::CHANNEL_LIFECYCLE);
        let has_bytes = eff.contains(Interest::CHANNEL_BYTES);

        let mut handoff_started = 0usize;
        let mut handoff_terminal = 0usize;
        let mut eof_count = 0usize;
        let mut shutdown_count = 0usize;
        let mut detach_count = 0usize;

        for event in &events {
            match event {
                RecordedEvent::HandoffStarted { .. } => {
                    assert!(has_handoff, "HandoffStarted emitted without interest");
                    handoff_started += 1;
                }
                RecordedEvent::HandoffSucceeded { .. }
                | RecordedEvent::HandoffFailed { .. }
                | RecordedEvent::HandoffCancelled { .. } => {
                    assert!(has_handoff, "handoff terminal emitted without interest");
                    handoff_terminal += 1;
                }
                RecordedEvent::ChannelReadEof { read_bytes } => {
                    assert!(has_channel, "ReadEof emitted without interest");
                    assert_eq!(read_bytes.is_some(), has_bytes);
                    eof_count += 1;
                }
                RecordedEvent::ChannelWriteShutdown { write_bytes } => {
                    assert!(has_channel, "WriteShutdown emitted without interest");
                    assert_eq!(write_bytes.is_some(), has_bytes);
                    shutdown_count += 1;
                }
                RecordedEvent::ChannelIoError {
                    read_bytes,
                    write_bytes,
                    ..
                } => {
                    assert!(has_channel, "IoError emitted without interest");
                    assert_eq!(read_bytes.is_some(), has_bytes);
                    assert_eq!(write_bytes.is_some(), has_bytes);
                }
                RecordedEvent::ChannelDetached {
                    read_eof,
                    write_shutdown,
                    read_bytes,
                    write_bytes,
                    ..
                } => {
                    assert!(has_channel, "Detached emitted without interest");
                    assert_eq!(read_bytes.is_some(), has_bytes);
                    assert_eq!(write_bytes.is_some(), has_bytes);
                    assert!(
                        !(*read_eof && *write_shutdown),
                        "Detached must be suppressed when both read_eof and write_shutdown"
                    );
                    detach_count += 1;
                }
                RecordedEvent::HttpFinishAbandoned
                | RecordedEvent::HttpFinishFailed
                | RecordedEvent::HttpFinishHandoff
                | RecordedEvent::HttpFinishOther => {}
            }
        }
        assert!(handoff_terminal <= handoff_started);
        assert!(eof_count <= 1, "multiple ReadEof events: {eof_count}");
        assert!(
            shutdown_count <= 1,
            "multiple WriteShutdown events: {shutdown_count}"
        );
        assert!(
            detach_count <= 1,
            "multiple Detached events: {detach_count}"
        );
    }

    fn record_handoff(&self, event: &ResponseChannelHandoffEvent<'_>) {
        let mapped = match event {
            ResponseChannelHandoffEvent::ChannelHandoffStarted { info, .. } => {
                RecordedEvent::HandoffStarted {
                    mode: info.mode,
                    status: info.status,
                }
            }
            ResponseChannelHandoffEvent::ResponseChannelHandoff { info, .. } => {
                RecordedEvent::HandoffSucceeded {
                    mode: info.mode,
                    status: info.status,
                    protocol: info.protocol.map(str::to_owned),
                }
            }
            ResponseChannelHandoffEvent::ChannelHandoffFailed { info, .. } => {
                RecordedEvent::HandoffFailed {
                    mode: info.mode,
                    status: info.status,
                }
            }
            ResponseChannelHandoffEvent::ChannelHandoffCancelled { info, .. } => {
                RecordedEvent::HandoffCancelled {
                    mode: info.mode,
                    status: info.status,
                }
            }
        };
        if let Ok(mut v) = self.events.lock() {
            v.push(mapped);
        }
    }

    fn record_channel(&self, event: &ChannelIoEvent<'_>) {
        let mapped = match event {
            ChannelIoEvent::ReadEof { read_bytes_so_far } => RecordedEvent::ChannelReadEof {
                read_bytes: *read_bytes_so_far,
            },
            ChannelIoEvent::WriteShutdown { write_bytes_so_far } => {
                RecordedEvent::ChannelWriteShutdown {
                    write_bytes: *write_bytes_so_far,
                }
            }
            ChannelIoEvent::IoError {
                operation,
                read_bytes_so_far,
                write_bytes_so_far,
                ..
            } => RecordedEvent::ChannelIoError {
                op: *operation,
                read_bytes: *read_bytes_so_far,
                write_bytes: *write_bytes_so_far,
            },
            ChannelIoEvent::Detached {
                reason,
                read_eof,
                write_shutdown,
                read_bytes_so_far,
                write_bytes_so_far,
            } => RecordedEvent::ChannelDetached {
                reason: *reason,
                read_eof: *read_eof,
                write_shutdown: *write_shutdown,
                read_bytes: *read_bytes_so_far,
                write_bytes: *write_bytes_so_far,
            },
        };
        if let Ok(mut v) = self.events.lock() {
            v.push(mapped);
        }
    }
}

impl Observer for RecordingObserver {
    type Context = ();
    type Observation = Self;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }

    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
        (self.interest, self.clone())
    }
}

impl RequestObservation for RecordingObserver {
    fn on_request_finish(&self, event: &RequestFinish<'_>) {
        let mapped = match event.reason {
            RequestFinishReason::ConsumerAbandoned => RecordedEvent::HttpFinishAbandoned,
            RequestFinishReason::Failed { .. } => RecordedEvent::HttpFinishFailed,
            RequestFinishReason::HandedOff => RecordedEvent::HttpFinishHandoff,
            _ => RecordedEvent::HttpFinishOther,
        };
        if let Ok(mut v) = self.events.lock() {
            v.push(mapped);
        }
    }

    fn on_response_channel_handoff(&self, event: &ResponseChannelHandoffEvent<'_>) {
        self.record_handoff(event);
    }

    fn on_channel_io(&self, event: &ChannelIoEvent<'_>) {
        self.record_channel(event);
    }
}

impl BodyObserver for RecordingObserver {
    fn on_body_end(&self, _: BodyEnd) {}

    fn sse_interest(&self) -> Interest {
        self.effective_interest()
    }

    fn on_response_channel_handoff(&self, event: &ResponseChannelHandoffEvent<'_>) {
        self.record_handoff(event);
    }

    fn on_channel_io(&self, event: &ChannelIoEvent<'_>) {
        self.record_channel(event);
    }
}

fn build_h1_response_head(upgrade: &[u8], prefix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + upgrade.len() + prefix.len());
    out.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ");
    let sanitized: Vec<u8> = upgrade
        .iter()
        .copied()
        .filter(|b| (0x21..=0x7e).contains(b))
        .take(32)
        .collect();
    if sanitized.is_empty() {
        out.extend_from_slice(b"websocket");
    } else {
        out.extend_from_slice(&sanitized);
    }
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(&prefix[..prefix.len().min(MAX_PAYLOAD)]);
    out
}

fn make_buffered_bytes(prefix: &[u8], empty_slice_backing: bool) -> (Bytes, Option<Bytes>) {
    if empty_slice_backing {
        let backing = Bytes::from(vec![b'z'; 64]);
        let mut empty = backing.clone();
        Buf::advance(&mut empty, 64);
        (empty, Some(backing))
    } else {
        let clamped = &prefix[..prefix.len().min(MAX_PAYLOAD)];
        (Bytes::copy_from_slice(clamped), None)
    }
}

fn make_observed_send_response(
    obs: &RecordingObserver,
    status: StatusCode,
    version: Version,
    metadata: Option<HandoffMetadata>,
    pending: Option<PendingUpgrade>,
    on_upgrade_ext: Option<hyper::upgrade::OnUpgrade>,
) -> Response<ResponseBody<SendMode>> {
    let body = crate::body::box_send_body(Empty::<Bytes>::new().map_err(|never| match never {}));
    let Ok(mut inner) = http::Response::builder().status(status).body(body) else {
        let fallback_body =
            crate::body::box_send_body(Empty::<Bytes>::new().map_err(|never| match never {}));
        return Response::<ResponseBody<SendMode>>::from_boxed(
            http::Response::new(fallback_body),
            Uri::from_static("http://localhost/"),
        );
    };
    if let Some(meta) = metadata {
        inner.extensions_mut().insert(meta);
    }
    if let Some(upg) = on_upgrade_ext {
        inner.extensions_mut().insert(upg);
    }
    let uri = Uri::from_static("http://localhost/ws");
    let mut resp = Response::<ResponseBody<SendMode>>::from_boxed(inner, uri.clone());
    resp.pending_upgrade = pending.map(Box::new);
    let method = Method::GET;
    if let Some(mut handle) = RequestObservationHandle::new(
        obs,
        RequestInfo {
            method: &method,
            initial_uri: &uri,
        },
        None,
    ) {
        handle.observe_headers(ResponseInfo {
            status,
            version: Some(version),
            source: ResponseSource::Transport,
        });
        handle.attach_to_response(&mut resp, true);
        drop(handle);
    }
    resp
}

fn make_observed_local_response(
    obs: &RecordingObserver,
    status: StatusCode,
    version: Version,
    metadata: Option<HandoffMetadata>,
    pending: Option<PendingUpgrade>,
    on_upgrade_ext: Option<hyper::upgrade::OnUpgrade>,
) -> Response<ResponseBody<LocalMode>> {
    let body: BoxBodyLocal = Box::pin(Empty::<Bytes>::new().map_err(|never| match never {}));
    let Ok(mut inner) = http::Response::builder().status(status).body(body) else {
        let fallback_body: BoxBodyLocal =
            Box::pin(Empty::<Bytes>::new().map_err(|never| match never {}));
        return Response::<ResponseBody<LocalMode>>::from_boxed(
            http::Response::new(fallback_body),
            Uri::from_static("http://localhost/"),
        );
    };
    if let Some(meta) = metadata {
        inner.extensions_mut().insert(meta);
    }
    if let Some(upg) = on_upgrade_ext {
        inner.extensions_mut().insert(upg);
    }
    let uri = Uri::from_static("http://localhost/ws");
    let mut resp = Response::<ResponseBody<LocalMode>>::from_boxed(inner, uri.clone());
    resp.pending_upgrade = pending.map(Box::new);
    let method = Method::GET;
    if let Some(mut handle) = RequestObservationHandle::new(
        obs,
        RequestInfo {
            method: &method,
            initial_uri: &uri,
        },
        None,
    ) {
        handle.observe_headers(ResponseInfo {
            status,
            version: Some(version),
            source: ResponseSource::Transport,
        });
        handle.attach_to_response(&mut resp, true);
        drop(handle);
    }
    resp
}

fn make_handoff_meta(
    mode: ChannelHandoffMode,
    status: StatusCode,
    protocol: Option<&str>,
    association: bool,
) -> Option<HandoffMetadata> {
    let (method, version, upgrade_offered, ext_proto) = match mode {
        ChannelHandoffMode::Http1Upgrade => (Method::GET, Version::HTTP_11, true, None),
        ChannelHandoffMode::Http1Connect => (Method::CONNECT, Version::HTTP_11, false, None),
        ChannelHandoffMode::Http2Connect => (Method::CONNECT, Version::HTTP_2, false, None),
        ChannelHandoffMode::Http2ExtendedConnect => (
            Method::CONNECT,
            Version::HTTP_2,
            false,
            protocol.map(|p| {
                crate::http2::Protocol::from_static(if p == "websocket" {
                    "websocket"
                } else {
                    "connect-ip"
                })
            }),
        ),
        ChannelHandoffMode::Http3Connect => (Method::CONNECT, Version::HTTP_3, false, None),
        ChannelHandoffMode::Http3ExtendedConnect => (
            Method::CONNECT,
            Version::HTTP_3,
            false,
            protocol.map(|p| {
                crate::http2::Protocol::from_static(if p == "websocket" {
                    "websocket"
                } else {
                    "connect-ip"
                })
            }),
        ),
    };
    let mut builder = Request::builder().method(method).uri("http://localhost/ws");
    if upgrade_offered {
        builder = builder
            .header(http::header::CONNECTION, "upgrade")
            .header(http::header::UPGRADE, protocol.unwrap_or("websocket"));
    }
    let mut req = builder.body(()).ok()?;
    if let Some(p) = ext_proto {
        req.extensions_mut().insert(p);
    }
    // Always capture with a synthetic observer carrying the required interest.
    let interest = if association {
        Interest::RESPONSE_CHANNEL_HANDOFF
    } else {
        Interest::CHANNEL_LIFECYCLE
    };
    let obs = RecordingObserver {
        interest,
        events: Arc::new(Mutex::new(Vec::new())),
    };
    let handle = RequestObservationHandle::new(
        &obs,
        RequestInfo {
            method: req.method(),
            initial_uri: req.uri(),
        },
        None,
    )?;
    if let Some(counter) = handle.attempt_counter() {
        req.extensions_mut().insert(counter);
    }
    let captured = HandoffRequest::capture(&req)?;
    let mut headers = HeaderMap::new();
    if let Some(p) = protocol
        && let Ok(val) = HeaderValue::from_str(p)
    {
        headers.insert(http::header::UPGRADE, val);
    }
    HandoffMetadata::selected(
        &captured,
        version,
        status,
        &headers,
        ConnectionAssociation::allocate,
    )
}

fn drive_stream_ops<T>(
    mut handle: Option<T>,
    mut driver: Option<Pin<Box<dyn Future<Output = ()>>>>,
    group: Option<&TaskGroup>,
    expected_read: &[u8],
    ops: &[FuzzStreamOp],
    mut on_into_inner: impl FnMut(T) -> Option<T>,
) where
    T: hyper::rt::Read + hyper::rt::Write + Unpin,
{
    let mut read_out = Vec::new();
    let mut write_accepted = Vec::new();
    let mut saw_read_error = false;
    let mut saw_write_error = false;
    let mut driver_dropped = false;
    let (waker_count, waker) = tracking_waker();
    let mut cx = Context::from_waker(&waker);
    let mut read_pending = false;
    let mut write_pending = false;
    let mut wakes_before_drop = 0usize;

    for op in ops.iter().take(MAX_OPS) {
        match op {
            FuzzStreamOp::Read { cap } => {
                if let Some(io) = handle.as_mut() {
                    let size = (*cap as usize).min(MAX_BUFFER_CAP);
                    let mut buf = vec![0u8; size];
                    let mut hbuf = hyper::rt::ReadBuf::new(&mut buf);
                    match Pin::new(io).poll_read(&mut cx, hbuf.unfilled()) {
                        Poll::Ready(Ok(())) => {
                            read_pending = false;
                            let n = hbuf.filled().len();
                            read_out.extend_from_slice(hbuf.filled());
                            let _ = n;
                        }
                        Poll::Ready(Err(err)) => {
                            read_pending = false;
                            if driver_dropped {
                                assert_eq!(
                                    err.kind(),
                                    io::ErrorKind::NotConnected,
                                    "revoked handle must report NotConnected"
                                );
                            } else {
                                saw_read_error = true;
                            }
                        }
                        Poll::Pending => {
                            read_pending = true;
                        }
                    }
                }
            }
            FuzzStreamOp::Write { data } => {
                if let Some(io) = handle.as_mut() {
                    let slice = &data[..data.len().min(MAX_PAYLOAD)];
                    match Pin::new(io).poll_write(&mut cx, slice) {
                        Poll::Ready(Ok(n)) => {
                            write_pending = false;
                            assert!(n <= slice.len(), "write accepted more than buffer len");
                            write_accepted.extend_from_slice(&slice[..n]);
                        }
                        Poll::Ready(Err(err)) => {
                            write_pending = false;
                            if driver_dropped {
                                assert_eq!(err.kind(), io::ErrorKind::NotConnected);
                            } else {
                                saw_write_error = true;
                            }
                        }
                        Poll::Pending => {
                            write_pending = true;
                        }
                    }
                }
            }
            FuzzStreamOp::Flush => {
                if let Some(io) = handle.as_mut() {
                    match Pin::new(io).poll_flush(&mut cx) {
                        Poll::Ready(Ok(())) => {
                            write_pending = false;
                        }
                        Poll::Ready(Err(err)) => {
                            write_pending = false;
                            if driver_dropped {
                                assert_eq!(err.kind(), io::ErrorKind::NotConnected);
                            } else {
                                saw_write_error = true;
                            }
                        }
                        Poll::Pending => {
                            write_pending = true;
                        }
                    }
                }
            }
            FuzzStreamOp::Shutdown => {
                if let Some(io) = handle.as_mut() {
                    match Pin::new(io).poll_shutdown(&mut cx) {
                        Poll::Ready(Ok(())) => {
                            write_pending = false;
                        }
                        Poll::Ready(Err(err)) => {
                            write_pending = false;
                            if driver_dropped {
                                assert_eq!(err.kind(), io::ErrorKind::NotConnected);
                            } else {
                                saw_write_error = true;
                            }
                        }
                        Poll::Pending => {
                            write_pending = true;
                        }
                    }
                }
            }
            FuzzStreamOp::StepDriver => {
                if let Some(drv) = driver.as_mut()
                    && drv.as_mut().poll(&mut cx).is_ready()
                {
                    driver.take();
                    driver_dropped = true;
                }
                drain_send_tasks();
            }
            FuzzStreamOp::CloseGroup => {
                if let Some(g) = group {
                    g.close();
                }
            }
            FuzzStreamOp::DropDriver => {
                if driver.is_some() {
                    wakes_before_drop = waker_count.0.load(Ordering::Acquire);
                    driver.take();
                    driver_dropped = true;
                    if read_pending || write_pending {
                        let wakes_after = waker_count.0.load(Ordering::Acquire);
                        assert!(
                            wakes_after > wakes_before_drop,
                            "dropping owner while pending must wake registered waker"
                        );
                        read_pending = false;
                        write_pending = false;
                    }
                }
            }
            FuzzStreamOp::IntoInner => {
                if let Some(h) = handle.take() {
                    handle = on_into_inner(h);
                }
            }
            FuzzStreamOp::DropHandle => {
                handle.take();
            }
        }
    }

    if !saw_read_error && !expected_read.is_empty() && read_out.len() <= expected_read.len() {
        assert_eq!(
            &read_out[..],
            &expected_read[..read_out.len()],
            "read stream bytes diverged from expected prefix + live payload"
        );
    }
    let _ = (saw_write_error, write_accepted, wakes_before_drop);
    drop(handle);
    drop(driver);
    clear_send_tasks();
}

// ── Track 0: local_handoff.rs & managed.rs ───────────────────────────────────

/// Execute Track 0: `LocalH1Handoff`, `LocalUpgrade`, and `ManagedIo<LocalBufferedIo>`.
pub fn run_local_handoff_sequence(scenario: &FuzzLocalHandoffScenario) {
    let claims_before = active_claims_for_fuzz();
    let mock = MockIo::new(&scenario.io);
    let prefix = &scenario.buffered_prefix[..scenario.buffered_prefix.len().min(MAX_PAYLOAD)];
    let live_data = &scenario.io.read_data[..scenario.io.read_data.len().min(MAX_PAYLOAD)];

    let mut expected = Vec::with_capacity(prefix.len() + live_data.len());
    if !scenario.empty_slice_backing {
        expected.extend_from_slice(prefix);
    }
    expected.extend_from_slice(live_data);

    let (buf_bytes, backing) = make_buffered_bytes(prefix, scenario.empty_slice_backing);
    if scenario.empty_slice_backing
        && let Some(backing) = &backing
    {
        // Calling LocalBufferedIo::new must immediately release zero-length slice backing.
        let (io, owner) = ManagedIo::new(super::LocalBufferedIo::new(mock.handle(), buf_bytes));
        assert!(
            backing.is_unique(),
            "empty Bytes slice must drop backing buffer immediately"
        );
        let raw = RawUpgraded::<LocalMode>::from_managed(io);
        let mut expected_live = live_data.to_vec();
        if scenario.io.read_error_at.is_some() {
            expected_live.clear();
        }
        drive_stream_ops(
            Some(raw),
            Some(Box::pin(owner)),
            None,
            &expected_live,
            &scenario.ops,
            Some,
        );
        assert_eq!(active_claims_for_fuzz(), claims_before);
        assert_eq!(mock.drop_count(), 1);
        return;
    }
    drop(backing);

    match scenario.spec {
        FuzzHandoffSpec::DirectManagedIo => {
            let (io, owner) = ManagedIo::new(super::LocalBufferedIo::new(mock.handle(), buf_bytes));
            let raw = RawUpgraded::<LocalMode>::from_managed(io);
            let check_expected = if scenario.io.read_error_at.is_some() {
                &[][..]
            } else {
                &expected[..]
            };
            drive_stream_ops(
                Some(raw),
                Some(Box::pin(owner)),
                None,
                check_expected,
                &scenario.ops,
                Some,
            );
            assert_eq!(mock.drop_count(), 1);
        }
        FuzzHandoffSpec::OrdinaryAfterDriver => {
            let handoff = LocalH1Handoff::default();
            handoff.request_started();
            let mut deliver_fut = make_h1_local_deliver_fut(
                handoff.clone(),
                &mock,
                prefix,
                scenario.response_chunk_size,
                scenario.use_hyper_h1,
            );
            if let Some(mut fut) = deliver_fut.take() {
                let mut cx = Context::from_waker(Waker::noop());
                let _ = fut.as_mut().poll(&mut cx);
                assert!(handoff.finish_headers(false).is_none());
                assert!(fut.as_mut().poll(&mut cx).is_ready());
            } else {
                assert!(handoff.finish_headers(false).is_none());
            }
        }
        FuzzHandoffSpec::DropHandoffEarly => {
            let handoff = LocalH1Handoff::default();
            handoff.request_started();
            let deliver_fut = make_h1_local_deliver_fut(
                handoff.clone(),
                &mock,
                prefix,
                scenario.response_chunk_size,
                scenario.use_hyper_h1,
            );
            drop(handoff);
            if let Some(mut fut) = deliver_fut {
                let mut cx = Context::from_waker(Waker::noop());
                for _ in 0..4 {
                    if fut.as_mut().poll(&mut cx).is_ready() {
                        break;
                    }
                }
            }
        }
        FuzzHandoffSpec::DropUpgradeUnclaimed => {
            let handoff = LocalH1Handoff::default();
            handoff.request_started();
            let local_upgrade = handoff.finish_headers(true);
            let deliver_fut = make_h1_local_deliver_fut(
                handoff,
                &mock,
                prefix,
                scenario.response_chunk_size,
                scenario.use_hyper_h1,
            );
            drop(local_upgrade);
            if let Some(mut fut) = deliver_fut {
                let mut cx = Context::from_waker(Waker::noop());
                for _ in 0..4 {
                    if fut.as_mut().poll(&mut cx).is_ready() {
                        break;
                    }
                }
            }
        }
        FuzzHandoffSpec::DropClaimWhileWaiting => {
            let group = TaskGroup::default();
            let handoff = LocalH1Handoff::default();
            handoff.request_started();
            if let Some(local_upgrade) = handoff.finish_headers(true) {
                let mut claim_fut = pin!(local_upgrade.claim(group.close_on_drop()));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(claim_fut.as_mut().poll(&mut cx).is_pending());
                assert_eq!(active_claims_for_fuzz(), claims_before + 1);
            }
            assert_eq!(active_claims_for_fuzz(), claims_before);
            drop(handoff);
        }
        FuzzHandoffSpec::CloseGroupBeforeClaim => {
            let group = TaskGroup::default();
            let close = group.close_on_drop();
            let handoff = LocalH1Handoff::default();
            handoff.request_started();
            if let Some(local_upgrade) = handoff.finish_headers(true) {
                let mut deliver_fut = make_h1_local_deliver_fut(
                    handoff,
                    &mock,
                    prefix,
                    scenario.response_chunk_size,
                    scenario.use_hyper_h1,
                );
                group.close();
                let mut claim_fut = pin!(local_upgrade.claim(close));
                let mut cx = Context::from_waker(Waker::noop());
                let mut result = claim_fut.as_mut().poll(&mut cx);
                if let Some(mut drv) = deliver_fut.take() {
                    for _ in 0..4 {
                        if drv.as_mut().poll(&mut cx).is_ready() {
                            break;
                        }
                    }
                }
                if result.is_pending() {
                    result = claim_fut.as_mut().poll(&mut cx);
                }
                assert!(
                    matches!(result, Poll::Ready(Err(_)) | Poll::Pending),
                    "closed TaskGroup must never hand back a live upgrade"
                );
            }
        }
        FuzzHandoffSpec::HeadersBeforeDriver | FuzzHandoffSpec::DriverBeforeHeaders => {
            let group = TaskGroup::default();
            let close = group.close_on_drop();
            let handoff = LocalH1Handoff::default();
            handoff.request_started();
            let headers_first = matches!(scenario.spec, FuzzHandoffSpec::HeadersBeforeDriver);
            let (local_upgrade, mut deliver_fut) = if headers_first {
                let upg = handoff.finish_headers(true);
                let drv = make_h1_local_deliver_fut(
                    handoff,
                    &mock,
                    prefix,
                    scenario.response_chunk_size,
                    scenario.use_hyper_h1,
                );
                (upg, drv)
            } else {
                let mut drv = make_h1_local_deliver_fut(
                    handoff.clone(),
                    &mock,
                    prefix,
                    scenario.response_chunk_size,
                    scenario.use_hyper_h1,
                );
                if let Some(drv_fut) = drv.as_mut() {
                    let mut cx = Context::from_waker(Waker::noop());
                    let _ = drv_fut.as_mut().poll(&mut cx);
                }
                (handoff.finish_headers(true), drv)
            };

            if let Some(upg) = local_upgrade {
                let mut claim_fut = pin!(upg.claim(close));
                let mut cx = Context::from_waker(Waker::noop());
                let mut claimed = None;
                for _ in 0..8 {
                    if let Poll::Ready(res) = claim_fut.as_mut().poll(&mut cx) {
                        claimed = res.ok();
                        break;
                    }
                    if let Some(drv) = deliver_fut.as_mut()
                        && drv.as_mut().poll(&mut cx).is_ready()
                    {
                        deliver_fut.take();
                    }
                }
                if let Some(raw) = claimed {
                    let check_expected = if scenario.io.read_error_at.is_some() {
                        &[][..]
                    } else {
                        &expected[..]
                    };
                    drive_stream_ops(
                        Some(raw),
                        deliver_fut.take(),
                        Some(&group),
                        check_expected,
                        &scenario.ops,
                        Some,
                    );
                } else {
                    drop(deliver_fut);
                }
            } else {
                drop(deliver_fut);
            }
        }
    }

    assert_eq!(
        active_claims_for_fuzz(),
        claims_before,
        "LocalUpgrade CLAIMS thread-local leaked entries"
    );
    clear_send_tasks();
}

fn make_h1_local_deliver_fut(
    handoff: LocalH1Handoff,
    mock: &MockIo,
    prefix: &[u8],
    _chunk_size: u8,
    use_hyper_h1: bool,
) -> Option<Pin<Box<dyn Future<Output = ()>>>> {
    let upgrade = if use_hyper_h1 {
        &b"websocket"[..]
    } else {
        &b"ws"[..]
    };
    let mut response_bytes = build_h1_response_head(upgrade, prefix);
    if let Ok(s) = mock.0.lock() {
        let live: Vec<u8> = s.read_data.iter().copied().collect();
        response_bytes.extend_from_slice(&live);
    }
    let h1_mock = MockIo::from_bytes(&[], 0);
    let parts = run_h1_without_shutdown(&h1_mock, &response_bytes)?;
    Some(Box::pin(handoff.deliver(parts)))
}

fn run_h1_without_shutdown(
    h1_mock: &MockIo,
    response_bytes: &[u8],
) -> Option<hyper::client::conn::http1::Parts<MockIoHandle>> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut hs = pin!(hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(
        h1_mock.handle()
    ));
    let Poll::Ready(Ok((mut sender, conn))) = hs.as_mut().poll(&mut cx) else {
        return None;
    };
    let req = Request::builder()
        .uri("http://localhost/ws")
        .header(http::header::HOST, "localhost")
        .header(http::header::CONNECTION, "upgrade")
        .header(http::header::UPGRADE, "websocket")
        .body(Empty::<Bytes>::new())
        .ok()?;
    let mut send_fut = pin!(sender.send_request(req));
    let mut conn_fut = pin!(conn.without_shutdown());
    let mut send_done = false;
    let mut got_101 = false;
    if let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
        send_done = true;
        got_101 = res
            .ok()
            .is_some_and(|r| r.status() == StatusCode::SWITCHING_PROTOCOLS);
    }
    // Let Hyper write the request before pushing the 101 response so it is not
    // treated as unsolicited idle-connection bytes.
    let mut parts = None;
    let mut conn_done = false;
    if let Poll::Ready(p) = conn_fut.as_mut().poll(&mut cx) {
        conn_done = true;
        parts = p.ok();
    }
    h1_mock.push_read(response_bytes);
    for _ in 0..8 {
        if !conn_done && let Poll::Ready(p) = conn_fut.as_mut().poll(&mut cx) {
            conn_done = true;
            parts = p.ok();
        }
        if !send_done && let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
            send_done = true;
            got_101 = res
                .ok()
                .is_some_and(|r| r.status() == StatusCode::SWITCHING_PROTOCOLS);
        }
        if conn_done && send_done {
            break;
        }
    }
    got_101.then_some(parts).flatten()
}

// ── Track 1: driver.rs, mod.rs, and drop-order guarantees ────────────────────

struct DropProbeIo {
    events: Arc<Mutex<Vec<&'static str>>>,
    close: crate::runtime::task_group::CloseOnDrop,
    active: Arc<AtomicUsize>,
    _permit: Option<ActiveStreamPermit>,
    obs: RecordingObserver,
    detached_via_into_inner: Arc<AtomicBool>,
    read_done: bool,
    write_done: bool,
    prefix_pending: bool,
}

impl Drop for DropProbeIo {
    fn drop(&mut self) {
        assert!(
            !self.close.is_closing(),
            "io must drop BEFORE CloseOnDrop closes TaskGroup"
        );
        assert_eq!(
            self.active.load(Ordering::Acquire),
            1,
            "io must drop BEFORE ActiveStreamPermit releases"
        );
        if !self.detached_via_into_inner.load(Ordering::Acquire) {
            assert_eq!(
                self.obs.detach_count(),
                0,
                "io must drop BEFORE Channel emits Detached"
            );
        }
        if let Ok(mut v) = self.events.lock() {
            v.push("io_drop");
        }
    }
}

impl hyper::rt::Read for DropProbeIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix_pending && buf.remaining() > 0 {
            self.prefix_pending = false;
            buf.put_slice(b"!");
            return Poll::Ready(Ok(()));
        }
        self.read_done = true;
        Poll::Ready(Ok(()))
    }
}

impl hyper::rt::Write for DropProbeIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_done = true;
        Poll::Ready(Ok(()))
    }
}

/// Execute Track 1: `driver.rs`, `mod.rs`, `Upgraded`, `RawUpgraded`, and drop order.
pub fn run_driver_and_drop_order_sequence(scenario: &FuzzDriverScenario) {
    let claims_before = active_claims_for_fuzz();
    for op in scenario.ops.iter().take(16) {
        match op {
            FuzzDriverOp::CheckLocalDropOrder {
                interest_bits,
                into_inner,
                end_both_directions,
                buffered_prefix,
            } => {
                let obs = RecordingObserver::new(*interest_bits);
                let receiver: Arc<dyn BodyObserver> = Arc::new(obs.clone());
                let continuation = interest_from_bits(*interest_bits)
                    .contains(Interest::CHANNEL_LIFECYCLE)
                    .then(|| Box::new(Channel::new_for_test(&receiver)));
                let group = TaskGroup::default();
                let close = group.close_on_drop();
                let active = Arc::new(AtomicUsize::new(0));
                let permit = ActiveStreamPermit::legacy_for_fuzz(active.clone());
                let events = Arc::new(Mutex::new(Vec::new()));
                let detached_via_into_inner = Arc::new(AtomicBool::new(false));

                let probe = DropProbeIo {
                    events: events.clone(),
                    close: group.close_on_drop(),
                    active: active.clone(),
                    _permit: Some(permit),
                    obs: obs.clone(),
                    detached_via_into_inner: detached_via_into_inner.clone(),
                    read_done: false,
                    write_done: false,
                    prefix_pending: false,
                };
                let clamped = &buffered_prefix[..buffered_prefix.len().min(MAX_PAYLOAD)];
                let mut raw = RawUpgraded::<LocalMode>::new(probe, Bytes::copy_from_slice(clamped));
                raw.close = Some(close);
                let mut upgraded = Upgraded {
                    inner: raw,
                    continuation,
                };
                let _ = format!("{upgraded:?}");
                let mut cx = Context::from_waker(Waker::noop());
                if *end_both_directions {
                    let mut out = [0u8; 64];
                    for _ in 0..16 {
                        let mut hbuf = hyper::rt::ReadBuf::new(&mut out);
                        let _ = hyper::rt::Read::poll_read(
                            Pin::new(&mut upgraded),
                            &mut cx,
                            hbuf.unfilled(),
                        );
                        if hbuf.filled().is_empty() {
                            break;
                        }
                    }
                    let _ = hyper::rt::Write::poll_shutdown(Pin::new(&mut upgraded), &mut cx);
                }
                if *into_inner {
                    let raw = upgraded.into_inner();
                    detached_via_into_inner.store(true, Ordering::Release);
                    let _ = format!("{raw:?}");
                    assert!(
                        events.lock().map(|v| v.is_empty()).unwrap_or(true),
                        "into_inner must NOT drop io before RawUpgraded drops"
                    );
                    assert_eq!(active.load(Ordering::Acquire), 1);
                    drop(raw);
                } else {
                    drop(upgraded);
                }
                assert_eq!(
                    events.lock().map(|v| v.len()).unwrap_or(0),
                    1,
                    "DropProbeIo must drop exactly once"
                );
                assert!(group.is_closing(), "CloseOnDrop must close TaskGroup");
                assert_eq!(
                    active.load(Ordering::Acquire),
                    0,
                    "ActiveStreamPermit must release on drop"
                );
                obs.check_interest_gating();
            }
            FuzzDriverOp::RunH1Upgrade {
                local_mode,
                interest_bits,
                upgrade_header,
                buffered_prefix,
                io,
                ops,
                drop_future_after_first_poll,
                skip_handoff_metadata,
            } => {
                run_h1_upgrade_case(
                    *local_mode,
                    *interest_bits,
                    upgrade_header,
                    buffered_prefix,
                    io,
                    ops,
                    *drop_future_after_first_poll,
                    *skip_handoff_metadata,
                );
            }
            FuzzDriverOp::MismatchH1LocalOnSend { interest_bits } => {
                let obs = RecordingObserver::new(*interest_bits);
                let group = TaskGroup::default();
                let handoff = LocalH1Handoff::default();
                handoff.request_started();
                let Some(local_upgrade) = handoff.finish_headers(true) else {
                    continue;
                };
                let pending = PendingUpgrade::H1Local(local_upgrade, group.close_on_drop());
                let meta = make_handoff_meta(
                    ChannelHandoffMode::Http1Upgrade,
                    StatusCode::SWITCHING_PROTOCOLS,
                    Some("websocket"),
                    interest_from_bits(*interest_bits).contains(Interest::RESPONSE_CHANNEL_HANDOFF),
                );
                let resp = make_observed_send_response(
                    &obs,
                    StatusCode::SWITCHING_PROTOCOLS,
                    Version::HTTP_11,
                    meta,
                    Some(pending),
                    None,
                );
                let mut cx = Context::from_waker(Waker::noop());
                let mut fut = pin!(resp.upgrade());
                let res = fut.as_mut().poll(&mut cx);
                assert!(
                    matches!(res, Poll::Ready(Err(AioductError::Unsupported(_)))),
                    "H1Local on SendMode must return Unsupported"
                );
                obs.check_interest_gating();
            }
            FuzzDriverOp::CrossModeH1SendOnLocal {
                interest_bits,
                drop_sender_early,
                close_group_early,
            } => {
                let obs = RecordingObserver::new(*interest_bits);
                let group = TaskGroup::default();
                let (tx, rx) = oneshot::channel();
                let pending = PendingUpgrade::H1Send(PendingUpgradeSend::from_parts_for_test(
                    rx,
                    group.close_on_drop(),
                ));
                if *close_group_early {
                    group.close();
                }
                if *drop_sender_early {
                    drop(tx);
                }
                let meta = make_handoff_meta(
                    ChannelHandoffMode::Http1Upgrade,
                    StatusCode::SWITCHING_PROTOCOLS,
                    Some("raw"),
                    interest_from_bits(*interest_bits).contains(Interest::RESPONSE_CHANNEL_HANDOFF),
                );
                let resp = make_observed_local_response(
                    &obs,
                    StatusCode::SWITCHING_PROTOCOLS,
                    Version::HTTP_11,
                    meta,
                    Some(pending),
                    None,
                );
                let mut cx = Context::from_waker(Waker::noop());
                {
                    let mut fut = pin!(resp.upgrade());
                    let first = fut.as_mut().poll(&mut cx);
                    if *drop_sender_early {
                        assert!(matches!(first, Poll::Ready(Err(_))));
                    }
                }
                obs.check_interest_gating();
            }
            FuzzDriverOp::MissingUpgradeHandle {
                local_mode,
                interest_bits,
            } => {
                let obs = RecordingObserver::new(*interest_bits);
                let meta = make_handoff_meta(
                    ChannelHandoffMode::Http1Upgrade,
                    StatusCode::SWITCHING_PROTOCOLS,
                    Some("raw"),
                    interest_from_bits(*interest_bits).contains(Interest::RESPONSE_CHANNEL_HANDOFF),
                );
                let mut cx = Context::from_waker(Waker::noop());
                if *local_mode {
                    let resp = make_observed_local_response(
                        &obs,
                        StatusCode::SWITCHING_PROTOCOLS,
                        Version::HTTP_11,
                        meta,
                        None,
                        None,
                    );
                    let mut fut = pin!(resp.upgrade());
                    let res = fut.as_mut().poll(&mut cx);
                    assert!(matches!(
                        res,
                        Poll::Ready(Err(AioductError::HttpProtocol(_)))
                    ));
                } else {
                    let resp = make_observed_send_response(
                        &obs,
                        StatusCode::SWITCHING_PROTOCOLS,
                        Version::HTTP_11,
                        meta,
                        None,
                        None,
                    );
                    let mut fut = pin!(resp.upgrade());
                    assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
                }
                obs.check_interest_gating();
            }
            FuzzDriverOp::DebugAndDetach {
                interest_bits,
                call_into_inner,
            } => {
                let obs = RecordingObserver::new(*interest_bits);
                let receiver: Arc<dyn BodyObserver> = Arc::new(obs.clone());
                let continuation = interest_from_bits(*interest_bits)
                    .contains(Interest::CHANNEL_LIFECYCLE)
                    .then(|| Box::new(Channel::new_for_test(&receiver)));
                let upgraded = Upgraded {
                    inner: RawUpgraded::<LocalMode>::new(
                        MockIo::from_bytes(b"hi", 0).handle(),
                        Bytes::new(),
                    ),
                    continuation,
                };
                assert!(format!("{upgraded:?}").contains("Upgraded"));
                if *call_into_inner {
                    let raw = upgraded.into_inner();
                    assert!(format!("{raw:?}").contains("RawUpgraded"));
                } else {
                    drop(upgraded);
                }
                obs.check_interest_gating();
            }
        }
    }
    assert_eq!(active_claims_for_fuzz(), claims_before);
    clear_send_tasks();
}

#[allow(clippy::too_many_arguments)]
fn run_h1_upgrade_case(
    local_mode: bool,
    interest_bits: u32,
    upgrade_header: &[u8],
    buffered_prefix: &[u8],
    io_cfg: &FuzzMockIoConfig,
    ops: &[FuzzStreamOp],
    drop_future_after_first_poll: bool,
    skip_handoff_metadata: bool,
) {
    let obs = RecordingObserver::new(interest_bits);
    let prefix = &buffered_prefix[..buffered_prefix.len().min(MAX_PAYLOAD)];
    let live = &io_cfg.read_data[..io_cfg.read_data.len().min(MAX_PAYLOAD)];
    let mut head = build_h1_response_head(upgrade_header, prefix);
    head.extend_from_slice(live);

    let mut cfg = io_cfg.clone();
    cfg.read_data = Vec::new();
    let mock = MockIo::new(&cfg);

    let mut expected = Vec::with_capacity(prefix.len() + live.len());
    expected.extend_from_slice(prefix);
    expected.extend_from_slice(live);

    let group = TaskGroup::default();
    let mut cx = Context::from_waker(Waker::noop());
    let mut hs = pin!(hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(
        mock.handle()
    ));
    let Poll::Ready(Ok((mut sender, conn))) = hs.as_mut().poll(&mut cx) else {
        return;
    };

    let req = match Request::builder()
        .uri("http://localhost/ws")
        .header(http::header::HOST, "localhost")
        .header(http::header::CONNECTION, "upgrade")
        .header(http::header::UPGRADE, "websocket")
        .body(Empty::<Bytes>::new())
    {
        Ok(r) => r,
        Err(_) => return,
    };

    let meta = if skip_handoff_metadata {
        None
    } else {
        make_handoff_meta(
            ChannelHandoffMode::Http1Upgrade,
            StatusCode::SWITCHING_PROTOCOLS,
            Some("websocket"),
            interest_from_bits(interest_bits).contains(Interest::RESPONSE_CHANNEL_HANDOFF),
        )
    };

    if local_mode {
        let handoff = LocalH1Handoff::default();
        handoff.request_started();
        let mut send_fut = pin!(sender.send_request(req));
        let h_clone = handoff.clone();
        let mut driver_fut: Pin<Box<dyn Future<Output = ()>>> = Box::pin(async move {
            if let Ok(parts) = conn.without_shutdown().await {
                h_clone.deliver(parts).await;
            }
        });
        let mut send_done = false;
        let mut resp_opt = None;
        if let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
            send_done = true;
            resp_opt = res.ok();
        }
        let mut drv_done = driver_fut.as_mut().poll(&mut cx).is_ready();
        mock.push_read(&head);
        for _ in 0..8 {
            if !send_done && let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
                send_done = true;
                resp_opt = res.ok();
            }
            if !drv_done && driver_fut.as_mut().poll(&mut cx).is_ready() {
                drv_done = true;
                break;
            }
            if send_done {
                break;
            }
        }
        let Some(hyper_resp) = resp_opt else {
            return;
        };
        let Some(local_upg) = handoff.finish_headers(true) else {
            return;
        };
        let pending = PendingUpgrade::H1Local(local_upg, group.close_on_drop());
        let resp = make_observed_local_response(
            &obs,
            hyper_resp.status(),
            hyper_resp.version(),
            meta,
            Some(pending),
            None,
        );
        if drop_future_after_first_poll {
            {
                let mut upg_fut = pin!(resp.upgrade());
                let _ = upg_fut.as_mut().poll(&mut cx);
            }
            drop(driver_fut);
            obs.check_interest_gating();
            return;
        }
        let mut upg_fut = pin!(resp.upgrade());
        let mut upgraded = None;
        let mut drv_opt = (!drv_done).then_some(driver_fut);
        for _ in 0..16 {
            if let Poll::Ready(res) = upg_fut.as_mut().poll(&mut cx) {
                upgraded = res.ok();
                break;
            }
            if let Some(drv) = drv_opt.as_mut()
                && drv.as_mut().poll(&mut cx).is_ready()
            {
                drv_opt.take();
            }
        }
        let check_expected = if io_cfg.read_error_at.is_some() {
            &[][..]
        } else {
            &expected[..]
        };
        if let Some(u) = upgraded {
            enum Handle<M: crate::mode::ExecutionMode> {
                Upgraded(Upgraded<M>),
                Raw(RawUpgraded<M>),
            }
            impl<M: crate::mode::ExecutionMode> hyper::rt::Read for Handle<M> {
                fn poll_read(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: hyper::rt::ReadBufCursor<'_>,
                ) -> Poll<io::Result<()>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_read(cx, buf),
                        Self::Raw(r) => Pin::new(r).poll_read(cx, buf),
                    }
                }
            }
            impl<M: crate::mode::ExecutionMode> hyper::rt::Write for Handle<M> {
                fn poll_write(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<io::Result<usize>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_write(cx, buf),
                        Self::Raw(r) => Pin::new(r).poll_write(cx, buf),
                    }
                }
                fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_flush(cx),
                        Self::Raw(r) => Pin::new(r).poll_flush(cx),
                    }
                }
                fn poll_shutdown(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<io::Result<()>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_shutdown(cx),
                        Self::Raw(r) => Pin::new(r).poll_shutdown(cx),
                    }
                }
            }
            drive_stream_ops(
                Some(Handle::Upgraded(u)),
                drv_opt,
                Some(&group),
                check_expected,
                ops,
                |h| match h {
                    Handle::Upgraded(u) => Some(Handle::Raw(u.into_inner())),
                    Handle::Raw(r) => Some(Handle::Raw(r)),
                },
            );
        } else {
            drop(drv_opt);
        }
    } else {
        let mut send_fut = pin!(sender.send_request(req));
        let mut conn_fut: Pin<Box<dyn Future<Output = ()>>> = Box::pin(async move {
            let _ = conn.with_upgrades().await;
        });
        let mut send_done = false;
        let mut resp_opt = None;
        if let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
            send_done = true;
            resp_opt = res.ok();
        }
        let mut drv_done = conn_fut.as_mut().poll(&mut cx).is_ready();
        mock.push_read(&head);
        for _ in 0..8 {
            if !send_done && let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
                send_done = true;
                resp_opt = res.ok();
            }
            if !drv_done && conn_fut.as_mut().poll(&mut cx).is_ready() {
                drv_done = true;
                break;
            }
            if send_done {
                break;
            }
        }
        let Some(hyper_resp) = resp_opt else {
            return;
        };
        let on_upg = hyper_resp
            .extensions()
            .get::<hyper::upgrade::OnUpgrade>()
            .cloned();
        let mut resp = make_observed_send_response(
            &obs,
            hyper_resp.status(),
            hyper_resp.version(),
            meta,
            None,
            on_upg,
        );
        PendingUpgradeSend::attach::<FuzzPollRuntime>(&mut resp, &group);
        if drop_future_after_first_poll {
            {
                let mut upg_fut = pin!(resp.upgrade());
                let _ = upg_fut.as_mut().poll(&mut cx);
            }
            drop(conn_fut);
            clear_send_tasks();
            obs.check_interest_gating();
            return;
        }
        let mut upg_fut = pin!(resp.upgrade());
        let mut upgraded = None;
        let mut drv_opt = (!drv_done).then_some(conn_fut);
        for _ in 0..16 {
            drain_send_tasks();
            if let Poll::Ready(res) = upg_fut.as_mut().poll(&mut cx) {
                upgraded = res.ok();
                break;
            }
            if let Some(drv) = drv_opt.as_mut()
                && drv.as_mut().poll(&mut cx).is_ready()
            {
                drv_opt.take();
            }
        }
        let check_expected = if io_cfg.read_error_at.is_some() {
            &[][..]
        } else {
            &expected[..]
        };
        if let Some(u) = upgraded {
            enum Handle {
                Upgraded(Upgraded<SendMode>),
                Raw(RawUpgraded<SendMode>),
            }
            impl hyper::rt::Read for Handle {
                fn poll_read(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: hyper::rt::ReadBufCursor<'_>,
                ) -> Poll<io::Result<()>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_read(cx, buf),
                        Self::Raw(r) => Pin::new(r).poll_read(cx, buf),
                    }
                }
            }
            impl hyper::rt::Write for Handle {
                fn poll_write(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<io::Result<usize>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_write(cx, buf),
                        Self::Raw(r) => Pin::new(r).poll_write(cx, buf),
                    }
                }
                fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_flush(cx),
                        Self::Raw(r) => Pin::new(r).poll_flush(cx),
                    }
                }
                fn poll_shutdown(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<io::Result<()>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_shutdown(cx),
                        Self::Raw(r) => Pin::new(r).poll_shutdown(cx),
                    }
                }
            }
            drive_stream_ops(
                Some(Handle::Upgraded(u)),
                drv_opt,
                Some(&group),
                check_expected,
                ops,
                |h| match h {
                    Handle::Upgraded(u) => Some(Handle::Raw(u.into_inner())),
                    Handle::Raw(r) => Some(Handle::Raw(r)),
                },
            );
        } else {
            drop(drv_opt);
        }
    }

    clear_send_tasks();
    obs.check_interest_gating();
}

// ── Track 2: HTTP/2 Extended CONNECT & plain CONNECT upgrades ────────────────

fn push_h2_frame(out: &mut Vec<u8>, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len();
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

fn encode_h2_status_headers(status: u16) -> Vec<u8> {
    match status {
        200 => vec![0x88],
        204 => vec![0x89],
        206 => vec![0x8a],
        304 => vec![0x8b],
        400 => vec![0x8c],
        404 => vec![0x8d],
        500 => vec![0x8e],
        _ => {
            let s = format!("{:03}", status.clamp(100, 599));
            let mut out = Vec::with_capacity(5);
            out.push(0x08); // literal without indexing, name index 8 (:status)
            out.push(3);
            out.extend_from_slice(s.as_bytes());
            out
        }
    }
}

/// Execute Track 2: in-memory Hyper HTTP/2 Extended CONNECT / plain CONNECT upgrades.
pub fn run_h2_extended_connect_sequence(scenario: &FuzzH2ConnectScenario) {
    let obs = RecordingObserver::new(scenario.interest_bits);
    let mut wire = Vec::new();
    match scenario.server_connect_setting {
        0 => push_h2_frame(&mut wire, 0x04, 0x00, 0, &[]),
        1 => push_h2_frame(
            &mut wire,
            0x04,
            0x00,
            0,
            &[0x00, 0x08, 0x00, 0x00, 0x00, 0x00],
        ),
        _ => push_h2_frame(
            &mut wire,
            0x04,
            0x00,
            0,
            &[0x00, 0x08, 0x00, 0x00, 0x00, 0x01],
        ),
    }
    push_h2_frame(&mut wire, 0x04, 0x01, 0, &[]); // SETTINGS ACK

    let mock = MockIo::from_bytes(&wire, scenario.read_chunk_cap);
    let mut cx = Context::from_waker(Waker::noop());
    let (sender, driver) = crate::h2_transport::handshake_with_clock_instance::<_, _, Empty<Bytes>>(
        crate::h2_transport::FnNowH2Clock::new(FuzzPollRuntime::now),
        mock.handle(),
        crate::h2_proto::settings::LocalSettings::default(),
    );
    let mut conn_fut: Pin<Box<dyn Future<Output = ()>>> = Box::pin(driver);
    let mut conn_done = conn_fut.as_mut().poll(&mut cx).is_ready();
    if !conn_done {
        conn_done = conn_fut.as_mut().poll(&mut cx).is_ready();
    }

    let mut req_builder = Request::builder()
        .method(Method::CONNECT)
        .uri("https://example.com/ws");
    if scenario.protocol.is_none() {
        req_builder = req_builder.uri("example.com:443");
    }
    let Ok(mut req) = req_builder.body(Empty::<Bytes>::new()) else {
        clear_send_tasks();
        return;
    };
    let selected_protocol = scenario.protocol.as_deref().map(|p| {
        if p == "websocket" {
            "websocket"
        } else {
            "connect-ip"
        }
    });
    if let Some(proto) = selected_protocol {
        req.extensions_mut()
            .insert(crate::http2::Protocol::from_static(proto));
    }

    let mut send_fut = pin!(sender.send_request(req));
    let mut send_done = false;
    let mut opened_resp = None;
    if let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
        send_done = true;
        opened_resp = res.ok();
    }
    if !conn_done {
        conn_done = conn_fut.as_mut().poll(&mut cx).is_ready();
    }
    drain_send_tasks();

    // Push server response HEADERS + optional DATA / RST_STREAM / GOAWAY.
    let mut server_reply = Vec::new();
    let h_flags = if scenario.headers_end_stream {
        0x05 // END_HEADERS | END_STREAM
    } else {
        0x04 // END_HEADERS
    };
    let hpack = encode_h2_status_headers(scenario.response_status);
    push_h2_frame(&mut server_reply, 0x01, h_flags, 1, &hpack);

    let mut expected = Vec::new();
    if !scenario.headers_end_stream {
        for (idx, chunk) in scenario.server_data_chunks.iter().take(6).enumerate() {
            let clamped = &chunk[..chunk.len().min(64)];
            let is_last = idx + 1 == scenario.server_data_chunks.len().min(6);
            let d_flags = if is_last && scenario.data_end_stream {
                0x01
            } else {
                0x00
            };
            push_h2_frame(&mut server_reply, 0x00, d_flags, 1, clamped);
            expected.extend_from_slice(clamped);
        }
    }
    if let Some(code) = scenario.rst_stream_code {
        push_h2_frame(&mut server_reply, 0x03, 0x00, 1, &code.to_be_bytes());
    }
    if let Some(code) = scenario.goaway_code {
        let mut payload = Vec::with_capacity(8);
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&code.to_be_bytes());
        push_h2_frame(&mut server_reply, 0x07, 0x00, 0, &payload);
    }
    mock.push_read(&server_reply);

    for _ in 0..8 {
        drain_send_tasks();
        if !conn_done && conn_fut.as_mut().poll(&mut cx).is_ready() {
            conn_done = true;
        }
        if !send_done && let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
            opened_resp = res.ok();
            break;
        }
        if conn_done && send_done {
            break;
        }
    }
    let Some(opened_resp) = opened_resp else {
        clear_send_tasks();
        obs.check_interest_gating();
        return;
    };
    let Some(mut upgrade_io) = opened_resp.upgrade else {
        clear_send_tasks();
        obs.check_interest_gating();
        return;
    };

    let active = Arc::new(AtomicUsize::new(0));
    let permit = ActiveStreamPermit::legacy_for_fuzz(active.clone());
    assert_eq!(active.load(Ordering::Acquire), 1);

    upgrade_io.attach_permit(Some(permit));
    let pending = PendingUpgrade::H2(upgrade_io);
    if scenario.drop_unclaimed {
        drop(pending);
        assert_eq!(
            active.load(Ordering::Acquire),
            0,
            "dropping unclaimed PendingUpgrade::H2 must release permit"
        );
        clear_send_tasks();
        obs.check_interest_gating();
        return;
    }

    let mode = if selected_protocol.is_some() {
        ChannelHandoffMode::Http2ExtendedConnect
    } else {
        ChannelHandoffMode::Http2Connect
    };
    let status =
        StatusCode::from_u16(scenario.response_status.clamp(100, 599)).unwrap_or(StatusCode::OK);
    let meta = if status.is_success() {
        make_handoff_meta(
            mode,
            status,
            selected_protocol,
            interest_from_bits(scenario.interest_bits).contains(Interest::RESPONSE_CHANNEL_HANDOFF),
        )
    } else {
        None
    };

    if scenario.local_mode {
        let resp =
            make_observed_local_response(&obs, status, Version::HTTP_2, meta, Some(pending), None);
        if scenario.cancel_after_first_poll {
            {
                let mut fut = pin!(resp.upgrade());
                let _ = fut.as_mut().poll(&mut cx);
            }
            assert_eq!(active.load(Ordering::Acquire), 0);
            clear_send_tasks();
            obs.check_interest_gating();
            return;
        }
        let mut fut = pin!(resp.upgrade());
        let mut upgraded = None;
        for _ in 0..8 {
            drain_send_tasks();
            if !conn_done && conn_fut.as_mut().poll(&mut cx).is_ready() {
                conn_done = true;
            }
            if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                upgraded = res.ok();
                break;
            }
        }
        if let Some(u) = upgraded {
            assert_eq!(active.load(Ordering::Acquire), 1);
            let check_expected =
                if scenario.rst_stream_code.is_some() || scenario.goaway_code.is_some() {
                    &[][..]
                } else {
                    &expected[..]
                };
            let mut raw_opt: Option<RawUpgraded<LocalMode>> = None;
            let mut u_opt: Option<Upgraded<LocalMode>> = Some(u);
            for op in scenario.ops.iter().take(16) {
                match op {
                    FuzzStreamOp::Read { cap } => {
                        let size = (*cap as usize).min(MAX_BUFFER_CAP);
                        let mut buf = vec![0u8; size];
                        let mut hbuf = hyper::rt::ReadBuf::new(&mut buf);
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_read(&mut cx, hbuf.unfilled());
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_read(&mut cx, hbuf.unfilled());
                        }
                    }
                    FuzzStreamOp::Write { data } => {
                        let slice = &data[..data.len().min(64)];
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_write(&mut cx, slice);
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_write(&mut cx, slice);
                        }
                    }
                    FuzzStreamOp::Flush => {
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_flush(&mut cx);
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_flush(&mut cx);
                        }
                    }
                    FuzzStreamOp::Shutdown => {
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_shutdown(&mut cx);
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_shutdown(&mut cx);
                        }
                    }
                    FuzzStreamOp::StepDriver => {
                        if !conn_done && conn_fut.as_mut().poll(&mut cx).is_ready() {
                            conn_done = true;
                        }
                        drain_send_tasks();
                    }
                    FuzzStreamOp::IntoInner => {
                        if let Some(u) = u_opt.take() {
                            raw_opt = Some(u.into_inner());
                            assert_eq!(active.load(Ordering::Acquire), 1);
                        }
                    }
                    FuzzStreamOp::DropHandle => {
                        u_opt.take();
                        raw_opt.take();
                        assert_eq!(active.load(Ordering::Acquire), 0);
                    }
                    FuzzStreamOp::CloseGroup | FuzzStreamOp::DropDriver => {}
                }
            }
            let _ = check_expected;
            drop(u_opt);
            drop(raw_opt);
        }
        assert_eq!(
            active.load(Ordering::Acquire),
            0,
            "H2 ActiveStreamPermit leaked after upgrade teardown"
        );
    } else {
        let resp =
            make_observed_send_response(&obs, status, Version::HTTP_2, meta, Some(pending), None);
        if scenario.cancel_after_first_poll {
            {
                let mut fut = pin!(resp.upgrade());
                let _ = fut.as_mut().poll(&mut cx);
            }
            assert_eq!(active.load(Ordering::Acquire), 0);
            clear_send_tasks();
            obs.check_interest_gating();
            return;
        }
        let mut fut = pin!(resp.upgrade());
        let mut upgraded = None;
        for _ in 0..8 {
            drain_send_tasks();
            if !conn_done && conn_fut.as_mut().poll(&mut cx).is_ready() {
                conn_done = true;
            }
            if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                upgraded = res.ok();
                break;
            }
        }
        if let Some(u) = upgraded {
            assert_eq!(active.load(Ordering::Acquire), 1);
            let mut raw_opt: Option<RawUpgraded<SendMode>> = None;
            let mut u_opt: Option<Upgraded<SendMode>> = Some(u);
            for op in scenario.ops.iter().take(16) {
                match op {
                    FuzzStreamOp::Read { cap } => {
                        let size = (*cap as usize).min(MAX_BUFFER_CAP);
                        let mut buf = vec![0u8; size];
                        let mut hbuf = hyper::rt::ReadBuf::new(&mut buf);
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_read(&mut cx, hbuf.unfilled());
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_read(&mut cx, hbuf.unfilled());
                        }
                    }
                    FuzzStreamOp::Write { data } => {
                        let slice = &data[..data.len().min(64)];
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_write(&mut cx, slice);
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_write(&mut cx, slice);
                        }
                    }
                    FuzzStreamOp::Flush => {
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_flush(&mut cx);
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_flush(&mut cx);
                        }
                    }
                    FuzzStreamOp::Shutdown => {
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_shutdown(&mut cx);
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_shutdown(&mut cx);
                        }
                    }
                    FuzzStreamOp::StepDriver => {
                        if !conn_done && conn_fut.as_mut().poll(&mut cx).is_ready() {
                            conn_done = true;
                        }
                        drain_send_tasks();
                    }
                    FuzzStreamOp::IntoInner => {
                        if let Some(u) = u_opt.take() {
                            raw_opt = Some(u.into_inner());
                            assert_eq!(active.load(Ordering::Acquire), 1);
                        }
                    }
                    FuzzStreamOp::DropHandle => {
                        u_opt.take();
                        raw_opt.take();
                        assert_eq!(active.load(Ordering::Acquire), 0);
                    }
                    FuzzStreamOp::CloseGroup | FuzzStreamOp::DropDriver => {}
                }
            }
            drop(u_opt);
            drop(raw_opt);
        }
        assert_eq!(
            active.load(Ordering::Acquire),
            0,
            "H2 ActiveStreamPermit leaked after upgrade teardown"
        );
    }

    let _ = mock.written();
    clear_send_tasks();
    obs.check_interest_gating();
}

// ── Track 3: observation.rs state machine & reference oracle ─────────────────

#[derive(Debug)]
struct MarkerError(u64);

impl std::fmt::Display for MarkerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "marker-{}", self.0)
    }
}

impl std::error::Error for MarkerError {}

/// Execute Track 3: `HandoffRequest`, `HandoffMetadata`, `Handoff`, `Channel`, and `io_error`.
pub fn run_observation_sequence(scenario: &FuzzObservationScenario) {
    let eff = interest_from_bits(scenario.interest_bits);
    let obs = RecordingObserver::new(scenario.interest_bits);

    let method = match scenario.method_kind % 5 {
        0 => Method::GET,
        1 => Method::CONNECT,
        2 => Method::POST,
        3 => Method::HEAD,
        _ => Method::OPTIONS,
    };
    let version = match scenario.version_kind % 4 {
        0 => Version::HTTP_10,
        1 => Version::HTTP_11,
        2 => Version::HTTP_2,
        _ => Version::HTTP_3,
    };
    let status = StatusCode::from_u16(scenario.status.clamp(100, 599)).unwrap_or(StatusCode::OK);

    // 1. Capture HandoffRequest and compare against independent RFC 9110 §7.8 oracle.
    let mut req_builder = Request::builder().method(method.clone()).uri("/ws");
    let mut oracle_has_conn_upgrade = false;
    for raw in scenario.connection_headers.iter().take(4) {
        if let Ok(val) = HeaderValue::from_bytes(raw) {
            if let Ok(s) = val.to_str()
                && s.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            {
                oracle_has_conn_upgrade = true;
            }
            req_builder = req_builder.header(http::header::CONNECTION, val);
        }
    }
    let mut oracle_has_upgrade_hdr = false;
    if let Some(raw_upg) = &scenario.request_upgrade_header
        && let Ok(val) = HeaderValue::from_bytes(raw_upg)
    {
        oracle_has_upgrade_hdr = true;
        req_builder = req_builder.header(http::header::UPGRADE, val);
    }

    if let Ok(mut req) = req_builder.body(()) {
        if scenario.request_protocol.is_some() {
            req.extensions_mut()
                .insert(crate::http2::Protocol::from_static("websocket"));
        }
        let handle = RequestObservationHandle::new(
            &obs,
            RequestInfo {
                method: req.method(),
                initial_uri: req.uri(),
            },
            None,
        );
        if let Some(handle) = handle {
            if let Some(counter) = handle.attempt_counter() {
                req.extensions_mut().insert(counter);
            }
            let captured = HandoffRequest::capture(&req);
            let wants_any =
                eff.intersects(Interest::RESPONSE_CHANNEL_HANDOFF | Interest::CHANNEL_LIFECYCLE);
            assert_eq!(captured.is_some(), wants_any);
            if let Some(captured) = captured {
                let mut resp_headers = HeaderMap::new();
                if let Some(raw_resp_upg) = &scenario.response_upgrade_header
                    && let Ok(val) = HeaderValue::from_bytes(raw_resp_upg)
                {
                    resp_headers.insert(HeaderName::from_static("upgrade"), val);
                }
                let assoc_calls = AtomicUsize::new(0);
                let metadata =
                    HandoffMetadata::selected(&captured, version, status, &resp_headers, || {
                        assoc_calls.fetch_add(1, Ordering::AcqRel);
                        ConnectionAssociation::allocate()
                    });
                let oracle_selected = match version {
                    Version::HTTP_11
                        if oracle_has_upgrade_hdr
                            && oracle_has_conn_upgrade
                            && status == StatusCode::SWITCHING_PROTOCOLS =>
                    {
                        true
                    }
                    Version::HTTP_10 | Version::HTTP_11
                        if method == Method::CONNECT && status.is_success() =>
                    {
                        true
                    }
                    Version::HTTP_2 if method == Method::CONNECT && status.is_success() => true,
                    _ => false,
                };
                assert_eq!(
                    metadata.is_some(),
                    oracle_selected,
                    "HandoffMetadata::selected diverged from protocol oracle"
                );
                if metadata.is_some() {
                    let expected_alloc =
                        usize::from(eff.contains(Interest::RESPONSE_CHANNEL_HANDOFF));
                    assert_eq!(assoc_calls.load(Ordering::Acquire), expected_alloc);
                }

                // 2. Drive Handoff state machine.
                if let Some(meta) = metadata {
                    let receiver: Arc<dyn BodyObserver> = Arc::new(obs.clone());
                    let mut handoff = Some(Handoff::start(receiver, meta));
                    let mut failed_once = false;
                    let mut succeeded_called = false;
                    let mut produced_channel: Option<Box<Channel>> = None;
                    for op in scenario.handoff_ops.iter().take(8) {
                        match op {
                            FuzzHandoffOp::Resolved => {
                                if let Some(h) = handoff.as_mut() {
                                    h.resolved();
                                }
                            }
                            FuzzHandoffOp::Failed { error_kind } => {
                                if !failed_once && let Some(h) = handoff.as_mut() {
                                    failed_once = true;
                                    let err =
                                        AioductError::from_io_ref(&io_error_from_byte(*error_kind));
                                    h.failed(&err);
                                }
                            }
                            FuzzHandoffOp::Succeeded => {
                                if !failed_once && let Some(h) = handoff.take() {
                                    succeeded_called = true;
                                    produced_channel = h.succeeded();
                                }
                            }
                            FuzzHandoffOp::Drop => {
                                handoff.take();
                            }
                        }
                    }
                    assert_eq!(
                        produced_channel.is_some(),
                        succeeded_called && eff.contains(Interest::CHANNEL_LIFECYCLE),
                        "Channel creation must strictly match CHANNEL_LIFECYCLE interest"
                    );
                    drop(handoff);
                    drop(produced_channel);
                }
            }
        }
    }

    // 3. Direct Channel state machine fuzzing against reference model.
    // Production only constructs `Channel` when `CHANNEL_LIFECYCLE` is enabled
    // (verified in step 2 above).
    let chan_bits = scenario.interest_bits | (1u32 << 10);
    let chan_obs = RecordingObserver::new(chan_bits);
    let receiver: Arc<dyn BodyObserver> = Arc::new(chan_obs.clone());
    let mut channel = Some(Box::new(Channel::new_for_test(&receiver)));
    let has_bytes = eff.contains(Interest::CHANNEL_BYTES);
    let mut ref_read: u64 = if scenario.near_max_counters {
        u64::MAX - 2
    } else {
        0
    };
    let mut ref_write: u64 = if scenario.near_max_counters {
        u64::MAX - 2
    } else {
        0
    };
    if scenario.near_max_counters
        && let Some(ch) = channel.as_mut()
    {
        ch.set_bytes_for_fuzz(ref_read, ref_write);
    }
    let mut ref_eof = false;
    let mut ref_shutdown = false;
    let mut ref_detached = false;
    let mut expected_events = Vec::new();

    for (idx, op) in scenario.channel_ops.iter().take(MAX_OPS).enumerate() {
        match op {
            FuzzChannelOp::Read {
                available,
                delivered,
            } => {
                let avail = *available as usize;
                let deliv = (*delivered as usize).min(avail);
                if let Some(ch) = channel.as_mut() {
                    ch.read(avail, deliv);
                    if !ref_detached && !ref_eof {
                        ref_read = ref_read.saturating_add(deliv as u64);
                        if avail != 0 && deliv == 0 {
                            ref_eof = true;
                            expected_events.push(RecordedEvent::ChannelReadEof {
                                read_bytes: has_bytes.then_some(ref_read),
                            });
                        }
                    }
                }
            }
            FuzzChannelOp::Written { accepted } => {
                if let Some(ch) = channel.as_mut() {
                    ch.written(*accepted as usize);
                    if !ref_detached && !ref_shutdown {
                        ref_write = ref_write.saturating_add(*accepted as u64);
                    }
                }
            }
            FuzzChannelOp::Shutdown => {
                if let Some(ch) = channel.as_mut() {
                    ch.shutdown();
                    if !ref_detached && !ref_shutdown {
                        ref_shutdown = true;
                        expected_events.push(RecordedEvent::ChannelWriteShutdown {
                            write_bytes: has_bytes.then_some(ref_write),
                        });
                    }
                }
            }
            FuzzChannelOp::IoError {
                op_kind,
                error_kind,
            } => {
                let chan_op = match op_kind % 4 {
                    0 => ChannelIoOperation::Read,
                    1 => ChannelIoOperation::Write,
                    2 => ChannelIoOperation::Flush,
                    _ => ChannelIoOperation::Shutdown,
                };
                let orig = io::Error::new(
                    io_error_from_byte(*error_kind).kind(),
                    MarkerError(idx as u64),
                );
                let orig_ptr = orig
                    .get_ref()
                    .map(|r| std::ptr::from_ref(r) as *const () as usize);
                if let Some(Err(returned)) = Some(io_error::<()>(&channel, chan_op, orig)) {
                    let ret_ptr = returned
                        .get_ref()
                        .map(|r| std::ptr::from_ref(r) as *const () as usize);
                    assert_eq!(
                        orig_ptr, ret_ptr,
                        "io_error must preserve original io::Error allocation"
                    );
                }
                if channel.is_some() && !ref_detached {
                    let dir_ended = match chan_op {
                        ChannelIoOperation::Read => ref_eof,
                        ChannelIoOperation::Write
                        | ChannelIoOperation::Flush
                        | ChannelIoOperation::Shutdown => ref_shutdown,
                    };
                    if !dir_ended {
                        expected_events.push(RecordedEvent::ChannelIoError {
                            op: chan_op,
                            read_bytes: has_bytes.then_some(ref_read),
                            write_bytes: has_bytes.then_some(ref_write),
                        });
                    }
                }
            }
            FuzzChannelOp::Detach { into_inner } => {
                let reason = if *into_inner {
                    ChannelDetachReason::IntoInner
                } else {
                    ChannelDetachReason::Dropped
                };
                if let Some(ch) = channel.as_mut() {
                    ch.detach(reason);
                    if !ref_detached && !(ref_eof && ref_shutdown) {
                        expected_events.push(RecordedEvent::ChannelDetached {
                            reason,
                            read_eof: ref_eof,
                            write_shutdown: ref_shutdown,
                            read_bytes: has_bytes.then_some(ref_read),
                            write_bytes: has_bytes.then_some(ref_write),
                        });
                    }
                    ref_detached = true;
                }
            }
            FuzzChannelOp::Drop => {
                if channel.take().is_some() && !ref_detached && !(ref_eof && ref_shutdown) {
                    expected_events.push(RecordedEvent::ChannelDetached {
                        reason: ChannelDetachReason::Dropped,
                        read_eof: ref_eof,
                        write_shutdown: ref_shutdown,
                        read_bytes: has_bytes.then_some(ref_read),
                        write_bytes: has_bytes.then_some(ref_write),
                    });
                    ref_detached = true;
                }
            }
        }
    }
    if channel.take().is_some() && !ref_detached && !(ref_eof && ref_shutdown) {
        expected_events.push(RecordedEvent::ChannelDetached {
            reason: ChannelDetachReason::Dropped,
            read_eof: ref_eof,
            write_shutdown: ref_shutdown,
            read_bytes: has_bytes.then_some(ref_read),
            write_bytes: has_bytes.then_some(ref_write),
        });
    }
    assert_eq!(
        chan_obs.events(),
        expected_events,
        "Channel event sequence diverged from reference model"
    );
    chan_obs.check_interest_gating();

    // 4. Response::upgrade() future cancellation / failure ordering via RequestObservationHandle.
    if scenario.check_response_integration {
        let int_obs = RecordingObserver::new(scenario.interest_bits);
        let group = TaskGroup::default();
        let handoff = LocalH1Handoff::default();
        handoff.request_started();
        if let Some(local_upg) = handoff.finish_headers(true) {
            let pending = PendingUpgrade::H1Local(local_upg, group.close_on_drop());
            let meta = make_handoff_meta(
                ChannelHandoffMode::Http1Upgrade,
                StatusCode::SWITCHING_PROTOCOLS,
                Some("websocket"),
                eff.contains(Interest::RESPONSE_CHANNEL_HANDOFF),
            );
            let resp = make_observed_local_response(
                &int_obs,
                StatusCode::SWITCHING_PROTOCOLS,
                Version::HTTP_11,
                meta,
                Some(pending),
                None,
            );
            let mut cx = Context::from_waker(Waker::noop());
            {
                let mut fut = pin!(resp.upgrade());
                assert!(fut.as_mut().poll(&mut cx).is_pending());
            }
            int_obs.check_interest_gating();
        }
    }

    obs.check_interest_gating();
}
