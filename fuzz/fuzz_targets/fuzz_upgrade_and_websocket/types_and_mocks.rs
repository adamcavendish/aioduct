use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use aioduct::MonoTime;

use aioduct::__fuzz::observer::{RequestObservationHandle, allocate_connection_association};
use aioduct::__fuzz::runtime::FuzzTaskGroup;
use aioduct::__fuzz::upgrade::{
    FuzzChannelObserver, FuzzPendingUpgrade, HandoffMetadata, HandoffRequest,
    make_observed_response, protocol_from_static,
};
use aioduct::error::AioductError;
use aioduct::io::{PollRead, PollWrite, ReadStatus};
use aioduct::mode::{LocalMode, SendMode};
use aioduct::observer::{
    ChannelDetachReason, ChannelHandoffMode, ChannelIoEvent, ChannelIoOperation, Interest,
    NoopConnectionObservation, Observer, RequestFinish, RequestFinishReason, RequestInfo,
    RequestObservation, ResponseChannelHandoffEvent,
};
use aioduct::response::{Response, ResponseBody};
use aioduct::runtime::{RuntimeCompletion, RuntimePoll};
use bytes::{Buf, Bytes};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Version};
use http_body::{Body, Frame, SizeHint};

pub(crate) const MAX_OPS: usize = 48;
pub(crate) const MAX_PAYLOAD: usize = 512;
pub(crate) const MAX_BUFFER_CAP: usize = 256;
pub(crate) const MAX_POLL_STEPS: usize = 16;

/// Minimal zero-dependency replacement for `http_body_util::Empty<Bytes>`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct EmptyBody<E = Infallible>(std::marker::PhantomData<fn() -> E>);

impl<E> EmptyBody<E> {
    pub(crate) const fn new() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<E> Body for EmptyBody<E> {
    type Data = Bytes;
    type Error = E;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(0)
    }
}

// ── Shared fuzz input specs ──────────────────────────────────────────────────

/// Fault-injection script parameters for an in-memory mock duplex stream.
#[derive(Clone, Debug)]
pub(crate) struct FuzzMockIoConfig {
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
pub(crate) enum FuzzStreamOp {
    /// Poll [`PollRead::poll_read`] into a buffer of the requested size.
    Read {
        /// Requested buffer capacity in bytes.
        cap: u16,
    },
    /// Poll [`PollWrite::poll_write`] with the given bytes.
    Write {
        /// Bytes to write.
        data: Vec<u8>,
    },
    /// Poll [`PollWrite::poll_flush`].
    Flush,
    /// Poll [`PollWrite::poll_shutdown`].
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
pub(crate) enum FuzzHandoffSpec {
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
pub(crate) struct FuzzLocalHandoffScenario {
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
pub(crate) enum FuzzDriverOp {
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
pub(crate) struct FuzzDriverScenario {
    /// Operations to execute.
    pub ops: Vec<FuzzDriverOp>,
}

/// Track 2 scenario: real in-memory Hyper H2 Extended CONNECT / plain CONNECT upgrade.
#[derive(Clone, Debug)]
pub(crate) struct FuzzH2ConnectScenario {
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
pub(crate) enum FuzzHandoffOp {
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
pub(crate) enum FuzzChannelOp {
    /// Call `Channel::read(ReadStatus::Bytes(delivered) | ReadStatus::Eof)`.
    Read {
        /// Caller buffer capacity in bytes (`0` is a no-op).
        available: u16,
        /// Bytes delivered (clamped to `available`; `0` with `available > 0` signals EOF).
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
pub(crate) struct FuzzObservationScenario {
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

pub(crate) struct FuzzPollRuntime;

impl RuntimeCompletion for FuzzPollRuntime {
    type Mode = SendMode;
    type Sleep = Pin<Box<dyn Future<Output = ()> + Send>>;

    fn sleep(_duration: Duration) -> Self::Sleep {
        Box::pin(std::future::ready(()))
    }

    fn sleep_until(_deadline: MonoTime) -> Self::Sleep {
        Box::pin(std::future::ready(()))
    }

    fn now() -> MonoTime {
        MonoTime::ZERO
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

pub(crate) fn drain_send_tasks() {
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

pub(crate) fn clear_send_tasks() {
    SEND_TASKS.with_borrow_mut(VecDeque::clear);
}

// ── Tracking Waker ───────────────────────────────────────────────────────────

pub(crate) struct WakeCounter(AtomicUsize);

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

pub(crate) fn tracking_waker() -> (Arc<WakeCounter>, Waker) {
    let counter = Arc::new(WakeCounter(AtomicUsize::new(0)));
    let waker = Waker::from(counter.clone());
    (counter, waker)
}

// ── Fault-injecting in-memory duplex MockIo ──────────────────────────────────

pub(crate) fn io_error_from_byte(code: u8) -> io::Error {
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

pub(crate) struct MockIoState {
    pub(crate) read_data: VecDeque<u8>,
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
pub(crate) struct MockIo(pub(crate) Arc<Mutex<MockIoState>>);

impl MockIo {
    pub(crate) fn new(config: &FuzzMockIoConfig) -> Self {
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

    pub(crate) fn from_bytes(bytes: &[u8], read_chunk_cap: usize) -> Self {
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

    pub(crate) fn push_read(&self, bytes: &[u8]) {
        if let Ok(mut s) = self.0.lock() {
            s.read_data.extend(bytes);
        }
    }

    pub(crate) fn written(&self) -> Vec<u8> {
        self.0.lock().map(|s| s.written.clone()).unwrap_or_default()
    }

    pub(crate) fn drop_count(&self) -> usize {
        self.0.lock().map(|s| s.drops).unwrap_or(0)
    }

    pub(crate) fn handle(&self) -> MockIoHandle {
        MockIoHandle(self.0.clone())
    }
}

pub(crate) struct MockIoHandle(Arc<Mutex<MockIoState>>);

impl Drop for MockIoHandle {
    fn drop(&mut self) {
        if let Ok(mut s) = self.0.lock() {
            s.drops += 1;
        }
    }
}

impl PollRead for MockIoHandle {
    fn poll_read(&mut self, _cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PollRead::poll_read requires a non-empty buffer",
            )));
        }
        let Ok(mut s) = self.0.lock() else {
            return Poll::Ready(Err(io::Error::other("poisoned")));
        };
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
            return Poll::Ready(Ok(ReadStatus::Eof));
        }
        let cap = if s.read_chunk_cap == 0 {
            buf.len()
        } else {
            buf.len().min(s.read_chunk_cap)
        };
        let to_copy = s.read_data.len().min(cap);
        for slot in &mut buf[..to_copy] {
            if let Some(b) = s.read_data.pop_front() {
                *slot = b;
            }
        }
        Poll::Ready(Ok(ReadStatus::Bytes(to_copy)))
    }
}

impl PollWrite for MockIoHandle {
    fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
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

    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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

    fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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
pub(crate) enum RecordedEvent {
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
pub(crate) struct RecordingObserver {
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

pub(crate) fn interest_from_raw_bits(raw_bits: u32) -> Interest {
    let mut interest = Interest::EMPTY;
    for (idx, bit) in ALL_INTERESTS.iter().enumerate() {
        if (raw_bits & (1u32 << idx)) != 0 {
            interest = interest.union(*bit);
        }
    }
    interest
}

pub(crate) fn interest_from_bits(raw_bits: u32) -> Interest {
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
    pub(crate) fn new(raw_bits: u32) -> Self {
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

    pub(crate) fn events(&self) -> Vec<RecordedEvent> {
        self.events.lock().map(|v| v.clone()).unwrap_or_default()
    }

    pub(crate) fn detach_count(&self) -> usize {
        self.events()
            .into_iter()
            .filter(|e| matches!(e, RecordedEvent::ChannelDetached { .. }))
            .count()
    }

    pub(crate) fn check_interest_gating(&self) {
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
            _ => return,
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
            _ => return,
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

impl FuzzChannelObserver for RecordingObserver {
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

pub(crate) fn build_h1_response_head(upgrade: &[u8], prefix: &[u8]) -> Vec<u8> {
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

pub(crate) fn make_buffered_bytes(
    prefix: &[u8],
    empty_slice_backing: bool,
) -> (Bytes, Option<Bytes>) {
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

pub(crate) fn make_observed_send_response(
    obs: &RecordingObserver,
    status: StatusCode,
    version: Version,
    metadata: Option<HandoffMetadata>,
    pending: Option<FuzzPendingUpgrade>,
    on_upgrade_ext: Option<hyper::upgrade::OnUpgrade>,
) -> Response<ResponseBody<SendMode>> {
    make_observed_response(
        obs,
        status,
        version,
        EmptyBody::<AioductError>::new,
        metadata,
        pending,
        on_upgrade_ext,
    )
}

pub(crate) fn make_observed_local_response(
    obs: &RecordingObserver,
    status: StatusCode,
    version: Version,
    metadata: Option<HandoffMetadata>,
    pending: Option<FuzzPendingUpgrade>,
    on_upgrade_ext: Option<hyper::upgrade::OnUpgrade>,
) -> Response<ResponseBody<LocalMode>> {
    make_observed_response(
        obs,
        status,
        version,
        EmptyBody::<AioductError>::new,
        metadata,
        pending,
        on_upgrade_ext,
    )
}

pub(crate) fn make_handoff_meta(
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
                protocol_from_static(if p == "websocket" {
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
                protocol_from_static(if p == "websocket" {
                    "websocket"
                } else {
                    "connect-ip"
                })
            }),
        ),
        _ => return None,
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
        allocate_connection_association,
    )
}

pub(crate) fn drive_stream_ops<T>(
    mut handle: Option<T>,
    mut driver: Option<Pin<Box<dyn Future<Output = ()>>>>,
    group: Option<&FuzzTaskGroup>,
    expected_read: &[u8],
    ops: &[FuzzStreamOp],
    mut on_into_inner: impl FnMut(T) -> Option<T>,
) where
    T: PollRead + PollWrite,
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
                    match io.poll_read(&mut cx, &mut buf) {
                        Poll::Ready(Ok(ReadStatus::Bytes(n))) => {
                            assert!(
                                size > 0 && (1..=size).contains(&n),
                                "PollRead::poll_read returned invalid byte count {n} for buf len {size}"
                            );
                            read_pending = false;
                            read_out.extend_from_slice(&buf[..n]);
                        }
                        Poll::Ready(Ok(ReadStatus::Eof)) => {
                            assert!(
                                size > 0,
                                "PollRead::poll_read must not return Eof for empty buffer"
                            );
                            read_pending = false;
                        }
                        Poll::Ready(Err(err)) => {
                            if size == 0 {
                                assert_eq!(
                                    err.kind(),
                                    io::ErrorKind::InvalidInput,
                                    "empty buffer poll_read must return InvalidInput"
                                );
                            } else {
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
                        }
                        Poll::Pending => {
                            assert!(
                                size > 0,
                                "PollRead::poll_read must not return Pending for empty buffer"
                            );
                            read_pending = true;
                        }
                    }
                }
            }
            FuzzStreamOp::Write { data } => {
                if let Some(io) = handle.as_mut() {
                    let slice = &data[..data.len().min(MAX_PAYLOAD)];
                    match io.poll_write(&mut cx, slice) {
                        Poll::Ready(Ok(n)) => {
                            if slice.is_empty() {
                                assert_eq!(n, 0, "empty write must return Ok(0)");
                            } else {
                                write_pending = false;
                                assert!(
                                    (1..=slice.len()).contains(&n),
                                    "non-empty write must accept 1..={} bytes, got {n}",
                                    slice.len()
                                );
                                write_accepted.extend_from_slice(&slice[..n]);
                            }
                        }
                        Poll::Ready(Err(err)) => {
                            assert!(
                                !slice.is_empty(),
                                "empty poll_write must return Ok(0), not Err({err})"
                            );
                            write_pending = false;
                            if driver_dropped {
                                assert_eq!(err.kind(), io::ErrorKind::NotConnected);
                            } else {
                                saw_write_error = true;
                            }
                        }
                        Poll::Pending => {
                            assert!(
                                !slice.is_empty(),
                                "empty poll_write must return Ok(0), not Pending"
                            );
                            write_pending = true;
                        }
                    }
                }
            }
            FuzzStreamOp::Flush => {
                if let Some(io) = handle.as_mut() {
                    match io.poll_flush(&mut cx) {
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
                    match io.poll_shutdown(&mut cx) {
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
