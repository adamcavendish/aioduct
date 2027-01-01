//! Single-task, zero-`unsafe`, runtime-agnostic HTTP/2 connection driver.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::marker::PhantomData;
use std::mem;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
#[cfg(any(test, feature = "__fuzz", feature = "doh"))]
use std::time::Instant;

use bytes::{Buf, Bytes};
use http_body::Body;
use hyper::rt::{Read, ReadBuf, ReadBufCursor, Write};

use crate::clock::MonoClock;
use crate::core::time::MonoTime;
#[cfg(any(test, feature = "__fuzz", feature = "doh"))]
use crate::core::time::Timeline;
use crate::entropy::non_crypto_random_bytes;
use crate::error::{AioductError, HttpProtocolError};
use crate::h2_proto::client::{
    ClientConnection, ClientEvent, ConnectionFault, OpenStreamRejection, PrefaceState, StreamFault,
};
use crate::h2_proto::frame::Reason;
use crate::h2_proto::settings::{LocalSettings, PeerConnectProtocolState};
use crate::pool::connection::ConnectionMetrics;
#[cfg(any(test, feature = "__fuzz"))]
use crate::runtime::RuntimeCompletion;
#[cfg(any(test, feature = "__fuzz"))]
use crate::runtime::time::SleepUntilMono;
use crate::runtime::{RuntimeLocal, RuntimePoll};

use super::body::H2RecvBody;
use super::error::{
    H2ReplayEvidence, IntoH2BodyError, connection_closed_error, isolate_upload_error,
    map_connection_fault, map_io_error, map_stream_fault, remote_goaway_error,
};
use super::state::{
    ControlCommand, DriverExit, H2Control, H2OpenedResponse, H2SubmitQueue, RecvReleaseSource,
    RemoteGoAwayInfo, ResponseSender, StreamChannel, StreamSubmitFailure, SubmittedRequest,
    TerminalErrorUpdate, TunnelFlushState, recv_release_batch_for_windows,
};
use super::upgrade::H2UpgradeIo;

/// Per-connection seeded non-cryptographic FxHash `BuildHasher` for
/// `H2DriverCore::streams`, whose keys are locally-allocated sequential odd HTTP/2
/// stream IDs (`1, 3, 5…`). Mixing high bits into low bits avoids odd-only
/// bucket bias while per-connection seeding prevents deterministic collision
/// pinning by a slow peer.
#[derive(Clone, Copy)]
pub(super) struct FxStreamBuildHasher {
    seed: u64,
}

impl FxStreamBuildHasher {
    pub(super) fn new() -> Self {
        Self {
            seed: u64::from_ne_bytes(non_crypto_random_bytes::<8>()),
        }
    }
}

pub(super) struct FxStreamHasher(u64);

impl Hasher for FxStreamHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0 ^ (self.0 >> 32)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

impl BuildHasher for FxStreamBuildHasher {
    type Hasher = FxStreamHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FxStreamHasher(self.seed)
    }
}

/// Maximum consecutive internal passes inside one `H2Driver::poll` invocation
/// before cooperatively re-waking the executor so sibling tasks are never starved.
const MAX_DRIVER_PASSES: usize = 32;

/// Maximum upload body frames polled per stream inside one driver pass so
/// adjacent small chunks coalesce into fewer `DATA` frames while keeping
/// cooperative fairness across concurrent streams.
const MAX_UPLOAD_FRAMES_PER_PASS: usize = 64;

/// Maximum consecutive empty `Frame::data` chunks polled per stream in one pass
/// so a body yielding empty chunks cannot spin an executor.
const MAX_EMPTY_UPLOAD_FRAMES_PER_PASS: usize = 16;

/// Size of the per-connection reusable socket read scratch buffer (68 KiB:
/// accommodates four full 16 KiB `DATA` frames plus response `HEADERS` and
/// frame headers in a single `poll_read` without splitting frames into `in_buf`).
const DRIVER_READ_BUF_LEN: usize = 68 * 1024;

/// Maximum consecutive ready socket reads drained per driver pass before
/// flushing control responses (`WINDOW_UPDATE`, `PING ACK`) and yielding.
const MAX_READS_PER_PASS: usize = 4;

/// Maximum consecutive ready socket writes per driver pass before yielding to
/// read incoming frames and process control commands.
const MAX_WRITES_PER_PASS: usize = 8;

/// Maximum outgoing wire bytes written per driver pass before yielding to read
/// incoming frames and process control commands (256 KiB).
const MAX_WRITE_BYTES_PER_PASS: usize = 256 * 1024;

/// Outgoing wire-buffer threshold above which [`H2DriverCore::poll_read_incoming`]
/// stops draining additional reads so queued control responses flush promptly.
const READ_DRAIN_OUTGOING_LIMIT: usize = 16 * 1024;

/// Maximum time the driver waits to flush a final local `GOAWAY` frame onto a
/// stalled or blackholed socket before exiting and reclaiming resources.
const TERMINAL_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// Clock and timer interface abstracting `RuntimeCompletion` and custom
/// drivers (such as DoH's `DnsTransport`) without runtime-specific branching.
pub(crate) trait H2Clock {
    type Sleep: Future<Output = ()> + Unpin;

    /// Whether [`Self::sleep_until`] actually completes and wakes the task at
    /// `deadline`. Timerless clocks (`FnNowH2Clock`, `FixedH2Clock`) set this
    /// to `false` so bounded flush waits never stall on `Pending`.
    const HAS_TIMER: bool = true;

    fn now(&self) -> MonoTime;

    /// Arm a monotonic timer resolving once `self.now() >= deadline`.
    ///
    /// Implementors with `HAS_TIMER == true` must handle arbitrary [`MonoTime`]
    /// deadlines (including spans exceeding `MAX_SLEEP_SEGMENT` and targets
    /// beyond host `Instant::MAX`, e.g. via [`MonoClock::sleep_until`]) and early
    /// wakes.
    fn sleep_until(&self, deadline: MonoTime) -> Self::Sleep;

    /// Return the shared [`MonoClock`] backing this clock when one exists so
    /// [`H2Driver`] and [`H2Control::wait_preface_with_clock`] bind and verify
    /// that they share the same [`MonoTime`] timeline.
    fn control_clock(&self) -> Option<MonoClock> {
        None
    }
}

/// [`H2Clock`] backed by any [`RuntimeCompletion`] runtime's [`MonoClock`].
#[cfg(any(test, feature = "__fuzz"))]
pub(crate) struct RuntimeH2Clock<R> {
    clock: MonoClock,
    _runtime: PhantomData<fn() -> R>,
}

#[cfg(any(test, feature = "__fuzz"))]
impl<R: RuntimeCompletion> RuntimeH2Clock<R> {
    #[inline]
    pub(crate) fn new(clock: MonoClock) -> Self {
        clock.assert_runtime::<R>();
        Self {
            clock,
            _runtime: PhantomData,
        }
    }
}

#[cfg(any(test, feature = "__fuzz"))]
impl<R: RuntimeCompletion> Default for RuntimeH2Clock<R> {
    #[inline]
    fn default() -> Self {
        Self::new(MonoClock::for_runtime::<R>())
    }
}

#[cfg(any(test, feature = "__fuzz"))]
impl<R: RuntimeCompletion> H2Clock for RuntimeH2Clock<R> {
    type Sleep = Pin<Box<SleepUntilMono<R>>>;

    #[inline]
    fn now(&self) -> MonoTime {
        self.clock.now()
    }

    #[inline]
    fn sleep_until(&self, deadline: MonoTime) -> Self::Sleep {
        Box::pin(self.clock.sleep_until::<R>(deadline))
    }

    #[inline]
    fn control_clock(&self) -> Option<MonoClock> {
        Some(self.clock)
    }
}

type SendSleepFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
type LocalSleepFuture = Pin<Box<dyn Future<Output = ()>>>;

fn sleep_until_send<R: RuntimePoll>(clock: MonoClock, deadline: MonoTime) -> SendSleepFuture {
    Box::pin(clock.sleep_until::<R>(deadline))
}

fn sleep_until_local<R: RuntimeLocal>(clock: MonoClock, deadline: MonoTime) -> LocalSleepFuture {
    Box::pin(clock.sleep_until::<R>(deadline))
}

/// Type-erased `Send` [`H2Clock`] backed by any [`RuntimePoll`] runtime's
/// [`MonoClock`], allowing `SendMode` connection handshakes and `H2Driver`
/// shells to compile once across all poll runtimes.
#[derive(Clone, Copy)]
pub(crate) struct ErasedRuntimeH2ClockSend {
    clock: MonoClock,
    sleep: fn(MonoClock, MonoTime) -> SendSleepFuture,
}

impl ErasedRuntimeH2ClockSend {
    #[inline]
    pub(crate) fn new<R: RuntimePoll>(clock: MonoClock) -> Self {
        clock.assert_runtime::<R>();
        Self {
            clock,
            sleep: sleep_until_send::<R>,
        }
    }
}

impl H2Clock for ErasedRuntimeH2ClockSend {
    type Sleep = SendSleepFuture;

    #[inline]
    fn now(&self) -> MonoTime {
        self.clock.now()
    }

    #[inline]
    fn sleep_until(&self, deadline: MonoTime) -> Self::Sleep {
        (self.sleep)(self.clock, deadline)
    }

    #[inline]
    fn control_clock(&self) -> Option<MonoClock> {
        Some(self.clock)
    }
}

/// Type-erased `!Send + !Sync` [`H2Clock`] backed by any [`RuntimeLocal`]
/// runtime's [`MonoClock`], producing `!Send` sleep futures so `LocalMode`
/// connection handshakes and `H2Driver` shells compile once across all local
/// runtimes.
#[derive(Clone, Copy)]
pub(crate) struct ErasedRuntimeH2ClockLocal {
    clock: MonoClock,
    sleep: fn(MonoClock, MonoTime) -> LocalSleepFuture,
    _local: PhantomData<*const ()>,
}

impl ErasedRuntimeH2ClockLocal {
    #[inline]
    pub(crate) fn new<R: RuntimeLocal>(clock: MonoClock) -> Self {
        clock.assert_runtime::<R>();
        Self {
            clock,
            sleep: sleep_until_local::<R>,
            _local: PhantomData,
        }
    }
}

impl H2Clock for ErasedRuntimeH2ClockLocal {
    type Sleep = LocalSleepFuture;

    #[inline]
    fn now(&self) -> MonoTime {
        self.clock.now()
    }

    #[inline]
    fn sleep_until(&self, deadline: MonoTime) -> Self::Sleep {
        (self.sleep)(self.clock, deadline)
    }

    #[inline]
    fn control_clock(&self) -> Option<MonoClock> {
        Some(self.clock)
    }
}

/// [`H2Clock`] reading monotonic timestamps from a runtime-provided `now`
/// function pointer with no background sleep timer (used by inline keep-alive
/// DoH HTTP/2 connections whose exchanges are bounded externally by caller
/// deadlines while remaining `Send` for `!Send` custom runtimes, as well as
/// deterministic fuzz and test drivers).
#[cfg(any(test, feature = "__fuzz", feature = "doh"))]
#[derive(Clone, Copy)]
pub(crate) struct FnNowH2Clock {
    timeline: Timeline,
    now: fn() -> Instant,
}

#[cfg(any(test, feature = "__fuzz", feature = "doh"))]
impl FnNowH2Clock {
    #[cfg(any(test, feature = "__fuzz"))]
    #[inline]
    pub(crate) fn new(now: fn() -> Instant) -> Self {
        Self {
            timeline: Timeline::new(now()),
            now,
        }
    }

    #[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
    #[inline]
    pub(crate) const fn with_timeline(timeline: Timeline, now: fn() -> Instant) -> Self {
        Self { timeline, now }
    }
}

#[cfg(any(test, feature = "__fuzz", feature = "doh"))]
impl H2Clock for FnNowH2Clock {
    type Sleep = std::future::Pending<()>;
    const HAS_TIMER: bool = false;

    #[inline]
    fn now(&self) -> MonoTime {
        self.timeline.at((self.now)())
    }

    #[inline]
    fn sleep_until(&self, _deadline: MonoTime) -> Self::Sleep {
        std::future::pending()
    }
}

/// [`H2Clock`] pinned to a fixed monotonic timestamp with no background sleep
/// timer (used by synchronous unit-test and fuzz fixtures that never sample
/// wall time).
#[cfg(any(test, feature = "__fuzz"))]
#[derive(Clone, Copy)]
pub(crate) struct FixedH2Clock(pub(crate) MonoTime);

#[cfg(any(test, feature = "__fuzz"))]
impl H2Clock for FixedH2Clock {
    type Sleep = std::future::Pending<()>;
    const HAS_TIMER: bool = false;

    #[inline]
    fn now(&self) -> MonoTime {
        self.0
    }

    #[inline]
    fn sleep_until(&self, _deadline: MonoTime) -> Self::Sleep {
        std::future::pending()
    }
}

struct ActiveUpload<B: Body> {
    body: Option<B>,
    /// True once `body` has yielded `END_STREAM`, trailers, or `None` and must
    /// not be polled again. When zero `Frame::data` chunks were ever yielded
    /// (`retained_data` is `None`), `body` itself is retained until the final
    /// `END_STREAM` / trailers frame flushes to the socket so wrappers such as
    /// `H2Body` keep their `Arc<Exchange>` alive through wire flush.
    body_done: bool,
    /// Retained empty handle to the last `B::Data` chunk (e.g. `UploadData`
    /// carrying `Arc<Exchange>`) kept alive until the stream's local side has
    /// been fully written out to the underlying socket.
    retained_data: Option<B::Data>,
    /// Monotonic `proto.outgoing_watermark()` recorded once `body` finished and
    /// `proto` closed the local stream side; `retained_data` / `body` is
    /// released once `bytes_flushed_out` reaches this watermark.
    flush_watermark: Option<u64>,
}

impl<B: Body> ActiveUpload<B> {
    fn finish_body(&mut self) {
        self.body_done = true;
        if self.retained_data.is_some() {
            self.body = None;
        }
    }
}

/// Replay classification for requests rejected before opening a wire stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnsentDisposition {
    /// Reject with `Failed` unless the error itself proves zero server
    /// processing (e.g. remote `GOAWAY`).
    Ambiguous,
    /// Unconditionally report `ProvenUnprocessed` (e.g. remote `GOAWAY` or
    /// local stream-ID exhaustion before stream open).
    ProvenUnprocessed,
}

#[derive(Clone, Copy)]
struct TunnelFlushSnapshot {
    buffered: usize,
    proto_local_closed: bool,
    outgoing_watermark: u64,
    bytes_flushed_out: u64,
    write_failed: bool,
}

#[derive(Default)]
struct TunnelWriteState {
    shutdown_requested: bool,
    shutdown_flushed: bool,
    last_buffered: usize,
    was_local_closed: bool,
    watermark_dirty: bool,
    flush_watermark: Option<u64>,
}

impl TunnelWriteState {
    fn on_queued(&mut self, end_stream: bool) {
        if end_stream {
            self.shutdown_requested = true;
        }
        self.watermark_dirty = true;
    }

    fn sync(&mut self, snapshot: TunnelFlushSnapshot) -> TunnelFlushState {
        if self.shutdown_flushed {
            return TunnelFlushState::ShutdownFlushed;
        }
        let force_watermark = mem::take(&mut self.watermark_dirty);
        let local_closed = self.shutdown_requested && snapshot.proto_local_closed;
        if force_watermark
            || snapshot.buffered != self.last_buffered
            || (local_closed && !self.was_local_closed)
        {
            self.last_buffered = snapshot.buffered;
            self.was_local_closed = local_closed;
            self.flush_watermark = Some(snapshot.outgoing_watermark);
        }
        let wire_flushed = !snapshot.write_failed
            && snapshot.buffered == 0
            && (!self.shutdown_requested || local_closed)
            && self
                .flush_watermark
                .is_none_or(|wm| snapshot.bytes_flushed_out >= wm);
        if wire_flushed {
            self.flush_watermark = None;
            if local_closed {
                self.shutdown_flushed = true;
                return TunnelFlushState::ShutdownFlushed;
            }
            return TunnelFlushState::WireFlushed;
        }
        TunnelFlushState::Pending
    }
}

/// Accumulates connection-level receive-capacity releases across a batch of
/// streams so `H2Driver` emits at most one connection `WINDOW_UPDATE(0)` and
/// feeds BDP once per batch.
#[derive(Default)]
struct RecvCapacityBatch {
    total: u32,
    consumed: u32,
}

impl RecvCapacityBatch {
    fn add(
        &mut self,
        proto: &mut ClientConnection,
        bytes: u32,
        source: RecvReleaseSource,
        now: MonoTime,
    ) {
        if bytes == 0 {
            return;
        }
        if self.total.checked_add(bytes).is_none() {
            self.flush(proto, now);
        }
        self.total += bytes;
        if source == RecvReleaseSource::Consumed {
            self.consumed = self.consumed.saturating_add(bytes);
        }
    }

    fn flush(&mut self, proto: &mut ClientConnection, now: MonoTime) {
        if self.total > 0 {
            proto.finish_recv_capacity_batch(self.total, self.consumed, now);
            self.total = 0;
            self.consumed = 0;
        }
    }
}

struct KeepAliveSleep<S> {
    armed_for: MonoTime,
    sleep: S,
}

/// Stack-borrowed I/O operations erased inside [`H2DriverCore`] so the entire
/// HTTP/2 driver state machine compiles once per body type `B` without
/// monomorphizing over transport stream type `S`.
trait H2Io {
    fn poll_read_dyn(
        &mut self,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>>;

    fn poll_write_dyn(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;

    fn poll_flush_dyn(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

impl<S: Read + Write + Unpin> H2Io for S {
    #[inline]
    fn poll_read_dyn(
        &mut self,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self).poll_read(cx, buf)
    }

    #[inline]
    fn poll_write_dyn(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(self).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush_dyn(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self).poll_flush(cx)
    }
}

/// Stack-borrowed monotonic clock and sleep-timer operations erased inside
/// [`H2DriverCore`] so the driver compiles independently of clock type `C`.
trait H2TimerOps {
    fn now(&self) -> MonoTime;

    fn poll_keep_alive(&mut self, cx: &mut Context<'_>, next_deadline: Option<MonoTime>) -> bool;

    fn poll_terminal_flush_timed_out(&mut self, cx: &mut Context<'_>) -> bool;

    fn clear_timers(&mut self);
}

struct H2Timers<C: H2Clock> {
    clock: C,
    keep_alive_sleep: Option<KeepAliveSleep<C::Sleep>>,
    terminal_flush_sleep: Option<(MonoTime, C::Sleep)>,
}

impl<C: H2Clock> H2Timers<C> {
    fn new(clock: C) -> Self {
        Self {
            clock,
            keep_alive_sleep: None,
            terminal_flush_sleep: None,
        }
    }
}

impl<C: H2Clock> H2TimerOps for H2Timers<C> {
    #[inline]
    fn now(&self) -> MonoTime {
        self.clock.now()
    }

    fn poll_keep_alive(&mut self, cx: &mut Context<'_>, next_deadline: Option<MonoTime>) -> bool {
        let Some(deadline) = next_deadline else {
            self.keep_alive_sleep = None;
            return false;
        };
        // Lazy re-arm: when incoming traffic merely pushes the keep-alive
        // deadline further into the future, keep the currently armed timer
        // instead of allocating a new `Box::pin(SleepUntilMono)` on every read.
        // Re-arm immediately only when no timer is armed or an earlier deadline
        // is required (e.g., after sending a PING whose timeout precedes the
        // previous interval deadline).
        let needs_reset = self
            .keep_alive_sleep
            .as_ref()
            .is_none_or(|armed| deadline < armed.armed_for);
        if needs_reset {
            self.keep_alive_sleep = Some(KeepAliveSleep {
                armed_for: deadline,
                sleep: self.clock.sleep_until(deadline),
            });
        }
        if let Some(armed) = self.keep_alive_sleep.as_mut()
            && Pin::new(&mut armed.sleep).poll(cx).is_ready()
        {
            self.keep_alive_sleep = None;
            return true;
        }
        false
    }

    fn poll_terminal_flush_timed_out(&mut self, cx: &mut Context<'_>) -> bool {
        if !C::HAS_TIMER {
            return true;
        }
        let now = self.clock.now();
        if self.terminal_flush_sleep.is_none() {
            let deadline = now.saturating_add(TERMINAL_FLUSH_TIMEOUT);
            self.terminal_flush_sleep = Some((deadline, self.clock.sleep_until(deadline)));
        }
        if let Some((deadline, sleep)) = self.terminal_flush_sleep.as_mut()
            && (now >= *deadline || Pin::new(sleep).poll(cx).is_ready())
        {
            self.terminal_flush_sleep = None;
            return true;
        }
        false
    }

    fn clear_timers(&mut self) {
        self.keep_alive_sleep = None;
        self.terminal_flush_sleep = None;
    }
}

struct ActiveStream<B: Body> {
    responder: Option<ResponseSender<B>>,
    channel: Option<Arc<StreamChannel>>,
    upload: Option<ActiveUpload<B>>,
    tunnel: Option<TunnelWriteState>,
    remote_closed: bool,
}

/// Clock- and stream-erased core state of [`H2Driver`], parameterized solely
/// on the outgoing request body type `B`.
pub(super) struct H2DriverCore<B>
where
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    proto: ClientConnection,
    control: Arc<H2Control>,
    submit_queue: Arc<H2SubmitQueue<B>>,
    pending_open: VecDeque<SubmittedRequest<B>>,
    streams: HashMap<u32, ActiveStream<B>, FxStreamBuildHasher>,
    read_buf: Box<[u8; DRIVER_READ_BUF_LEN]>,
    cmd_scratch: Vec<ControlCommand>,
    upload_ids_scratch: Vec<u32>,
    upload_rr_cursor: u32,
    pending_preface_valid: Option<MonoTime>,
    pending_invalid_connect_protocol: bool,
    transport_error: Option<(AioductError, MonoTime)>,
    eof_at: Option<MonoTime>,
    protocol_terminal: Option<Option<ConnectionFault>>,
    bytes_flushed_out: u64,
    write_failed: bool,
    needs_flush: bool,
    read_ended: bool,
    has_tunnels: bool,
    keep_alive_armed: bool,
    local_graceful_shutdown: bool,
    finished: bool,
}

/// Single-task HTTP/2 connection driver owning the Sans-IO protocol machine and
/// underlying transport stream directly (zero helper tasks, zero `unsafe`).
pub(crate) struct H2Driver<C, S, B>
where
    C: H2Clock,
    S: Read + Write + Unpin,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    core: Box<H2DriverCore<B>>,
    io: S,
    timers: H2Timers<C>,
}

impl<C, S, B> Unpin for H2Driver<C, S, B>
where
    C: H2Clock,
    S: Read + Write + Unpin,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
}

impl<C, S, B> H2Driver<C, S, B>
where
    C: H2Clock,
    S: Read + Write + Unpin,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    #[cfg(test)]
    pub(crate) fn new_with_clock(
        clock: C,
        local: LocalSettings,
        io: S,
        control: Arc<H2Control>,
        submit_queue: Arc<H2SubmitQueue<B>>,
    ) -> Self {
        control.bind_clock_opt(clock.control_clock());
        let now = clock.now();
        Self {
            core: Box::new(H2DriverCore::new(local, now, control, submit_queue)),
            io,
            timers: H2Timers::new(clock),
        }
    }

    pub(super) fn from_core(clock: C, io: S, core: Box<H2DriverCore<B>>) -> Self {
        Self {
            core,
            io,
            timers: H2Timers::new(clock),
        }
    }

    /// Attach connection lifecycle metrics before spawning the driver task.
    pub(crate) fn set_metrics(&mut self, metrics: Arc<ConnectionMetrics>) {
        self.core.control.attach_metrics(metrics);
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn active_stream_count(&self) -> usize {
        self.core.streams.len()
    }

    #[cfg(any(test, all(feature = "__fuzz", not(target_arch = "wasm32"))))]
    pub(super) fn pending_open_count(&self) -> usize {
        self.core.pending_open.len()
    }

    #[cfg(test)]
    pub(super) fn set_next_stream_id_for_test(&mut self, next_stream_id: u32) {
        self.core.proto.set_next_stream_id_for_test(next_stream_id);
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn queued_submit_count(&self) -> usize {
        self.core.submit_queue.len()
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn has_keep_alive_timer(&self) -> bool {
        self.timers.keep_alive_sleep.is_some()
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn is_finished(&self) -> bool {
        self.core.finished
    }

    /// Write the initial client HTTP/2 preface and `SETTINGS` frame onto the
    /// transport socket, surfacing immediate socket write failures (such as a
    /// closed peer) while leaving buffered TLS flush errors to the driver task.
    #[inline]
    pub(crate) fn flush_initial_preface(
        &mut self,
    ) -> impl Future<Output = Result<(), AioductError>> + '_ {
        std::future::poll_fn(|cx| {
            self.core
                .flush_initial_preface_step(&mut self.io, &mut self.timers, cx)
        })
    }
}

impl<B> H2DriverCore<B>
where
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    pub(super) fn new(
        local: LocalSettings,
        now: MonoTime,
        control: Arc<H2Control>,
        submit_queue: Arc<H2SubmitQueue<B>>,
    ) -> Self {
        let proto = ClientConnection::new(local, now);
        Self {
            proto,
            control,
            submit_queue,
            pending_open: VecDeque::new(),
            streams: HashMap::with_hasher(FxStreamBuildHasher::new()),
            read_buf: Box::new([0u8; DRIVER_READ_BUF_LEN]),
            cmd_scratch: Vec::with_capacity(16),
            upload_ids_scratch: Vec::with_capacity(8),
            upload_rr_cursor: 0,
            pending_preface_valid: None,
            pending_invalid_connect_protocol: false,
            transport_error: None,
            eof_at: None,
            protocol_terminal: None,
            bytes_flushed_out: 0,
            write_failed: false,
            needs_flush: false,
            read_ended: false,
            has_tunnels: false,
            keep_alive_armed: false,
            local_graceful_shutdown: false,
            finished: false,
        }
    }

    fn transport_error(&self) -> Option<&AioductError> {
        self.transport_error.as_ref().map(|(err, _)| err)
    }

    fn transport_error_at(&self) -> Option<MonoTime> {
        self.transport_error.as_ref().map(|(_, at)| *at)
    }

    fn flush_initial_preface_step(
        &mut self,
        io: &mut dyn H2Io,
        timers: &mut dyn H2TimerOps,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), AioductError>> {
        while !self.write_failed && !self.proto.outgoing_bytes().is_empty() {
            match io.poll_write_dyn(cx, self.proto.outgoing_bytes()) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    let io_err = io::Error::new(
                        io::ErrorKind::WriteZero,
                        "HTTP/2 socket write returned 0 bytes",
                    );
                    self.on_write_error(&io_err, timers);
                    break;
                }
                Poll::Ready(Ok(n)) => {
                    self.proto.advance_outgoing(n);
                    self.needs_flush = true;
                }
                Poll::Ready(Err(io_err)) => {
                    self.on_write_error(&io_err, timers);
                    break;
                }
            }
        }
        if self.write_failed {
            let err = self
                .transport_error()
                .cloned()
                .unwrap_or_else(connection_closed_error);
            self.finish_driver(timers, DriverExit::Cancelled);
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(()))
    }

    fn make_submit_failure(
        error: AioductError,
        request: http::Request<B>,
        recover_on_pre_submit: bool,
        disposition: UnsentDisposition,
    ) -> StreamSubmitFailure<B> {
        if recover_on_pre_submit {
            StreamSubmitFailure::Recovered {
                error,
                request: Box::new(request),
            }
        } else if disposition == UnsentDisposition::ProvenUnprocessed
            || error
                .http_protocol()
                .is_some_and(HttpProtocolError::is_remote_h2_goaway)
        {
            StreamSubmitFailure::ProvenUnprocessed(error)
        } else {
            StreamSubmitFailure::Failed(error)
        }
    }

    fn reject_unsent_requests(&mut self, error: &AioductError, disposition: UnsentDisposition) {
        let queued = self.submit_queue.close_and_drain();
        let pending: Vec<_> = self.pending_open.drain(..).collect();
        for submitted in pending.into_iter().chain(queued) {
            let failure = Self::make_submit_failure(
                error.clone(),
                submitted.request,
                submitted.recover_on_pre_submit,
                disposition,
            );
            let _ = submitted.responder.send(Err(failure));
        }
    }

    fn fail_stream_channel(is_tunnel: bool, ch: Arc<StreamChannel>, err: AioductError) {
        if is_tunnel {
            if ch.is_remote_closed() {
                ch.fail_tunnel_write(err);
            } else {
                ch.fail(err);
            }
        } else if !ch.is_remote_closed() {
            ch.fail(err);
        }
    }

    #[inline]
    fn sync_recv_window_hints(&self) {
        self.control
            .set_conn_window_low(self.proto.is_conn_recv_window_low());
        let (stream_target, conn_target) = self.proto.local_recv_window_targets();
        self.control
            .set_recv_release_batch(recv_release_batch_for_windows(stream_target, conn_target));
    }

    /// Retire a stream from `self.streams`, marking its [`StreamChannel`] as
    /// driver-retired (`SeqCst`) and reaping any buffered `pending_release`
    /// credits so retired streams can never strand connection-window credit.
    fn retire_stream(
        &mut self,
        stream_id: u32,
        timers: &dyn H2TimerOps,
    ) -> Option<ActiveStream<B>> {
        let stream = self.streams.remove(&stream_id)?;
        if let Some(ch) = &stream.channel {
            let reaped = ch.retire_from_driver_and_reap();
            if reaped > 0 {
                let ts = timers.now();
                self.proto.finish_recv_capacity_batch(reaped, reaped, ts);
            }
        }
        Some(stream)
    }

    /// Reap connection-level consumed credits released by already-ended
    /// streams without waking the driver on every short response.
    fn reap_deferred_conn_consumed(
        &mut self,
        timers: &dyn H2TimerOps,
        now: &mut Option<MonoTime>,
    ) -> bool {
        let mut total = self.control.take_deferred_conn_consumed();
        if total == 0 {
            return false;
        }
        let ts = *now.get_or_insert_with(|| timers.now());
        while total > 0 {
            let chunk = total.min(u64::from(u32::MAX)) as u32;
            self.proto.finish_recv_capacity_batch(chunk, chunk, ts);
            total -= u64::from(chunk);
        }
        true
    }

    /// Reap un-flushed application-consumed receive credits directly from
    /// active stream channels after `H2Driver` published `conn_window_low = true`
    /// (`SeqCst`) so sleeping consumers can never strand credit.
    fn reap_low_window_pending_releases(&mut self, timers: &dyn H2TimerOps) {
        let mut now = None;
        let _ = self.reap_deferred_conn_consumed(timers, &mut now);
        if self.streams.is_empty() {
            return;
        }
        let mut batch = RecvCapacityBatch::default();
        for (&stream_id, stream) in &self.streams {
            if let Some(ch) = &stream.channel {
                let bytes = ch.reap_pending_release();
                if bytes > 0 {
                    let ts = *now.get_or_insert_with(|| timers.now());
                    self.proto
                        .release_stream_recv_capacity_only(stream_id, bytes);
                    batch.add(&mut self.proto, bytes, RecvReleaseSource::Consumed, ts);
                }
            }
        }
        if let Some(ts) = now {
            batch.flush(&mut self.proto, ts);
        }
    }

    fn flush_command_batches(
        &mut self,
        recv_batch: &mut RecvCapacityBatch,
        pending_tunnel_flush: &mut bool,
        now: MonoTime,
        timers: &dyn H2TimerOps,
    ) {
        recv_batch.flush(&mut self.proto, now);
        if *pending_tunnel_flush {
            self.proto.flush_queued_data();
            self.sync_all_tunnels(timers);
            *pending_tunnel_flush = false;
        }
    }

    fn process_commands(&mut self, cx: &mut Context<'_>, timers: &dyn H2TimerOps) -> bool {
        self.cmd_scratch.clear();
        self.control
            .drain_commands(&mut self.cmd_scratch, cx.waker());
        if self.cmd_scratch.is_empty() {
            return false;
        }
        let now = timers.now();
        let mut commands = mem::take(&mut self.cmd_scratch);
        let mut iter = commands.drain(..).peekable();
        let mut pending_tunnel_flush = false;
        let mut recv_batch = RecvCapacityBatch::default();
        while let Some(cmd) = iter.next() {
            match cmd {
                ControlCommand::ReleaseRecvCapacity {
                    stream_id,
                    mut bytes,
                    source,
                } => {
                    while let Some(ControlCommand::ReleaseRecvCapacity {
                        stream_id: next_id,
                        bytes: next_bytes,
                        source: next_source,
                    }) = iter.peek()
                    {
                        if *next_id == stream_id && *next_source == source {
                            bytes = bytes.saturating_add(*next_bytes);
                            let _ = iter.next();
                        } else {
                            break;
                        }
                    }
                    self.proto
                        .release_stream_recv_capacity_only(stream_id, bytes);
                    recv_batch.add(&mut self.proto, bytes, source, now);
                }
                ControlCommand::TunnelWrite {
                    stream_id,
                    seq,
                    data,
                    end_stream,
                } => {
                    let len = data.len();
                    let _ = self.proto.queue_data(stream_id, data, end_stream);
                    pending_tunnel_flush = true;
                    let buffered = self.proto.stream_send_buffered(stream_id);
                    if let Some(stream) = self.streams.get_mut(&stream_id)
                        && let Some(tunnel) = stream.tunnel.as_mut()
                    {
                        tunnel.on_queued(end_stream);
                        if let Some(channel) = &stream.channel {
                            channel.on_driver_took_tunnel_write(
                                seq,
                                len,
                                buffered,
                                TunnelFlushState::Pending,
                            );
                        }
                    }
                }
                ControlCommand::ResetStream { stream_id, reason } => {
                    self.flush_command_batches(
                        &mut recv_batch,
                        &mut pending_tunnel_flush,
                        now,
                        timers,
                    );
                    self.proto.reset_stream(stream_id, reason, now);
                }
                ControlCommand::GracefulShutdown => {
                    self.flush_command_batches(
                        &mut recv_batch,
                        &mut pending_tunnel_flush,
                        now,
                        timers,
                    );
                    // Defer `proto.begin_graceful_shutdown()` until any requests
                    // already accepted into `submit_queue` / `pending_open`
                    // before the last `H2Connection` dropped have opened.
                    self.local_graceful_shutdown = true;
                }
            }
        }
        drop(iter);
        self.cmd_scratch = commands;
        self.flush_command_batches(&mut recv_batch, &mut pending_tunnel_flush, now, timers);
        self.sync_recv_window_hints();
        true
    }

    fn open_submitted_requests(&mut self, timers: &dyn H2TimerOps) -> bool {
        self.submit_queue.drain_into(&mut self.pending_open);
        if self.pending_open.is_empty() {
            return false;
        }
        let mut progressed = false;
        let mut sampled = None;
        while let Some(submitted) = self.pending_open.pop_front() {
            if submitted.responder.is_canceled() {
                progressed = true;
                continue;
            }

            let is_connect = submitted.request.method() == http::Method::CONNECT;
            let end_stream = !is_connect && submitted.request.body().is_end_stream();
            let exact_body_len = (!is_connect)
                .then(|| submitted.request.body().size_hint().exact())
                .flatten();

            let SubmittedRequest {
                request,
                responder,
                recover_on_pre_submit,
            } = submitted;
            let (parts, body) = request.into_parts();
            let head = http::Request::from_parts(parts, ());
            let now = *sampled.get_or_insert_with(|| timers.now());

            match self
                .proto
                .open_stream(&head, end_stream, exact_body_len, now)
            {
                Ok(stream_id) => {
                    // Publish stream_id BEFORE checking responder cancellation
                    // (paired with `ResponseReceiver::cancel` in
                    // `PendingH2Response::drop`) so a concurrent drop can never
                    // leave an uncancelled stream on the wire.
                    responder.publish_stream_id(stream_id);
                    if responder.is_canceled() {
                        self.proto.reset_stream(stream_id, Reason::Cancel, now);
                    } else {
                        let upload = (!is_connect && !end_stream).then_some(ActiveUpload {
                            body: Some(body),
                            body_done: false,
                            retained_data: None,
                            flush_watermark: None,
                        });
                        self.streams.insert(
                            stream_id,
                            ActiveStream {
                                responder: Some(responder),
                                channel: None,
                                upload,
                                tunnel: None,
                                remote_closed: false,
                            },
                        );
                    }
                    if !self.proto.is_accepting_streams() {
                        let err = connection_closed_error();
                        if self.proto.is_stream_id_exhausted() {
                            self.control.mark_stream_id_exhausted(now);
                            self.reject_unsent_requests(&err, UnsentDisposition::ProvenUnprocessed);
                        } else {
                            self.control.mark_transport_closing(Some(err.clone()), now);
                            self.reject_unsent_requests(&err, UnsentDisposition::Ambiguous);
                        }
                    }
                    progressed = true;
                }
                Err(OpenStreamRejection::ConcurrencyLimit) => {
                    let (parts, ()) = head.into_parts();
                    self.pending_open.push_front(SubmittedRequest {
                        request: http::Request::from_parts(parts, body),
                        responder,
                        recover_on_pre_submit,
                    });
                    // Prune any cancelled requests queued behind the front entry
                    // so their request bodies and leases are released promptly.
                    let before_len = self.pending_open.len();
                    self.pending_open.retain(|req| !req.responder.is_canceled());
                    if self.pending_open.len() < before_len {
                        progressed = true;
                    }
                    break;
                }
                Err(OpenStreamRejection::AdmissionClosed) => {
                    let (parts, ()) = head.into_parts();
                    let err = self.control.rejection_error();
                    let disposition = if self.proto.is_stream_id_exhausted() {
                        UnsentDisposition::ProvenUnprocessed
                    } else {
                        UnsentDisposition::Ambiguous
                    };
                    let failure = Self::make_submit_failure(
                        err,
                        http::Request::from_parts(parts, body),
                        recover_on_pre_submit,
                        disposition,
                    );
                    let _ = responder.send(Err(failure));
                    progressed = true;
                }
                Err(OpenStreamRejection::InvalidRequest(err)) => {
                    let _ = responder.send(Err(StreamSubmitFailure::StreamRejected(err)));
                    progressed = true;
                }
            }
        }
        progressed
    }

    /// Begin protocol-level graceful shutdown once all requests accepted prior
    /// to dropping the last `H2Connection` handle have drained out of
    /// `submit_queue` and `pending_open`.
    fn maybe_begin_local_graceful_shutdown(&mut self) -> bool {
        if !self.local_graceful_shutdown || !self.pending_open.is_empty() {
            return false;
        }
        self.local_graceful_shutdown = false;
        let _ = self.submit_queue.close_and_drain();
        self.proto.begin_graceful_shutdown();
        true
    }

    fn try_release_finished_upload(&mut self, stream_id: u32, timers: &dyn H2TimerOps) -> bool {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return false;
        };
        let Some(upload) = stream.upload.as_mut() else {
            return false;
        };
        if !upload.body_done
            || !self.proto.is_local_closed(stream_id)
            || self.proto.stream_send_buffered(stream_id) != 0
        {
            return false;
        }
        let watermark = *upload
            .flush_watermark
            .get_or_insert_with(|| self.proto.outgoing_watermark());
        if !self.write_failed && self.bytes_flushed_out < watermark {
            return false;
        }
        stream.upload = None;
        let remove_stream =
            stream.responder.is_none() && stream.tunnel.is_none() && stream.remote_closed;
        if remove_stream {
            let _ = self.retire_stream(stream_id, timers);
        }
        true
    }

    fn poll_uploads(&mut self, cx: &mut Context<'_>, timers: &dyn H2TimerOps) -> bool {
        if self.streams.is_empty() {
            return false;
        }
        let mut progressed = false;
        let mut stream_ids = mem::take(&mut self.upload_ids_scratch);
        stream_ids.clear();
        stream_ids.extend(
            self.streams
                .iter()
                .filter_map(|(&id, stream)| stream.upload.is_some().then_some(id)),
        );
        if stream_ids.is_empty() {
            self.upload_ids_scratch = stream_ids;
            return false;
        }
        let multiple_uploads = stream_ids.len() > 1;
        if multiple_uploads {
            stream_ids.sort_unstable();
            let start = stream_ids.partition_point(|&id| id <= self.upload_rr_cursor);
            if start < stream_ids.len() {
                stream_ids.rotate_left(start);
            }
        }

        let per_stream_byte_cap = self.proto.out_buf_data_high_water();
        let mut any_queued = false;
        let mut any_ended = false;
        for &stream_id in &stream_ids {
            // Release retained upload handles once the stream's local side has
            // been fully written and flushed to the underlying socket.
            if self.try_release_finished_upload(stream_id, timers) {
                progressed = true;
                continue;
            }
            let headroom = self.proto.send_queue_headroom(stream_id);
            if headroom == 0 {
                continue;
            }
            let byte_cap = if multiple_uploads {
                headroom.min(per_stream_byte_cap)
            } else {
                headroom
            };

            let mut upload_error: Option<AioductError> = None;
            let mut frames_polled = 0usize;
            let mut empty_frames = 0usize;
            let mut queued_bytes = 0usize;

            // Borrow the active stream once across the entire chunk batch so
            // multi-chunk uploads avoid repeated `HashMap` / `BTreeMap` lookups.
            if let Some(stream) = self.streams.get_mut(&stream_id)
                && let Some(upload) = stream.upload.as_mut()
                && !upload.body_done
            {
                while frames_polled < MAX_UPLOAD_FRAMES_PER_PASS
                    && empty_frames < MAX_EMPTY_UPLOAD_FRAMES_PER_PASS
                    && queued_bytes < byte_cap
                {
                    let Some(body) = upload.body.as_mut() else {
                        break;
                    };
                    let (item, body_done_after) = match Pin::new(&mut *body).poll_frame(cx) {
                        Poll::Pending => break,
                        Poll::Ready(item) => (item, body.is_end_stream()),
                    };

                    frames_polled += 1;
                    progressed = true;
                    match item {
                        Some(Ok(frame)) => match frame.into_data() {
                            Ok(mut data) => {
                                let len = data.remaining();
                                let bytes = if len > 0 {
                                    data.copy_to_bytes(len)
                                } else {
                                    empty_frames += 1;
                                    Bytes::new()
                                };
                                let end_stream = body_done_after;
                                if !bytes.is_empty() || end_stream {
                                    let chunk_len = bytes.len();
                                    if let Err(err) =
                                        self.proto.queue_data(stream_id, bytes, end_stream)
                                    {
                                        upload_error = Some(err);
                                        break;
                                    }
                                    queued_bytes = queued_bytes.saturating_add(chunk_len);
                                    any_queued = true;
                                }
                                upload.retained_data = Some(data);
                                if end_stream {
                                    upload.finish_body();
                                    any_ended = true;
                                    break;
                                }
                            }
                            Err(frame) => {
                                if let Ok(trailers) = frame.into_trailers() {
                                    upload.finish_body();
                                    if let Err(err) = self.proto.queue_trailers(stream_id, trailers)
                                    {
                                        upload_error = Some(err);
                                    } else {
                                        any_queued = true;
                                        any_ended = true;
                                    }
                                    break;
                                }
                            }
                        },
                        None => {
                            upload.finish_body();
                            if let Err(err) = self.proto.queue_data(stream_id, Bytes::new(), true) {
                                upload_error = Some(err);
                            } else {
                                any_queued = true;
                                any_ended = true;
                            }
                            break;
                        }
                        Some(Err(err)) => {
                            upload_error = Some(isolate_upload_error(err));
                            break;
                        }
                    }
                }
            }

            if let Some(err) = upload_error {
                self.fail_stream_from_upload_error(stream_id, err, timers);
            }
        }
        if any_queued {
            self.proto.flush_queued_data();
        }
        if any_ended {
            for &stream_id in &stream_ids {
                if self.try_release_finished_upload(stream_id, timers) {
                    progressed = true;
                }
            }
        }
        if multiple_uploads && progressed {
            self.upload_rr_cursor = stream_ids[0];
        }
        self.upload_ids_scratch = stream_ids;
        progressed
    }

    fn fail_stream_from_upload_error(
        &mut self,
        stream_id: u32,
        error: AioductError,
        timers: &dyn H2TimerOps,
    ) {
        let now = timers.now();
        self.proto.reset_stream_for_upload_error(stream_id, now);
        if let Some(mut stream) = self.retire_stream(stream_id, timers) {
            stream.upload = None;
            if let Some(responder) = stream.responder.take() {
                let failure = if self.proto.is_accepting_streams() {
                    StreamSubmitFailure::StreamRejected(error)
                } else {
                    StreamSubmitFailure::Failed(error)
                };
                let _ = responder.send(Err(failure));
            } else if let Some(channel) = stream.channel.take() {
                Self::fail_stream_channel(stream.tunnel.is_some(), channel, error);
            }
        }
    }

    fn poll_keep_alive(&mut self, cx: &mut Context<'_>, timers: &mut dyn H2TimerOps) -> bool {
        let next_deadline = self.proto.next_deadline();
        if next_deadline.is_none() && !self.keep_alive_armed {
            return false;
        }
        self.keep_alive_armed = next_deadline.is_some();
        if timers.poll_keep_alive(cx, next_deadline) {
            self.keep_alive_armed = false;
            let now = timers.now();
            self.proto.handle_timeout(now);
            return true;
        }
        false
    }

    fn poll_write_outgoing(
        &mut self,
        io: &mut dyn H2Io,
        timers: &dyn H2TimerOps,
        cx: &mut Context<'_>,
    ) -> bool {
        if self.write_failed || (!self.proto.has_outgoing_bytes() && !self.needs_flush) {
            return false;
        }
        let mut progressed = false;
        let mut writes = 0usize;
        let mut bytes_written = 0usize;
        while !self.proto.outgoing_bytes().is_empty()
            && writes < MAX_WRITES_PER_PASS
            && bytes_written < MAX_WRITE_BYTES_PER_PASS
        {
            let poll = io.poll_write_dyn(cx, self.proto.outgoing_bytes());
            match poll {
                Poll::Pending => break,
                Poll::Ready(Ok(0)) => {
                    let io_err = io::Error::new(
                        io::ErrorKind::WriteZero,
                        "HTTP/2 socket write returned 0 bytes",
                    );
                    self.on_write_error(&io_err, timers);
                    return true;
                }
                Poll::Ready(Ok(n)) => {
                    self.proto.advance_outgoing(n);
                    self.needs_flush = true;
                    progressed = true;
                    writes += 1;
                    bytes_written = bytes_written.saturating_add(n);
                }
                Poll::Ready(Err(io_err)) => {
                    self.on_write_error(&io_err, timers);
                    return true;
                }
            }
        }
        if self.needs_flush && !self.write_failed && !self.proto.has_outgoing_bytes() {
            match io.poll_flush_dyn(cx) {
                Poll::Pending => {}
                Poll::Ready(Ok(())) => {
                    self.needs_flush = false;
                    self.bytes_flushed_out = self.proto.bytes_written_out();
                    progressed = true;
                }
                Poll::Ready(Err(io_err)) => {
                    self.needs_flush = false;
                    self.on_write_error(&io_err, timers);
                    return true;
                }
            }
        }
        progressed
    }

    fn record_io_error(&mut self, io_err: &io::Error, timers: &dyn H2TimerOps) {
        let observed_at = timers.now();
        let err = map_io_error(io_err);
        if self.transport_error.is_none() {
            self.transport_error = Some((err.clone(), observed_at));
        }
        self.control
            .mark_transport_closing(Some(err.clone()), observed_at);
        self.reject_unsent_requests(&err, UnsentDisposition::Ambiguous);
    }

    fn on_write_error(&mut self, io_err: &io::Error, timers: &dyn H2TimerOps) {
        self.write_failed = true;
        // Once the protocol state machine has already committed a terminal
        // decision (e.g. clean `GOAWAY(NO_ERROR)` close or local graceful
        // shutdown), a write error while flushing our final reciprocal `GOAWAY`
        // onto a peer-closed socket must not overwrite the clean close or
        // degrade `RemoteGoAway` into `BrokenPipe`.
        if self.protocol_terminal.is_none() {
            self.record_io_error(io_err, timers);
        }
    }

    fn poll_read_incoming(
        &mut self,
        io: &mut dyn H2Io,
        timers: &dyn H2TimerOps,
        cx: &mut Context<'_>,
    ) -> bool {
        if self.read_ended || self.proto.is_terminated() {
            return false;
        }
        let mut progressed = false;
        for read_idx in 0..MAX_READS_PER_PASS {
            // Always attempt at least one socket read (`read_idx == 0`) so
            // write-stalled or write-failed uploads still read early responses,
            // flow-control updates, and buffered peer `GOAWAY` frames, and
            // register the read waker. Only throttle *additional* speculative
            // reads in the same pass once queued outgoing bytes exceed the limit.
            if self.read_ended
                || self.proto.is_terminated()
                || (read_idx > 0 && self.proto.outgoing_bytes().len() >= READ_DRAIN_OUTGOING_LIMIT)
            {
                break;
            }
            let mut read_buf = ReadBuf::new(&mut *self.read_buf);
            match io.poll_read_dyn(cx, read_buf.unfilled()) {
                Poll::Pending => break,
                Poll::Ready(Ok(())) => {
                    progressed = true;
                    let now = timers.now();
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        self.read_ended = true;
                        if self.eof_at.is_none() {
                            self.eof_at = Some(now);
                        }
                        self.proto.feed_eof(now);
                        break;
                    }
                    let filled_len = filled.len();
                    self.proto.feed_bytes(filled, now);
                    // A short read (< full scratch buffer) indicates the kernel
                    // socket buffer is already drained; break now so queued
                    // response events and control replies flush immediately
                    // before the next pass re-arms the reactor with `Pending`.
                    if filled_len < DRIVER_READ_BUF_LEN {
                        break;
                    }
                }
                Poll::Ready(Err(io_err)) => {
                    progressed = true;
                    self.read_ended = true;
                    self.record_io_error(&io_err, timers);
                    break;
                }
            }
        }
        progressed
    }

    fn drain_proto_events(&mut self, timers: &dyn H2TimerOps) -> bool {
        let mut progressed = false;
        while let Some(event) = self.proto.poll_event() {
            progressed = true;
            match event {
                ClientEvent::PrefaceConfirmed { observed_at } => {
                    // Defer publishing `PrefaceState::Valid` until immediately
                    // readable frames and the post-read `SETTINGS ACK` write
                    // attempt have been processed without fatal error.
                    self.pending_preface_valid = Some(observed_at);
                }
                ClientEvent::ConnectProtocolChanged(state) => {
                    if state == PeerConnectProtocolState::Invalid {
                        // Defer until `ConnectionTerminated` so `connect_protocol`,
                        // `preface`, `terminal_error`, `terminal_error_at`, and
                        // `admission` transition atomically under one lock.
                        self.pending_invalid_connect_protocol = true;
                    } else {
                        self.control.set_connect_protocol(state);
                    }
                }
                ClientEvent::RemoteGoAway {
                    last_stream_id,
                    error_code,
                    observed_at,
                } => {
                    self.control.mark_goaway(
                        RemoteGoAwayInfo {
                            last_stream_id,
                            error_code,
                        },
                        observed_at,
                    );
                    let err = remote_goaway_error(last_stream_id, error_code);
                    self.reject_unsent_requests(&err, UnsentDisposition::ProvenUnprocessed);
                }
                ClientEvent::ResponseHeaders {
                    stream_id,
                    response,
                    content_length,
                    end_stream,
                    is_tunnel,
                } => {
                    if !is_tunnel && end_stream {
                        let opened = H2OpenedResponse {
                            response,
                            body: H2RecvBody::empty(),
                            upgrade: None,
                        };
                        let delivered = self.streams.get_mut(&stream_id).is_some_and(|stream| {
                            stream.remote_closed = true;
                            stream
                                .responder
                                .take()
                                .is_some_and(|tx| tx.send(Ok(opened)).is_ok())
                        });
                        if !delivered {
                            if !self.proto.is_local_closed(stream_id) {
                                self.proto
                                    .reset_stream(stream_id, Reason::Cancel, timers.now());
                            }
                            let _ = self.retire_stream(stream_id, timers);
                        }
                    } else if !is_tunnel
                        && let Some(data) = self.proto.take_complete_response_data(stream_id)
                    {
                        // Inline single-chunk fast path: `HEADERS` and complete
                        // `DATA(END_STREAM)` arrived together in one read, so
                        // skip allocating `Arc<StreamChannel>` and deliver the
                        // complete `Bytes` directly without cross-thread lock
                        // contention.
                        let opened = H2OpenedResponse {
                            response,
                            body: H2RecvBody::complete(stream_id, Arc::clone(&self.control), data),
                            upgrade: None,
                        };
                        let delivery = match self.streams.get_mut(&stream_id).and_then(|stream| {
                            stream.remote_closed = true;
                            stream.responder.take()
                        }) {
                            Some(tx) => tx.send(Ok(opened)),
                            None => Err(Box::new(Ok(opened))),
                        };
                        if let Err(mut rejected) = delivery
                            && let Ok(opened) = rejected.as_mut()
                        {
                            if !self.proto.is_local_closed(stream_id) {
                                self.proto
                                    .reset_stream(stream_id, Reason::Cancel, timers.now());
                            }
                            let unread = opened.reclaim_undelivered_bytes();
                            if unread > 0 {
                                self.proto
                                    .release_discarded_recv_capacity(stream_id, unread);
                            }
                            let _ = self.retire_stream(stream_id, timers);
                        }
                    } else {
                        let channel = if is_tunnel {
                            Arc::new(StreamChannel::new_tunnel(
                                stream_id,
                                Arc::clone(&self.control),
                                end_stream,
                            ))
                        } else {
                            Arc::new(StreamChannel::new(
                                stream_id,
                                Arc::clone(&self.control),
                                content_length,
                                end_stream,
                            ))
                        };
                        let mut remote_closed = end_stream;
                        // Pre-populate any immediately queued `DATA`/`Trailers`
                        // frames for this stream BEFORE waking the caller so
                        // the caller reads them on its first poll with zero
                        // `StreamChannel` lock race or spurious `Pending`.
                        while let Some(next) = self.proto.peek_event() {
                            match next {
                                ClientEvent::ResponseData {
                                    stream_id: next_id, ..
                                } if *next_id == stream_id => {
                                    if let Some(ClientEvent::ResponseData {
                                        data,
                                        end_stream: data_end,
                                        ..
                                    }) = self.proto.poll_event()
                                    {
                                        if data_end {
                                            remote_closed = true;
                                        }
                                        let _ = channel.push_data(data, data_end);
                                    }
                                }
                                ClientEvent::ResponseTrailers {
                                    stream_id: next_id, ..
                                } if *next_id == stream_id => {
                                    if let Some(ClientEvent::ResponseTrailers {
                                        trailers, ..
                                    }) = self.proto.poll_event()
                                    {
                                        remote_closed = true;
                                        channel.push_trailers(trailers);
                                    }
                                }
                                _ => break,
                            }
                        }
                        let opened = if is_tunnel {
                            H2OpenedResponse {
                                response,
                                body: H2RecvBody::empty(),
                                upgrade: Some(H2UpgradeIo::new(Arc::clone(&channel))),
                            }
                        } else {
                            H2OpenedResponse {
                                response,
                                body: H2RecvBody::streaming(Arc::clone(&channel)),
                                upgrade: None,
                            }
                        };
                        let delivery = if let Some(stream) = self.streams.get_mut(&stream_id) {
                            stream.channel = Some(channel);
                            stream.tunnel = is_tunnel.then(TunnelWriteState::default);
                            stream.remote_closed = remote_closed;
                            match stream.responder.take() {
                                Some(tx) => tx.send(Ok(opened)),
                                None => Err(Box::new(Ok(opened))),
                            }
                        } else {
                            Err(Box::new(Ok(opened)))
                        };
                        match delivery {
                            Ok(()) => {
                                if is_tunnel {
                                    self.has_tunnels = true;
                                }
                            }
                            Err(mut rejected) => {
                                // Reset BEFORE releasing discarded receive capacity so
                                // removing `stream_id` from `proto.streams` prevents any
                                // spurious stream `WINDOW_UPDATE` ahead of `RST_STREAM`.
                                self.proto
                                    .reset_stream(stream_id, Reason::Cancel, timers.now());
                                if let Ok(opened) = rejected.as_mut() {
                                    let unread = opened.reclaim_undelivered_bytes();
                                    if unread > 0 {
                                        self.proto
                                            .release_discarded_recv_capacity(stream_id, unread);
                                    }
                                }
                                let _ = self.retire_stream(stream_id, timers);
                            }
                        }
                    }
                }
                ClientEvent::ResponseData {
                    stream_id,
                    data,
                    end_stream,
                } => {
                    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
                    let accepted = if let Some(stream) = self.streams.get_mut(&stream_id) {
                        if end_stream {
                            stream.remote_closed = true;
                        }
                        stream
                            .channel
                            .as_ref()
                            .is_some_and(|ch| ch.push_data(data, end_stream))
                    } else {
                        false
                    };
                    if !accepted && len > 0 {
                        self.proto.release_discarded_recv_capacity(stream_id, len);
                    }
                }
                ClientEvent::ResponseTrailers {
                    stream_id,
                    trailers,
                } => {
                    if let Some(stream) = self.streams.get_mut(&stream_id) {
                        stream.remote_closed = true;
                        if let Some(ch) = &stream.channel {
                            ch.push_trailers(trailers);
                        }
                    }
                }
                ClientEvent::UploadAborted { stream_id } => {
                    // RFC 9113 §8.1: peer sent RST_STREAM(NO_ERROR) after a
                    // complete response, so the wire stream is completely
                    // closed even if unread response chunks remain in channel.
                    if let Some(mut stream) = self.retire_stream(stream_id, timers) {
                        stream.upload = None;
                    }
                }
                ClientEvent::StreamEnded { stream_id } => {
                    let mut is_tunnel = false;
                    if let Some(stream) = self.streams.get_mut(&stream_id) {
                        is_tunnel = stream.tunnel.is_some();
                        if !stream.remote_closed {
                            stream.remote_closed = true;
                            if let Some(ch) = &stream.channel {
                                ch.mark_recv_ended();
                            }
                        }
                    }
                    // Defer tunnel flush/retirement sync to `sync_all_tunnels`
                    // after `drain_proto_events` so any same-packet `StreamFailed`
                    // (e.g. `DATA(END_STREAM)` + `RST_STREAM`) always wins before
                    // `poll_flush`/`poll_shutdown` can be woken with `Ok(())`.
                    if !is_tunnel {
                        self.try_release_finished_upload(stream_id, timers);
                        let remove = self.streams.get(&stream_id).is_some_and(|stream| {
                            stream.responder.is_none()
                                && stream.upload.is_none()
                                && self.proto.is_local_closed(stream_id)
                                && self.proto.stream_send_buffered(stream_id) == 0
                        });
                        if remove {
                            let _ = self.retire_stream(stream_id, timers);
                        }
                    }
                }
                ClientEvent::StreamFailed { stream_id, fault } => {
                    if let Some(mut stream) = self.retire_stream(stream_id, timers) {
                        stream.upload = None;
                        let awaiting_body = stream.responder.is_none();
                        let (err, evidence) =
                            map_stream_fault(&fault, self.transport_error(), awaiting_body);
                        if let Some(responder) = stream.responder.take() {
                            let is_clean_single_stream = self.proto.is_accepting_streams()
                                && matches!(
                                    fault,
                                    StreamFault::HeaderTooLarge | StreamFault::Protocol { .. }
                                );
                            let failure = match evidence {
                                H2ReplayEvidence::ProvenUnprocessed => {
                                    StreamSubmitFailure::ProvenUnprocessed(err)
                                }
                                H2ReplayEvidence::Ambiguous if is_clean_single_stream => {
                                    StreamSubmitFailure::StreamRejected(err)
                                }
                                H2ReplayEvidence::Ambiguous => StreamSubmitFailure::Failed(err),
                            };
                            let _ = responder.send(Err(failure));
                        } else if let Some(ch) = stream.channel.take() {
                            Self::fail_stream_channel(stream.tunnel.is_some(), ch, err);
                        }
                    }
                }
                ClientEvent::SendCapacityAvailable | ClientEvent::OpenCapacityAvailable => {}
                ClientEvent::ConnectionTerminated { fault } => {
                    let mapped = fault.as_ref().map(map_connection_fault);
                    self.protocol_terminal = Some(fault);
                    let mut observed_at = self
                        .transport_error_at()
                        .or(self.eof_at)
                        .unwrap_or_else(|| timers.now());
                    let invalid_preface = match self.proto.preface_state() {
                        preface @ PrefaceState::Invalid {
                            observed_at: inv_at,
                            ..
                        } => {
                            observed_at = inv_at;
                            Some(preface)
                        }
                        _ => None,
                    };
                    let connect_protocol = mem::take(&mut self.pending_invalid_connect_protocol)
                        .then_some(PeerConnectProtocolState::Invalid);
                    let clean_remote_goaway =
                        mapped.is_none() && self.control.remote_goaway().is_some();
                    let error_update = match mapped.clone() {
                        Some(err) => TerminalErrorUpdate::Set(err),
                        None if clean_remote_goaway => TerminalErrorUpdate::Clear,
                        None => TerminalErrorUpdate::Keep,
                    };
                    self.control.terminate_admission(
                        error_update,
                        observed_at,
                        invalid_preface,
                        connect_protocol,
                    );
                    let close_err = if let Some(err) = mapped {
                        err
                    } else if clean_remote_goaway {
                        self.control.rejection_error()
                    } else if self.proto.is_stream_id_exhausted() {
                        connection_closed_error()
                    } else {
                        self.transport_error()
                            .cloned()
                            .unwrap_or_else(connection_closed_error)
                    };
                    let disposition = if clean_remote_goaway || self.proto.is_stream_id_exhausted()
                    {
                        UnsentDisposition::ProvenUnprocessed
                    } else {
                        UnsentDisposition::Ambiguous
                    };
                    self.reject_unsent_requests(&close_err, disposition);
                }
            }
        }
        progressed
    }

    fn sync_all_tunnels(&mut self, timers: &dyn H2TimerOps) {
        if !self.has_tunnels {
            return;
        }
        let mut closed_tunnels = Vec::new();
        let mut remaining_tunnels = false;
        let outgoing_watermark = self.proto.outgoing_watermark();
        for (&stream_id, stream) in &mut self.streams {
            if let Some(tunnel) = stream.tunnel.as_mut() {
                let snapshot = TunnelFlushSnapshot {
                    buffered: self.proto.stream_send_buffered(stream_id),
                    proto_local_closed: self.proto.is_local_closed(stream_id),
                    outgoing_watermark,
                    bytes_flushed_out: self.bytes_flushed_out,
                    write_failed: self.write_failed,
                };
                let flush_state = tunnel.sync(snapshot);
                if let Some(ch) = &stream.channel {
                    ch.sync_tunnel_state(snapshot.buffered, flush_state);
                    if ch.is_remote_closed() && flush_state == TunnelFlushState::ShutdownFlushed {
                        closed_tunnels.push(stream_id);
                        continue;
                    }
                }
                remaining_tunnels = true;
            }
        }
        for stream_id in closed_tunnels {
            let _ = self.retire_stream(stream_id, timers);
        }
        self.has_tunnels = remaining_tunnels;
    }

    fn requires_immediate_exit(&self, write_progressed: bool) -> bool {
        self.read_ended
            || (self.control.remote_goaway().is_some() && !write_progressed)
            || matches!(
                self.protocol_terminal,
                Some(Some(
                    ConnectionFault::KeepAliveTimeout
                        | ConnectionFault::PeerEof
                        | ConnectionFault::RemoteGoAway { .. }
                ))
            )
    }

    fn maybe_publish_preface_valid(&mut self) {
        if let Some(observed_at) = self.pending_preface_valid.take()
            && !self.write_failed
            && self.proto.is_accepting_streams()
        {
            self.control
                .set_preface(PrefaceState::Valid { observed_at });
        }
    }

    fn finish_driver(&mut self, timers: &mut dyn H2TimerOps, exit: DriverExit) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.keep_alive_armed = false;
        timers.clear_timers();
        self.pending_preface_valid = None;
        if mem::take(&mut self.pending_invalid_connect_protocol) {
            self.control
                .set_connect_protocol(PeerConnectProtocolState::Invalid);
        }

        let terminal_error = match self.protocol_terminal.as_ref() {
            Some(Some(fault)) => Some(map_connection_fault(fault)),
            Some(None) => None,
            None => self.transport_error().cloned(),
        };

        let close_err = terminal_error
            .clone()
            .unwrap_or_else(|| self.control.rejection_error());
        self.reject_unsent_requests(&close_err, UnsentDisposition::Ambiguous);

        for (_, mut stream) in self.streams.drain() {
            stream.upload = None;
            if let Some(responder) = stream.responder.take() {
                let _ = responder.send(Err(StreamSubmitFailure::Failed(close_err.clone())));
            } else if let Some(ch) = stream.channel.take() {
                let tunnel_cleanly_done = stream
                    .tunnel
                    .as_ref()
                    .is_some_and(|t| t.shutdown_flushed && ch.is_remote_closed());
                if !tunnel_cleanly_done {
                    Self::fail_stream_channel(stream.tunnel.is_some(), ch, close_err.clone());
                }
            }
        }

        let observed_at = self
            .transport_error_at()
            .or(self.eof_at)
            .unwrap_or_else(|| timers.now());
        let (metrics, final_error) = self
            .control
            .finish_driver(terminal_error, observed_at, exit);
        if exit == DriverExit::Natural
            && let Some(metrics) = metrics
        {
            metrics.observe_closed(final_error);
        }
    }

    fn poll_step(
        &mut self,
        io: &mut dyn H2Io,
        timers: &mut dyn H2TimerOps,
        cx: &mut Context<'_>,
    ) -> Poll<()> {
        if self.finished {
            return Poll::Ready(());
        }

        for pass in 0..MAX_DRIVER_PASSES {
            let mut progressed = false;

            // `process_commands` unconditionally registers `cx.waker()` under
            // the same `H2Control` mutex lock before draining commands.
            progressed |= self.process_commands(cx, timers);
            let mut deferred_now = None;
            if self.reap_deferred_conn_consumed(timers, &mut deferred_now) {
                self.sync_recv_window_hints();
                progressed = true;
            }
            progressed |= self.open_submitted_requests(timers);
            progressed |= self.maybe_begin_local_graceful_shutdown();
            progressed |= self.poll_uploads(cx, timers);
            progressed |= self.poll_keep_alive(cx, timers);
            progressed |= self.drain_proto_events(timers);
            let mut write_progressed = self.poll_write_outgoing(io, timers, cx);
            progressed |= write_progressed;

            let read_progressed = self.poll_read_incoming(io, timers, cx);
            progressed |= read_progressed;
            if read_progressed {
                if self.proto.is_conn_recv_window_low() {
                    // Dekker barrier: publish `conn_window_low = true` (SeqCst)
                    // BEFORE reaping `pending_release` (SeqCst) so a concurrent
                    // consumer in `StreamChannel::record_consumed` cannot miss
                    // the low-window transition and leave credit stranded.
                    self.control.set_conn_window_low(true);
                    self.reap_low_window_pending_releases(timers);
                }
                self.sync_recv_window_hints();
            }
            let events_progressed = self.drain_proto_events(timers);
            progressed |= events_progressed;
            if events_progressed {
                self.sync_recv_window_hints();
            }

            // Flush any control frames generated in response to incoming frames
            // (SETTINGS ACK, PING ACK, WINDOW_UPDATE, RST_STREAM, GOAWAY).
            if !self.write_failed && (self.proto.has_outgoing_bytes() || self.needs_flush) {
                let extra_write = self.poll_write_outgoing(io, timers, cx);
                write_progressed |= extra_write;
                progressed |= extra_write;
            }

            // Re-sync active tunnel write-buffer and flush accounting whenever
            // writes drain/flush or incoming frames open flow-control windows.
            if read_progressed || write_progressed {
                self.sync_all_tunnels(timers);
            }

            // Check natural termination conditions:
            // 1. Protocol terminated: exit immediately on KeepAliveTimeout,
            //    PeerEof, or RemoteGoAway (never hang on a blackholed socket);
            //    for local GOAWAY / clean graceful shutdown, wait up to
            //    TERMINAL_FLUSH_TIMEOUT for final wire flush.
            if self.proto.is_terminated() {
                let ready_to_exit = self.write_failed
                    || self.requires_immediate_exit(write_progressed)
                    || (!self.proto.has_outgoing_bytes() && !self.needs_flush)
                    || timers.poll_terminal_flush_timed_out(cx);
                if ready_to_exit {
                    self.finish_driver(timers, DriverExit::Natural);
                    return Poll::Ready(());
                }
            }

            // 2. Socket read error (not clean EOF) -> fatal transport error.
            if self.read_ended && self.transport_error.is_some() {
                self.finish_driver(timers, DriverExit::Natural);
                return Poll::Ready(());
            }

            // 3. Socket write error: we already attempted a non-blocking read
            //    above so any peer GOAWAY buffered in the socket was processed.
            //    If nothing more was immediately readable, terminate now.
            if self.write_failed && !read_progressed {
                self.finish_driver(timers, DriverExit::Natural);
                return Poll::Ready(());
            }

            if !progressed {
                self.maybe_publish_preface_valid();
                return Poll::Pending;
            }
            if pass + 1 == MAX_DRIVER_PASSES {
                self.maybe_publish_preface_valid();
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }

        Poll::Pending
    }
}

impl<C, S, B> Future for H2Driver<C, S, B>
where
    C: H2Clock,
    S: Read + Write + Unpin,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.core.poll_step(&mut this.io, &mut this.timers, cx)
    }
}

impl<C, S, B> Drop for H2Driver<C, S, B>
where
    C: H2Clock,
    S: Read + Write + Unpin,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    fn drop(&mut self) {
        // Explicit cancellation / pool retirement drops the driver without
        // synthesizing a fake natural `Closed` metric event, while still
        // waking any waiting streams or callers so nothing can hang.
        self.core
            .finish_driver(&mut self.timers, DriverExit::Cancelled);
    }
}
