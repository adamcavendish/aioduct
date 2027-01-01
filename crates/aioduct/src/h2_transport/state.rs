//! Shared synchronization state between [`H2Connection`](super::H2Connection),
//! [`H2Driver`](super::H2Driver), [`H2RecvBody`](super::H2RecvBody), and
//! [`H2UpgradeIo`](super::H2UpgradeIo).
//!
//! All control and stream channel structures are non-generic (`Send + Sync`),
//! keeping request-body generic parameter `B` isolated exclusively to
//! [`H2SubmitQueue<B>`] so `SendMode` and `LocalMode` (`!Send`) share one
//! unified implementation with zero `unsafe`.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use event_listener::Event;
use http::HeaderMap;
use http_body::Frame;
use parking_lot::Mutex;

use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::h2_proto::client::PrefaceState;
use crate::h2_proto::frame::Reason;
use crate::h2_proto::settings::PeerConnectProtocolState;
use crate::pool::connection::ConnectionMetrics;
#[cfg(any(test, feature = "__fuzz"))]
use crate::runtime::RuntimeCompletion;

use super::H2Clock;
use super::body::H2RecvBody;
use super::error::{
    connection_closed_error, preface_timeout_error, protocol_error, remote_goaway_error,
};
use super::upgrade::H2UpgradeIo;

/// Whether `H2Driver` exited naturally (socket/protocol termination) or was
/// cancelled explicitly (pool retirement or drop).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DriverExit {
    /// Driver finished naturally; emit `Closed` on attached lifecycle metrics.
    Natural,
    /// Driver was cancelled/dropped; suppress synthetic natural `Closed`.
    Cancelled,
}

/// Outcome of attaching lifecycle metrics after an adaptive probe emits
/// `Established`.
#[derive(Debug)]
pub(crate) enum MetricsAttachOutcome {
    /// Connection is still open and `metrics` is now owned by the driver.
    AttachedOpen,
    /// Connection already closed/closing due to peer or transport action;
    /// caller owns emitting the single `Closed` event and rejecting the probe.
    EmitClosed(Option<AioductError>),
    /// Connection was already cancelled or shut down locally; caller rejects
    /// the probe without emitting a natural `Closed` event.
    AlreadyCancelled,
}

/// Admission lifecycle of an HTTP/2 connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdmissionPhase {
    /// Connection is open and accepting new streams.
    Open,
    /// Peer sent `GOAWAY`; existing streams with `id <= last_stream_id` may
    /// continue draining, but no new streams may be opened.
    GoAway,
    /// Transport encountered a fatal read/write/protocol error or peer EOF;
    /// no new streams may be opened.
    TransportClosing,
    /// All local [`H2Connection`](super::H2Connection) handles were dropped or
    /// local graceful shutdown was requested; no new streams may be opened,
    /// while pool retirement may still cancel the driver once idle.
    LocalShutdown,
    /// Connection driver has exited and disposed the transport.
    DriverFinished,
}

/// Summary of the most recent remote `GOAWAY` frame observed on the connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RemoteGoAwayInfo {
    pub(crate) last_stream_id: u32,
    pub(crate) error_code: u32,
}

/// Maximum per-stream receive-capacity release batch before pushing a
/// coalesced [`ControlCommand::ReleaseRecvCapacity`] to `H2Driver` (256 KiB).
const MAX_RECV_RELEASE_BATCH: u32 = 256 * 1024;

/// Compute the per-stream receive-capacity release batch threshold from the
/// configured initial stream and connection receive windows.
pub(crate) const fn recv_release_batch_for_windows(
    initial_stream_window_size: u32,
    initial_connection_window_size: u32,
) -> u32 {
    let min_window = if initial_stream_window_size < initial_connection_window_size {
        initial_stream_window_size
    } else {
        initial_connection_window_size
    };
    let quarter = min_window / 4;
    if quarter < 1 {
        1
    } else if quarter > MAX_RECV_RELEASE_BATCH {
        MAX_RECV_RELEASE_BATCH
    } else {
        quarter
    }
}

/// Whether a consumer's consumed receive-capacity update may stay batched or
/// must be flushed immediately to `H2Driver`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecvReleaseFlush {
    /// Batch in `StreamChannel::pending_release` until `recv_release_batch`,
    /// low connection window, or driver stream retirement triggers a flush.
    Deferred,
    /// Stream has completely drained (`END_STREAM` with zero remaining buffered
    /// chunks or trailers); accumulate into lock-free
    /// `H2Control::deferred_conn_consumed` and wake `H2Driver` only when the
    /// batch threshold or `conn_window_low` is reached.
    EndedStream,
    /// Flush immediately via a `ControlCommand` (e.g. tunnel EOF/error).
    Immediate,
}

/// Single-lock poll result returned by [`StreamChannel::poll_next_frame_with_eof`].
pub(crate) struct PolledBodyFrame {
    pub(crate) poll: Poll<Option<Result<Frame<Bytes>, AioductError>>>,
    pub(crate) end_stream: bool,
}

/// One incoming chunk popped from a `CONNECT` tunnel's [`StreamChannel`].
pub(crate) struct TunnelReadChunk {
    pub(crate) data: Bytes,
    pub(crate) remote_ended: bool,
}

/// Whether released receive capacity came from application consumption
/// (eligible to advance BDP estimation) or discarded unread bytes (such as
/// dropped bodies, which must only return flow-control window credit).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecvReleaseSource {
    /// Bytes were read/consumed by the application.
    Consumed,
    /// Bytes were dropped unread (must not drive BDP growth).
    Discarded,
}

/// Asynchronous command pushed from a stream consumer (`H2RecvBody`,
/// `H2UpgradeIo`, cancellation guard, or `H2Connection`) to `H2Driver`.
pub(crate) enum ControlCommand {
    /// Consumer released `bytes` of response DATA; return flow-control credit.
    ReleaseRecvCapacity {
        stream_id: u32,
        bytes: u32,
        source: RecvReleaseSource,
    },
    /// Tunnel writer queued outgoing DATA bytes and/or `END_STREAM`.
    TunnelWrite {
        stream_id: u32,
        seq: u64,
        data: Bytes,
        end_stream: bool,
    },
    /// Stream was dropped or canceled locally; emit `RST_STREAM(reason)`.
    ResetStream { stream_id: u32, reason: Reason },
    /// Stop admitting new streams and shut down once active streams finish.
    GracefulShutdown,
}

/// How [`H2Control::terminate_admission`] updates `ControlState::terminal_error`.
pub(super) enum TerminalErrorUpdate {
    /// Leave any existing `terminal_error` untouched.
    Keep,
    /// Overwrite `terminal_error` with an authoritative protocol fault.
    Set(AioductError),
    /// Clear any speculative transport error after an authoritative clean
    /// remote `GOAWAY(NO_ERROR)` close so `observe_closed(None)` and
    /// `rejection_error()` (`Http2GoAway`) remain intact.
    Clear,
}

/// Monotonic clock timeline bound to an [`H2Control`].
#[derive(Clone, Copy)]
enum ClockBinding {
    /// No driver or preface waiter has bound a clock yet.
    #[cfg(any(test, feature = "__fuzz"))]
    Unbound,
    /// Bound to a runtime [`MonoClock`] shared between `H2Driver` and waiters.
    Mono(MonoClock),
    /// Bound to a custom non-`MonoClock` [`H2Clock`] (e.g. DoH or test clock).
    Custom,
}

struct ControlState {
    clock: ClockBinding,
    admission: AdmissionPhase,
    preface: PrefaceState,
    connect_protocol: PeerConnectProtocolState,
    remote_goaway: Option<RemoteGoAwayInfo>,
    terminal_error: Option<AioductError>,
    terminal_error_at: Option<MonoTime>,
    stream_id_exhausted: bool,
    natural_close: bool,
    metrics: Option<Arc<ConnectionMetrics>>,
    commands: VecDeque<ControlCommand>,
    driver_waker: Option<Waker>,
}

impl ControlState {
    fn rejection_error(&self) -> AioductError {
        if let Some(err) = &self.terminal_error {
            return err.clone();
        }
        if let Some(goaway) = self.remote_goaway {
            return remote_goaway_error(goaway.last_stream_id, goaway.error_code);
        }
        connection_closed_error()
    }

    fn evaluate_preface_for_probe(
        &self,
        deadline: MonoTime,
        now: MonoTime,
        timed_out: bool,
    ) -> Option<Result<MonoTime, AioductError>> {
        let is_timely = |at: MonoTime| at < deadline;
        match self.preface {
            PrefaceState::Valid { observed_at } => {
                if !is_timely(observed_at) {
                    return Some(Err(preface_timeout_error()));
                }
                if self.admission != AdmissionPhase::Open {
                    return Some(Err(self.rejection_error()));
                }
                Some(Ok(observed_at))
            }
            PrefaceState::Invalid {
                reason,
                observed_at,
                message,
            } => {
                if !is_timely(observed_at) {
                    return Some(Err(preface_timeout_error()));
                }
                Some(Err(protocol_error(reason, message)))
            }
            PrefaceState::Pending => {
                if self.admission == AdmissionPhase::Open {
                    return None;
                }
                if let Some(at) = self.terminal_error_at {
                    if !is_timely(at) {
                        return Some(Err(preface_timeout_error()));
                    }
                } else if timed_out || !is_timely(now) {
                    return Some(Err(preface_timeout_error()));
                }
                Some(Err(self.rejection_error()))
            }
        }
    }

    fn evaluate_preface_for_reuse(&self) -> Option<Result<(), AioductError>> {
        if self.admission != AdmissionPhase::Open {
            return Some(Err(self.rejection_error()));
        }
        match self.preface {
            PrefaceState::Valid { .. } => Some(Ok(())),
            PrefaceState::Invalid {
                reason, message, ..
            } => Some(Err(protocol_error(reason, message))),
            PrefaceState::Pending => None,
        }
    }
}

/// Non-generic, always-`Send + Sync` control plane shared between
/// `H2Connection`, `H2Driver`, `H2RecvBody`, `H2UpgradeIo`, and pool budgets.
pub(crate) struct H2Control {
    max_send_buf_size: usize,
    recv_release_batch: AtomicU32,
    conn_window_low: AtomicBool,
    sender_count: AtomicUsize,
    /// Connection-level consumed receive bytes released by already-ended
    /// streams that have not yet crossed `recv_release_batch`. Reaped
    /// lock-free by `H2Driver` on its next poll or low-window Dekker check,
    /// avoiding per-response mutex locks and spurious driver wakeups.
    deferred_conn_consumed: AtomicU64,
    state: Mutex<ControlState>,
    admission_changed: Event,
    preface_changed: Event,
    connect_protocol_changed: Event,
    driver_finished: Event,
}

impl H2Control {
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn new(max_send_buf_size: usize, recv_release_batch: u32) -> Self {
        Self::with_clock_opt(max_send_buf_size, recv_release_batch, None)
    }

    #[cfg(any(test, all(feature = "__fuzz", not(target_arch = "wasm32"))))]
    pub(crate) fn with_clock(
        max_send_buf_size: usize,
        recv_release_batch: u32,
        clock: MonoClock,
    ) -> Self {
        Self::with_clock_opt(max_send_buf_size, recv_release_batch, Some(clock))
    }

    pub(super) fn for_driver(
        max_send_buf_size: usize,
        recv_release_batch: u32,
        clock: Option<MonoClock>,
    ) -> Self {
        Self::with_binding(
            max_send_buf_size,
            recv_release_batch,
            clock.map_or(ClockBinding::Custom, ClockBinding::Mono),
        )
    }

    #[cfg(any(test, feature = "__fuzz"))]
    fn with_clock_opt(
        max_send_buf_size: usize,
        recv_release_batch: u32,
        clock: Option<MonoClock>,
    ) -> Self {
        Self::with_binding(
            max_send_buf_size,
            recv_release_batch,
            clock.map_or(ClockBinding::Unbound, ClockBinding::Mono),
        )
    }

    fn with_binding(
        max_send_buf_size: usize,
        recv_release_batch: u32,
        clock: ClockBinding,
    ) -> Self {
        Self {
            max_send_buf_size: max_send_buf_size.max(1),
            recv_release_batch: AtomicU32::new(recv_release_batch.max(1)),
            conn_window_low: AtomicBool::new(false),
            sender_count: AtomicUsize::new(0),
            deferred_conn_consumed: AtomicU64::new(0),
            state: Mutex::new(ControlState {
                clock,
                admission: AdmissionPhase::Open,
                preface: PrefaceState::Pending,
                connect_protocol: PeerConnectProtocolState::Pending,
                remote_goaway: None,
                terminal_error: None,
                terminal_error_at: None,
                stream_id_exhausted: false,
                natural_close: false,
                metrics: None,
                commands: VecDeque::new(),
                driver_waker: None,
            }),
            admission_changed: Event::new(),
            preface_changed: Event::new(),
            connect_protocol_changed: Event::new(),
            driver_finished: Event::new(),
        }
    }

    pub(super) fn bind_clock_opt(&self, clock: Option<MonoClock>) {
        #[cfg(any(test, feature = "__fuzz"))]
        let mut guard = self.state.lock();
        #[cfg(not(any(test, feature = "__fuzz")))]
        let guard = self.state.lock();
        match (guard.clock, clock) {
            #[cfg(any(test, feature = "__fuzz"))]
            (ClockBinding::Unbound, Some(mc)) => guard.clock = ClockBinding::Mono(mc),
            #[cfg(any(test, feature = "__fuzz"))]
            (ClockBinding::Unbound, None) => guard.clock = ClockBinding::Custom,
            (ClockBinding::Mono(existing), Some(mc)) => existing.assert_same_timeline(mc),
            (ClockBinding::Custom, None) => {}
            (ClockBinding::Mono(_), None) | (ClockBinding::Custom, Some(_)) => {
                debug_assert!(
                    false,
                    "H2Control clock timeline mismatch between H2Driver and waiter"
                );
            }
        }
    }

    /// Record application-consumed bytes from a stream whose remote side has
    /// already ended (`END_STREAM` drained). Only wakes `H2Driver` once the
    /// accumulated total reaches `recv_release_batch` or `conn_window_low` is
    /// set (Dekker-paired with `H2Driver`'s `set_conn_window_low(true)` +
    /// `take_deferred_conn_consumed`).
    #[inline]
    pub(crate) fn record_ended_stream_consumed(&self, bytes: u32) {
        if bytes == 0 {
            return;
        }
        let total = self
            .deferred_conn_consumed
            .fetch_add(u64::from(bytes), Ordering::SeqCst)
            .saturating_add(u64::from(bytes));
        if total >= u64::from(self.recv_release_batch()) || self.is_conn_window_low() {
            self.wake_driver();
        }
    }

    /// Driver-side lock-free reap of ended-stream consumed receive credits.
    #[inline]
    pub(crate) fn take_deferred_conn_consumed(&self) -> u64 {
        if self.deferred_conn_consumed.load(Ordering::SeqCst) == 0 {
            return 0;
        }
        self.deferred_conn_consumed.swap(0, Ordering::SeqCst)
    }

    #[inline]
    pub(crate) fn max_send_buf_size(&self) -> usize {
        self.max_send_buf_size
    }

    #[inline]
    pub(crate) fn recv_release_batch(&self) -> u32 {
        self.recv_release_batch.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn set_recv_release_batch(&self, batch: u32) {
        let clamped = batch.max(1);
        if self.recv_release_batch.load(Ordering::Relaxed) != clamped {
            self.recv_release_batch.store(clamped, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn is_conn_window_low(&self) -> bool {
        self.conn_window_low.load(Ordering::SeqCst)
    }

    /// Update the low-window signal. When `low` is `true`, always executes a
    /// `SeqCst` store so a subsequent `reap_pending_release` (`SeqCst`) pairs
    /// as a Dekker barrier with `StreamChannel::record_consumed`.
    #[inline]
    pub(crate) fn set_conn_window_low(&self, low: bool) {
        if low || self.conn_window_low.load(Ordering::Relaxed) {
            self.conn_window_low.store(low, Ordering::SeqCst);
        }
    }

    pub(crate) fn is_accepting(&self) -> bool {
        self.state.lock().admission == AdmissionPhase::Open
    }

    pub(crate) fn admission_phase(&self) -> AdmissionPhase {
        self.state.lock().admission
    }

    pub(crate) fn remote_goaway(&self) -> Option<RemoteGoAwayInfo> {
        self.state.lock().remote_goaway
    }

    pub(super) fn acquire_sender(&self) {
        self.sender_count.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn release_sender(&self) {
        if self.sender_count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.request_graceful_shutdown();
        }
    }

    pub(crate) fn terminal_error(&self) -> Option<AioductError> {
        self.state.lock().terminal_error.clone()
    }

    pub(crate) fn is_stream_id_exhausted(&self) -> bool {
        self.state.lock().stream_id_exhausted
    }

    pub(crate) fn rejection_error(&self) -> AioductError {
        self.state.lock().rejection_error()
    }

    pub(super) fn attach_metrics(&self, metrics: Arc<ConnectionMetrics>) {
        self.state.lock().metrics = Some(metrics);
    }

    /// Install lifecycle metrics after `Established` has been emitted.
    ///
    /// Only attaches `metrics` when the connection is still accepting streams.
    /// If the connection already entered closing/finished state in the window
    /// between probe confirmation and `observe_established()`, leaves `metrics`
    /// detached and tells the caller whether to emit a single `Closed` event
    /// outside the lock before tearing down the connection.
    pub(crate) fn attach_metrics_or_take_natural_close(
        &self,
        metrics: Arc<ConnectionMetrics>,
    ) -> MetricsAttachOutcome {
        let mut guard = self.state.lock();
        match guard.admission {
            AdmissionPhase::Open => {
                guard.metrics = Some(metrics);
                MetricsAttachOutcome::AttachedOpen
            }
            AdmissionPhase::GoAway => {
                let err = guard.terminal_error.clone().or_else(|| {
                    guard.remote_goaway.and_then(|goaway| {
                        (goaway.error_code != Reason::NoError.code())
                            .then(|| remote_goaway_error(goaway.last_stream_id, goaway.error_code))
                    })
                });
                MetricsAttachOutcome::EmitClosed(err)
            }
            AdmissionPhase::TransportClosing => {
                MetricsAttachOutcome::EmitClosed(guard.terminal_error.clone())
            }
            AdmissionPhase::LocalShutdown => MetricsAttachOutcome::AlreadyCancelled,
            AdmissionPhase::DriverFinished => {
                if guard.natural_close {
                    guard.natural_close = false;
                    MetricsAttachOutcome::EmitClosed(guard.terminal_error.clone())
                } else {
                    MetricsAttachOutcome::AlreadyCancelled
                }
            }
        }
    }

    /// Wait for the peer's initial RFC 9113 §3.4 `SETTINGS` frame on a fresh
    /// adaptive h2c probe, enforcing strict `< deadline` semantics on the
    /// observation timestamp of the final frame byte (or rejection/close).
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) async fn wait_preface_within<R: RuntimeCompletion>(
        &self,
        timeout: Duration,
    ) -> Result<MonoTime, AioductError> {
        let clock = {
            let mut guard = self.state.lock();
            match guard.clock {
                ClockBinding::Mono(mc) => mc,
                ClockBinding::Unbound => {
                    let mc = MonoClock::for_runtime::<R>();
                    guard.clock = ClockBinding::Mono(mc);
                    mc
                }
                // Leave `ClockBinding::Custom` intact so `wait_preface_with_clock`
                // -> `bind_clock_opt` triggers the unified timeline mismatch check.
                ClockBinding::Custom => MonoClock::for_runtime::<R>(),
            }
        };
        clock.assert_runtime::<R>();
        self.wait_preface_with_clock(&super::RuntimeH2Clock::<R>::new(clock), timeout)
            .await
    }

    /// Wait for the peer's initial RFC 9113 §3.4 `SETTINGS` frame using a
    /// type-erased or runtime [`H2Clock`], enforcing strict `< deadline`
    /// semantics on the observation timestamp of the final frame byte (or
    /// rejection/close).
    pub(crate) async fn wait_preface_with_clock<C: H2Clock>(
        &self,
        clock: &C,
        timeout: Duration,
    ) -> Result<MonoTime, AioductError> {
        const {
            assert!(
                C::HAS_TIMER,
                "wait_preface_with_clock requires an H2Clock with HAS_TIMER == true"
            );
        }
        self.bind_clock_opt(clock.control_clock());
        let deadline = clock.now().saturating_add(timeout);
        let mut sleep: Option<C::Sleep> = None;
        loop {
            if let Some(decision) =
                self.state
                    .lock()
                    .evaluate_preface_for_probe(deadline, clock.now(), false)
            {
                return decision;
            }
            let mut listener = pin!(self.preface_changed.listen());
            if let Some(decision) =
                self.state
                    .lock()
                    .evaluate_preface_for_probe(deadline, clock.now(), false)
            {
                return decision;
            }
            let sleep = sleep.get_or_insert_with(|| clock.sleep_until(deadline));
            let timed_out = poll_fn(|cx| {
                if listener.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(false);
                }
                if Pin::new(&mut *sleep).poll(cx).is_ready() {
                    return Poll::Ready(true);
                }
                Poll::Pending
            })
            .await;
            if timed_out {
                return self
                    .state
                    .lock()
                    .evaluate_preface_for_probe(deadline, clock.now(), true)
                    .unwrap_or_else(|| Err(preface_timeout_error()));
            }
        }
    }

    /// Wait for the peer's initial `SETTINGS` preface before submitting a reused
    /// adaptive h2c request onto a shared connection (no 200 ms probe cap).
    pub(crate) async fn wait_preface_for_reuse(&self) -> Result<(), AioductError> {
        loop {
            if let Some(decision) = self.state.lock().evaluate_preface_for_reuse() {
                return decision;
            }
            let listener = self.preface_changed.listen();
            if let Some(decision) = self.state.lock().evaluate_preface_for_reuse() {
                return decision;
            }
            listener.await;
        }
    }

    pub(crate) async fn admission_closed(&self) {
        loop {
            if !self.is_accepting() {
                return;
            }
            let listener = self.admission_changed.listen();
            if !self.is_accepting() {
                return;
            }
            listener.await;
        }
    }

    pub(crate) async fn wait_connect_protocol(&self) -> PeerConnectProtocolState {
        loop {
            let (state, done) = {
                let guard = self.state.lock();
                (
                    guard.connect_protocol,
                    guard.connect_protocol != PeerConnectProtocolState::Pending
                        || guard.admission != AdmissionPhase::Open,
                )
            };
            if done {
                return state;
            }
            let listener = self.connect_protocol_changed.listen();
            let (state, done) = {
                let guard = self.state.lock();
                (
                    guard.connect_protocol,
                    guard.connect_protocol != PeerConnectProtocolState::Pending
                        || guard.admission != AdmissionPhase::Open,
                )
            };
            if done {
                return state;
            }
            listener.await;
        }
    }

    pub(crate) fn set_preface(&self, preface: PrefaceState) {
        {
            let mut guard = self.state.lock();
            guard.preface = preface;
        }
        self.preface_changed.notify(usize::MAX);
    }

    pub(crate) fn set_connect_protocol(&self, connect_protocol: PeerConnectProtocolState) {
        self.state.lock().connect_protocol = connect_protocol;
        self.connect_protocol_changed.notify(usize::MAX);
    }

    pub(crate) fn mark_goaway(&self, info: RemoteGoAwayInfo, observed_at: MonoTime) {
        let changed = {
            let mut guard = self.state.lock();
            guard.remote_goaway = Some(info);
            if guard.terminal_error_at.is_none() {
                guard.terminal_error_at = Some(observed_at);
            }
            if guard.admission == AdmissionPhase::Open {
                guard.admission = AdmissionPhase::GoAway;
                true
            } else {
                false
            }
        };
        if changed {
            self.admission_changed.notify(usize::MAX);
            self.preface_changed.notify(usize::MAX);
            self.connect_protocol_changed.notify(usize::MAX);
        }
    }

    /// Atomically commit terminal failure metadata (`preface`,
    /// `connect_protocol`, `terminal_error`, `terminal_error_at`, and
    /// `admission = TransportClosing`) under a single lock acquisition before
    /// notifying waiters.
    ///
    /// [`TerminalErrorUpdate::Set`] overwrites an earlier transport write error
    /// with an authoritative protocol fault (so buffered peer `GOAWAY` or
    /// protocol errors are not masked by `BrokenPipe`), while
    /// [`TerminalErrorUpdate::Clear`] clears a speculative write error after an
    /// authoritative clean remote `GOAWAY(NO_ERROR)` close.
    pub(super) fn terminate_admission(
        &self,
        error: TerminalErrorUpdate,
        observed_at: MonoTime,
        invalid_preface: Option<PrefaceState>,
        connect_protocol: Option<PeerConnectProtocolState>,
    ) {
        let (notify_admission, notify_preface, notify_connect_protocol) = {
            let mut guard = self.state.lock();
            let mut notify_preface = false;
            let mut notify_connect_protocol = false;
            if let Some(preface) = invalid_preface {
                guard.preface = preface;
                notify_preface = true;
            }
            if let Some(state) = connect_protocol {
                guard.connect_protocol = state;
                notify_connect_protocol = true;
            }
            match error {
                TerminalErrorUpdate::Keep => {}
                TerminalErrorUpdate::Set(err) => {
                    guard.terminal_error = Some(err);
                }
                TerminalErrorUpdate::Clear => {
                    guard.terminal_error = None;
                }
            }
            if guard.terminal_error_at.is_none() {
                guard.terminal_error_at = Some(observed_at);
            }
            let notify_admission = if guard.admission == AdmissionPhase::Open {
                guard.admission = AdmissionPhase::TransportClosing;
                true
            } else {
                false
            };
            (notify_admission, notify_preface, notify_connect_protocol)
        };
        if notify_admission {
            self.admission_changed.notify(usize::MAX);
        }
        if notify_admission || notify_preface {
            self.preface_changed.notify(usize::MAX);
        }
        if notify_admission || notify_connect_protocol {
            self.connect_protocol_changed.notify(usize::MAX);
        }
    }

    pub(crate) fn mark_transport_closing(
        &self,
        error: Option<AioductError>,
        observed_at: MonoTime,
    ) {
        let changed = {
            let mut guard = self.state.lock();
            if guard.terminal_error.is_none() {
                guard.terminal_error = error;
            }
            if guard.terminal_error_at.is_none() {
                guard.terminal_error_at = Some(observed_at);
            }
            if guard.admission == AdmissionPhase::Open {
                guard.admission = AdmissionPhase::TransportClosing;
                true
            } else {
                false
            }
        };
        if changed {
            self.admission_changed.notify(usize::MAX);
            self.preface_changed.notify(usize::MAX);
            self.connect_protocol_changed.notify(usize::MAX);
        }
    }

    /// Close new-stream admission cleanly after allocating `MAX_STREAM_ID`
    /// without recording a synthetic transport error so natural close observes
    /// `Ok(None)`.
    pub(super) fn mark_stream_id_exhausted(&self, observed_at: MonoTime) {
        let changed = {
            let mut guard = self.state.lock();
            guard.stream_id_exhausted = true;
            if guard.terminal_error_at.is_none() {
                guard.terminal_error_at = Some(observed_at);
            }
            if guard.admission == AdmissionPhase::Open {
                guard.admission = AdmissionPhase::TransportClosing;
                true
            } else {
                false
            }
        };
        if changed {
            self.admission_changed.notify(usize::MAX);
            self.preface_changed.notify(usize::MAX);
            self.connect_protocol_changed.notify(usize::MAX);
        }
    }

    pub(crate) fn finish_driver(
        &self,
        error: Option<AioductError>,
        observed_at: MonoTime,
        exit: DriverExit,
    ) -> (Option<Arc<ConnectionMetrics>>, Option<AioductError>) {
        let natural_close = exit == DriverExit::Natural;
        let (metrics, final_error) = {
            let mut guard = self.state.lock();
            if guard.terminal_error.is_none() {
                guard.terminal_error = error;
            }
            if guard.terminal_error_at.is_none() {
                guard.terminal_error_at = Some(observed_at);
            }
            guard.admission = AdmissionPhase::DriverFinished;
            if natural_close {
                guard.natural_close = true;
            }
            guard.commands.clear();
            guard.driver_waker = None;
            let metrics = if natural_close {
                guard.metrics.take()
            } else {
                guard.metrics = None;
                None
            };
            (metrics, guard.terminal_error.clone())
        };
        self.admission_changed.notify(usize::MAX);
        self.preface_changed.notify(usize::MAX);
        self.connect_protocol_changed.notify(usize::MAX);
        self.driver_finished.notify(usize::MAX);
        (metrics, final_error)
    }

    pub(crate) fn push_command(&self, cmd: ControlCommand) {
        let waker = {
            let mut guard = self.state.lock();
            if guard.admission == AdmissionPhase::DriverFinished {
                return;
            }
            guard.commands.push_back(cmd);
            guard.driver_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn release_recv_capacity(
        &self,
        stream_id: u32,
        bytes: u32,
        source: RecvReleaseSource,
    ) {
        if bytes == 0 {
            return;
        }
        self.push_command(ControlCommand::ReleaseRecvCapacity {
            stream_id,
            bytes,
            source,
        });
    }

    pub(crate) fn reset_stream(&self, stream_id: u32, reason: Reason) {
        self.push_command(ControlCommand::ResetStream { stream_id, reason });
    }

    /// Atomically enqueue stream teardown commands (`ResetStream` BEFORE any
    /// `ReleaseRecvCapacity`) under a single lock so the driver removes the
    /// stream before releasing connection-level credit and never emits a
    /// spurious stream `WINDOW_UPDATE` ahead of `RST_STREAM(CANCEL)`.
    pub(crate) fn close_stream_consumer(
        &self,
        stream_id: u32,
        reset_reason: Option<Reason>,
        consumed_bytes: u32,
        discarded_bytes: u32,
    ) {
        if reset_reason.is_none() && consumed_bytes == 0 && discarded_bytes == 0 {
            return;
        }
        let waker = {
            let mut guard = self.state.lock();
            if guard.admission == AdmissionPhase::DriverFinished {
                return;
            }
            if let Some(reason) = reset_reason {
                guard
                    .commands
                    .push_back(ControlCommand::ResetStream { stream_id, reason });
            }
            if consumed_bytes > 0 {
                guard
                    .commands
                    .push_back(ControlCommand::ReleaseRecvCapacity {
                        stream_id,
                        bytes: consumed_bytes,
                        source: RecvReleaseSource::Consumed,
                    });
            }
            if discarded_bytes > 0 {
                guard
                    .commands
                    .push_back(ControlCommand::ReleaseRecvCapacity {
                        stream_id,
                        bytes: discarded_bytes,
                        source: RecvReleaseSource::Discarded,
                    });
            }
            guard.driver_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn request_graceful_shutdown(&self) {
        let (changed, waker) = {
            let mut guard = self.state.lock();
            if guard.admission == AdmissionPhase::DriverFinished {
                return;
            }
            let changed = if guard.admission == AdmissionPhase::Open {
                guard.admission = AdmissionPhase::LocalShutdown;
                true
            } else {
                false
            };
            guard.commands.push_back(ControlCommand::GracefulShutdown);
            (changed, guard.driver_waker.take())
        };
        if changed {
            self.admission_changed.notify(usize::MAX);
            self.preface_changed.notify(usize::MAX);
            self.connect_protocol_changed.notify(usize::MAX);
        }
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn wake_driver(&self) {
        let waker = self.state.lock().driver_waker.take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn drain_commands(&self, out: &mut Vec<ControlCommand>, waker: &Waker) {
        let mut guard = self.state.lock();
        if guard
            .driver_waker
            .as_ref()
            .is_none_or(|existing| !existing.will_wake(waker))
        {
            guard.driver_waker = Some(waker.clone());
        }
        out.extend(guard.commands.drain(..));
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn pending_command_count(&self) -> usize {
        self.state.lock().commands.len()
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn has_driver_waker(&self) -> bool {
        self.state.lock().driver_waker.is_some()
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn has_metrics(&self) -> bool {
        self.state.lock().metrics.is_some()
    }
}

/// Successful HTTP/2 stream response head plus body and optional `2xx CONNECT`
/// bidirectional tunnel handle.
pub(crate) struct H2OpenedResponse {
    pub(crate) response: http::Response<()>,
    pub(crate) body: H2RecvBody,
    pub(crate) upgrade: Option<H2UpgradeIo>,
}

impl H2OpenedResponse {
    /// Reclaim unread bytes synchronously from both response body and tunnel
    /// handle when `H2Driver` fails to deliver this response to a canceled
    /// caller, preventing `Drop` from pushing redundant control commands.
    pub(super) fn reclaim_undelivered_bytes(&mut self) -> u32 {
        let mut unread = self.body.reclaim_undelivered_bytes();
        if let Some(upgrade) = self.upgrade.as_mut() {
            unread = unread.saturating_add(upgrade.reclaim_undelivered_bytes());
        }
        unread
    }
}

impl std::fmt::Debug for H2OpenedResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2OpenedResponse")
            .field("status", &self.response.status())
            .field("has_upgrade", &self.upgrade.is_some())
            .finish()
    }
}

/// Internal delivery error from `H2Driver` back to a waiting caller.
///
/// Requests rejected synchronously at submission time never reach `H2Driver`
/// and surface as [`H2SendOutcome::PreSubmitRejected`](super::H2SendOutcome::PreSubmitRejected).
pub(crate) enum StreamSubmitFailure<B> {
    Recovered {
        error: AioductError,
        request: Box<http::Request<B>>,
    },
    ProvenUnprocessed(AioductError),
    /// Single-stream failure cleanly removed from both `ClientConnection` and
    /// `H2Driver` while the parent HTTP/2 connection remained healthy (local
    /// request validation error, isolated upload error, oversized response
    /// headers, or single-stream protocol error). Peer `RST_STREAM` resets use
    /// `ProvenUnprocessed` or `Failed` so the pool's reset-retirement policy
    /// still applies.
    StreamRejected(AioductError),
    Failed(AioductError),
}

struct ResponseSlotState<B> {
    result: Option<Result<H2OpenedResponse, StreamSubmitFailure<B>>>,
    waker: Option<Waker>,
    disconnected: bool,
}

/// Outcome returned by [`ResponseReceiver::cancel`] when a waiting caller drops
/// its pending response future.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ResponseCancelOutcome {
    /// No wire stream was allocated before cancellation; wake the driver to
    /// prune any queued submission.
    NotOpened,
    /// Wire stream `stream_id` was allocated and may still be active (either no
    /// response raced in, or a late `Ok(opened)` raced in and was dropped, so
    /// an active full-duplex upload still requires `RST_STREAM(CANCEL)`).
    CancelStream(u32),
    /// A delivery error had already arrived and been dropped, meaning the
    /// driver already retired or rejected the stream.
    LateErrorDropped,
}

/// Unified single-allocation response delivery and cancellation slot pairing
/// the allocated HTTP/2 `stream_id` with the oneshot response channel while
/// upholding the `SeqCst` Dekker cancellation barrier between
/// `PendingH2Response::drop` and `H2DriverCore::open_submitted_requests`.
struct ResponseSlot<B> {
    stream_id: AtomicU32,
    canceled: AtomicBool,
    state: Mutex<ResponseSlotState<B>>,
}

pub(crate) struct ResponseSender<B> {
    slot: Option<Arc<ResponseSlot<B>>>,
}

pub(crate) struct ResponseReceiver<B> {
    slot: Arc<ResponseSlot<B>>,
}

pub(crate) fn response_channel<B>() -> (ResponseSender<B>, ResponseReceiver<B>) {
    let slot = Arc::new(ResponseSlot {
        stream_id: AtomicU32::new(0),
        canceled: AtomicBool::new(false),
        state: Mutex::new(ResponseSlotState {
            result: None,
            waker: None,
            disconnected: false,
        }),
    });
    (
        ResponseSender {
            slot: Some(Arc::clone(&slot)),
        },
        ResponseReceiver { slot },
    )
}

impl<B> ResponseSender<B> {
    #[inline]
    pub(crate) fn is_canceled(&self) -> bool {
        self.slot
            .as_ref()
            .is_none_or(|slot| slot.canceled.load(Ordering::SeqCst))
    }

    #[inline]
    pub(crate) fn publish_stream_id(&self, stream_id: u32) {
        if let Some(slot) = &self.slot {
            slot.stream_id.store(stream_id, Ordering::SeqCst);
        }
    }

    pub(crate) fn send(
        mut self,
        value: Result<H2OpenedResponse, StreamSubmitFailure<B>>,
    ) -> Result<(), Box<Result<H2OpenedResponse, StreamSubmitFailure<B>>>> {
        let Some(slot) = self.slot.take() else {
            return Err(Box::new(value));
        };
        let waker = {
            let mut guard = slot.state.lock();
            if slot.canceled.load(Ordering::Acquire) {
                return Err(Box::new(value));
            }
            guard.result = Some(value);
            guard.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(())
    }
}

impl<B> Drop for ResponseSender<B> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            let waker = {
                let mut guard = slot.state.lock();
                guard.disconnected = true;
                guard.waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
}

impl<B> ResponseReceiver<B> {
    pub(crate) fn poll_response(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<H2OpenedResponse, StreamSubmitFailure<B>>>> {
        let mut guard = self.slot.state.lock();
        if let Some(result) = guard.result.take() {
            return Poll::Ready(Some(result));
        }
        if guard.disconnected {
            return Poll::Ready(None);
        }
        if guard
            .waker
            .as_ref()
            .is_none_or(|existing| !existing.will_wake(cx.waker()))
        {
            guard.waker = Some(cx.waker().clone());
        }
        Poll::Pending
    }

    /// Cancel the awaiting caller, drop any response that raced in, and return
    /// a [`ResponseCancelOutcome`] under the `SeqCst` Dekker barrier paired
    /// with [`ResponseSender::publish_stream_id`].
    pub(crate) fn cancel(&self) -> ResponseCancelOutcome {
        self.slot.canceled.store(true, Ordering::SeqCst);
        let late_result = {
            let mut guard = self.slot.state.lock();
            guard.waker = None;
            guard.result.take()
        };
        let late_was_err = matches!(late_result, Some(Err(_)));
        drop(late_result);
        if late_was_err {
            return ResponseCancelOutcome::LateErrorDropped;
        }
        let stream_id = self.slot.stream_id.load(Ordering::SeqCst);
        if stream_id != 0 {
            ResponseCancelOutcome::CancelStream(stream_id)
        } else {
            ResponseCancelOutcome::NotOpened
        }
    }
}

pub(crate) struct SubmittedRequest<B> {
    pub(crate) request: http::Request<B>,
    pub(crate) responder: ResponseSender<B>,
    pub(crate) recover_on_pre_submit: bool,
}

struct SubmitQueueInner<B> {
    closed: bool,
    queue: VecDeque<SubmittedRequest<B>>,
}

/// Request submission queue parameterized by request body `B`.
///
/// Automatically `Send + Sync` when `B: Send` (`SendMode`) and `!Send` when
/// `B` is local (`LocalMode`).
pub(crate) struct H2SubmitQueue<B> {
    has_pending: AtomicBool,
    inner: Mutex<SubmitQueueInner<B>>,
}

impl<B> H2SubmitQueue<B> {
    pub(crate) fn new() -> Self {
        Self {
            has_pending: AtomicBool::new(false),
            inner: Mutex::new(SubmitQueueInner {
                closed: false,
                queue: VecDeque::new(),
            }),
        }
    }

    /// Atomically check pre-submit admission and enqueue `req`.
    ///
    /// If the driver has already closed admission (e.g. write/read error,
    /// GOAWAY, or shutdown), returns `Err((req, error))` synchronously using
    /// `control.rejection_error()` so authoritative protocol terminations are
    /// never masked by an earlier write error.
    pub(crate) fn try_submit(
        &self,
        req: SubmittedRequest<B>,
        control: &H2Control,
    ) -> Result<(), Box<(SubmittedRequest<B>, AioductError)>> {
        {
            let mut guard = self.inner.lock();
            if guard.closed || !control.is_accepting() {
                guard.closed = true;
                return Err(Box::new((req, control.rejection_error())));
            }
            guard.queue.push_back(req);
            self.has_pending.store(true, Ordering::Release);
        }
        control.wake_driver();
        Ok(())
    }

    pub(crate) fn drain_into(&self, out: &mut VecDeque<SubmittedRequest<B>>) {
        if !self.has_pending.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self.inner.lock();
        out.append(&mut guard.queue);
        self.has_pending.store(false, Ordering::Relaxed);
    }

    pub(crate) fn close_and_drain(&self) -> Vec<SubmittedRequest<B>> {
        let mut guard = self.inner.lock();
        guard.closed = true;
        self.has_pending.store(false, Ordering::Relaxed);
        guard.queue.drain(..).collect()
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn len(&self) -> usize {
        self.inner.lock().queue.len()
    }
}

/// Shared non-generic per-stream channel connecting `H2Driver` to either
/// `H2RecvBody` or `H2UpgradeIo`.
pub(crate) struct StreamChannel {
    stream_id: u32,
    pending_release: AtomicU32,
    driver_retired: AtomicBool,
    control: Arc<H2Control>,
    content_length: Option<u64>,
    state: Mutex<StreamChannelState>,
}

/// Tunnel write tracking boxed lazily on [`StreamChannelState`] so ordinary
/// non-`CONNECT` HTTP/2 streams do not pay for 11 unused tunnel fields.
struct TunnelChannelState {
    write_seq: u64,
    taken_seq: u64,
    queued_bytes: usize,
    driver_buffered: usize,
    wire_flushed: bool,
    write_shutdown: bool,
    shutdown_flushed: bool,
    stream_retired: bool,
    write_error: Option<AioductError>,
    write_waker: Option<Waker>,
    flush_waker: Option<Waker>,
}

impl Default for TunnelChannelState {
    fn default() -> Self {
        Self {
            write_seq: 0,
            taken_seq: 0,
            queued_bytes: 0,
            driver_buffered: 0,
            wire_flushed: true,
            write_shutdown: false,
            shutdown_flushed: false,
            stream_retired: false,
            write_error: None,
            write_waker: None,
            flush_waker: None,
        }
    }
}

struct StreamChannelState {
    recv_chunks: VecDeque<Bytes>,
    recv_trailers: Option<HeaderMap>,
    recv_ended: bool,
    recv_error: Option<AioductError>,
    recv_waker: Option<Waker>,
    recv_open: bool,
    tunnel: Option<Box<TunnelChannelState>>,
}

impl StreamChannelState {
    fn tunnel_mut(&mut self) -> &mut TunnelChannelState {
        self.tunnel
            .get_or_insert_with(|| Box::new(TunnelChannelState::default()))
    }
}

/// Write/flush progress for a `CONNECT` / extended `CONNECT` tunnel stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TunnelFlushState {
    /// Queued tunnel bytes or `DATA(END_STREAM)` are still waiting to drain
    /// through the protocol buffer or underlying socket `poll_flush`.
    Pending,
    /// All queued tunnel payload bytes taken by the driver have flushed through
    /// socket `poll_flush` (local write half still open).
    WireFlushed,
    /// Local `DATA(END_STREAM)` has been framed and flushed through socket
    /// `poll_flush`.
    ShutdownFlushed,
}

impl StreamChannel {
    pub(crate) fn new(
        stream_id: u32,
        control: Arc<H2Control>,
        content_length: Option<u64>,
        end_stream: bool,
    ) -> Self {
        Self::new_inner(stream_id, control, content_length, end_stream, None)
    }

    pub(crate) fn new_tunnel(stream_id: u32, control: Arc<H2Control>, end_stream: bool) -> Self {
        Self::new_inner(
            stream_id,
            control,
            None,
            end_stream,
            Some(Box::new(TunnelChannelState::default())),
        )
    }

    fn new_inner(
        stream_id: u32,
        control: Arc<H2Control>,
        content_length: Option<u64>,
        end_stream: bool,
        tunnel: Option<Box<TunnelChannelState>>,
    ) -> Self {
        Self {
            stream_id,
            pending_release: AtomicU32::new(0),
            driver_retired: AtomicBool::new(false),
            control,
            content_length,
            state: Mutex::new(StreamChannelState {
                recv_chunks: VecDeque::new(),
                recv_trailers: None,
                recv_ended: end_stream,
                recv_error: None,
                recv_waker: None,
                recv_open: true,
                tunnel,
            }),
        }
    }

    /// Reclaim unread bytes pre-populated into a brand-new `StreamChannel`
    /// whose `H2OpenedResponse` could not be delivered to a canceled caller,
    /// marking `recv_open = false` so the driver can release receive capacity
    /// synchronously without queuing a redundant `ControlCommand`.
    pub(crate) fn reclaim_undelivered_unread_bytes(&self) -> u32 {
        let mut guard = self.state.lock();
        guard.recv_open = false;
        guard.recv_waker = None;
        guard.recv_trailers = None;
        let mut unread = 0usize;
        for chunk in guard.recv_chunks.drain(..) {
            unread = unread.saturating_add(chunk.len());
        }
        u32::try_from(unread).unwrap_or(u32::MAX)
    }

    #[cfg(debug_assertions)]
    #[inline]
    pub(crate) fn pending_release_for_assert(&self) -> u32 {
        self.pending_release.load(Ordering::SeqCst)
    }

    /// Driver-side Dekker reap of any un-flushed application-consumed receive
    /// credits after `H2Driver` published `conn_window_low = true` or
    /// `driver_retired = true` with `SeqCst`.
    #[inline]
    pub(crate) fn reap_pending_release(&self) -> u32 {
        if self.pending_release.load(Ordering::SeqCst) == 0 {
            return 0;
        }
        self.pending_release.swap(0, Ordering::SeqCst)
    }

    /// Mark this stream as retired from `H2DriverCore::streams` (`SeqCst`) and
    /// immediately reap any previously buffered `pending_release` credits so
    /// retiring a stream can never strand connection-window credit.
    #[inline]
    pub(crate) fn retire_from_driver_and_reap(&self) -> u32 {
        self.driver_retired.store(true, Ordering::SeqCst);
        self.reap_pending_release()
    }

    /// Consumer-side claim of any previously buffered `pending_release` bytes.
    #[inline]
    fn take_pending_release_local(&self) -> u32 {
        if self.pending_release.load(Ordering::Relaxed) == 0 {
            return 0;
        }
        self.pending_release.swap(0, Ordering::SeqCst)
    }

    /// Flush any accumulated `pending_release` bytes unconditionally (used on
    /// EOF, trailers, or stream error).
    #[inline]
    pub(crate) fn flush_pending_release(&self) {
        let bytes = self.take_pending_release_local();
        if bytes > 0 {
            self.control
                .release_recv_capacity(self.stream_id, bytes, RecvReleaseSource::Consumed);
        }
    }

    /// Flush accumulated `pending_release` bytes if the shared connection
    /// window is currently low or this stream has already been retired by the
    /// driver.
    #[inline]
    pub(crate) fn flush_pending_release_if_needed(&self) {
        if self.control.is_conn_window_low() || self.driver_retired.load(Ordering::SeqCst) {
            self.flush_pending_release();
        }
    }

    /// Record `bytes` consumed by the application and push a coalesced
    /// [`ControlCommand::ReleaseRecvCapacity`] once `flush == Immediate`,
    /// `recv_release_batch` is met, `conn_window_low` is set, or the driver
    /// has retired this stream.
    ///
    /// Uses a `SeqCst` `fetch_add` on `pending_release` followed by `SeqCst`
    /// loads of `conn_window_low` and `driver_retired` (Dekker pairing with
    /// `H2Driver`'s `SeqCst` store + `reap_pending_release`).
    #[inline]
    pub(crate) fn record_consumed(&self, bytes: u32, flush: RecvReleaseFlush) {
        match flush {
            RecvReleaseFlush::EndedStream => {
                let total = self.take_pending_release_local().saturating_add(bytes);
                self.control.record_ended_stream_consumed(total);
                return;
            }
            RecvReleaseFlush::Immediate => {
                let total = self.take_pending_release_local().saturating_add(bytes);
                if total > 0 {
                    self.control.release_recv_capacity(
                        self.stream_id,
                        total,
                        RecvReleaseSource::Consumed,
                    );
                }
                return;
            }
            RecvReleaseFlush::Deferred => {}
        }
        if bytes == 0 {
            self.flush_pending_release_if_needed();
            return;
        }
        let pending = self
            .pending_release
            .fetch_add(bytes, Ordering::SeqCst)
            .saturating_add(bytes);
        if pending >= self.control.recv_release_batch()
            || self.control.is_conn_window_low()
            || self.driver_retired.load(Ordering::SeqCst)
        {
            let total = self.pending_release.swap(0, Ordering::SeqCst);
            if total > 0 {
                self.control.release_recv_capacity(
                    self.stream_id,
                    total,
                    RecvReleaseSource::Consumed,
                );
            }
        }
    }

    #[inline]
    pub(crate) fn stream_id(&self) -> u32 {
        self.stream_id
    }

    #[inline]
    pub(crate) fn control(&self) -> &H2Control {
        &self.control
    }

    #[inline]
    pub(crate) fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    pub(crate) fn push_data(&self, data: Bytes, end_stream: bool) -> bool {
        let (accepted, waker) = {
            let mut guard = self.state.lock();
            if !guard.recv_open {
                return false;
            }
            if !data.is_empty() {
                guard.recv_chunks.push_back(data);
            }
            if end_stream {
                guard.recv_ended = true;
            }
            (true, guard.recv_waker.take())
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        accepted
    }

    pub(crate) fn push_trailers(&self, trailers: HeaderMap) {
        let waker = {
            let mut guard = self.state.lock();
            if !guard.recv_open {
                return;
            }
            guard.recv_trailers = Some(trailers);
            guard.recv_ended = true;
            guard.recv_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn mark_recv_ended(&self) {
        let waker = {
            let mut guard = self.state.lock();
            guard.recv_ended = true;
            guard.recv_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn fail(&self, error: AioductError) {
        let (recv_waker, write_waker, flush_waker) = {
            let mut guard = self.state.lock();
            if guard.recv_error.is_none() {
                guard.recv_error = Some(error.clone());
            }
            let (write_waker, flush_waker) = if let Some(tunnel) = guard.tunnel.as_deref_mut() {
                tunnel.stream_retired = true;
                if tunnel.write_error.is_none() {
                    tunnel.write_error = Some(error);
                }
                (tunnel.write_waker.take(), tunnel.flush_waker.take())
            } else {
                (None, None)
            };
            (guard.recv_waker.take(), write_waker, flush_waker)
        };
        if let Some(waker) = recv_waker {
            waker.wake();
        }
        if let Some(waker) = write_waker {
            waker.wake();
        }
        if let Some(waker) = flush_waker {
            waker.wake();
        }
    }

    /// Fail only the tunnel write half (e.g. peer reset or connection close
    /// after remote `END_STREAM`) so any unread incoming tunnel bytes and clean
    /// read EOF remain intact.
    pub(crate) fn fail_tunnel_write(&self, error: AioductError) {
        let (write_waker, flush_waker) = {
            let mut guard = self.state.lock();
            let tunnel = guard.tunnel_mut();
            tunnel.stream_retired = true;
            if tunnel.write_error.is_none() {
                tunnel.write_error = Some(error);
            }
            (tunnel.write_waker.take(), tunnel.flush_waker.take())
        };
        if let Some(waker) = write_waker {
            waker.wake();
        }
        if let Some(waker) = flush_waker {
            waker.wake();
        }
    }

    #[cfg(test)]
    pub(crate) fn poll_next_frame(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
        self.poll_next_frame_with_eof(cx).poll
    }

    /// Poll the next body frame and report whether the stream is now completely
    /// drained (`end_stream == true`) in a single mutex acquisition.
    pub(crate) fn poll_next_frame_with_eof(&self, cx: &mut Context<'_>) -> PolledBodyFrame {
        let (poll, chunk_len, flush, end_stream) = {
            let mut guard = self.state.lock();
            if let Some(chunk) = guard.recv_chunks.pop_front() {
                let len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
                let drained = guard.recv_ended
                    && guard.recv_chunks.is_empty()
                    && guard.recv_trailers.is_none()
                    && guard.recv_error.is_none();
                let flush = if drained {
                    RecvReleaseFlush::EndedStream
                } else {
                    RecvReleaseFlush::Deferred
                };
                (
                    Poll::Ready(Some(Ok(Frame::data(chunk)))),
                    len,
                    flush,
                    drained,
                )
            } else if let Some(trailers) = guard.recv_trailers.take() {
                let drained = guard.recv_ended && guard.recv_error.is_none();
                (
                    Poll::Ready(Some(Ok(Frame::trailers(trailers)))),
                    0,
                    RecvReleaseFlush::EndedStream,
                    drained,
                )
            } else if let Some(error) = guard.recv_error.take() {
                guard.recv_ended = true;
                (
                    Poll::Ready(Some(Err(error))),
                    0,
                    RecvReleaseFlush::EndedStream,
                    true,
                )
            } else if guard.recv_ended {
                (Poll::Ready(None), 0, RecvReleaseFlush::EndedStream, true)
            } else {
                if guard
                    .recv_waker
                    .as_ref()
                    .is_none_or(|existing| !existing.will_wake(cx.waker()))
                {
                    guard.recv_waker = Some(cx.waker().clone());
                }
                (Poll::Pending, 0, RecvReleaseFlush::Deferred, false)
            }
        };
        self.record_consumed(chunk_len, flush);
        PolledBodyFrame { poll, end_stream }
    }

    pub(crate) fn is_recv_end_stream(&self) -> bool {
        let guard = self.state.lock();
        guard.recv_ended
            && guard.recv_chunks.is_empty()
            && guard.recv_trailers.is_none()
            && guard.recv_error.is_none()
    }

    /// True once the remote peer sent `END_STREAM` on the wire (even if
    /// buffered chunks have not yet been drained by the local body consumer).
    pub(crate) fn is_remote_closed(&self) -> bool {
        self.state.lock().recv_ended
    }

    pub(crate) fn poll_tunnel_read_chunk(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<TunnelReadChunk>, AioductError>> {
        let mut guard = self.state.lock();
        if let Some(data) = guard.recv_chunks.pop_front() {
            return Poll::Ready(Ok(Some(TunnelReadChunk {
                data,
                remote_ended: guard.recv_ended,
            })));
        }
        if let Some(error) = guard.recv_error.clone() {
            return Poll::Ready(Err(error));
        }
        if guard.recv_ended {
            return Poll::Ready(Ok(None));
        }
        guard.recv_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    pub(crate) fn poll_tunnel_write_slot(
        &self,
        cx: &mut Context<'_>,
        want: usize,
    ) -> Poll<Result<(usize, u64), AioductError>> {
        let max_buf = self.control.max_send_buf_size();
        let mut guard = self.state.lock();
        if let Some(error) = guard
            .tunnel
            .as_deref()
            .and_then(|tunnel| tunnel.write_error.as_ref())
            .or(guard.recv_error.as_ref())
        {
            return Poll::Ready(Err(error.clone()));
        }
        let tunnel = guard.tunnel_mut();
        if tunnel.write_shutdown {
            return Poll::Ready(Err(AioductError::HttpProtocol(
                crate::HttpProtocolError::Io {
                    kind: std::io::ErrorKind::BrokenPipe,
                    os_code: None,
                    message: "HTTP/2 tunnel write side already shut down".to_owned(),
                },
            )));
        }
        let in_flight = tunnel.queued_bytes.saturating_add(tunnel.driver_buffered);
        if in_flight >= max_buf {
            tunnel.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let avail = (max_buf - in_flight).min(want).min(65_536);
        tunnel.queued_bytes = tunnel.queued_bytes.saturating_add(avail);
        tunnel.write_seq = tunnel.write_seq.saturating_add(1);
        tunnel.wire_flushed = false;
        let seq = tunnel.write_seq;
        Poll::Ready(Ok((avail, seq)))
    }

    pub(crate) fn poll_tunnel_flush(&self, cx: &mut Context<'_>) -> Poll<Result<(), AioductError>> {
        let mut guard = self.state.lock();
        if let Some(error) = guard
            .tunnel
            .as_deref()
            .and_then(|tunnel| tunnel.write_error.as_ref())
            .or(guard.recv_error.as_ref())
        {
            return Poll::Ready(Err(error.clone()));
        }
        let tunnel = guard.tunnel_mut();
        if tunnel.taken_seq == tunnel.write_seq
            && tunnel.queued_bytes == 0
            && tunnel.driver_buffered == 0
            && tunnel.wire_flushed
        {
            return Poll::Ready(Ok(()));
        }
        tunnel.flush_waker = Some(cx.waker().clone());
        drop(guard);
        self.control.wake_driver();
        Poll::Pending
    }

    pub(crate) fn poll_tunnel_shutdown(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), AioductError>> {
        let mut send_end_stream_seq = None;
        {
            let mut guard = self.state.lock();
            if let Some(error) = guard
                .tunnel
                .as_deref()
                .and_then(|tunnel| tunnel.write_error.as_ref())
                .or(guard.recv_error.as_ref())
            {
                return Poll::Ready(Err(error.clone()));
            }
            let tunnel = guard.tunnel_mut();
            if !tunnel.write_shutdown {
                tunnel.write_shutdown = true;
                tunnel.write_seq = tunnel.write_seq.saturating_add(1);
                tunnel.wire_flushed = false;
                send_end_stream_seq = Some(tunnel.write_seq);
            } else if tunnel.taken_seq == tunnel.write_seq
                && tunnel.queued_bytes == 0
                && tunnel.driver_buffered == 0
                && tunnel.shutdown_flushed
            {
                return Poll::Ready(Ok(()));
            }
            tunnel.flush_waker = Some(cx.waker().clone());
        }
        if let Some(seq) = send_end_stream_seq {
            self.control.push_command(ControlCommand::TunnelWrite {
                stream_id: self.stream_id,
                seq,
                data: Bytes::new(),
                end_stream: true,
            });
        } else {
            self.control.wake_driver();
        }
        Poll::Pending
    }

    fn apply_tunnel_progress(
        &self,
        took: Option<(u64, usize)>,
        driver_buffered: usize,
        flush_state: TunnelFlushState,
    ) {
        let max_buf = self.control.max_send_buf_size();
        let (write_waker, flush_waker) = {
            let mut guard = self.state.lock();
            let tunnel = guard.tunnel_mut();
            if let Some((seq, len)) = took {
                if seq > tunnel.taken_seq {
                    tunnel.taken_seq = seq;
                }
                tunnel.queued_bytes = tunnel.queued_bytes.saturating_sub(len);
            }
            tunnel.driver_buffered = driver_buffered;
            let caught_up = tunnel.taken_seq == tunnel.write_seq;
            if caught_up && flush_state == TunnelFlushState::ShutdownFlushed {
                tunnel.shutdown_flushed = true;
            }
            tunnel.wire_flushed = tunnel.shutdown_flushed
                || (caught_up && flush_state == TunnelFlushState::WireFlushed);
            let in_flight = tunnel.queued_bytes.saturating_add(tunnel.driver_buffered);
            let write_waker = if in_flight < max_buf {
                tunnel.write_waker.take()
            } else {
                None
            };
            let flush_ready = caught_up
                && tunnel.queued_bytes == 0
                && tunnel.driver_buffered == 0
                && if tunnel.write_shutdown {
                    tunnel.shutdown_flushed
                } else {
                    tunnel.wire_flushed
                };
            let flush_waker = if flush_ready {
                tunnel.flush_waker.take()
            } else {
                None
            };
            (write_waker, flush_waker)
        };
        if let Some(waker) = write_waker {
            waker.wake();
        }
        if let Some(waker) = flush_waker {
            waker.wake();
        }
    }

    pub(crate) fn on_driver_took_tunnel_write(
        &self,
        seq: u64,
        len: usize,
        driver_buffered: usize,
        flush_state: TunnelFlushState,
    ) {
        self.apply_tunnel_progress(Some((seq, len)), driver_buffered, flush_state);
    }

    pub(crate) fn sync_tunnel_state(&self, driver_buffered: usize, flush_state: TunnelFlushState) {
        self.apply_tunnel_progress(None, driver_buffered, flush_state);
    }

    pub(crate) fn close_recv_consumer(&self, extra_unread_bytes: usize) {
        let (discarded, needs_reset) = {
            let mut guard = self.state.lock();
            guard.recv_open = false;
            guard.recv_waker = None;
            let mut unread = extra_unread_bytes;
            for chunk in guard.recv_chunks.drain(..) {
                unread = unread.saturating_add(chunk.len());
            }
            guard.recv_trailers = None;
            let needs_reset = !guard.recv_ended && guard.recv_error.is_none();
            let discarded = u32::try_from(unread).unwrap_or(u32::MAX);
            (discarded, needs_reset)
        };
        let consumed = self.take_pending_release_local();
        if !needs_reset && discarded == 0 {
            self.control.record_ended_stream_consumed(consumed);
        } else {
            self.control.close_stream_consumer(
                self.stream_id,
                needs_reset.then_some(Reason::Cancel),
                consumed,
                discarded,
            );
        }
    }

    /// Close a tunnel consumer (`H2UpgradeIo::drop`).
    ///
    /// Returns `true` ONLY when both halves completed cleanly without error
    /// (remote `END_STREAM` drained with zero unread bytes and local shutdown
    /// flushed to the wire) so a pooled exchange lease can be released cleanly.
    /// Peer resets and transport failures still suppress redundant `RST_STREAM`
    /// frames on drop, but return `false` so the pool's reset-retirement
    /// policy applies consistently with ordinary HTTP/2 responses.
    pub(crate) fn close_tunnel_consumer(&self, extra_unread_bytes: usize) -> bool {
        let (discarded, needs_reset, both_halves_clean) = {
            let mut guard = self.state.lock();
            guard.recv_open = false;
            guard.recv_waker = None;
            let had_unread_chunks = !guard.recv_chunks.is_empty();
            let mut unread = extra_unread_bytes;
            for chunk in guard.recv_chunks.drain(..) {
                unread = unread.saturating_add(chunk.len());
            }
            guard.recv_trailers = None;
            let (tunnel_clean, tunnel_retired, has_write_err) =
                if let Some(tunnel) = guard.tunnel.as_deref_mut() {
                    tunnel.write_waker = None;
                    tunnel.flush_waker = None;
                    let clean = tunnel.write_error.is_none()
                        && tunnel.shutdown_flushed
                        && tunnel.taken_seq == tunnel.write_seq
                        && tunnel.queued_bytes == 0
                        && tunnel.driver_buffered == 0;
                    (clean, tunnel.stream_retired, tunnel.write_error.is_some())
                } else {
                    (false, false, false)
                };
            let both_halves_clean = guard.recv_ended
                && !had_unread_chunks
                && extra_unread_bytes == 0
                && guard.recv_error.is_none()
                && tunnel_clean;
            let needs_reset = !both_halves_clean
                && !tunnel_retired
                && guard.recv_error.is_none()
                && !has_write_err;
            let discarded = u32::try_from(unread).unwrap_or(u32::MAX);
            (discarded, needs_reset, both_halves_clean)
        };
        let consumed = self.take_pending_release_local();
        self.control.close_stream_consumer(
            self.stream_id,
            needs_reset.then_some(Reason::Cancel),
            consumed,
            discarded,
        );
        both_halves_clean
    }
}
