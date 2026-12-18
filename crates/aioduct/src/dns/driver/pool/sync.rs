//! Lock-safe synchronization primitives for the DNS driver connection pool.
//!
//! Pure `#![forbid(unsafe_code)]` building blocks (`ShutdownSignal`,
//! `DialSlot`, and `ReplySlot`) using only `std` and `parking_lot` so every
//! runtime (`tokio`, `smol`, `compio`, and custom `RuntimeCompletion`
//! runtimes) shares one implementation without cross-runtime dependencies.

#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use parking_lot::Mutex;

use crate::dns::machine::exchange::ExchangeTransportError;

static NEXT_SLOT_ID: AtomicU64 = AtomicU64::new(1);

/// Allocate a process-unique monotonic non-zero identifier for pool resources.
pub(super) fn next_pool_id() -> u64 {
    NEXT_SLOT_ID.fetch_add(1, Ordering::Relaxed)
}

// ── ShutdownSignal ───────────────────────────────────────────────────────────

struct ShutdownState {
    triggered: bool,
    waiters: Vec<(u64, Waker)>,
}

/// Broadcast shutdown signal triggered when [`super::DnsConnPool`] drops so
/// every spawned connection driver closes its socket and exits immediately.
pub(super) struct ShutdownSignal {
    triggered: AtomicBool,
    state: Mutex<ShutdownState>,
}

impl ShutdownSignal {
    pub(super) fn new() -> Self {
        Self {
            triggered: AtomicBool::new(false),
            state: Mutex::new(ShutdownState {
                triggered: false,
                waiters: Vec::new(),
            }),
        }
    }

    /// Returns `true` once shutdown has been triggered.
    pub(super) fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::Acquire)
    }

    /// Trigger shutdown and wake every registered waiter outside the lock.
    pub(super) fn trigger(&self) {
        self.triggered.store(true, Ordering::Release);
        let waiters = {
            let mut state = self.state.lock();
            state.triggered = true;
            std::mem::take(&mut state.waiters)
        };
        for (_, waker) in waiters {
            waker.wake();
        }
    }

    /// Register or update a waiter under `token`, returning `true` immediately
    /// if shutdown has already been triggered.
    pub(super) fn poll_triggered(&self, token: u64, cx: &mut Context<'_>) -> bool {
        if self.is_triggered() {
            return true;
        }
        let mut state = self.state.lock();
        if state.triggered {
            return true;
        }
        if let Some((_, existing)) = state.waiters.iter_mut().find(|(id, _)| *id == token) {
            existing.clone_from(cx.waker());
        } else {
            state.waiters.push((token, cx.waker().clone()));
        }
        false
    }

    /// Remove a waiter registration when a driver exits cleanly before shutdown.
    pub(super) fn remove_waiter(&self, token: u64) {
        let mut state = self.state.lock();
        state.waiters.retain(|(id, _)| *id != token);
    }
}

/// RAII handle binding a driver task to a [`ShutdownSignal`] waiter slot so
/// its waker is always unregistered when the driver exits or is dropped.
pub(super) struct ShutdownSubscription {
    signal: Arc<ShutdownSignal>,
    token: u64,
}

impl ShutdownSubscription {
    pub(super) fn new(signal: Arc<ShutdownSignal>) -> Self {
        Self {
            signal,
            token: next_pool_id(),
        }
    }

    pub(super) fn poll_triggered(&self, cx: &mut Context<'_>) -> bool {
        self.signal.poll_triggered(self.token, cx)
    }
}

impl Drop for ShutdownSubscription {
    fn drop(&mut self) {
        self.signal.remove_waiter(self.token);
    }
}

// ── DialSlot (single-flight connection establishment coalescing) ─────────────

/// Outcome broadcast by a single-flight dial leader to waiting followers.
#[derive(Clone, Debug)]
pub(super) enum DialOutcome {
    /// A multiplexed/pipelined connection was installed in the pool bucket.
    Ready,
    /// DoH negotiated HTTP/1.1 (non-multiplexed); followers should dial or
    /// check out their own HTTP/1.1 connection rather than waiting.
    #[cfg(feature = "doh")]
    NegotiatedHttp1,
    /// Connection establishment or handshake failed with `error`.
    Failed(ExchangeTransportError),
    /// The dial leader was cancelled (for example due to a shorter deadline)
    /// before completing; followers should re-check the pool and elect a new
    /// leader if still needed.
    LeaderCanceled,
}

struct DialSlotState {
    outcome: Option<DialOutcome>,
    waiters: Vec<(u64, Waker)>,
}

/// Coalesces concurrent cold-start connection attempts to the same upstream
/// DNS server so dual-stack `AAAA` + `A` queries establish a single TCP/TLS
/// connection instead of racing duplicate handshakes (RFC 7766 §6.2.2).
pub(super) struct DialSlot {
    id: u64,
    state: Mutex<DialSlotState>,
}

impl DialSlot {
    pub(super) fn new() -> Self {
        Self {
            id: next_pool_id(),
            state: Mutex::new(DialSlotState {
                outcome: None,
                waiters: Vec::new(),
            }),
        }
    }

    pub(super) fn id(&self) -> u64 {
        self.id
    }

    /// Complete the dial slot with `outcome` and wake every waiting follower
    /// outside the internal mutex.
    pub(super) fn resolve(&self, outcome: DialOutcome) {
        let waiters = {
            let mut state = self.state.lock();
            if state.outcome.is_some() {
                return;
            }
            state.outcome = Some(outcome);
            std::mem::take(&mut state.waiters)
        };
        for (_, waker) in waiters {
            waker.wake();
        }
    }

    /// Create a cancellation-safe future that waits for this dial slot to
    /// resolve, removing its waiter entry immediately if dropped early.
    pub(super) fn wait(self: &Arc<Self>) -> DialWaitFuture {
        DialWaitFuture {
            slot: Arc::clone(self),
            token: next_pool_id(),
            registered: false,
        }
    }
}

pub(super) struct DialWaitFuture {
    slot: Arc<DialSlot>,
    token: u64,
    registered: bool,
}

impl Future for DialWaitFuture {
    type Output = DialOutcome;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = this.slot.state.lock();
        if let Some(outcome) = &state.outcome {
            this.registered = false;
            return Poll::Ready(outcome.clone());
        }
        if let Some((_, existing)) = state.waiters.iter_mut().find(|(id, _)| *id == this.token) {
            existing.clone_from(cx.waker());
        } else {
            state.waiters.push((this.token, cx.waker().clone()));
        }
        this.registered = true;
        Poll::Pending
    }
}

impl Drop for DialWaitFuture {
    fn drop(&mut self) {
        if self.registered {
            let mut state = self.slot.state.lock();
            state.waiters.retain(|(id, _)| *id != self.token);
        }
    }
}

/// RAII guard held by the single-flight dial leader.
///
/// If the leader's future is dropped before calling [`Self::complete`] (for
/// example due to timeout or `CancelExchange`), `Drop` clears the slot from
/// the pool bucket and wakes waiting followers with [`DialOutcome::LeaderCanceled`]
/// so the next follower can immediately take over dialing.
pub(super) struct DialLeaderGuard<F: FnOnce(u64)> {
    slot: Arc<DialSlot>,
    clear_from_bucket: Option<F>,
}

impl<F: FnOnce(u64)> DialLeaderGuard<F> {
    pub(super) fn new(slot: Arc<DialSlot>, clear_from_bucket: F) -> Self {
        Self {
            slot,
            clear_from_bucket: Some(clear_from_bucket),
        }
    }

    /// Finish dialing with `outcome`, clearing the slot from the bucket BEFORE
    /// waking followers so any newly woken follower observes the updated pool.
    pub(super) fn complete(mut self, outcome: DialOutcome) {
        if let Some(clear) = self.clear_from_bucket.take() {
            clear(self.slot.id());
        }
        self.slot.resolve(outcome);
    }
}

impl<F: FnOnce(u64)> Drop for DialLeaderGuard<F> {
    fn drop(&mut self) {
        if let Some(clear) = self.clear_from_bucket.take() {
            clear(self.slot.id());
            self.slot.resolve(DialOutcome::LeaderCanceled);
        }
    }
}

// ── ReplySlot (cancellation-aware single-shot reply channel) ─────────────────

struct ReplyState<T> {
    value: Option<T>,
    waker: Option<Waker>,
    canceled: bool,
    sender_dropped: bool,
}

/// Sender half of a single-shot reply channel that exposes synchronous
/// receiver cancellation detection to the owning connection driver.
pub(super) struct ReplySender<T> {
    shared: Arc<Mutex<ReplyState<T>>>,
    sent: bool,
}

impl<T> ReplySender<T> {
    /// Returns `true` if the waiting caller dropped its [`ReplyReceiver`].
    pub(super) fn is_canceled(&self) -> bool {
        self.shared.lock().canceled
    }

    /// Deliver `value` to the waiting receiver (or drop `value` outside the
    /// lock if the receiver was already cancelled).
    pub(super) fn send(mut self, value: T) {
        self.sent = true;
        let (waker, dropped_val) = {
            let mut state = self.shared.lock();
            if state.canceled {
                (None, Some(value))
            } else {
                state.value = Some(value);
                (state.waker.take(), None)
            }
        };
        drop(dropped_val);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl<T> Drop for ReplySender<T> {
    fn drop(&mut self) {
        if self.sent {
            return;
        }
        let waker = {
            let mut state = self.shared.lock();
            state.sender_dropped = true;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// Receiver half of a single-shot reply channel. Dropping the receiver marks
/// the slot cancelled and runs an optional cancellation hook (for example to
/// wake a connection driver so it can prune a queued query before sending).
pub(super) struct ReplyReceiver<T, C: FnOnce()> {
    shared: Arc<Mutex<ReplyState<T>>>,
    on_cancel: Option<C>,
}

/// Create a paired [`ReplySender`] and [`ReplyReceiver`].
pub(super) fn reply_channel<T, C: FnOnce()>(on_cancel: C) -> (ReplySender<T>, ReplyReceiver<T, C>) {
    let shared = Arc::new(Mutex::new(ReplyState {
        value: None,
        waker: None,
        canceled: false,
        sender_dropped: false,
    }));
    (
        ReplySender {
            shared: Arc::clone(&shared),
            sent: false,
        },
        ReplyReceiver {
            shared,
            on_cancel: Some(on_cancel),
        },
    )
}

impl<T, C: FnOnce() + Unpin> Future for ReplyReceiver<T, C> {
    type Output = Option<T>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.shared.lock();
        if let Some(val) = state.value.take() {
            drop(state);
            self.on_cancel = None;
            return Poll::Ready(Some(val));
        }
        if state.sender_dropped {
            drop(state);
            self.on_cancel = None;
            return Poll::Ready(None);
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl<T, C: FnOnce()> Drop for ReplyReceiver<T, C> {
    fn drop(&mut self) {
        let dropped_val = {
            let mut state = self.shared.lock();
            state.canceled = true;
            state.waker = None;
            state.value.take()
        };
        drop(dropped_val);
        if let Some(on_cancel) = self.on_cancel.take() {
            on_cancel();
        }
    }
}
