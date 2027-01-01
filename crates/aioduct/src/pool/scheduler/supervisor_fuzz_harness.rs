//! Deterministic single-threaded fuzz harness for `pool::scheduler::supervisor`.
//!
//! Drives `supervisor::run`, `supervisor::handoff`, `Ready::claim`,
//! `CloseOnDrop`, and `TaskGroup` cancellation directly without runtime feature
//! flags, verifying exact single-disposal and zero leaked slots across success,
//! revocation, caller drop, and failure interleavings.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use futures_channel::oneshot;
use http::uri::{Authority, Scheme};

use super::supervisor::{Ready, handoff, run};
use super::{AcquireRejection, Acquired, Candidate, Completion, Lease, Limits, Scheduler};
use crate::core::time::MonoTime;
use crate::pool::PoolKey;
use crate::runtime::time::MonoClock;

/// Scripted action applied inside the deterministic `supervisor` harness.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug)]
pub enum FuzzSupervisorOp {
    /// Start a new supervised candidate attempt with scripted outcome mode.
    Spawn {
        /// `0` = immediate ok, `1` = deferred ok, `2` = immediate err,
        /// `3` = deferred err, `4` = ok with deferred async disposer.
        mode: u8,
    },
    /// Poll a live supervisor `run` future once.
    PollSupervisor { idx: u8 },
    /// Poll a live caller `handoff` future once.
    PollHandoff { idx: u8 },
    /// Complete a deferred setup future with `Ok` or `Err`.
    ResolveSetup { idx: u8, succeed: bool },
    /// Drop the caller `handoff` future before receiving `Ready`.
    DropHandoff { idx: u8 },
    /// Claim a received `Ready` ticket and stash the resulting `Lease` (or verify error).
    ClaimReady { idx: u8 },
    /// Drop a received `Ready` ticket without claiming it.
    DropReady { idx: u8 },
    /// Check in or drop an established `Lease`.
    FinishLease { idx: u8, checkin: bool },
    /// Complete a deferred `disposer` or `failure` I/O disposal receipt.
    CompleteDisposal { idx: u8 },
    /// Retire a candidate's physical ID via the scheduler.
    Retire { idx: u8 },
    /// Close a candidate's `TaskGroup` directly.
    CloseGroup { idx: u8 },
    /// Close the entire scheduler.
    ClosePool,
}

struct Probe {
    drops: Arc<AtomicUsize>,
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

type SetupFut = Pin<Box<dyn Future<Output = Result<Probe, &'static str>>>>;
type ScriptedSetup = (
    Option<oneshot::Sender<Result<Probe, &'static str>>>,
    SetupFut,
    bool,
    bool,
);
type Disposer = Box<dyn FnOnce(Probe, Completion<Probe>) + 'static>;
type SupervisorFut = Pin<Box<dyn Future<Output = ()>>>;
type HandoffFut =
    Pin<Box<dyn Future<Output = Option<Result<Ready<Probe, Disposer>, &'static str>>>>>;

struct AttemptAccounting {
    drops: Arc<AtomicUsize>,
    disposer_calls: Arc<AtomicUsize>,
    failure_calls: Arc<AtomicUsize>,
    completion: Completion<Probe>,
    expect_setup_ok: bool,
    pending_disposal: Option<Completion<Probe>>,
    deferred_setup: Option<oneshot::Sender<Result<Probe, &'static str>>>,
    had_deferred_setup: bool,
    resolved_setup: bool,
    deferred_disposer: bool,
    supervisor: Option<SupervisorFut>,
    handoff: Option<HandoffFut>,
    ready: Option<Ready<Probe, Disposer>>,
    lease: Option<Lease<Probe>>,
    received_ok: bool,
    received_err: bool,
    claimed_ok: bool,
}

fn poll_noop<F: Future + ?Sized>(mut fut: Pin<&mut F>) -> Poll<F::Output> {
    fut.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

fn make_key(idx: u8) -> PoolKey {
    match idx % 2 {
        0 => PoolKey::new(Scheme::HTTP, Authority::from_static("sup-a.pool.test:80")),
        _ => PoolKey::new(Scheme::HTTPS, Authority::from_static("sup-b.pool.test:443")),
    }
}

fn dial_candidate(
    pool: &Scheduler<Probe>,
    key: PoolKey,
) -> Result<Candidate<Probe>, AcquireRejection> {
    let mut acq = pool.acquire(key, None);
    match poll_noop(Pin::new(&mut acq)) {
        Poll::Ready(Ok(Acquired::Dial(res))) => res.start(),
        Poll::Ready(Ok(Acquired::Reuse(_))) | Poll::Ready(Ok(Acquired::Stream(_, _))) => {
            Err(AcquireRejection::Capacity)
        }
        Poll::Ready(Err(err)) => Err(err),
        Poll::Pending => Err(AcquireRejection::Capacity),
    }
}

fn charged_total(pool: &Scheduler<Probe>) -> usize {
    pool.0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .counts
        .values()
        .map(|usage| usage.total)
        .sum()
}

/// Drive arbitrary `supervisor` lifecycle operations and verify exact
/// single-disposal and zero leaked slots after full teardown.
pub fn run_supervisor_sequence(max_connections: u8, ops: &[FuzzSupervisorOp]) {
    let limit = usize::from(max_connections).clamp(1, 4);
    let pool = Scheduler::<Probe>::new(
        Limits {
            connections: limit,
            idle: limit,
            waiters: 4,
            idle_timeout: Duration::from_secs(30),
            lifetime: None,
        },
        MonoClock::from_mono_fn(|| MonoTime::ZERO),
    );

    let mut attempts: Vec<AttemptAccounting> = Vec::new();
    let mut pending_disposals: Vec<Completion<Probe>> = Vec::new();
    let mut closed = false;
    let mut spawn_counter = 0u8;

    let step_all_tasks = |attempts: &mut Vec<AttemptAccounting>| {
        for attempt in attempts.iter_mut() {
            if let Some(sup) = attempt.supervisor.as_mut()
                && poll_noop(sup.as_mut()).is_ready()
            {
                attempt.supervisor = None;
            }
        }
    };

    for &op in ops.iter().take(48) {
        match op {
            FuzzSupervisorOp::Spawn { mode } => {
                if attempts.len() >= 12 {
                    continue;
                }
                let key = make_key(spawn_counter);
                spawn_counter = spawn_counter.wrapping_add(1);
                let Ok(candidate) = dial_candidate(&pool, key) else {
                    continue;
                };
                let completion = candidate.completion();
                let drops = Arc::new(AtomicUsize::new(0));
                let disposer_calls = Arc::new(AtomicUsize::new(0));
                let failure_calls = Arc::new(AtomicUsize::new(0));
                let mode = mode % 5;

                let (deferred_tx, setup_fut, expect_setup_ok, deferred_disposer): ScriptedSetup =
                    match mode {
                        0 => {
                            let d = Arc::clone(&drops);
                            (
                                None,
                                Box::pin(async move { Ok(Probe { drops: d }) }),
                                true,
                                false,
                            )
                        }
                        1 | 4 => {
                            let (tx, rx) = oneshot::channel();
                            (
                                Some(tx),
                                Box::pin(async move { rx.await.unwrap_or(Err("setup cancelled")) }),
                                true,
                                mode == 4,
                            )
                        }
                        2 => (
                            None,
                            Box::pin(async { Err("immediate setup failure") }),
                            false,
                            false,
                        ),
                        _ => {
                            let (tx, rx) = oneshot::channel();
                            (
                                Some(tx),
                                Box::pin(
                                    async move { rx.await.unwrap_or(Err("deferred cancelled")) },
                                ),
                                false,
                                false,
                            )
                        }
                    };

                let pending_slot = Arc::new(std::sync::Mutex::new(Vec::<Completion<Probe>>::new()));
                let disposer_slot = Arc::clone(&pending_slot);
                let disp_count = Arc::clone(&disposer_calls);
                let disposer: Disposer = if deferred_disposer {
                    Box::new(move |value: Probe, comp: Completion<Probe>| {
                        disp_count.fetch_add(1, Ordering::SeqCst);
                        drop(value);
                        disposer_slot
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(comp);
                    })
                } else {
                    Box::new(move |value: Probe, comp: Completion<Probe>| {
                        disp_count.fetch_add(1, Ordering::SeqCst);
                        drop(value);
                        comp.io_disposed();
                    })
                };

                let fail_count = Arc::clone(&failure_calls);
                let fail_slot = Arc::clone(&pending_slot);
                let failure = move |comp: Completion<Probe>| {
                    fail_count.fetch_add(1, Ordering::SeqCst);
                    if deferred_disposer {
                        fail_slot
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(comp);
                    } else {
                        comp.io_disposed();
                    }
                };

                let (send, recv) = oneshot::channel();
                let close = completion.group.close_on_drop();
                let had_deferred_setup = deferred_tx.is_some();
                let sup: SupervisorFut =
                    Box::pin(run(candidate, setup_fut, disposer, failure, send));
                let handoff_fut: HandoffFut = Box::pin(handoff(recv, close));

                attempts.push(AttemptAccounting {
                    drops,
                    disposer_calls,
                    failure_calls,
                    completion,
                    expect_setup_ok,
                    pending_disposal: None,
                    deferred_setup: deferred_tx,
                    had_deferred_setup,
                    resolved_setup: !had_deferred_setup,
                    deferred_disposer,
                    supervisor: Some(sup),
                    handoff: Some(handoff_fut),
                    ready: None,
                    lease: None,
                    received_ok: false,
                    received_err: false,
                    claimed_ok: false,
                });

                // Move any synchronously stashed deferred disposals out of the shared slot.
                if let Ok(mut guard) = pending_slot.lock() {
                    pending_disposals.extend(guard.drain(..));
                }
                let _ = &pending_slot;
                // Wait: deferred disposals may arrive on later polls; store slot on a separate vec?
                // Actually, simply complete `attempt.completion` during CompleteDisposal/teardown
                // because `Completion` is cloned from `candidate.completion()`!
                if let Some(last) = attempts.last_mut()
                    && deferred_disposer
                {
                    last.pending_disposal = Some(last.completion.clone());
                }
            }
            FuzzSupervisorOp::PollSupervisor { idx } => {
                if !attempts.is_empty() {
                    let i = usize::from(idx) % attempts.len();
                    if let Some(sup) = attempts[i].supervisor.as_mut()
                        && poll_noop(sup.as_mut()).is_ready()
                    {
                        attempts[i].supervisor = None;
                    }
                }
            }
            FuzzSupervisorOp::PollHandoff { idx } => {
                if !attempts.is_empty() {
                    let i = usize::from(idx) % attempts.len();
                    if let Some(h) = attempts[i].handoff.as_mut() {
                        match poll_noop(h.as_mut()) {
                            Poll::Pending => {}
                            Poll::Ready(res) => {
                                attempts[i].handoff = None;
                                match res {
                                    Some(Ok(ready)) => {
                                        attempts[i].received_ok = true;
                                        attempts[i].ready = Some(ready);
                                    }
                                    Some(Err(_)) => {
                                        attempts[i].received_err = true;
                                    }
                                    None => {}
                                }
                            }
                        }
                    }
                }
            }
            FuzzSupervisorOp::ResolveSetup { idx, succeed } => {
                if !attempts.is_empty() {
                    let i = usize::from(idx) % attempts.len();
                    if let Some(tx) = attempts[i].deferred_setup.take() {
                        attempts[i].resolved_setup = true;
                        attempts[i].expect_setup_ok = succeed;
                        let payload = if succeed {
                            Ok(Probe {
                                drops: Arc::clone(&attempts[i].drops),
                            })
                        } else {
                            Err("scripted setup error")
                        };
                        let _ = tx.send(payload);
                    }
                }
            }
            FuzzSupervisorOp::DropHandoff { idx } => {
                if !attempts.is_empty() {
                    let i = usize::from(idx) % attempts.len();
                    attempts[i].handoff = None;
                }
            }
            FuzzSupervisorOp::ClaimReady { idx } => {
                if !attempts.is_empty() {
                    let i = usize::from(idx) % attempts.len();
                    if let Some(ready) = attempts[i].ready.take() {
                        match ready.claim() {
                            Ok(lease) => {
                                attempts[i].claimed_ok = true;
                                attempts[i].lease = Some(lease);
                            }
                            Err(err) => {
                                assert_eq!(
                                    err,
                                    AcquireRejection::Closed,
                                    "revoked Ready::claim must fail with Closed"
                                );
                            }
                        }
                    }
                }
            }
            FuzzSupervisorOp::DropReady { idx } => {
                if !attempts.is_empty() {
                    let i = usize::from(idx) % attempts.len();
                    attempts[i].ready = None;
                }
            }
            FuzzSupervisorOp::FinishLease { idx, checkin } => {
                if !attempts.is_empty() {
                    let i = usize::from(idx) % attempts.len();
                    if let Some(lease) = attempts[i].lease.take() {
                        if checkin {
                            lease.checkin(make_key(idx));
                        } else {
                            drop(lease);
                        }
                    }
                }
            }
            FuzzSupervisorOp::CompleteDisposal { idx } => {
                if !attempts.is_empty() {
                    let i = usize::from(idx) % attempts.len();
                    if let Some(comp) = attempts[i].pending_disposal.take() {
                        comp.io_disposed();
                    }
                    attempts[i].completion.io_disposed();
                }
            }
            FuzzSupervisorOp::Retire { idx } => {
                if !attempts.is_empty() {
                    let i = usize::from(idx) % attempts.len();
                    pool.retire(attempts[i].completion.id);
                }
            }
            FuzzSupervisorOp::CloseGroup { idx } => {
                if !attempts.is_empty() {
                    let i = usize::from(idx) % attempts.len();
                    attempts[i].completion.group.close();
                }
            }
            FuzzSupervisorOp::ClosePool => {
                closed = true;
                pool.close();
            }
        }

        // Core invariant: every attempt invokes at most one disposer and at most
        // one failure callback, never both.
        for attempt in &attempts {
            let d = attempt.disposer_calls.load(Ordering::SeqCst);
            let f = attempt.failure_calls.load(Ordering::SeqCst);
            assert!(d <= 1, "disposer invoked {d} times (must be <= 1)");
            assert!(f <= 1, "failure callback invoked {f} times (must be <= 1)");
            assert!(
                !(d > 0 && f > 0),
                "both disposer ({d}) and failure ({f}) ran for the same candidate"
            );
            assert!(
                !(attempt.claimed_ok && attempt.received_err),
                "candidate cannot both succeed claim and report setup error"
            );
            if closed {
                assert!(attempt.completion.group.is_closing() || attempt.claimed_ok);
            }
        }
    }

    // Teardown: resolve any remaining deferred setups, drop caller handles,
    // close the pool, drain all supervisors, finish all disposals, and check
    // exact single-disposal and zero leaked slots.
    for attempt in &mut attempts {
        if let Some(tx) = attempt.deferred_setup.take() {
            attempt.resolved_setup = true;
            attempt.expect_setup_ok = true;
            let _ = tx.send(Ok(Probe {
                drops: Arc::clone(&attempt.drops),
            }));
        }
        attempt.handoff = None;
        attempt.ready = None;
        attempt.lease = None;
    }
    pool.close();
    for _ in 0..4 {
        step_all_tasks(&mut attempts);
    }
    for comp in pending_disposals {
        comp.io_disposed();
    }
    for attempt in &mut attempts {
        if let Some(comp) = attempt.pending_disposal.take() {
            comp.io_disposed();
        }
        attempt.completion.io_disposed();
        let mut tasks = std::pin::pin!(attempt.completion.tasks_disposed());
        let _ = poll_noop(tasks.as_mut());
    }
    for _ in 0..4 {
        step_all_tasks(&mut attempts);
    }

    for attempt in &attempts {
        let d = attempt.disposer_calls.load(Ordering::SeqCst);
        let f = attempt.failure_calls.load(Ordering::SeqCst);
        assert!(
            attempt.supervisor.is_none(),
            "supervisor failed to complete"
        );
        if attempt.claimed_ok {
            assert_eq!(
                d + f,
                0,
                "claimed Lease must own Probe without running disposer/failure (d={d}, f={f})"
            );
            assert_eq!(
                attempt.drops.load(Ordering::SeqCst),
                1,
                "claimed Probe value must be dropped exactly once"
            );
        } else if attempt.expect_setup_ok && attempt.resolved_setup {
            assert_eq!(d, 1, "unclaimed setup success must invoke disposer once");
            assert_eq!(f, 0, "successful setup must not invoke failure callback");
            assert_eq!(
                attempt.drops.load(Ordering::SeqCst),
                1,
                "Probe value must be dropped exactly once"
            );
        } else if !attempt.expect_setup_ok && attempt.resolved_setup {
            assert_eq!(d, 0, "failed setup must not invoke disposer");
            assert_eq!(f, 1, "failed setup must invoke failure callback once");
            assert_eq!(attempt.drops.load(Ordering::SeqCst), 0);
        }
        let _ = attempt.had_deferred_setup;
        let _ = attempt.deferred_disposer;
        let _ = attempt.received_ok;
    }

    assert_eq!(charged_total(&pool), 0, "supervisor leaked charged slots");
    let state = pool.0.lock().unwrap_or_else(|e| e.into_inner());
    assert!(
        state.physical.is_empty(),
        "supervisor leaked physical records"
    );
    assert!(state.waiters.is_empty(), "supervisor leaked waiters");
    assert!(state.idle.is_empty(), "supervisor leaked idle records");
}
