use std::cell::RefCell;
use std::future::Future;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

use aioduct::__fuzz::pool_scheduler::{
    FuzzSupervisorCompletion, FuzzSupervisorFuture, FuzzSupervisorHandoff, FuzzSupervisorLease,
    FuzzSupervisorPool, FuzzSupervisorReady,
};
use arbitrary::Unstructured;

use crate::virtual_clock::poll_noop;

#[derive(Clone, Copy, Debug)]
enum FuzzSupervisorOp {
    Spawn { mode: u8 },
    PollSupervisor { idx: u8 },
    PollHandoff { idx: u8 },
    ResolveSetup { idx: u8, succeed: bool },
    DropHandoff { idx: u8 },
    ClaimReady { idx: u8 },
    DropReady { idx: u8 },
    FinishLease { idx: u8, checkin: bool },
    CompleteDisposal { idx: u8 },
    Retire { idx: u8 },
    CloseGroup { idx: u8 },
    ClosePool,
}

fn next_supervisor_op(u: &mut Unstructured<'_>) -> FuzzSupervisorOp {
    match u.int_in_range(0..=11).unwrap_or(0) {
        0 => FuzzSupervisorOp::Spawn {
            mode: u.arbitrary().unwrap_or(0),
        },
        1 => FuzzSupervisorOp::PollSupervisor {
            idx: u.arbitrary().unwrap_or(0),
        },
        2 => FuzzSupervisorOp::PollHandoff {
            idx: u.arbitrary().unwrap_or(0),
        },
        3 => FuzzSupervisorOp::ResolveSetup {
            idx: u.arbitrary().unwrap_or(0),
            succeed: u.arbitrary().unwrap_or(true),
        },
        4 => FuzzSupervisorOp::DropHandoff {
            idx: u.arbitrary().unwrap_or(0),
        },
        5 => FuzzSupervisorOp::ClaimReady {
            idx: u.arbitrary().unwrap_or(0),
        },
        6 => FuzzSupervisorOp::DropReady {
            idx: u.arbitrary().unwrap_or(0),
        },
        7 => FuzzSupervisorOp::FinishLease {
            idx: u.arbitrary().unwrap_or(0),
            checkin: u.arbitrary().unwrap_or(false),
        },
        8 => FuzzSupervisorOp::CompleteDisposal {
            idx: u.arbitrary().unwrap_or(0),
        },
        9 => FuzzSupervisorOp::Retire {
            idx: u.arbitrary().unwrap_or(0),
        },
        10 => FuzzSupervisorOp::CloseGroup {
            idx: u.arbitrary().unwrap_or(0),
        },
        _ => FuzzSupervisorOp::ClosePool,
    }
}

struct Probe {
    drops: Arc<AtomicUsize>,
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

struct DeferredSetupSlot {
    value: Option<Result<Probe, &'static str>>,
    closed: bool,
}

impl DeferredSetupSlot {
    fn new() -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self {
            value: None,
            closed: false,
        }))
    }

    fn send(slot: &Rc<RefCell<Self>>, val: Result<Probe, &'static str>) {
        slot.borrow_mut().value = Some(val);
    }

    fn close(slot: &Rc<RefCell<Self>>) {
        slot.borrow_mut().closed = true;
    }

    fn future(
        slot: Rc<RefCell<Self>>,
        fallback: &'static str,
    ) -> impl Future<Output = Result<Probe, &'static str>> + 'static {
        std::future::poll_fn(move |_cx| {
            let mut state = slot.borrow_mut();
            if let Some(res) = state.value.take() {
                Poll::Ready(res)
            } else if state.closed {
                Poll::Ready(Err(fallback))
            } else {
                Poll::Pending
            }
        })
    }
}

struct AttemptAccounting {
    drops: Arc<AtomicUsize>,
    disposer_calls: Arc<AtomicUsize>,
    failure_calls: Arc<AtomicUsize>,
    completion: FuzzSupervisorCompletion<Probe>,
    expect_setup_ok: bool,
    pending_disposal: Option<FuzzSupervisorCompletion<Probe>>,
    deferred_setup: Option<Rc<RefCell<DeferredSetupSlot>>>,
    had_deferred_setup: bool,
    resolved_setup: bool,
    deferred_disposer: bool,
    supervisor: Option<FuzzSupervisorFuture>,
    handoff: Option<FuzzSupervisorHandoff<Probe>>,
    ready: Option<FuzzSupervisorReady<Probe>>,
    lease: Option<FuzzSupervisorLease<Probe>>,
    received_ok: bool,
    received_err: bool,
    claimed_ok: bool,
}

pub(crate) fn run_track(u: &mut Unstructured<'_>) {
    let max_connections = u.int_in_range(1..=4).unwrap_or(1);
    let op_count = u.int_in_range(1..=40).unwrap_or(10);
    let mut ops = Vec::with_capacity(op_count);
    for _ in 0..op_count {
        ops.push(next_supervisor_op(u));
    }
    run_supervisor_sequence(max_connections, &ops);
}

fn run_supervisor_sequence(max_connections: u8, ops: &[FuzzSupervisorOp]) {
    let limit = usize::from(max_connections).clamp(1, 4);
    let pool = FuzzSupervisorPool::<Probe>::new(limit);

    let mut attempts: Vec<AttemptAccounting> = Vec::new();
    let mut pending_disposals: Vec<FuzzSupervisorCompletion<Probe>> = Vec::new();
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
                let key_idx = spawn_counter;
                spawn_counter = spawn_counter.wrapping_add(1);
                let Some(candidate) = pool.dial(key_idx) else {
                    continue;
                };
                let completion = candidate.completion();
                let drops = Arc::new(AtomicUsize::new(0));
                let disposer_calls = Arc::new(AtomicUsize::new(0));
                let failure_calls = Arc::new(AtomicUsize::new(0));
                let mode = mode % 5;

                let (deferred_slot, setup_fut, expect_setup_ok, deferred_disposer): (
                    Option<Rc<RefCell<DeferredSetupSlot>>>,
                    std::pin::Pin<Box<dyn Future<Output = Result<Probe, &'static str>>>>,
                    bool,
                    bool,
                ) = match mode {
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
                        let slot = DeferredSetupSlot::new();
                        let fut = DeferredSetupSlot::future(Rc::clone(&slot), "setup cancelled");
                        (Some(slot), Box::pin(fut), true, mode == 4)
                    }
                    2 => (
                        None,
                        Box::pin(async { Err("immediate setup failure") }),
                        false,
                        false,
                    ),
                    _ => {
                        let slot = DeferredSetupSlot::new();
                        let fut =
                            DeferredSetupSlot::future(Rc::clone(&slot), "deferred cancelled");
                        (Some(slot), Box::pin(fut), false, false)
                    }
                };

                let pending_slot = Rc::new(RefCell::new(Vec::<FuzzSupervisorCompletion<Probe>>::new()));
                let disposer_slot = Rc::clone(&pending_slot);
                let disp_count = Arc::clone(&disposer_calls);
                let disposer = move |value: Probe, comp: FuzzSupervisorCompletion<Probe>| {
                    disp_count.fetch_add(1, Ordering::SeqCst);
                    drop(value);
                    if deferred_disposer {
                        disposer_slot.borrow_mut().push(comp);
                    } else {
                        comp.io_disposed();
                    }
                };

                let fail_count = Arc::clone(&failure_calls);
                let fail_slot = Rc::clone(&pending_slot);
                let failure = move |comp: FuzzSupervisorCompletion<Probe>| {
                    fail_count.fetch_add(1, Ordering::SeqCst);
                    if deferred_disposer {
                        fail_slot.borrow_mut().push(comp);
                    } else {
                        comp.io_disposed();
                    }
                };

                let had_deferred_setup = deferred_slot.is_some();
                let (sup, handoff_fut) = candidate.spawn_supervised(setup_fut, disposer, failure);

                attempts.push(AttemptAccounting {
                    drops,
                    disposer_calls,
                    failure_calls,
                    completion,
                    expect_setup_ok,
                    pending_disposal: None,
                    deferred_setup: deferred_slot,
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

                pending_disposals.extend(pending_slot.borrow_mut().drain(..));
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
                    if let Some(slot) = attempts[i].deferred_setup.take() {
                        attempts[i].resolved_setup = true;
                        attempts[i].expect_setup_ok = succeed;
                        let payload = if succeed {
                            Ok(Probe {
                                drops: Arc::clone(&attempts[i].drops),
                            })
                        } else {
                            Err("scripted setup error")
                        };
                        DeferredSetupSlot::send(&slot, payload);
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
                            Err(is_closed) => {
                                assert!(
                                    is_closed,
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
                            lease.checkin(idx);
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
                    pool.retire(&attempts[i].completion);
                }
            }
            FuzzSupervisorOp::CloseGroup { idx } => {
                if !attempts.is_empty() {
                    let i = usize::from(idx) % attempts.len();
                    attempts[i].completion.close_group();
                }
            }
            FuzzSupervisorOp::ClosePool => {
                closed = true;
                pool.close();
            }
        }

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
                assert!(attempt.completion.is_group_closing() || attempt.claimed_ok);
            }
        }
    }

    for attempt in &mut attempts {
        if let Some(slot) = attempt.deferred_setup.take() {
            attempt.resolved_setup = true;
            attempt.expect_setup_ok = true;
            DeferredSetupSlot::send(
                &slot,
                Ok(Probe {
                    drops: Arc::clone(&attempt.drops),
                }),
            );
            DeferredSetupSlot::close(&slot);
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
        attempt.completion.tasks_disposed_poll_once();
    }
    for _ in 0..4 {
        step_all_tasks(&mut attempts);
    }

    for attempt in &attempts {
        let d = attempt.disposer_calls.load(Ordering::SeqCst);
        let f = attempt.failure_calls.load(Ordering::SeqCst);
        assert!(attempt.supervisor.is_none(), "supervisor failed to complete");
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

    pool.assert_drained_clean();
}
