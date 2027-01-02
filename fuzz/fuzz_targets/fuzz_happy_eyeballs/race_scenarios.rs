use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::future::pending;
use std::io;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use aioduct::__fuzz::clock::{FuzzMonoClock, MonoTime};
use aioduct::__fuzz::happy_eyeballs::{
    Admission, Attempt, AttemptStart, FuzzFallbackReceiver, HAPPY_EYEBALLS_DELAY,
    MIN_ATTEMPT_DELAY, PendingTcp, attempt_start_channel_for, attempt_start_fallback_clock,
    interleave, is_canonical_ipv6, race, race_candidates, race_while,
};
use aioduct::__fuzz::observer::ConnectAttemptObserver;
use aioduct::__fuzz::runtime::{DialTicket, DisposalReceipt, connect_send};
use aioduct::__fuzz::timeout::race_deadline;
use aioduct::error::{AioductError, IoError};
use aioduct::io::{PollRead, PollWrite, ReadStatus};
use aioduct::observer::{ConnectAttempt, TransportKind};
use aioduct::runtime::{ConnectorSend, RuntimeCompletion, SocketConfig, TransportLifetime};

use crate::runtime_mock::*;

// ── Part 1: RFC 8305 §4 interleaving oracle ──────────────────────────────

pub(crate) fn check_interleave(specs: &[FuzzAddrSpec]) {
    let addrs: Vec<SocketAddr> = specs
        .iter()
        .take(32)
        .map(|spec| spec.into_socket_addr())
        .collect();
    let out = interleave(&addrs);

    assert_eq!(out.len(), addrs.len(), "interleave must preserve length");

    let mut in_counts: HashMap<SocketAddr, usize> = HashMap::new();
    for &addr in &addrs {
        *in_counts.entry(addr).or_default() += 1;
    }
    let mut out_counts: HashMap<SocketAddr, usize> = HashMap::new();
    for &addr in &out {
        *out_counts.entry(addr).or_default() += 1;
    }
    assert_eq!(
        out_counts, in_counts,
        "interleave must be an exact permutation of its input"
    );

    for (spec, &addr) in specs.iter().take(32).zip(&addrs) {
        if matches!(spec, FuzzAddrSpec::V4MappedV6 { .. }) {
            assert!(
                !is_canonical_ipv6(addr),
                "IPv4-mapped IPv6 {addr} must be classified as canonical IPv4"
            );
        }
    }

    if let Some(&first) = addrs.first() {
        let lead_is_v6 = is_canonical_ipv6(first);
        assert_eq!(
            is_canonical_ipv6(out[0]),
            lead_is_v6,
            "interleave must preserve the leading canonical address family"
        );

        let in_v6: Vec<SocketAddr> = addrs
            .iter()
            .copied()
            .filter(|&a| is_canonical_ipv6(a))
            .collect();
        let out_v6: Vec<SocketAddr> = out
            .iter()
            .copied()
            .filter(|&a| is_canonical_ipv6(a))
            .collect();
        assert_eq!(
            out_v6, in_v6,
            "interleave must preserve relative order within canonical IPv6"
        );

        let in_v4: Vec<SocketAddr> = addrs
            .iter()
            .copied()
            .filter(|&a| !is_canonical_ipv6(a))
            .collect();
        let out_v4: Vec<SocketAddr> = out
            .iter()
            .copied()
            .filter(|&a| !is_canonical_ipv6(a))
            .collect();
        assert_eq!(
            out_v4, in_v4,
            "interleave must preserve relative order within canonical IPv4"
        );

        let pairs = in_v6.len().min(in_v4.len());
        for (idx, &addr) in out.iter().take(2 * pairs).enumerate() {
            let expected_v6 = if idx % 2 == 0 {
                lead_is_v6
            } else {
                !lead_is_v6
            };
            assert_eq!(
                is_canonical_ipv6(addr),
                expected_v6,
                "interleave must alternate canonical families while both remain (index {idx})"
            );
        }
        let surplus_is_v6 = in_v6.len() > in_v4.len();
        for (offset, &addr) in out.iter().skip(2 * pairs).enumerate() {
            assert_eq!(
                is_canonical_ipv6(addr),
                surplus_is_v6,
                "surplus tail must contain only the remaining family (index {})",
                2 * pairs + offset
            );
        }
    }

    assert_eq!(
        interleave(&out),
        out,
        "interleave must be idempotent on already-interleaved output"
    );
}

// ── Part 2: PendingTcp & AttemptStart unit-level invariants ──────────────

pub(crate) fn check_pending_tcp_and_attempt_start(
    delay_ms: u16,
    probe_offset_ms: u16,
    drop_before_ready: bool,
    use_unobserved: bool,
) {
    let delay = Duration::from_millis(u64::from(delay_ms.min(1_000)));
    let probe_offset = Duration::from_millis(u64::from(probe_offset_ms.min(1_500)));

    FuzzRuntime::enter(|ctx| {
        let clock = FuzzMonoClock::for_runtime::<FuzzRuntime>();
        let start_t0 = ctx.clock.now_mono();

        if use_unobserved {
            let mut start = AttemptStart::unobserved();
            assert!(!start.is_observed());
            assert!(start.track_tcp().is_none());
            assert!(attempt_start_fallback_clock(&mut start).is_none());
            assert!(!start.is_observed());
            let fut = AttemptStart::observe_with(move || start, async move {
                if !delay.is_zero() {
                    FuzzRuntime::sleep(delay).await;
                }
                42u8
            });
            let outcome = drive_until_done_or_cancel(ctx, fut, None);
            assert!(
                matches!(outcome, DriveOutcome::Finished(42)),
                "unobserved observe_with must complete cleanly"
            );
            assert_eq!(ctx.clock.pending_timers(), 0);
            return;
        }

        let (mut start, mut next_rx) = attempt_start_channel_for(clock);
        let pending_tcp = start.track_tcp();
        let fallback_rx = attempt_start_fallback_clock(&mut start);
        assert!(pending_tcp.is_some());
        assert!(fallback_rx.is_some());
        let (Some(pending_tcp), Some(mut fallback_rx)) = (pending_tcp, fallback_rx) else {
            return;
        };
        assert!(start.is_observed());
        assert!(!pending_tcp.pending_at(start_t0));
        assert!(!pending_tcp.stalled_at(start_t0.saturating_add(HAPPY_EYEBALLS_DELAY)));

        let fut = AttemptStart::observe_with(move || start, async move {
            if !delay.is_zero() {
                FuzzRuntime::sleep(delay).await;
            }
            42u8
        });

        let cancel = if drop_before_ready && !delay.is_zero() {
            Some(u64::from(delay_ms.min(1_000)) / 2)
        } else {
            None
        };

        let outcome = drive_until_done_or_cancel(ctx, fut, cancel);
        let next_ts = next_rx.try_recv();
        let fallback_ts = fallback_rx.try_recv();

        assert_eq!(next_ts, Some(start_t0));
        assert_eq!(fallback_ts, Some(start_t0));

        if let Some(before_start) = start_t0.checked_sub(Duration::from_nanos(1)) {
            assert!(!pending_tcp.pending_at(before_start));
            assert!(!pending_tcp.stalled_at(before_start));
        }

        if delay.is_zero() {
            assert!(matches!(outcome, DriveOutcome::Finished(42)));
            assert!(
                !pending_tcp.pending_at(start_t0),
                "synchronously-ready attempt must not mark PendingTcp as pending"
            );
            assert!(!pending_tcp.stalled_at(start_t0.saturating_add(HAPPY_EYEBALLS_DELAY)));
        } else {
            let probe_at = start_t0.saturating_add(probe_offset);
            match outcome {
                DriveOutcome::Finished(42) => {
                    let end_at = start_t0.saturating_add(delay);
                    assert_eq!(ctx.clock.now_mono(), end_at);
                    assert!(pending_tcp.pending_at(start_t0));
                    assert!(!pending_tcp.pending_at(end_at));
                    assert!(!pending_tcp.stalled_at(end_at));
                    let expected_pending = probe_at >= start_t0 && probe_at < end_at;
                    assert_eq!(pending_tcp.pending_at(probe_at), expected_pending);
                    let expected_stalled = expected_pending
                        && probe_at.saturating_duration_since(start_t0) >= HAPPY_EYEBALLS_DELAY;
                    assert_eq!(pending_tcp.stalled_at(probe_at), expected_stalled);
                }
                DriveOutcome::Cancelled => {
                    assert!(pending_tcp.pending_at(start_t0));
                    assert!(pending_tcp.pending_at(probe_at));
                    assert_eq!(
                        pending_tcp.stalled_at(probe_at),
                        probe_at.saturating_duration_since(start_t0) >= HAPPY_EYEBALLS_DELAY
                    );
                }
                DriveOutcome::Finished(other) => {
                    assert_eq!(other, 42, "unexpected observe_with return value");
                }
                DriveOutcome::Stalled => {
                    assert!(
                        !matches!(outcome, DriveOutcome::Stalled),
                        "observe_with stalled unexpectedly"
                    );
                }
            }
        }

        assert_eq!(ctx.clock.pending_timers(), 0);
    });
}

// ── Part 3: Direct `race_candidates` virtual-clock harness ───────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FuzzMember {
    pub(crate) addr: SocketAddr,
    pub(crate) spec_idx: usize,
    pub(crate) generation: u64,
}

impl From<FuzzMember> for SocketAddr {
    fn from(value: FuzzMember) -> Self {
        value.addr
    }
}

struct SlotToken {
    live_slots: Rc<Cell<usize>>,
}

impl SlotToken {
    fn new(live_slots: Rc<Cell<usize>>) -> Self {
        live_slots.set(live_slots.get() + 1);
        Self { live_slots }
    }
}

impl Drop for SlotToken {
    fn drop(&mut self) {
        self.live_slots.set(self.live_slots.get().saturating_sub(1));
    }
}

struct AttemptRecord {
    race_index: usize,
    member: FuzzMember,
    admitted_at: MonoTime,
    observed_start_at: Option<MonoTime>,
    completed_at: Option<MonoTime>,
    returned_pending_first_poll: bool,
    disposed: bool,
    pending_tcp: Option<PendingTcp>,
    fallback_rx: Option<FuzzFallbackReceiver>,
}

#[derive(Default)]
struct RaceTrace {
    admissions: Vec<(FuzzMember, MonoTime)>,
    attempts: Vec<AttemptRecord>,
    active_handles: usize,
    last_retryable: Option<AioductError>,
    fatal_or_admit_error: Option<AioductError>,
    saw_reroute: bool,
}

struct TrackedHandle {
    trace: Rc<RefCell<RaceTrace>>,
    record_idx: usize,
    member: FuzzMember,
    race_index: usize,
    _slot: SlotToken,
    armed: bool,
}

impl TrackedHandle {
    fn new(
        trace: Rc<RefCell<RaceTrace>>,
        record_idx: usize,
        member: FuzzMember,
        race_index: usize,
        slot: SlotToken,
    ) -> Self {
        trace.borrow_mut().active_handles += 1;
        Self {
            trace,
            record_idx,
            member,
            race_index,
            _slot: slot,
            armed: true,
        }
    }
}

impl Drop for TrackedHandle {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            let mut trace = self.trace.borrow_mut();
            trace.active_handles = trace.active_handles.saturating_sub(1);
            if let Some(rec) = trace.attempts.get_mut(self.record_idx) {
                rec.disposed = true;
            }
        }
    }
}

pub(crate) fn run_race_candidates_scenario(
    specs: &[FuzzCandidateSpec],
    parallel_gate: FuzzParallelGate,
    cancel_after_ms: Option<u16>,
) {
    let specs: Vec<FuzzCandidateSpec> = specs.iter().copied().take(8).collect();
    let members: Vec<FuzzMember> = specs
        .iter()
        .enumerate()
        .map(|(spec_idx, spec)| FuzzMember {
            addr: spec.addr.into_socket_addr(),
            spec_idx,
            generation: spec.generation,
        })
        .collect();
    let expected_order = interleave(&members);

    FuzzRuntime::enter(|ctx| {
        let clock = FuzzMonoClock::for_runtime::<FuzzRuntime>();
        let t0 = ctx.clock.now_mono();
        let live_slots = Rc::new(Cell::new(0usize));
        let trace = Rc::new(RefCell::new(RaceTrace::default()));

        let allow_parallel_first_poll = Rc::new(Cell::new(None::<MonoTime>));
        let allow_parallel_first_poll_inner = Rc::clone(&allow_parallel_first_poll);
        let allow_clock = ctx.clock.clone();
        let allow_parallel = async move {
            if allow_parallel_first_poll_inner.get().is_none() {
                allow_parallel_first_poll_inner.set(Some(FuzzRuntime::now_mono()));
            }
            match parallel_gate {
                FuzzParallelGate::Immediate => {}
                FuzzParallelGate::DelayMs(ms) => {
                    let d = Duration::from_millis(u64::from(ms.min(800)));
                    if !d.is_zero() {
                        allow_clock.sleep_until_mono(t0.saturating_add(d)).await;
                    }
                }
                FuzzParallelGate::Never => pending::<()>().await,
            }
        };

        // Seed with a stale sentinel to verify entry clearing on every run.
        let mut last_failure = Some(AioductError::Io(IoError::new(
            io::ErrorKind::ConnectionReset,
            "stale sentinel",
        )));
        let specs_ref = &specs;
        let live_slots_reserve = Rc::clone(&live_slots);
        let trace_reserve = Rc::clone(&trace);
        let trace_dial = Rc::clone(&trace);

        let race_fut = race_candidates::<FuzzRuntime, FuzzMember, SlotToken, TrackedHandle, _, _>(
            clock,
            &members,
            &mut last_failure,
            allow_parallel,
            move |member| {
                let admission_spec = specs_ref[member.spec_idx].admission;
                let live_slots = Rc::clone(&live_slots_reserve);
                let trace = Rc::clone(&trace_reserve);
                async move {
                    let delay_ms = match admission_spec {
                        FuzzAdmissionSpec::Ready { delay_ms }
                        | FuzzAdmissionSpec::SkipMember { delay_ms }
                        | FuzzAdmissionSpec::Reroute { delay_ms }
                        | FuzzAdmissionSpec::IoError { delay_ms } => delay_ms.min(600),
                    };
                    trace
                        .borrow_mut()
                        .admissions
                        .push((member, FuzzRuntime::now_mono()));
                    if delay_ms > 0 {
                        FuzzRuntime::sleep(Duration::from_millis(u64::from(delay_ms))).await;
                    }
                    match admission_spec {
                        FuzzAdmissionSpec::Ready { .. } => {
                            Ok(Admission::Ready(SlotToken::new(live_slots)))
                        }
                        FuzzAdmissionSpec::SkipMember { .. } => Ok(Admission::SkipMember),
                        FuzzAdmissionSpec::Reroute { .. } => {
                            trace.borrow_mut().saw_reroute = true;
                            Ok(Admission::Reroute)
                        }
                        FuzzAdmissionSpec::IoError { .. } => {
                            let err = io::Error::new(
                                io::ErrorKind::WouldBlock,
                                format!("fuzz admission io error {}", member.spec_idx),
                            );
                            trace.borrow_mut().fatal_or_admit_error =
                                Some(AioductError::Io(IoError::from(&err)));
                            Err(err)
                        }
                    }
                }
            },
            move |slot, member, race_index, mut started| {
                let dial_mode = specs_ref[member.spec_idx].dial;
                let admitted_at = FuzzRuntime::now_mono();
                let record_idx = {
                    let mut guard = trace_dial.borrow_mut();
                    let idx = guard.attempts.len();
                    guard.attempts.push(AttemptRecord {
                        race_index,
                        member,
                        admitted_at,
                        observed_start_at: None,
                        completed_at: None,
                        returned_pending_first_poll: false,
                        disposed: false,
                        pending_tcp: None,
                        fallback_rx: None,
                    });
                    idx
                };
                let handle = TrackedHandle::new(
                    Rc::clone(&trace_dial),
                    record_idx,
                    member,
                    race_index,
                    slot,
                );
                let trace_inner = Rc::clone(&trace_dial);

                match dial_mode {
                    FuzzDialMode::BreakImmediate => {
                        trace_inner.borrow_mut().attempts[record_idx].completed_at =
                            Some(admitted_at);
                        ControlFlow::Break(handle)
                    }
                    FuzzDialMode::DropStartWithoutObserving { outcome } => {
                        drop(started);
                        ControlFlow::Continue(Box::pin(async move {
                            let now = FuzzRuntime::now_mono();
                            trace_inner.borrow_mut().attempts[record_idx].completed_at = Some(now);
                            outcome_to_attempt(outcome, handle, race_index, &trace_inner)
                        })
                            as Pin<Box<dyn Future<Output = Attempt<TrackedHandle>>>>)
                    }
                    FuzzDialMode::Async {
                        delay_ms,
                        outcome,
                        track_tcp,
                        use_fallback_clock,
                    } => {
                        if track_tcp {
                            let pending_tcp = started.track_tcp();
                            assert!(pending_tcp.is_some());
                            trace_inner.borrow_mut().attempts[record_idx].pending_tcp = pending_tcp;
                        }
                        if use_fallback_clock {
                            let rx = attempt_start_fallback_clock(&mut started);
                            assert!(rx.is_some());
                            trace_inner.borrow_mut().attempts[record_idx].fallback_rx = rx;
                        }
                        let delay_ms = delay_ms.min(800);
                        let will_be_pending =
                            matches!(outcome, FuzzAttemptOutcome::Hang) || delay_ms > 0;
                        ControlFlow::Continue(Box::pin(async move {
                            AttemptStart::observe_with(move || started, async move {
                                {
                                    let mut guard = trace_inner.borrow_mut();
                                    let rec = &mut guard.attempts[record_idx];
                                    rec.observed_start_at = Some(FuzzRuntime::now_mono());
                                    rec.returned_pending_first_poll = will_be_pending;
                                }
                                if matches!(outcome, FuzzAttemptOutcome::Hang) {
                                    let _keep = handle;
                                    pending::<Attempt<TrackedHandle>>().await
                                } else {
                                    if delay_ms > 0 {
                                        FuzzRuntime::sleep(Duration::from_millis(u64::from(
                                            delay_ms,
                                        )))
                                        .await;
                                    }
                                    trace_inner.borrow_mut().attempts[record_idx].completed_at =
                                        Some(FuzzRuntime::now_mono());
                                    outcome_to_attempt(outcome, handle, race_index, &trace_inner)
                                }
                            })
                            .await
                        })
                            as Pin<Box<dyn Future<Output = Attempt<TrackedHandle>>>>)
                    }
                }
            },
        );

        let cancel = cancel_after_ms.map(|ms| u64::from(ms.min(1_200)));
        let drive = drive_until_done_or_cancel(ctx, race_fut, cancel);

        // Check winner before dropping it so we can assert live-winner vs disposed-losers.
        let mut winner_record_idx = None;
        let mut finished_ok_none = false;
        let mut finished_err: Option<AioductError> = None;
        match drive {
            DriveOutcome::Finished(Ok(Some((winner, winner_member, winner_index)))) => {
                assert_eq!(winner.member, winner_member);
                assert_eq!(winner.race_index, winner_index);
                assert_eq!(
                    expected_order.get(winner_index).copied(),
                    Some(winner_member),
                    "winner identity and race_index must match interleaved candidate list"
                );
                winner_record_idx = Some(winner.record_idx);
                {
                    let guard = trace.borrow();
                    assert_eq!(
                        guard.active_handles, 1,
                        "only the winning handle may remain live once race_candidates returns"
                    );
                    for (idx, rec) in guard.attempts.iter().enumerate() {
                        if idx != winner.record_idx {
                            assert!(
                                rec.disposed,
                                "losing attempt {idx} must be disposed before returning winner"
                            );
                        }
                    }
                }
                drop(winner);
            }
            DriveOutcome::Finished(Ok(None)) => {
                assert!(
                    !members.is_empty(),
                    "empty address list must return Err(AddrNotAvailable), not Ok(None)"
                );
                finished_ok_none = true;
            }
            DriveOutcome::Finished(Err(error)) => {
                if members.is_empty() {
                    assert!(
                        matches!(
                            error,
                            AioductError::Io(ref io_err)
                                if io_err.kind() == io::ErrorKind::AddrNotAvailable
                        ),
                        "empty address list must return AddrNotAvailable, got {error:?}"
                    );
                }
                finished_err = Some(error);
            }
            DriveOutcome::Cancelled => {}
            DriveOutcome::Stalled => {
                let any_can_hang = specs.iter().any(|s| {
                    matches!(
                        s.dial,
                        FuzzDialMode::Async {
                            outcome: FuzzAttemptOutcome::Hang,
                            ..
                        }
                    )
                });
                assert!(
                    any_can_hang,
                    "race_candidates stalled even though all candidates had finite outcomes"
                );
            }
        }

        // Drop-cleanup invariants (zero leaks on finish, error, stall, or cancellation).
        let guard = trace.borrow();
        assert_eq!(
            guard.active_handles, 0,
            "all attempt and winner handles must be disposed after drop"
        );
        assert_eq!(
            live_slots.get(),
            0,
            "all admission slots must be released after drop"
        );
        assert_eq!(
            ctx.clock.pending_timers(),
            0,
            "all virtual timers must be deregistered after drop"
        );
        for (idx, rec) in guard.attempts.iter().enumerate() {
            assert!(rec.disposed, "attempt {idx} handle was leaked");
            assert_eq!(
                expected_order.get(rec.race_index).copied(),
                Some(rec.member),
                "attempt {idx} member identity must match interleaved order"
            );
        }

        // Admission order must be an exact prefix of `interleave(&members)`.
        assert!(guard.admissions.len() <= expected_order.len());
        for (pos, &(admitted_member, _)) in guard.admissions.iter().enumerate() {
            assert_eq!(
                admitted_member, expected_order[pos],
                "admission order deviated from RFC 8305 interleave at index {pos}"
            );
        }

        // First attempt starts immediately at t = 0 when admission is Ready with 0ms delay.
        if let Some(first_member) = expected_order.first()
            && matches!(
                specs[first_member.spec_idx].admission,
                FuzzAdmissionSpec::Ready { delay_ms: 0 }
            )
            && let Some(first_rec) = guard.attempts.first()
            && first_rec.race_index == 0
        {
            assert_eq!(
                first_rec.admitted_at, t0,
                "first attempt with immediate admission must be admitted at t = 0"
            );
            if let Some(obs_start) = first_rec.observed_start_at {
                assert_eq!(
                    obs_start, t0,
                    "first attempt must start immediately at t = 0"
                );
            }
        }

        // Verify `Ok(None)` only occurs on an explicit reroute or all-skipped exhaustion.
        if finished_ok_none {
            assert!(
                guard.saw_reroute
                    || (guard.last_retryable.is_none()
                        && guard.admissions.len() == expected_order.len()),
                "Ok(None) returned without Reroute or all-skipped exhaustion"
            );
        }

        // Verify `allow_parallel` laziness invariant.
        if members.len() <= 1 {
            assert!(
                allow_parallel_first_poll.get().is_none(),
                "allow_parallel must never be polled when addrs.len() <= 1"
            );
        } else if let Some(polled_at) = allow_parallel_first_poll.get() {
            let first = guard.attempts.iter().find(|r| r.race_index == 0);
            assert!(
                first.is_some(),
                "allow_parallel polled before candidate 0 started"
            );
            if let Some(first) = first {
                assert!(
                    first.completed_at.is_none_or(|done| done > polled_at),
                    "allow_parallel polled after candidate 0 already completed"
                );
                if let Some(start0) = first.observed_start_at {
                    assert!(
                        polled_at.saturating_duration_since(start0) >= HAPPY_EYEBALLS_DELAY,
                        "allow_parallel polled {:?} (< 250ms) after candidate 0 start",
                        polled_at.saturating_duration_since(start0)
                    );
                }
            }
        }

        // RFC 8305 §5 timing invariants across all admissions following any observed start.
        if members.len() >= 2 {
            for (adm_idx, &(_, reserve_started_at)) in guard.admissions.iter().enumerate() {
                let Some(prev) = guard
                    .attempts
                    .iter()
                    .rev()
                    .find(|r| r.race_index < adm_idx && r.observed_start_at.is_some())
                else {
                    continue;
                };
                if let Some(prev_start) = prev.observed_start_at {
                    let reserve_gap = reserve_started_at.saturating_duration_since(prev_start);
                    assert!(
                        reserve_gap >= MIN_ATTEMPT_DELAY,
                        "RFC 8305 §5 violation: candidate {} reserve started {:?} (< 10ms) after attempt {}",
                        adm_idx,
                        reserve_gap,
                        prev.race_index
                    );
                    if let Some(curr) = guard.attempts.iter().find(|r| r.race_index == adm_idx)
                        && let Some(curr_start) = curr.observed_start_at
                    {
                        let gap = curr_start.saturating_duration_since(prev_start);
                        assert!(
                            gap >= MIN_ATTEMPT_DELAY,
                            "RFC 8305 §5 violation: attempt {} started {:?} (< 10ms) after attempt {}",
                            curr.race_index,
                            gap,
                            prev.race_index
                        );
                    }

                    // If no unobserved attempt intervened between `prev` and `adm_idx`, and
                    // `prev` was still pending when `adm_idx`'s reserve started, `adm_idx`
                    // MUST have respected the 250ms HAPPY_EYEBALLS_DELAY.
                    let no_intervening_attempt = !guard
                        .attempts
                        .iter()
                        .any(|mid| mid.race_index > prev.race_index && mid.race_index < adm_idx);
                    let prev_still_pending = prev.returned_pending_first_poll
                        && prev
                            .completed_at
                            .is_none_or(|done| done > reserve_started_at);
                    if no_intervening_attempt && prev_still_pending {
                        assert!(
                            reserve_gap >= HAPPY_EYEBALLS_DELAY,
                            "RFC 8305 §5 violation: candidate {} reserve started {:?} (< 250ms) while prior attempt {} was pending",
                            adm_idx,
                            reserve_gap,
                            prev.race_index
                        );
                    }
                }
            }

            // Parallel-gate invariant for candidate 1's reserve while attempt 0 is still pending.
            if let (Some(first), Some(&(_, second_reserve_at))) = (
                guard.attempts.iter().find(|r| r.race_index == 0),
                guard.admissions.get(1),
            ) && first.returned_pending_first_poll
                && first
                    .completed_at
                    .is_none_or(|done| done > second_reserve_at)
            {
                match parallel_gate {
                    FuzzParallelGate::Immediate => {}
                    FuzzParallelGate::DelayMs(ms) => {
                        let min_time =
                            t0.saturating_add(Duration::from_millis(u64::from(ms.min(800))));
                        assert!(
                            second_reserve_at >= min_time,
                            "candidate 1 reserve started before allow_parallel gate opened"
                        );
                    }
                    FuzzParallelGate::Never => {
                        assert!(
                            !first.returned_pending_first_poll,
                            "candidate 1 reserve must not start while attempt 0 is pending and allow_parallel never resolves"
                        );
                    }
                }
            }
        }

        // Verify the `failure` out-slot contract across all exit paths.
        match finished_err {
            Some(error) if members.is_empty() => {
                assert!(
                    last_failure.is_none(),
                    "empty-address failure must clear out-slot failure, got {last_failure:?}"
                );
                let _ = error;
            }
            Some(error) => {
                if let Some(expected_abort) = &guard.fatal_or_admit_error {
                    assert_eq!(
                        &error, expected_abort,
                        "fatal or admission failure must be returned directly"
                    );
                    assert_eq!(
                        last_failure, guard.last_retryable,
                        "fatal or admission failure must preserve prior retryable failure in out-slot"
                    );
                } else {
                    assert_eq!(
                        Some(error),
                        guard.last_retryable,
                        "exhaustion must return the last retryable failure directly"
                    );
                    assert!(
                        last_failure.is_none(),
                        "exhaustion must consume out-slot failure, got {last_failure:?}"
                    );
                }
            }
            None => {
                assert_eq!(
                    last_failure, guard.last_retryable,
                    "win, reroute, stall, or mid-flight cancellation must preserve last retryable failure"
                );
            }
        }

        drop(guard);

        // PendingTcp and fallback_clock consistency on recorded attempts.
        let mut guard = trace.borrow_mut();
        for (idx, rec) in guard.attempts.iter_mut().enumerate() {
            if let Some(obs_start) = rec.observed_start_at {
                if let Some(rx) = rec.fallback_rx.as_mut() {
                    assert_eq!(
                        rx.try_recv(),
                        Some(obs_start),
                        "fallback_clock for attempt {idx} must record observed start time"
                    );
                }
                if let Some(pending_tcp) = &rec.pending_tcp {
                    if rec.returned_pending_first_poll {
                        assert!(
                            pending_tcp.pending_at(obs_start),
                            "pending attempt {idx} must report PendingTcp::pending_at(start) == true"
                        );
                        if let Some(done) = rec.completed_at {
                            assert!(
                                !pending_tcp.pending_at(done),
                                "completed attempt {idx} must not be pending at completion"
                            );
                            assert!(!pending_tcp.stalled_at(done));
                            if done.saturating_duration_since(obs_start) > HAPPY_EYEBALLS_DELAY {
                                assert!(!pending_tcp.stalled_at(obs_start.saturating_add(
                                    HAPPY_EYEBALLS_DELAY.saturating_sub(Duration::from_nanos(1))
                                )));
                                assert!(
                                    pending_tcp
                                        .stalled_at(obs_start.saturating_add(HAPPY_EYEBALLS_DELAY))
                                );
                            }
                        }
                    } else {
                        assert!(
                            !pending_tcp.pending_at(obs_start),
                            "synchronously-completed attempt {idx} must not set PendingTcp"
                        );
                    }
                }
            }
            if winner_record_idx == Some(idx) {
                assert!(rec.completed_at.is_some());
            }
        }

        // Drop trace borrow before leaving closure.
        drop(guard);
    });
}

fn outcome_to_attempt(
    outcome: FuzzAttemptOutcome,
    handle: TrackedHandle,
    race_index: usize,
    trace: &RefCell<RaceTrace>,
) -> Attempt<TrackedHandle> {
    match outcome {
        FuzzAttemptOutcome::Connected => Attempt::Connected(handle),
        FuzzAttemptOutcome::RetryableFailure => {
            drop(handle);
            let err = AioductError::Io(IoError::new(
                io::ErrorKind::ConnectionRefused,
                format!("fuzz retryable {race_index}"),
            ));
            trace.borrow_mut().last_retryable = Some(err.clone());
            Attempt::RetryableFailure(err)
        }
        FuzzAttemptOutcome::Fatal => {
            drop(handle);
            let err = AioductError::Io(IoError::new(
                io::ErrorKind::PermissionDenied,
                format!("fuzz fatal {race_index}"),
            ));
            trace.borrow_mut().fatal_or_admit_error = Some(err.clone());
            Attempt::Fatal(err)
        }
        FuzzAttemptOutcome::SkipMember => Attempt::SkipMember,
        FuzzAttemptOutcome::Reroute => {
            drop(handle);
            trace.borrow_mut().saw_reroute = true;
            Attempt::Reroute
        }
        FuzzAttemptOutcome::Hang => {
            drop(handle);
            let err = AioductError::Timeout;
            trace.borrow_mut().last_retryable = Some(err.clone());
            Attempt::RetryableFailure(err)
        }
    }
}

// ── Part 4: Supervised `race` / `race_while` + `DialTicket` disposal ─────

struct SupervisedStream {
    addr: SocketAddr,
    live_streams: Arc<AtomicUsize>,
    lifetime: Option<TransportLifetime>,
}

impl SupervisedStream {
    fn new(addr: SocketAddr, live_streams: Arc<AtomicUsize>, lifetime: TransportLifetime) -> Self {
        live_streams.fetch_add(1, Ordering::AcqRel);
        Self {
            addr,
            live_streams,
            lifetime: Some(lifetime),
        }
    }
}

impl Drop for SupervisedStream {
    fn drop(&mut self) {
        self.live_streams.fetch_sub(1, Ordering::AcqRel);
        if let Some(lifetime) = self.lifetime.take() {
            lifetime.finish(Ok(()));
        }
    }
}

impl PollRead for SupervisedStream {
    fn poll_read(&mut self, _cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PollRead::poll_read requires a non-empty buffer",
            )));
        }
        Poll::Ready(Ok(ReadStatus::Eof))
    }
}

impl PollWrite for SupervisedStream {
    fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl SocketConfig for SupervisedStream {
    fn set_keepalive(
        &self,
        _time: Duration,
        _interval: Option<Duration>,
        _retries: Option<u32>,
    ) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
struct FuzzSupervisedConnector {
    specs: Arc<[FuzzSupervisedCandidateSpec]>,
    next_dial_idx: Arc<AtomicUsize>,
    live_streams: Arc<AtomicUsize>,
}

impl ConnectorSend for FuzzSupervisedConnector {
    type Stream = SupervisedStream;

    fn connect(
        &self,
        addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let specs = Arc::clone(&self.specs);
        let idx = self.next_dial_idx.fetch_add(1, Ordering::AcqRel);
        let live_streams = Arc::clone(&self.live_streams);
        async move {
            let spec = specs.get(idx).copied().or_else(|| specs.last().copied());
            let Some(spec) = spec else {
                lifetime.finish(Ok(()));
                return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
            };
            let delay = Duration::from_millis(u64::from(spec.connect_delay_ms.min(600)));
            let cleanup = Duration::from_millis(u64::from(spec.cleanup_delay_ms.min(5)));

            let dial_outcome = if spec.connect_hangs {
                race_deadline(pending::<()>(), lifetime.close_requested()).await
            } else if delay.is_zero() {
                Some(())
            } else {
                race_deadline(FuzzRuntime::sleep(delay), lifetime.close_requested()).await
            };

            match dial_outcome {
                Some(()) if spec.connect_succeeds => {
                    Ok(SupervisedStream::new(addr, live_streams, lifetime))
                }
                Some(()) => {
                    lifetime.finish(Ok(()));
                    Err(io::Error::from(io::ErrorKind::ConnectionRefused))
                }
                None => {
                    if !cleanup.is_zero() {
                        FuzzRuntime::sleep(cleanup).await;
                    }
                    lifetime.finish(Ok(()));
                    Err(io::Error::from(io::ErrorKind::Interrupted))
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObsEvent {
    Started(u32, SocketAddr),
    Succeeded(u32),
    Failed(u32),
    Cancelled(u32),
    Selected(u32, SocketAddr),
}

#[derive(Default)]
struct FuzzObserver {
    events: Mutex<Vec<ObsEvent>>,
}

impl ConnectAttemptObserver for FuzzObserver {
    fn connect_attempt_started(&self, attempt: ConnectAttempt) {
        self.events
            .lock()
            .push(ObsEvent::Started(attempt.sequence, attempt.remote_addr));
    }

    fn connect_attempt_succeeded(&self, attempt: ConnectAttempt) {
        self.events
            .lock()
            .push(ObsEvent::Succeeded(attempt.sequence));
    }

    fn connect_attempt_selected(&self, attempt: ConnectAttempt) {
        self.events
            .lock()
            .push(ObsEvent::Selected(attempt.sequence, attempt.remote_addr));
    }

    fn connect_attempt_failed(&self, attempt: ConnectAttempt, _error: &AioductError) {
        self.events.lock().push(ObsEvent::Failed(attempt.sequence));
    }

    fn connect_attempt_cancelled(&self, attempt: ConnectAttempt) {
        self.events
            .lock()
            .push(ObsEvent::Cancelled(attempt.sequence));
    }
}

pub(crate) fn run_race_supervised_scenario(
    specs: &[FuzzSupervisedCandidateSpec],
    withdraw_after_checks: Option<u8>,
    cancel_after_ms: Option<u16>,
) {
    let specs: Vec<FuzzSupervisedCandidateSpec> = specs.iter().copied().take(6).collect();
    let addrs: Vec<SocketAddr> = specs
        .iter()
        .map(|spec| spec.addr.into_socket_addr())
        .collect();
    let expected_order = interleave(&addrs);

    // Align per-dial specs with interleaved order so each candidate carries its own spec.
    let mut by_addr: Vec<(SocketAddr, FuzzSupervisedCandidateSpec)> = specs
        .iter()
        .map(|&spec| (spec.addr.into_socket_addr(), spec))
        .collect();
    let mut ordered_specs = Vec::with_capacity(expected_order.len());
    for &addr in &expected_order {
        if let Some(pos) = by_addr.iter().position(|(a, _)| *a == addr) {
            ordered_specs.push(by_addr.remove(pos).1);
        }
    }
    let ordered_specs: Arc<[FuzzSupervisedCandidateSpec]> = Arc::from(ordered_specs);

    FuzzRuntime::enter(|ctx| {
        let live_streams = Arc::new(AtomicUsize::new(0));
        let connector = FuzzSupervisedConnector {
            specs: Arc::clone(&ordered_specs),
            next_dial_idx: Arc::new(AtomicUsize::new(0)),
            live_streams: Arc::clone(&live_streams),
        };
        let observer = FuzzObserver::default();
        let reserve_idx = Cell::new(0usize);
        let receipts: RefCell<Vec<DisposalReceipt>> = RefCell::new(Vec::new());
        let route_checks = Cell::new(0u8);

        let reserve_specs = Arc::clone(&ordered_specs);
        let reserve_fn = || {
            let idx = reserve_idx.get();
            reserve_idx.set(idx + 1);
            let spec = reserve_specs.get(idx).copied();
            let receipts_ref = &receipts;
            async move {
                let Some(spec) = spec else {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                };
                let delay_ms = spec.reserve_delay_ms.min(400);
                if delay_ms > 0 {
                    FuzzRuntime::sleep(Duration::from_millis(u64::from(delay_ms))).await;
                }
                if spec.reserve_error {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                let (ticket, receipt) = DialTicket::new();
                receipts_ref.borrow_mut().push(receipt);
                Ok(ticket)
            }
        };

        let connector_ref = &connector;
        let connect_fn = move |ticket: DialTicket, addr: SocketAddr, started: AttemptStart| {
            let ticket = ticket.with_start(started);
            async move {
                connect_send::<FuzzRuntime, FuzzSupervisedConnector>(
                    connector_ref,
                    addr,
                    None,
                    ticket,
                )
                .await
                .map_err(AioductError::from)
            }
        };

        let cancel = cancel_after_ms.map(|ms| u64::from(ms.min(1_200)));

        let outcome: DriveOutcome<Result<Option<(SupervisedStream, SocketAddr)>, AioductError>> =
            if let Some(limit) = withdraw_after_checks {
                let fut = race_while::<FuzzRuntime, _, _, _, _>(
                    &addrs,
                    TransportKind::Tcp,
                    Some(&observer),
                    reserve_fn,
                    || {
                        let count = route_checks.get();
                        route_checks.set(count.saturating_add(1));
                        count < limit
                    },
                    connect_fn,
                );
                drive_until_done_or_cancel(ctx, fut, cancel)
            } else {
                let fut = race::<FuzzRuntime, _, _, _, _>(
                    &addrs,
                    TransportKind::Tcp,
                    Some(&observer),
                    reserve_fn,
                    connect_fn,
                );
                match drive_until_done_or_cancel(ctx, fut, cancel) {
                    DriveOutcome::Finished(res) => DriveOutcome::Finished(res.map(Some)),
                    DriveOutcome::Cancelled => DriveOutcome::Cancelled,
                    DriveOutcome::Stalled => DriveOutcome::Stalled,
                }
            };

        let mut winner_addr = None;
        match outcome {
            DriveOutcome::Finished(Ok(Some((winner, addr)))) => {
                assert_eq!(winner.addr, addr);
                winner_addr = Some(addr);
                // Drain losing tasks while winner is still held.
                drain_spawned_tasks_to_completion(ctx);
                assert_eq!(
                    ctx.pending_tasks(),
                    0,
                    "all supervised dial tasks must exit after race completes"
                );
                assert_eq!(
                    live_streams.load(Ordering::Acquire),
                    1,
                    "only the winning stream may remain alive after losing tasks drain"
                );
                drop(winner);
            }
            DriveOutcome::Finished(Ok(None))
            | DriveOutcome::Finished(Err(_))
            | DriveOutcome::Cancelled => {
                drain_spawned_tasks_to_completion(ctx);
            }
            DriveOutcome::Stalled => {
                let any_hangs = ordered_specs.iter().any(|s| s.connect_hangs);
                assert!(
                    any_hangs,
                    "supervised race stalled even though no candidate hung"
                );
                drain_spawned_tasks_to_completion(ctx);
            }
        }

        assert_eq!(
            ctx.pending_tasks(),
            0,
            "leaked supervised dial tasks after race teardown"
        );
        assert_eq!(
            ctx.clock.pending_timers(),
            0,
            "leaked virtual timers after supervised race teardown"
        );
        assert_eq!(
            live_streams.load(Ordering::Acquire),
            0,
            "leaked supervised streams after teardown"
        );

        // Every issued DialTicket must have confirmed disposal (`Ok(())`).
        let mut cx = Context::from_waker(Waker::noop());
        for (idx, receipt) in receipts.into_inner().into_iter().enumerate() {
            let mut disposed = std::pin::pin!(receipt.disposed());
            let poll = disposed.as_mut().poll(&mut cx);
            assert!(
                matches!(poll, Poll::Ready(Ok(()))),
                "DialTicket #{idx} did not complete clean disposal: {poll:?}"
            );
        }

        // Observer lifecycle invariants.
        let events = observer.events.lock().clone();
        let mut started_seqs: HashMap<u32, SocketAddr> = HashMap::new();
        let mut terminal_counts: HashMap<u32, usize> = HashMap::new();
        let mut succeeded_seqs: HashSet<u32> = HashSet::new();
        let mut selected_events: Vec<(u32, SocketAddr)> = Vec::new();

        for event in &events {
            match *event {
                ObsEvent::Started(seq, addr) => {
                    let prev = started_seqs.insert(seq, addr);
                    assert!(prev.is_none(), "duplicate started event for seq {seq}");
                    assert_eq!(
                        expected_order.get(seq as usize).copied(),
                        Some(addr),
                        "observer started addr mismatch for seq {seq}"
                    );
                }
                ObsEvent::Succeeded(seq) => {
                    assert!(started_seqs.contains_key(&seq));
                    succeeded_seqs.insert(seq);
                    *terminal_counts.entry(seq).or_default() += 1;
                }
                ObsEvent::Failed(seq) | ObsEvent::Cancelled(seq) => {
                    assert!(started_seqs.contains_key(&seq));
                    *terminal_counts.entry(seq).or_default() += 1;
                }
                ObsEvent::Selected(seq, addr) => {
                    selected_events.push((seq, addr));
                }
            }
        }

        for &seq in started_seqs.keys() {
            assert_eq!(
                terminal_counts.get(&seq).copied().unwrap_or(0),
                1,
                "started attempt seq {seq} must have exactly one terminal event"
            );
        }

        if let Some(win_addr) = winner_addr {
            assert_eq!(
                selected_events.len(),
                1,
                "winning race must emit exactly one selected event"
            );
            let (sel_seq, sel_addr) = selected_events[0];
            assert_eq!(sel_addr, win_addr);
            assert!(succeeded_seqs.contains(&sel_seq));
            assert_eq!(
                events.last().copied(),
                Some(ObsEvent::Selected(sel_seq, sel_addr)),
                "selected event must be emitted last after releasing losers"
            );
        } else {
            assert!(
                selected_events.is_empty(),
                "non-winning race must not emit any selected event"
            );
        }
    });
}
