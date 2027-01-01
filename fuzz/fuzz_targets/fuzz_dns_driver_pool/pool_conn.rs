use std::time::Duration;

use aioduct::__fuzz::dns_pool_conn_proto::{
    DohH2Activity, DohH2Admission, DohH2DriverAction, DohH2DriverMachine, DohH2IdleEvictOutcome,
    FUZZ_MAX_CONSECUTIVE_QUIC_STREAM_RESETS, FUZZ_MAX_DNS_QUIC_IDLE_TIMEOUT,
    FUZZ_MIN_DNS_QUIC_IDLE_TIMEOUT, MonoTime, QuicConnLiveness, QuicDriverLifecycle,
    QuicIdleDecision, QuicResetAction, QuicRetirement, QuicStreamCredit, TimerDeadline,
    clamp_dns_quic_idle_timeout, effective_quic_idle_timeout, fuzz_usable_quic_idle_window,
    is_idle_fresh,
};
use arbitrary::Unstructured;

#[derive(Clone, Copy, Debug)]
enum FuzzClockDirection {
    Forward,
    Backward,
}

#[derive(Clone, Copy, Debug)]
enum FuzzMonoBase {
    Zero,
    Min,
    Max,
    NearMax { below_ms: u64 },
}

#[derive(Clone, Copy, Debug)]
enum FuzzQuicResetPolicy {
    DoqImmediateClose,
    Doh3RetireAndDrain,
}

#[derive(Clone, Copy, Debug)]
enum FuzzQuicConnOp {
    RecordServerActivity,
    OpenStream,
    FinishStream,
    CreditDenied,
    CreditAvailable,
    PeerReset,
    RequestRetirement,
    MarkClosed,
    PollIdle { deferred_len: u8 },
    AdvanceTime { ms: u64 },
    RewindTime { ms: u64 },
    SaturateClock,
}

#[derive(Clone, Copy, Debug)]
enum FuzzDohH2ConnOp {
    TryAcquireSlot,
    EnterSlot,
    ReleaseSlot,
    PollStep {
        accepting: bool,
        fire_idle_sleep: bool,
        raced_on_evict: u8,
    },
    AdvanceTime {
        ms: u64,
    },
    RewindTime {
        ms: u64,
    },
    SaturateClock,
}

fn rewind_mono(now: MonoTime, delta: Duration) -> MonoTime {
    now.checked_sub(delta).unwrap_or(MonoTime::MIN)
}

fn arb_duration(u: &mut Unstructured<'_>, max_ms: u64) -> Duration {
    if u.arbitrary().unwrap_or(false) {
        Duration::new(
            u.arbitrary().unwrap_or(0),
            u.arbitrary().unwrap_or(0) % 1_000_000_000,
        )
    } else {
        Duration::from_millis(u.int_in_range(0..=max_ms).unwrap_or(0))
    }
}

pub(crate) fn fuzz_pool_conn_proto(u: &mut Unstructured<'_>) {
    let q_local = if u.int_in_range(0..=7).unwrap_or(1) == 0 {
        Duration::from_secs(u.arbitrary().unwrap_or(0))
    } else {
        Duration::from_millis(u.int_in_range(0..=10_000).unwrap_or(500))
    };
    let q_peer = match u.int_in_range(0..=3).unwrap_or(0) {
        0 => None,
        1 => Some(Duration::from_millis(
            u.int_in_range(0..=10_000).unwrap_or(500),
        )),
        2 => Some(Duration::from_nanos(
            u.int_in_range(0..=2_000_000).unwrap_or(1),
        )),
        _ => Some(Duration::from_secs(u.arbitrary().unwrap_or(0))),
    };
    let q_policy = if u.arbitrary().unwrap_or(false) {
        FuzzQuicResetPolicy::Doh3RetireAndDrain
    } else {
        FuzzQuicResetPolicy::DoqImmediateClose
    };
    let q_cap = u.int_in_range(0..=6).unwrap_or(2);
    let q_count = u.int_in_range(1..=48).unwrap_or(8);
    let mut quic_ops = Vec::with_capacity(q_count);
    for _ in 0..q_count {
        let op = match u.int_in_range(0..=11).unwrap_or(0) {
            0 => FuzzQuicConnOp::RecordServerActivity,
            1 => FuzzQuicConnOp::OpenStream,
            2 => FuzzQuicConnOp::FinishStream,
            3 => FuzzQuicConnOp::CreditDenied,
            4 => FuzzQuicConnOp::CreditAvailable,
            5 => FuzzQuicConnOp::PeerReset,
            6 => FuzzQuicConnOp::RequestRetirement,
            7 => FuzzQuicConnOp::MarkClosed,
            8 => FuzzQuicConnOp::PollIdle {
                deferred_len: u.arbitrary().unwrap_or(0),
            },
            9 => FuzzQuicConnOp::AdvanceTime {
                ms: u.int_in_range(0..=15_000).unwrap_or(100),
            },
            10 => FuzzQuicConnOp::RewindTime {
                ms: u.int_in_range(0..=15_000).unwrap_or(100),
            },
            _ => FuzzQuicConnOp::SaturateClock,
        };
        quic_ops.push(op);
    }
    let res = run_quic_conn_lifecycle_sequence(q_local, q_peer, q_cap, q_policy, &quic_ops);
    assert!(res.is_ok(), "QuicConnLifecycle invariant failed: {res:?}");

    let h2_idle_ms = u.int_in_range(0..=10_000).unwrap_or(500);
    let h2_drain_ms = u.int_in_range(0..=10_000).unwrap_or(500);
    let h2_cap = u.int_in_range(0..=5).unwrap_or(2);
    let h2_count = u.int_in_range(1..=48).unwrap_or(8);
    let mut h2_ops = Vec::with_capacity(h2_count);
    for _ in 0..h2_count {
        let op = match u.int_in_range(0..=6).unwrap_or(0) {
            0 => FuzzDohH2ConnOp::TryAcquireSlot,
            1 => FuzzDohH2ConnOp::EnterSlot,
            2 => FuzzDohH2ConnOp::ReleaseSlot,
            3 => FuzzDohH2ConnOp::PollStep {
                accepting: u.arbitrary().unwrap_or(true),
                fire_idle_sleep: u.arbitrary().unwrap_or(false),
                raced_on_evict: u.arbitrary().unwrap_or(0),
            },
            4 => FuzzDohH2ConnOp::AdvanceTime {
                ms: u.int_in_range(0..=15_000).unwrap_or(100),
            },
            5 => FuzzDohH2ConnOp::RewindTime {
                ms: u.int_in_range(0..=15_000).unwrap_or(100),
            },
            _ => FuzzDohH2ConnOp::SaturateClock,
        };
        h2_ops.push(op);
    }
    let res = run_doh_h2_lifecycle_sequence(h2_idle_ms, h2_drain_ms, h2_cap, &h2_ops);
    assert!(res.is_ok(), "DohH2DriverMachine invariant failed: {res:?}");

    let peer_bound = if u.arbitrary().unwrap_or(false) {
        Some((u.arbitrary().unwrap_or(0), u.arbitrary().unwrap_or(0)))
    } else {
        None
    };
    let res = check_quic_idle_window_bounds(
        u.arbitrary().unwrap_or(0),
        u.arbitrary().unwrap_or(0),
        peer_bound,
    );
    assert!(res.is_ok(), "QUIC idle window bound check failed: {res:?}");

    let base_kind = match u.int_in_range(0..=3).unwrap_or(0) {
        0 => FuzzMonoBase::Zero,
        1 => FuzzMonoBase::Min,
        2 => FuzzMonoBase::Max,
        _ => FuzzMonoBase::NearMax {
            below_ms: u.int_in_range(0..=60_000).unwrap_or(1_000),
        },
    };
    let delta = arb_duration(u, 120_000);
    let timeout = arb_duration(u, 60_000);
    let direction = if u.arbitrary().unwrap_or(false) {
        FuzzClockDirection::Backward
    } else {
        FuzzClockDirection::Forward
    };
    let res = check_idle_freshness_bounds(base_kind, delta, timeout, direction);
    assert!(res.is_ok(), "idle freshness bound check failed: {res:?}");
}

fn run_quic_conn_lifecycle_sequence(
    local_idle: Duration,
    peer_idle: Option<Duration>,
    max_in_flight: usize,
    reset_policy: FuzzQuicResetPolicy,
    ops: &[FuzzQuicConnOp],
) -> Result<(), String> {
    let eff_idle = effective_quic_idle_timeout(local_idle, peer_idle);
    let cap = max_in_flight.min(8);
    let effective_cap = cap.max(1);
    let mut now = MonoTime::ZERO;

    let mut liveness = QuicConnLiveness::new(now, now, eff_idle);
    let mut driver = QuicDriverLifecycle::new(now, eff_idle, cap);

    // Independent behavioral model tracking protocol-level invariants.
    let mut active = 0usize;
    let mut last_server_act = now;
    let mut last_dns_act = now;
    let mut credit_exhausted = false;
    let mut retired = false;
    let mut closed = false;
    let mut consecutive_resets = 0u32;

    for (step, &op) in ops.iter().take(64).enumerate() {
        match op {
            FuzzQuicConnOp::RecordServerActivity => {
                liveness.record_server_activity(now);
                last_server_act = last_server_act.max(now);
            }
            FuzzQuicConnOp::OpenStream => {
                let can = driver.can_admit_stream(active);
                if can != (active < effective_cap) {
                    return Err(format!("quic step {step}: can_admit_stream cap mismatch"));
                }
                // Mirror real DoQ/DoH3 admission: only admit new streams while
                // the handle is open, unretired, and has stream credit.
                if can && liveness.can_accept_submission() {
                    if let Some(credit) = driver.on_stream_credit_available() {
                        liveness.set_stream_credit(credit);
                    }
                    driver.record_activity(now);
                    last_dns_act = last_dns_act.max(now);
                    active += 1;
                    credit_exhausted = false;
                }
            }
            FuzzQuicConnOp::FinishStream => {
                if active > 0 {
                    active -= 1;
                    driver.on_stream_finished(now);
                    last_dns_act = last_dns_act.max(now);
                    consecutive_resets = 0;
                }
            }
            FuzzQuicConnOp::CreditDenied => {
                let change = driver.on_stream_credit_denied(active);
                if active > 0 && change.is_some() {
                    return Err(format!(
                        "quic step {step}: exhausted credit while active streams > 0"
                    ));
                }
                if active == 0 && !credit_exhausted && change != Some(QuicStreamCredit::Exhausted) {
                    return Err(format!(
                        "quic step {step}: failed to emit Exhausted when active == 0"
                    ));
                }
                if credit_exhausted && change.is_some() {
                    return Err(format!(
                        "quic step {step}: duplicate Exhausted credit notification"
                    ));
                }
                if let Some(credit) = change {
                    credit_exhausted = true;
                    liveness.set_stream_credit(credit);
                }
            }
            FuzzQuicConnOp::CreditAvailable => {
                let change = driver.on_stream_credit_available();
                if credit_exhausted && change != Some(QuicStreamCredit::Available) {
                    return Err(format!(
                        "quic step {step}: failed to recover from Exhausted credit"
                    ));
                }
                if !credit_exhausted && change.is_some() {
                    return Err(format!("quic step {step}: spurious Available notification"));
                }
                if let Some(credit) = change {
                    credit_exhausted = false;
                    liveness.set_stream_credit(credit);
                }
            }
            FuzzQuicConnOp::PeerReset => {
                if active > 0 {
                    active -= 1;
                    let action = driver.on_peer_stream_reset(now);
                    last_dns_act = last_dns_act.max(now);
                    consecutive_resets = consecutive_resets.saturating_add(1);
                    let reached = consecutive_resets >= FUZZ_MAX_CONSECUTIVE_QUIC_STREAM_RESETS;
                    if reached && action != QuicResetAction::RetireThresholdReached {
                        return Err(format!(
                            "quic step {step}: reset streak {consecutive_resets} did not trip threshold"
                        ));
                    }
                    if !reached && action != QuicResetAction::Continue {
                        return Err(format!(
                            "quic step {step}: reset streak {consecutive_resets} tripped prematurely"
                        ));
                    }
                    if action == QuicResetAction::RetireThresholdReached {
                        match reset_policy {
                            FuzzQuicResetPolicy::Doh3RetireAndDrain => {
                                if !closed {
                                    let _ = liveness.request_retirement();
                                    retired = true;
                                }
                            }
                            FuzzQuicResetPolicy::DoqImmediateClose => {
                                liveness.mark_closed();
                                closed = true;
                            }
                        }
                    }
                }
            }
            FuzzQuicConnOp::RequestRetirement => {
                let accepted = liveness.request_retirement();
                if accepted != !closed {
                    return Err(format!(
                        "quic step {step}: request_retirement return mismatch"
                    ));
                }
                if !closed {
                    retired = true;
                }
            }
            FuzzQuicConnOp::MarkClosed => {
                liveness.mark_closed();
                closed = true;
            }
            FuzzQuicConnOp::PollIdle { deferred_len } => {
                let def = usize::from(deferred_len % 4);
                let decision = driver.poll_idle(now, active, def, liveness.retirement());
                if active > 0 {
                    if decision != QuicIdleDecision::Active {
                        return Err(format!(
                            "quic step {step}: active streams did not disarm idle timer: {decision:?}"
                        ));
                    }
                } else if retired {
                    if decision != QuicIdleDecision::ExitGracefully {
                        return Err(format!(
                            "quic step {step}: retired idle connection did not exit: {decision:?}"
                        ));
                    }
                } else if credit_exhausted && def == 0 {
                    if decision != QuicIdleDecision::ExitGracefully {
                        return Err(format!(
                            "quic step {step}: credit-exhausted connection with 0 deferred did not exit"
                        ));
                    }
                } else {
                    match decision {
                        QuicIdleDecision::Active => {
                            return Err(format!(
                                "quic step {step}: returned Active with 0 active streams"
                            ));
                        }
                        QuicIdleDecision::ExitGracefully => {
                            let later = now.saturating_add(Duration::from_secs(1));
                            if driver.poll_idle(later, 0, def, QuicRetirement::Active)
                                != QuicIdleDecision::ExitGracefully
                            {
                                return Err(format!(
                                    "quic step {step}: ExitGracefully was not monotone in time"
                                ));
                            }
                        }
                        QuicIdleDecision::WaitIdleUntil(TimerDeadline::At(deadline)) => {
                            if deadline <= now {
                                return Err(format!(
                                    "quic step {step}: idle deadline {deadline:?} <= now {now:?}"
                                ));
                            }
                            if let Some(before) = deadline.checked_sub(Duration::from_nanos(1))
                                && driver.poll_idle(before, 0, def, QuicRetirement::Active)
                                    != QuicIdleDecision::WaitIdleUntil(TimerDeadline::At(deadline))
                            {
                                return Err(format!(
                                    "quic step {step}: idle fired 1ns before deadline"
                                ));
                            }
                            if driver.poll_idle(deadline, 0, def, QuicRetirement::Active)
                                != QuicIdleDecision::ExitGracefully
                            {
                                return Err(format!(
                                    "quic step {step}: idle did not fire at returned deadline"
                                ));
                            }
                        }
                        QuicIdleDecision::WaitIdleUntil(TimerDeadline::SaturatedPark) => {
                            if driver.poll_idle(MonoTime::MAX, 0, def, QuicRetirement::Active)
                                != QuicIdleDecision::WaitIdleUntil(TimerDeadline::SaturatedPark)
                            {
                                return Err(format!(
                                    "quic step {step}: SaturatedPark fired at MonoTime::MAX"
                                ));
                            }
                        }
                    }
                }
            }
            FuzzQuicConnOp::AdvanceTime { ms } => {
                now = now.saturating_add(Duration::from_millis(ms.min(120_000)));
            }
            FuzzQuicConnOp::RewindTime { ms } => {
                now = rewind_mono(now, Duration::from_millis(ms.min(120_000)));
            }
            FuzzQuicConnOp::SaturateClock => {
                now = MonoTime::MAX;
            }
        }

        if let Some((act, count)) = driver.take_published_update(active) {
            if count != active {
                return Err(format!("quic step {step}: published active count mismatch"));
            }
            liveness.sync_driver_state(act, count);
            if driver.take_published_update(active).is_some() {
                return Err(format!(
                    "quic step {step}: take_published_update was not idempotent"
                ));
            }
        }

        // Irreversibility, admission, positive-usability, and cross-object
        // RFC 9250 §4.4 safety-margin invariants.
        let usable_window = fuzz_usable_quic_idle_window(eff_idle);
        let server_fresh = now.saturating_duration_since(last_server_act) < usable_window;
        let dns_fresh = now.saturating_duration_since(last_dns_act) < usable_window;
        let expected_usable =
            !closed && !retired && !credit_exhausted && server_fresh && (active > 0 || dns_fresh);
        if liveness.is_usable(now) != expected_usable {
            return Err(format!(
                "quic step {step}: is_usable mismatch actual={} expected={expected_usable}",
                liveness.is_usable(now)
            ));
        }
        if active == 0
            && liveness.is_usable(now)
            && driver.poll_idle(now, 0, 0, liveness.retirement())
                == QuicIdleDecision::ExitGracefully
        {
            return Err(format!(
                "quic step {step}: usable handle violated RFC 9250 §4.4 idle safety margin"
            ));
        }
        if (closed || retired || credit_exhausted)
            && (liveness.can_accept_submission() || liveness.is_usable(now))
        {
            return Err(format!(
                "quic step {step}: closed/retired/exhausted handle remained usable"
            ));
        }
        if liveness.is_usable(now) && !liveness.can_accept_submission() {
            return Err(format!(
                "quic step {step}: is_usable true while can_accept_submission false"
            ));
        }
        if liveness.is_closed() != closed {
            return Err(format!("quic step {step}: closed flag drift"));
        }
        if retired && liveness.retirement() != QuicRetirement::Requested {
            return Err(format!("quic step {step}: retirement reverted to Active"));
        }
    }

    Ok(())
}

fn probe_doh_h2_deadline(
    machine: DohH2DriverMachine,
    activity: DohH2Activity,
    now: MonoTime,
    deadline: MonoTime,
    expected_before: DohH2DriverAction,
    expected_at: DohH2DriverAction,
    step: usize,
    label: &str,
) -> Result<(), String> {
    if deadline <= now {
        return Err(format!(
            "doh_h2 step {step}: {label} deadline {deadline:?} <= now {now:?}"
        ));
    }
    if let Some(before) = deadline.checked_sub(Duration::from_nanos(1)) {
        let mut probe = machine;
        if probe.poll_step(before, DohH2Admission::Accepting, activity) != expected_before {
            return Err(format!(
                "doh_h2 step {step}: {label} fired 1ns before deadline"
            ));
        }
    }
    let mut probe = machine;
    if probe.poll_step(deadline, DohH2Admission::Accepting, activity) != expected_at {
        return Err(format!(
            "doh_h2 step {step}: {label} did not transition at returned deadline"
        ));
    }
    Ok(())
}

fn run_doh_h2_lifecycle_sequence(
    idle_timeout_ms: u64,
    drain_grace_ms: u64,
    max_in_flight: usize,
    ops: &[FuzzDohH2ConnOp],
) -> Result<(), String> {
    let idle_timeout = Duration::from_millis(idle_timeout_ms.min(60_000));
    let drain_grace = Duration::from_millis(drain_grace_ms.min(60_000));
    let cap = max_in_flight.min(6);
    let effective_cap = cap.max(1);
    let mut now = MonoTime::ZERO;

    let mut activity = DohH2Activity::new(now);
    let mut machine = DohH2DriverMachine::new(idle_timeout, drain_grace);

    let mut active = 0usize;
    let mut seen_goaway = false;
    let mut idle_evicted = false;

    let assert_exit_sticky = |exited_machine: DohH2DriverMachine,
                              step: usize,
                              now_sample: MonoTime|
     -> Result<(), String> {
        let mut probe = exited_machine;
        let mut busy = DohH2Activity::new(now_sample);
        busy.enter_slot(now_sample);
        if probe.poll_step(now_sample, DohH2Admission::Accepting, busy) != DohH2DriverAction::Exit
            || probe.poll_step(MonoTime::MIN, DohH2Admission::ClosedOrGoAway, busy)
                != DohH2DriverAction::Exit
            || probe.on_idle_evicted(1) != DohH2IdleEvictOutcome::Exit
        {
            return Err(format!("doh_h2 step {step}: Exit was not sticky"));
        }
        Ok(())
    };

    for (step, &op) in ops.iter().take(64).enumerate() {
        match op {
            FuzzDohH2ConnOp::TryAcquireSlot => {
                let mut clock_called = false;
                let acquired = activity.try_acquire_slot_with(cap, || {
                    clock_called = true;
                    now
                });
                if acquired != (active < effective_cap) {
                    return Err(format!(
                        "doh_h2 step {step}: try_acquire_slot_with mismatch"
                    ));
                }
                if clock_called != acquired {
                    return Err(format!(
                        "doh_h2 step {step}: lazy clock evaluation violated (acquired={acquired}, clock_called={clock_called})"
                    ));
                }
                if acquired {
                    active += 1;
                }
            }
            FuzzDohH2ConnOp::EnterSlot => {
                activity.enter_slot(now);
                active += 1;
            }
            FuzzDohH2ConnOp::ReleaseSlot => {
                activity.release_slot(now);
                active = active.saturating_sub(1);
            }
            FuzzDohH2ConnOp::PollStep {
                accepting,
                fire_idle_sleep,
                raced_on_evict,
            } => {
                let admission = if accepting {
                    DohH2Admission::Accepting
                } else {
                    seen_goaway = true;
                    DohH2Admission::ClosedOrGoAway
                };
                let action = machine.poll_step(now, admission, activity);

                // Sticky GOAWAY invariant (RFC 9113 §6.8).
                if seen_goaway
                    && !matches!(
                        action,
                        DohH2DriverAction::EvictAndWaitDrainUntil(_) | DohH2DriverAction::Exit
                    )
                {
                    return Err(format!(
                        "doh_h2 step {step}: left GOAWAY drain path with {action:?}"
                    ));
                }
                // Active-stream protection before eviction / GOAWAY.
                if !seen_goaway
                    && !idle_evicted
                    && active > 0
                    && action != DohH2DriverAction::Active
                {
                    return Err(format!(
                        "doh_h2 step {step}: active accepting connection returned {action:?}"
                    ));
                }
                if !seen_goaway
                    && idle_evicted
                    && active > 0
                    && action != DohH2DriverAction::WaitActiveDrain
                {
                    return Err(format!(
                        "doh_h2 step {step}: idle-evicted active connection returned {action:?}"
                    ));
                }

                // Independent temporal deadline invariants via cloned machine.
                let mut trigger_idle_evict = false;
                match action {
                    DohH2DriverAction::Exit => {
                        assert_exit_sticky(machine, step, now)?;
                        break;
                    }
                    DohH2DriverAction::Active | DohH2DriverAction::WaitActiveDrain => {}
                    DohH2DriverAction::EvictAndWaitDrainUntil(TimerDeadline::At(deadline)) => {
                        probe_doh_h2_deadline(
                            machine,
                            activity,
                            now,
                            deadline,
                            DohH2DriverAction::EvictAndWaitDrainUntil(TimerDeadline::At(deadline)),
                            DohH2DriverAction::Exit,
                            step,
                            "drain",
                        )?;
                    }
                    DohH2DriverAction::EvictAndWaitDrainUntil(TimerDeadline::SaturatedPark) => {
                        let mut probe = machine;
                        if probe.poll_step(MonoTime::MAX, DohH2Admission::Accepting, activity)
                            != DohH2DriverAction::EvictAndWaitDrainUntil(
                                TimerDeadline::SaturatedPark,
                            )
                        {
                            return Err(format!(
                                "doh_h2 step {step}: drain SaturatedPark exited at MonoTime::MAX"
                            ));
                        }
                    }
                    DohH2DriverAction::WaitIdleUntil(TimerDeadline::SaturatedPark) => {
                        let mut probe = machine;
                        if probe.poll_step(MonoTime::MAX, DohH2Admission::Accepting, activity)
                            != DohH2DriverAction::WaitIdleUntil(TimerDeadline::SaturatedPark)
                        {
                            return Err(format!(
                                "doh_h2 step {step}: idle SaturatedPark fired at MonoTime::MAX"
                            ));
                        }
                    }
                    DohH2DriverAction::WaitIdleUntil(TimerDeadline::At(deadline)) => {
                        probe_doh_h2_deadline(
                            machine,
                            activity,
                            now,
                            deadline,
                            DohH2DriverAction::WaitIdleUntil(TimerDeadline::At(deadline)),
                            DohH2DriverAction::EvictForIdle,
                            step,
                            "idle",
                        )?;
                        // Also exercise the real `doh.rs` race where `idle_sleep`
                        // fires `Poll::Ready` directly inside `WaitIdleUntil`.
                        if fire_idle_sleep {
                            now = deadline;
                            trigger_idle_evict = true;
                        }
                    }
                    DohH2DriverAction::EvictForIdle => {
                        trigger_idle_evict = true;
                    }
                }

                if trigger_idle_evict {
                    let raced = usize::from(raced_on_evict % 3);
                    for _ in 0..raced {
                        activity.enter_slot(now);
                        active += 1;
                    }
                    let outcome = machine.on_idle_evicted(activity.active_streams());
                    idle_evicted = true;
                    if (active == 0 && outcome != DohH2IdleEvictOutcome::Exit)
                        || (active > 0 && outcome != DohH2IdleEvictOutcome::WaitActiveDrain)
                    {
                        return Err(format!("doh_h2 step {step}: on_idle_evicted mismatch"));
                    }
                    if outcome == DohH2IdleEvictOutcome::Exit {
                        assert_exit_sticky(machine, step, now)?;
                        break;
                    }
                }
            }
            FuzzDohH2ConnOp::AdvanceTime { ms } => {
                now = now.saturating_add(Duration::from_millis(ms.min(120_000)));
            }
            FuzzDohH2ConnOp::RewindTime { ms } => {
                now = rewind_mono(now, Duration::from_millis(ms.min(120_000)));
            }
            FuzzDohH2ConnOp::SaturateClock => {
                now = MonoTime::MAX;
            }
        }

        if activity.active_streams() != active {
            return Err(format!("doh_h2 step {step}: active_streams drift"));
        }
    }

    Ok(())
}

fn check_quic_idle_window_bounds(
    local_secs: u64,
    local_nanos: u32,
    peer_secs_and_nanos: Option<(u64, u32)>,
) -> Result<(), String> {
    let local = Duration::new(local_secs, local_nanos % 1_000_000_000);
    let peer = peer_secs_and_nanos.map(|(s, n)| Duration::new(s, n % 1_000_000_000));

    // Algebraic clamping invariants: bounds, idempotence, and monotonicity.
    let clamped = clamp_dns_quic_idle_timeout(local);
    if clamped < FUZZ_MIN_DNS_QUIC_IDLE_TIMEOUT || clamped > FUZZ_MAX_DNS_QUIC_IDLE_TIMEOUT {
        return Err(format!("clamped timeout out of bounds: {clamped:?}"));
    }
    if clamp_dns_quic_idle_timeout(clamped) != clamped {
        return Err(format!("clamp was not idempotent for {clamped:?}"));
    }
    let bigger = local.saturating_add(Duration::from_millis(1));
    if clamp_dns_quic_idle_timeout(bigger) < clamped {
        return Err("clamp was not monotone".to_owned());
    }

    // RFC 9000 §10.1: absent peer and zero peer both defer to local.
    if effective_quic_idle_timeout(local, None) != clamped
        || effective_quic_idle_timeout(local, Some(Duration::ZERO)) != clamped
    {
        return Err("RFC 9000 §10.1 zero/absent peer timeout violated".to_owned());
    }

    let effective = effective_quic_idle_timeout(local, peer);
    if effective < FUZZ_MIN_DNS_QUIC_IDLE_TIMEOUT || effective > clamped {
        return Err(format!("effective timeout out of bounds: {effective:?}"));
    }
    if let Some(p) = peer
        && !p.is_zero()
        && effective > p.max(FUZZ_MIN_DNS_QUIC_IDLE_TIMEOUT)
    {
        return Err(format!(
            "effective timeout {effective:?} exceeded peer timeout {p:?}"
        ));
    }

    // Safety window invariants: strictly positive, strictly below effective,
    // >= 500µs safety margin, and monotone in effective timeout.
    let window_eff = fuzz_usable_quic_idle_window(effective);
    let window_clamped = fuzz_usable_quic_idle_window(clamped);
    let min_margin = Duration::from_micros(500);
    if window_eff < min_margin
        || window_eff >= effective
        || effective.saturating_sub(window_eff) < min_margin
        || window_eff > window_clamped
    {
        return Err(format!(
            "usable window invariants violated: eff={effective:?} win={window_eff:?} clamped_win={window_clamped:?}"
        ));
    }
    Ok(())
}

fn check_idle_freshness_bounds(
    base_kind: FuzzMonoBase,
    delta: Duration,
    timeout: Duration,
    direction: FuzzClockDirection,
) -> Result<(), String> {
    let base = match base_kind {
        FuzzMonoBase::Zero => MonoTime::ZERO,
        FuzzMonoBase::Min => MonoTime::MIN,
        FuzzMonoBase::Max => MonoTime::MAX,
        FuzzMonoBase::NearMax { below_ms } => {
            rewind_mono(MonoTime::MAX, Duration::from_millis(below_ms.min(60_000)))
        }
    };

    if is_idle_fresh(base, base, Duration::ZERO) {
        return Err("Duration::ZERO timeout reported fresh".to_owned());
    }
    if let Some(boundary) = base.checked_add(timeout) {
        if is_idle_fresh(base, boundary, timeout) {
            return Err(format!(
                "is_idle_fresh was true at exact boundary {boundary:?}"
            ));
        }
        if timeout > Duration::ZERO
            && let Some(just_before) = boundary.checked_sub(Duration::from_nanos(1))
            && !is_idle_fresh(base, just_before, timeout)
        {
            return Err(format!(
                "is_idle_fresh was false 1ns before boundary {boundary:?}"
            ));
        }
    }

    let sample = match direction {
        FuzzClockDirection::Forward => base.saturating_add(delta),
        FuzzClockDirection::Backward => rewind_mono(base, delta),
    };
    let fresh = is_idle_fresh(base, sample, timeout);
    if sample < base && fresh {
        return Err("is_idle_fresh was true for backward sample".to_owned());
    }
    if sample >= base {
        if fresh {
            if !is_idle_fresh(base, base, timeout) {
                return Err("fresh at sample >= base but stale at base".to_owned());
            }
        } else {
            let later = sample.saturating_add(Duration::from_secs(1));
            if is_idle_fresh(base, later, timeout) {
                return Err("stale at sample >= base became fresh later".to_owned());
            }
        }
    }
    Ok(())
}
