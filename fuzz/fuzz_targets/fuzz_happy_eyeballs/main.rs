#![no_main]

mod machine_and_interleave;
mod race_scenarios;
mod runtime_mock;

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

use machine_and_interleave::{FuzzMachineAdmission, FuzzMachineOp, run_machine_sequence};
use race_scenarios::{
    check_interleave, check_pending_tcp_and_attempt_start, run_race_candidates_scenario,
    run_race_supervised_scenario,
};
use runtime_mock::{
    FuzzAddrSpec, FuzzAdmissionSpec, FuzzAttemptOutcome, FuzzCandidateSpec, FuzzDialMode,
    FuzzParallelGate, FuzzSupervisedCandidateSpec,
};

const BOUNDARY_DELAYS_MS: &[u16] = &[0, 1, 5, 9, 10, 11, 50, 249, 250, 251, 300, 500];

// Note: `arbitrary::Unstructured::int_in_range(0..=N)` returns `Ok(0)` once input
// bytes are exhausted. Rare flags therefore check upper-bound values (`== N`) so
// EOF safely defaults to `false` / `None` rather than triggering early cancellation
// or noisy arbitrary IDs.
fn pick_delay_ms(u: &mut Unstructured<'_>) -> u16 {
    if u.int_in_range(0..=3).unwrap_or(0) != 3 {
        let idx = u
            .int_in_range(0..=(BOUNDARY_DELAYS_MS.len() - 1))
            .unwrap_or(0);
        BOUNDARY_DELAYS_MS[idx]
    } else {
        u.int_in_range(0..=600).unwrap_or(0)
    }
}

fn pick_addr(u: &mut Unstructured<'_>) -> FuzzAddrSpec {
    let port = match u.int_in_range(0..=2).unwrap_or(0) {
        0 => 443,
        1 => 80,
        _ => u.int_in_range(1..=1024).unwrap_or(1),
    };
    match u.int_in_range(0..=2).unwrap_or(0) {
        0 => FuzzAddrSpec::V4 {
            octet: u.int_in_range(1..=16).unwrap_or(1),
            port,
        },
        1 => FuzzAddrSpec::V6 {
            host: u.int_in_range(1..=16).unwrap_or(1),
            port,
            flowinfo: u.int_in_range(0..=3).unwrap_or(0),
        },
        _ => FuzzAddrSpec::V4MappedV6 {
            octet: u.int_in_range(1..=16).unwrap_or(1),
            port,
            flowinfo: u.int_in_range(0..=3).unwrap_or(0),
        },
    }
}

fn pick_outcome(u: &mut Unstructured<'_>) -> FuzzAttemptOutcome {
    match u.int_in_range(0..=5).unwrap_or(0) {
        0 => FuzzAttemptOutcome::Connected,
        1 => FuzzAttemptOutcome::RetryableFailure,
        2 => FuzzAttemptOutcome::Fatal,
        3 => FuzzAttemptOutcome::SkipMember,
        4 => FuzzAttemptOutcome::Reroute,
        _ => FuzzAttemptOutcome::Hang,
    }
}

fn pick_admission(u: &mut Unstructured<'_>) -> FuzzAdmissionSpec {
    let delay_ms = if u.int_in_range(0..=3).unwrap_or(0) == 3 {
        pick_delay_ms(u)
    } else {
        0
    };
    match u.int_in_range(0..=7).unwrap_or(0) {
        0..=4 => FuzzAdmissionSpec::Ready { delay_ms },
        5 => FuzzAdmissionSpec::SkipMember { delay_ms },
        6 => FuzzAdmissionSpec::Reroute { delay_ms },
        _ => FuzzAdmissionSpec::IoError { delay_ms },
    }
}

fn pick_dial_mode(u: &mut Unstructured<'_>) -> FuzzDialMode {
    match u.int_in_range(0..=7).unwrap_or(0) {
        0..=5 => FuzzDialMode::Async {
            delay_ms: pick_delay_ms(u),
            outcome: pick_outcome(u),
            track_tcp: u.int_in_range(0..=3).unwrap_or(0) != 3,
            use_fallback_clock: u.int_in_range(0..=3).unwrap_or(0) == 3,
        },
        6 => FuzzDialMode::BreakImmediate,
        _ => FuzzDialMode::DropStartWithoutObserving {
            outcome: pick_outcome(u),
        },
    }
}

fn pick_machine_admission(u: &mut Unstructured<'_>) -> FuzzMachineAdmission {
    match u.int_in_range(0..=7).unwrap_or(0) {
        0..=4 => FuzzMachineAdmission::Ready,
        5 => FuzzMachineAdmission::SkipMember,
        6 => FuzzMachineAdmission::Reroute,
        _ => FuzzMachineAdmission::IoError,
    }
}

fn pick_machine_op(u: &mut Unstructured<'_>) -> FuzzMachineOp {
    // Weighted toward progression (`Admit`, `AttemptStarted`, `FireNextTimeout`,
    // `AttemptCompleted`) so random mutations routinely build 3+ active attempts
    // (`ActiveAttempts::Many` / `ActionQueue::Many`) while still covering edge ops.
    match u.int_in_range(0..=15).unwrap_or(0) {
        0..=3 => FuzzMachineOp::Admit {
            use_arbitrary_id: u.int_in_range(0..=7).unwrap_or(0) == 7,
            arbitrary_id: u.int_in_range(0..=15).unwrap_or(0),
            outcome: pick_machine_admission(u),
        },
        4..=6 => FuzzMachineOp::AttemptStarted {
            use_arbitrary_id: u.int_in_range(0..=7).unwrap_or(0) == 7,
            arbitrary_id: u.int_in_range(0..=15).unwrap_or(0),
            skew_ms: match u.int_in_range(0..=7).unwrap_or(0) {
                6 => -(pick_delay_ms(u).min(500) as i16),
                7 => u.int_in_range(1..=50).unwrap_or(1),
                _ => 0,
            },
        },
        7..=8 => FuzzMachineOp::FireNextTimeout,
        9..=10 => FuzzMachineOp::AttemptCompleted {
            use_arbitrary_id: u.int_in_range(0..=7).unwrap_or(0) == 7,
            index: u.int_in_range(0..=15).unwrap_or(0),
            outcome: pick_outcome(u),
        },
        11 => FuzzMachineOp::ParallelAllowed,
        12 => FuzzMachineOp::AdvanceAndTimeout {
            delta_ms: pick_delay_ms(u),
        },
        13 => FuzzMachineOp::AttemptStartRevoked {
            use_arbitrary_id: u.int_in_range(0..=7).unwrap_or(0) == 7,
            arbitrary_id: u.int_in_range(0..=15).unwrap_or(0),
        },
        14 => FuzzMachineOp::ImmediateWin {
            use_arbitrary_id: u.int_in_range(0..=7).unwrap_or(0) == 7,
            arbitrary_id: u.int_in_range(0..=15).unwrap_or(0),
        },
        _ => FuzzMachineOp::Start,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 || data.len() > 4096 {
        return;
    }

    let track = data[0] % 5;
    let mut u = Unstructured::new(&data[1..]);

    match track {
        0 => {
            let count = u.int_in_range(0..=24).unwrap_or(0);
            let mut addrs = Vec::with_capacity(count);
            for _ in 0..count {
                addrs.push(pick_addr(&mut u));
            }
            check_interleave(&addrs);
        }
        1 => {
            let delay_ms = pick_delay_ms(&mut u);
            let probe_offset_ms = pick_delay_ms(&mut u);
            let drop_before_ready = u.int_in_range(0..=1).unwrap_or(0) == 1;
            let use_unobserved = u.int_in_range(0..=7).unwrap_or(0) == 7;
            check_pending_tcp_and_attempt_start(
                delay_ms,
                probe_offset_ms,
                drop_before_ready,
                use_unobserved,
            );
        }
        2 => {
            let parallel_gate = match u.int_in_range(0..=4).unwrap_or(0) {
                0..=2 => FuzzParallelGate::Immediate,
                3 => FuzzParallelGate::DelayMs(pick_delay_ms(&mut u)),
                _ => FuzzParallelGate::Never,
            };
            let cancel_after_ms =
                (u.int_in_range(0..=3).unwrap_or(0) == 3).then(|| pick_delay_ms(&mut u));
            let count = u.int_in_range(0..=8).unwrap_or(0);
            let mut specs = Vec::with_capacity(count);
            for idx in 0..count {
                specs.push(FuzzCandidateSpec {
                    addr: pick_addr(&mut u),
                    generation: u.int_in_range(1u64..=16).unwrap_or(1) + idx as u64,
                    admission: pick_admission(&mut u),
                    dial: pick_dial_mode(&mut u),
                });
            }
            run_race_candidates_scenario(&specs, parallel_gate, cancel_after_ms);
        }
        3 => {
            let withdraw_after_checks = (u.int_in_range(0..=2).unwrap_or(0) == 2)
                .then(|| u.int_in_range(0..=6).unwrap_or(0));
            let cancel_after_ms =
                (u.int_in_range(0..=3).unwrap_or(0) == 3).then(|| pick_delay_ms(&mut u));
            let count = u.int_in_range(0..=6).unwrap_or(0);
            let mut specs = Vec::with_capacity(count);
            for _ in 0..count {
                let addr = pick_addr(&mut u);
                let reserve_delay_ms = if u.int_in_range(0..=3).unwrap_or(0) == 3 {
                    pick_delay_ms(&mut u)
                } else {
                    0
                };
                specs.push(FuzzSupervisedCandidateSpec {
                    addr,
                    reserve_delay_ms,
                    reserve_error: u.int_in_range(0..=7).unwrap_or(0) == 7,
                    connect_delay_ms: pick_delay_ms(&mut u),
                    connect_succeeds: u.int_in_range(0..=2).unwrap_or(0) != 2,
                    connect_hangs: u.int_in_range(0..=4).unwrap_or(0) == 4,
                    cleanup_delay_ms: u.int_in_range(0..=5).unwrap_or(0),
                });
            }
            run_race_supervised_scenario(&specs, withdraw_after_checks, cancel_after_ms);
        }
        _ => {
            let near_mono_max = u.int_in_range(0..=7).unwrap_or(0) == 7;
            let inject_pre_start = u.int_in_range(0..=7).unwrap_or(0) == 7;
            let count = u.int_in_range(0..=10).unwrap_or(0);
            let mut addrs = Vec::with_capacity(count);
            for _ in 0..count {
                addrs.push(pick_addr(&mut u));
            }
            let op_count = u.int_in_range(1..=48).unwrap_or(1);
            let mut ops = Vec::with_capacity(op_count + 2);
            if inject_pre_start {
                ops.push(pick_machine_op(&mut u));
            }
            ops.push(FuzzMachineOp::Start);
            for _ in 0..op_count {
                ops.push(pick_machine_op(&mut u));
            }
            run_machine_sequence(&addrs, &ops, near_mono_max);
        }
    }
});
