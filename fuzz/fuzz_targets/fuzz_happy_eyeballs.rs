#![no_main]

use aioduct::__fuzz::happy_eyeballs::{
    FuzzAddrSpec, FuzzAdmissionSpec, FuzzAttemptOutcome, FuzzCandidateSpec, FuzzDialMode,
    FuzzParallelGate, FuzzSupervisedCandidateSpec, check_interleave,
    check_pending_tcp_and_attempt_start, run_race_candidates_scenario,
    run_race_supervised_scenario,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const BOUNDARY_DELAYS_MS: &[u16] = &[0, 1, 5, 9, 10, 11, 50, 249, 250, 251, 300, 500];

fn pick_delay_ms(u: &mut Unstructured<'_>) -> u16 {
    if u.arbitrary::<bool>().unwrap_or(true) {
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
        _ => u.int_in_range(1..=1024).unwrap_or(8080),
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
    let delay_ms = if u.int_in_range(0..=3).unwrap_or(0) == 0 {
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
            track_tcp: u.arbitrary().unwrap_or(true),
            use_fallback_clock: u.arbitrary().unwrap_or(false),
        },
        6 => FuzzDialMode::BreakImmediate,
        _ => FuzzDialMode::DropStartWithoutObserving {
            outcome: pick_outcome(u),
        },
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }

    let mut u = Unstructured::new(data);
    let mode = u.int_in_range(0..=4).unwrap_or(0);

    if mode == 0 || mode == 4 {
        let count = u.int_in_range(0..=24).unwrap_or(4);
        let mut addrs = Vec::with_capacity(count);
        for _ in 0..count {
            addrs.push(pick_addr(&mut u));
        }
        check_interleave(&addrs);
    }

    if mode == 1 || mode == 4 {
        let delay_ms = pick_delay_ms(&mut u);
        let probe_offset_ms = pick_delay_ms(&mut u);
        let drop_before_ready = u.arbitrary().unwrap_or(false);
        let use_unobserved = u.int_in_range(0..=7).unwrap_or(1) == 0;
        check_pending_tcp_and_attempt_start(
            delay_ms,
            probe_offset_ms,
            drop_before_ready,
            use_unobserved,
        );
    }

    if mode == 2 || mode == 4 {
        let count = u.int_in_range(0..=8).unwrap_or(3);
        let mut specs = Vec::with_capacity(count);
        for idx in 0..count {
            specs.push(FuzzCandidateSpec {
                addr: pick_addr(&mut u),
                generation: u.int_in_range(1u64..=16).unwrap_or(1) + idx as u64,
                admission: pick_admission(&mut u),
                dial: pick_dial_mode(&mut u),
            });
        }
        let parallel_gate = match u.int_in_range(0..=4).unwrap_or(0) {
            0..=2 => FuzzParallelGate::Immediate,
            3 => FuzzParallelGate::DelayMs(pick_delay_ms(&mut u)),
            _ => FuzzParallelGate::Never,
        };
        let cancel_after_ms = u
            .int_in_range(0..=3)
            .unwrap_or(1)
            .eq(&0)
            .then(|| pick_delay_ms(&mut u));
        run_race_candidates_scenario(&specs, parallel_gate, cancel_after_ms);
    }

    if mode == 3 || mode == 4 {
        let count = u.int_in_range(0..=6).unwrap_or(3);
        let mut specs = Vec::with_capacity(count);
        for _ in 0..count {
            let reserve_delay_ms = if u.int_in_range(0..=3).unwrap_or(1) == 0 {
                pick_delay_ms(&mut u)
            } else {
                0
            };
            specs.push(FuzzSupervisedCandidateSpec {
                addr: pick_addr(&mut u),
                reserve_delay_ms,
                reserve_error: u.int_in_range(0..=7).unwrap_or(1) == 0,
                connect_delay_ms: pick_delay_ms(&mut u),
                connect_succeeds: u.arbitrary().unwrap_or(true),
                connect_hangs: u.int_in_range(0..=4).unwrap_or(1) == 0,
                cleanup_delay_ms: u.int_in_range(0..=5).unwrap_or(0),
            });
        }
        let withdraw_after_checks = u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(0..=6).unwrap_or(2));
        let cancel_after_ms = u
            .int_in_range(0..=3)
            .unwrap_or(1)
            .eq(&0)
            .then(|| pick_delay_ms(&mut u));
        run_race_supervised_scenario(&specs, withdraw_after_checks, cancel_after_ms);
    }
});
