#![no_main]

use aioduct::__fuzz::pool_scheduler::{
    FuzzSchedulerLimits, FuzzSchedulerOp, run_scheduler_sequence,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

fn next_op(u: &mut Unstructured<'_>) -> FuzzSchedulerOp {
    match u.int_in_range(0..=13).unwrap_or(0) {
        0 => {
            let key_idx = u.int_in_range(0..=2).unwrap_or(0);
            let deadline_ms = match u.int_in_range(0..=3).unwrap_or(0) {
                0 => None,
                1 => Some(0),
                2 => Some(50),
                _ => Some(u.int_in_range(1..=10_000).unwrap_or(500)),
            };
            FuzzSchedulerOp::Acquire {
                key_idx,
                deadline_ms,
            }
        }
        1 => FuzzSchedulerOp::PollWaiter {
            idx: u.arbitrary().unwrap_or(0),
        },
        2 => FuzzSchedulerOp::DropWaiter {
            idx: u.arbitrary().unwrap_or(0),
        },
        3 => FuzzSchedulerOp::StartReservation {
            idx: u.arbitrary().unwrap_or(0),
        },
        4 => FuzzSchedulerOp::DropReservation {
            idx: u.arbitrary().unwrap_or(0),
        },
        5 => FuzzSchedulerOp::EstablishCandidate {
            idx: u.arbitrary().unwrap_or(0),
        },
        6 => FuzzSchedulerOp::DropCandidate {
            idx: u.arbitrary().unwrap_or(0),
        },
        7 => FuzzSchedulerOp::CheckinLease {
            idx: u.arbitrary().unwrap_or(0),
            rekey_idx: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(0..=2).unwrap_or(0)),
        },
        8 => FuzzSchedulerOp::DropLease {
            idx: u.arbitrary().unwrap_or(0),
        },
        9 => FuzzSchedulerOp::IoDisposed {
            idx: u.arbitrary().unwrap_or(0),
        },
        10 => FuzzSchedulerOp::TasksDisposed {
            idx: u.arbitrary().unwrap_or(0),
        },
        11 => FuzzSchedulerOp::Expire {
            advance_ms: u.int_in_range(0..=15_000).unwrap_or(100),
        },
        12 => FuzzSchedulerOp::RetireActive {
            idx: u.arbitrary().unwrap_or(0),
        },
        _ => FuzzSchedulerOp::Close,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }

    let mut u = Unstructured::new(data);
    let limits = FuzzSchedulerLimits {
        connections: u.int_in_range(0..=4).unwrap_or(1),
        idle: u.int_in_range(0..=4).unwrap_or(1),
        waiters: u.int_in_range(0..=6).unwrap_or(2),
        idle_timeout_ms: u.int_in_range(1..=10_000).unwrap_or(1_000),
        lifetime_ms: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(1..=10_000).unwrap_or(2_000)),
    };

    let op_count = u.int_in_range(1..=48).unwrap_or(8);
    let mut ops = Vec::with_capacity(op_count);
    for _ in 0..op_count {
        ops.push(next_op(&mut u));
    }

    run_scheduler_sequence(limits, &ops);
});
