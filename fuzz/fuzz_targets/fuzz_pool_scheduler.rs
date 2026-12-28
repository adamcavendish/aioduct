#![no_main]

use aioduct::__fuzz::pool_scheduler::{
    FuzzNativeLimits, FuzzNativeOp, FuzzSchedulerLimits, FuzzSchedulerOp, FuzzSupervisorOp,
    FuzzTcpWaitLimits, FuzzTcpWaitOp, run_native_scheduler_sequence, run_scheduler_sequence,
    run_supervisor_sequence, run_tcp_wait_and_race_sequence,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

fn next_scheduler_op(u: &mut Unstructured<'_>) -> FuzzSchedulerOp {
    match u.int_in_range(0..=18).unwrap_or(0) {
        0 => {
            let key_idx = u.int_in_range(0..=5).unwrap_or(0);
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
                .then(|| u.int_in_range(0..=5).unwrap_or(0)),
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
        13 => FuzzSchedulerOp::WaitForDiscovery {
            key_idx: u.int_in_range(0..=5).unwrap_or(0),
            deadline_ms: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(0..=5_000).unwrap_or(200)),
        },
        14 => FuzzSchedulerOp::DropDiscovery {
            idx: u.arbitrary().unwrap_or(0),
        },
        15 => FuzzSchedulerOp::ListenDeadline {
            stop: u.arbitrary().unwrap_or(false),
        },
        16 => FuzzSchedulerOp::CommitH1 {
            idx: u.arbitrary().unwrap_or(0),
        },
        17 => FuzzSchedulerOp::UnconfirmedDisposal {
            idx: u.arbitrary().unwrap_or(0),
        },
        _ => FuzzSchedulerOp::Close,
    }
}

fn next_native_op(u: &mut Unstructured<'_>) -> FuzzNativeOp {
    match u.int_in_range(0..=24).unwrap_or(0) {
        0 => FuzzNativeOp::PublishMembers {
            origin_idx: u.arbitrary().unwrap_or(0),
            addr_mask: u.arbitrary().unwrap_or(0x0F),
            bump_gen_mask: u.arbitrary().unwrap_or(0),
            until_ms: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(0..=10_000).unwrap_or(1_000)),
        },
        1 => FuzzNativeOp::AcquireNative {
            origin_idx: u.arbitrary().unwrap_or(0),
            hint_idx: u.arbitrary().unwrap_or(0),
            reuse: u.arbitrary().unwrap_or(true),
            queue: u.arbitrary().unwrap_or(true),
            balanced: u.arbitrary().unwrap_or(true),
            family_idx: u.arbitrary().unwrap_or(0),
            member_slot: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.arbitrary().unwrap_or(0)),
            deadline_ms: match u.int_in_range(0..=3).unwrap_or(0) {
                0 => None,
                1 => Some(0),
                2 => Some(100),
                _ => Some(u.int_in_range(1..=10_000).unwrap_or(500)),
            },
        },
        2 => FuzzNativeOp::PollWaiter {
            idx: u.arbitrary().unwrap_or(0),
        },
        3 => FuzzNativeOp::DropWaiter {
            idx: u.arbitrary().unwrap_or(0),
        },
        4 => FuzzNativeOp::StartAndAttach {
            res_idx: u.arbitrary().unwrap_or(0),
            is_h2: u.arbitrary().unwrap_or(false),
            reusable: u.arbitrary().unwrap_or(true),
            commit_h1: u.arbitrary().unwrap_or(false),
            wrong_addr: u.arbitrary().unwrap_or(false),
        },
        5 => FuzzNativeOp::DropReservation {
            idx: u.arbitrary().unwrap_or(0),
        },
        6 => FuzzNativeOp::CheckoutCache {
            origin_idx: u.arbitrary().unwrap_or(0),
            hint_idx: u.arbitrary().unwrap_or(0),
            h1_fallback: u.arbitrary().unwrap_or(false),
        },
        7 => FuzzNativeOp::CheckinOrDropConn {
            idx: u.arbitrary().unwrap_or(0),
            action: u.arbitrary().unwrap_or(0),
        },
        8 => FuzzNativeOp::DropStreamPermit {
            idx: u.arbitrary().unwrap_or(0),
        },
        9 => FuzzNativeOp::ReportFailure {
            origin_idx: u.arbitrary().unwrap_or(0),
            hint_idx: u.arbitrary().unwrap_or(0),
            target_idx: u.arbitrary().unwrap_or(0),
            by_candidate: u.arbitrary().unwrap_or(false),
            identity_failure: u.arbitrary().unwrap_or(false),
        },
        10 => FuzzNativeOp::FinishRecovery {
            idx: u.arbitrary().unwrap_or(0),
            won: u.arbitrary().unwrap_or(true),
        },
        11 => FuzzNativeOp::FinishNegotiation {
            origin_idx: u.arbitrary().unwrap_or(0),
            hint_idx: u.arbitrary().unwrap_or(0),
            comp_idx: u.arbitrary().unwrap_or(0),
            h1_peer: u.arbitrary().unwrap_or(false),
        },
        12 => FuzzNativeOp::CloseDriver {
            idx: u.arbitrary().unwrap_or(0),
        },
        13 => FuzzNativeOp::IoDisposed {
            idx: u.arbitrary().unwrap_or(0),
        },
        14 => FuzzNativeOp::TasksDisposed {
            idx: u.arbitrary().unwrap_or(0),
        },
        15 => FuzzNativeOp::RetireActive {
            idx: u.arbitrary().unwrap_or(0),
        },
        16 => FuzzNativeOp::AdvanceAndReap {
            advance_ms: u.int_in_range(0..=15_000).unwrap_or(250),
        },
        17 => FuzzNativeOp::TakeSpareAndOfferH1 {
            origin_idx: u.arbitrary().unwrap_or(0),
            hint_idx: u.arbitrary().unwrap_or(0),
        },
        18 => FuzzNativeOp::WaitForDiscovery {
            origin_idx: u.arbitrary().unwrap_or(0),
            deadline_ms: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(0..=5_000).unwrap_or(250)),
        },
        19 => FuzzNativeOp::DropDiscovery {
            idx: u.arbitrary().unwrap_or(0),
        },
        20 => FuzzNativeOp::DialOrderProbe {
            origin_idx: u.arbitrary().unwrap_or(0),
            hint_idx: u.arbitrary().unwrap_or(0),
            family_idx: u.arbitrary().unwrap_or(0),
            fresh: u.arbitrary().unwrap_or(false),
        },
        21 => FuzzNativeOp::IsolationLadder {
            origin_idx: u.arbitrary().unwrap_or(0),
            hint_idx: u.arbitrary().unwrap_or(0),
            member_slot: u.arbitrary().unwrap_or(0),
            identity_first: u.arbitrary().unwrap_or(false),
            steps: u.arbitrary().unwrap_or(3),
        },
        22 => FuzzNativeOp::CacheDeepOps {
            origin_idx: u.arbitrary().unwrap_or(0),
            hint_idx: u.arbitrary().unwrap_or(0),
            op_kind: u.arbitrary().unwrap_or(0),
        },
        23 => FuzzNativeOp::TcpHelpersProbe {
            origin_idx: u.arbitrary().unwrap_or(0),
            hint_idx: u.arbitrary().unwrap_or(0),
            limit: u.arbitrary().unwrap_or(2),
        },
        _ => FuzzNativeOp::SnapshotInventory,
    }
}

fn next_opt_ms(u: &mut Unstructured<'_>, max: u64) -> Option<u64> {
    match u.int_in_range(0..=3).unwrap_or(0) {
        0 => None,
        1 => Some(0),
        2 => Some(50),
        _ => Some(u.int_in_range(1..=max).unwrap_or(250)),
    }
}

fn next_tcp_wait_op(u: &mut Unstructured<'_>) -> FuzzTcpWaitOp {
    match u.int_in_range(0..=22).unwrap_or(0) {
        0 => FuzzTcpWaitOp::PublishMembers {
            addr_mask: u.arbitrary().unwrap_or(0x0F),
            bump_gen_mask: u.arbitrary().unwrap_or(0),
            until_ms: next_opt_ms(u, 5_000),
        },
        1 => FuzzTcpWaitOp::CheckoutTcp {
            hint_idx: u.arbitrary().unwrap_or(0),
            reuse_mode: u.arbitrary().unwrap_or(0),
            member_slot: u.arbitrary().unwrap_or(0),
        },
        2 => FuzzTcpWaitOp::WaitForDiscovery {
            deadline_ms: next_opt_ms(u, 5_000),
        },
        3 => FuzzTcpWaitOp::DropDiscovery {
            idx: u.arbitrary().unwrap_or(0),
        },
        4 => FuzzTcpWaitOp::StartAcquire {
            hint_idx: u.arbitrary().unwrap_or(0),
            reuse_mode: u.arbitrary().unwrap_or(0),
            family_idx: u.arbitrary().unwrap_or(0),
            member_slot: u.arbitrary().unwrap_or(0),
            connect_ms: next_opt_ms(u, 2_000),
            total_ms: next_opt_ms(u, 4_000),
            with_prior_error: u.arbitrary().unwrap_or(false),
        },
        5 => FuzzTcpWaitOp::PollAcquire {
            idx: u.arbitrary().unwrap_or(0),
        },
        6 => FuzzTcpWaitOp::DropAcquire {
            idx: u.arbitrary().unwrap_or(0),
        },
        7 => FuzzTcpWaitOp::StartRace {
            dial_idx: u.arbitrary().unwrap_or(0),
            outcome_seed: u.arbitrary().unwrap_or(0),
            h1_only: u.arbitrary().unwrap_or(false),
            with_observer: u.arbitrary().unwrap_or(true),
            connect_ms: next_opt_ms(u, 2_000),
            total_ms: next_opt_ms(u, 4_000),
        },
        8 => FuzzTcpWaitOp::PollRace {
            idx: u.arbitrary().unwrap_or(0),
        },
        9 => FuzzTcpWaitOp::DropRace {
            idx: u.arbitrary().unwrap_or(0),
        },
        10 => FuzzTcpWaitOp::StartWhileCurrent {
            dial_idx: u.arbitrary().unwrap_or(0),
            delay_ms: next_opt_ms(u, 1_000),
            deadline_ms: next_opt_ms(u, 500),
            drop_early: u.arbitrary().unwrap_or(false),
        },
        11 => FuzzTcpWaitOp::PollWhileCurrent {
            idx: u.arbitrary().unwrap_or(0),
        },
        12 => FuzzTcpWaitOp::DropWhileCurrent {
            idx: u.arbitrary().unwrap_or(0),
        },
        13 => FuzzTcpWaitOp::TestSetupFailure {
            dial_idx: u.arbitrary().unwrap_or(0),
            error_kind: u.arbitrary().unwrap_or(0),
            wrap_context: u.arbitrary().unwrap_or(false),
        },
        14 => FuzzTcpWaitOp::StartFailoverWait {
            dial_idx: u.arbitrary().unwrap_or(0),
            deadline_ms: next_opt_ms(u, 1_000),
        },
        15 => FuzzTcpWaitOp::PollFailoverWait {
            idx: u.arbitrary().unwrap_or(0),
        },
        16 => FuzzTcpWaitOp::AttachDial {
            dial_idx: u.arbitrary().unwrap_or(0),
            is_h2: u.arbitrary().unwrap_or(false),
            reusable: u.arbitrary().unwrap_or(true),
            wrong_addr: u.arbitrary().unwrap_or(false),
        },
        17 => FuzzTcpWaitOp::CheckinOrDropConn {
            idx: u.arbitrary().unwrap_or(0),
            action: u.arbitrary().unwrap_or(0),
        },
        18 => FuzzTcpWaitOp::ReportFailure {
            target_idx: u.arbitrary().unwrap_or(0),
            identity: u.arbitrary().unwrap_or(false),
        },
        19 => FuzzTcpWaitOp::FinishRecovery {
            idx: u.arbitrary().unwrap_or(0),
            won: u.arbitrary().unwrap_or(true),
        },
        20 => FuzzTcpWaitOp::DirectProtocolProbe {
            dial_idx: u.arbitrary().unwrap_or(0),
            match_peer: u.arbitrary().unwrap_or(false),
        },
        21 => FuzzTcpWaitOp::AdvanceClock {
            advance_ms: u.int_in_range(0..=5_000).unwrap_or(100),
        },
        _ => FuzzTcpWaitOp::ClosePool,
    }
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

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }

    let track = data[0] % 4;
    let mut u = Unstructured::new(&data[1..]);

    match track {
        0 => {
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
                ops.push(next_scheduler_op(&mut u));
            }

            run_scheduler_sequence(limits, &ops);
        }
        1 => {
            let limits = FuzzNativeLimits {
                max_connections: u
                    .arbitrary::<bool>()
                    .unwrap_or(true)
                    .then(|| u.int_in_range(1..=4).unwrap_or(2)),
                max_idle: u.int_in_range(0..=4).unwrap_or(2),
                max_waiters: u.int_in_range(1..=6).unwrap_or(4),
                expand_to: u.int_in_range(1..=3).unwrap_or(1),
                stream_limit: u.int_in_range(1..=4).unwrap_or(2),
                idle_timeout_ms: u.int_in_range(25..=10_000).unwrap_or(1_000),
                lifetime_ms: u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| u.int_in_range(25..=10_000).unwrap_or(2_000)),
                wait_timeout_ms: next_opt_ms(&mut u, 5_000),
            };

            let op_count = u.int_in_range(1..=48).unwrap_or(12);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                ops.push(next_native_op(&mut u));
            }

            run_native_scheduler_sequence(limits, &ops);
        }
        2 => {
            let limits = FuzzTcpWaitLimits {
                max_connections: u
                    .arbitrary::<bool>()
                    .unwrap_or(true)
                    .then(|| u.int_in_range(1..=4).unwrap_or(2)),
                max_idle: u.int_in_range(0..=4).unwrap_or(2),
                max_waiters: u.int_in_range(1..=6).unwrap_or(4),
                expand_to: u.int_in_range(0..=3).unwrap_or(1),
                stream_limit: u.int_in_range(1..=3).unwrap_or(2),
                idle_timeout_ms: u.int_in_range(25..=10_000).unwrap_or(1_000),
                lifetime_ms: u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| u.int_in_range(25..=10_000).unwrap_or(2_000)),
                wait_timeout_ms: next_opt_ms(&mut u, 5_000),
            };

            let op_count = u.int_in_range(1..=40).unwrap_or(12);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                ops.push(next_tcp_wait_op(&mut u));
            }

            run_tcp_wait_and_race_sequence(limits, &ops);
        }
        _ => {
            let max_connections = u.int_in_range(1..=4).unwrap_or(1);
            let op_count = u.int_in_range(1..=40).unwrap_or(10);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                ops.push(next_supervisor_op(&mut u));
            }

            run_supervisor_sequence(max_connections, &ops);
        }
    }
});
