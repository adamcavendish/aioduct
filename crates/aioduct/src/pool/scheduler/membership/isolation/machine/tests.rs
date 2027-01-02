use super::*;
use crate::observer::TransportKind::{Quic, Tcp};

const FIRST: PhysicalId = PhysicalId(1);
const SECOND: PhysicalId = PhysicalId(2);

#[test]
fn consecutive_failures_back_off_only_after_the_recovery_owner_fails() {
    let mut now = MonoTime::ZERO;
    let mut health = IsolationMachine::default();
    assert_eq!(
        health.failed(Tcp, Failure::Transport, None, now),
        FailureOutcome::NoAction
    );
    assert_eq!(health.eligibility(Tcp, now), Eligibility::Ready);
    assert_eq!(
        health.failed(Tcp, Failure::Transport, None, now),
        FailureOutcome::Isolated(Failure::Transport)
    );

    for delay in [250, 500, 1000, 2000, 4000, 5000, 5000] {
        let end = now.plus(Duration::from_millis(delay));
        let early = end.minus(Duration::from_nanos(1));
        assert_eq!(health.eligibility(Tcp, early), Eligibility::Cooling);
        assert!(!health.start_recovery(Tcp, FIRST, early));
        assert_eq!(health.eligibility(Tcp, end), Eligibility::Due(end));
        assert!(!health.eligibility(Tcp, end).allows_setup(None));
        assert!(health.start_recovery(Tcp, FIRST, end));
        assert!(!health.start_recovery(Tcp, SECOND, end));
        let active = health.eligibility(Tcp, end);
        assert_eq!(active, Eligibility::Recovering(FIRST));
        assert!(active.allows_setup(Some(FIRST)));
        assert!(!active.allows_setup(Some(SECOND)));
        assert!(!active.allows_setup(None));
        assert_eq!(
            health.failed(Tcp, Failure::Transport, None, end),
            FailureOutcome::NoAction
        );
        assert_eq!(
            health.failed(Tcp, Failure::Identity, Some(SECOND), end),
            FailureOutcome::NoAction
        );
        // Backoff starts at the actual failure, not when the dial was granted.
        now = end.plus(Duration::from_millis(10));
        assert_eq!(
            health.failed(Tcp, Failure::Transport, Some(FIRST), now),
            FailureOutcome::Extended
        );
        assert_eq!(
            health.finish_recovery(Tcp, FIRST, /* won */ false),
            RecoveryOutcome::Ignored
        );
    }
}

#[test]
fn cancellation_keeps_the_deadline_and_rejects_late_results_after_handoff() {
    let mut health = IsolationMachine::default();
    let now = MonoTime::ZERO;
    assert_eq!(
        health.failed(Quic, Failure::Identity, None, now),
        FailureOutcome::Isolated(Failure::Identity)
    );
    let due = now.plus(Duration::from_millis(250));
    assert!(health.start_recovery(Quic, FIRST, due));
    assert_eq!(
        health.finish_recovery(Quic, FIRST, /* won */ false),
        RecoveryOutcome::Released
    );
    let later = due.plus(Duration::from_secs(1));
    assert_eq!(health.eligibility(Quic, later), Eligibility::Due(due));
    assert!(health.start_recovery(Quic, SECOND, later));
    for won in [false, true] {
        assert_eq!(
            health.finish_recovery(Quic, FIRST, won),
            RecoveryOutcome::Ignored
        );
    }
    assert_eq!(
        health.failed(Quic, Failure::Transport, Some(FIRST), later),
        FailureOutcome::NoAction
    );
    assert_eq!(
        health.eligibility(Quic, later),
        Eligibility::Recovering(SECOND)
    );
    assert_eq!(
        health.failed(Quic, Failure::Identity, Some(SECOND), later),
        FailureOutcome::Extended
    );
    let next = later.plus(Duration::from_millis(500));
    assert_eq!(health.eligibility(Quic, next), Eligibility::Due(next));
}

#[test]
fn first_claim_resets_suspicion_but_only_publication_completes_recovery() {
    let mut health = IsolationMachine::default();
    let now = MonoTime::ZERO;
    assert!(!health.start_recovery(Tcp, FIRST, now));
    for _ in 0..2 {
        assert_eq!(
            health.failed(Tcp, Failure::Transport, None, now),
            FailureOutcome::NoAction
        );
        health.connected(Tcp);
    }
    assert_eq!(
        health.failed(Tcp, Failure::Identity, None, now),
        FailureOutcome::Isolated(Failure::Identity)
    );
    let due = now.plus(Duration::from_millis(250));
    assert!(health.start_recovery(Tcp, FIRST, due));
    health.connected(Tcp);
    assert_eq!(health.eligibility(Tcp, due), Eligibility::Recovering(FIRST));
    assert_eq!(
        health.finish_recovery(Tcp, FIRST, /* won */ true),
        RecoveryOutcome::Recovered
    );
    assert_eq!(health.eligibility(Tcp, due), Eligibility::Ready);
    assert_eq!(
        health.finish_recovery(Tcp, FIRST, /* won */ true),
        RecoveryOutcome::Ignored
    );
    assert_eq!(
        health.failed(Tcp, Failure::Transport, None, due),
        FailureOutcome::NoAction
    );
}

#[test]
fn tcp_and_quic_keep_independent_cooldowns_and_recovery_owners() {
    let mut health = IsolationMachine::default();
    let now = MonoTime::ZERO;
    health.failed(Tcp, Failure::Identity, None, now);
    assert_eq!(health.eligibility(Quic, now), Eligibility::Ready);
    health.failed(Quic, Failure::Identity, None, now);
    let due = now.plus(Duration::from_millis(250));
    assert!(health.start_recovery(Tcp, FIRST, due));
    assert!(health.start_recovery(Quic, SECOND, due));
    assert_eq!(
        health.finish_recovery(Quic, FIRST, /* won */ true),
        RecoveryOutcome::Ignored
    );
    assert_eq!(
        health.failed(Tcp, Failure::Transport, Some(FIRST), due),
        FailureOutcome::Extended
    );
    assert_eq!(
        health.finish_recovery(Quic, SECOND, /* won */ true),
        RecoveryOutcome::Recovered
    );
    assert_eq!(health.eligibility(Tcp, due), Eligibility::Cooling);
    assert_eq!(health.eligibility(Quic, due), Eligibility::Ready);
}

#[test]
fn cooldown_near_mono_time_max_saturates_without_immediate_bypass() {
    let near_max = MonoTime::MAX.minus(Duration::from_millis(10));
    let mut health = IsolationMachine::default();
    health.failed(Tcp, Failure::Identity, None, near_max);
    assert_eq!(health.eligibility(Tcp, near_max), Eligibility::Cooling);
    assert_eq!(
        health.eligibility(Tcp, MonoTime::MAX.minus(Duration::from_nanos(1))),
        Eligibility::Cooling
    );
    assert_eq!(
        health.eligibility(Tcp, MonoTime::MAX),
        Eligibility::Due(MonoTime::MAX)
    );
    assert!(health.start_recovery(Tcp, FIRST, MonoTime::MAX));
    assert_eq!(
        health.failed(Tcp, Failure::Identity, Some(FIRST), MonoTime::MAX),
        FailureOutcome::Extended
    );
    assert_eq!(
        health.eligibility(Tcp, MonoTime::MAX),
        Eligibility::Due(MonoTime::MAX)
    );
}
