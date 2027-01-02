use std::time::Duration;

use aioduct::__fuzz::endpoint_machines::{
    Eligibility, Failure, FailureOutcome, IsolationMachine, MonoTime, PhysicalId, RecoveryOutcome,
};
use aioduct::TransportKind;
use arbitrary::Unstructured;

const INITIAL: Duration = Duration::from_millis(250);
const LIMIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Default)]
enum RefPassive {
    #[default]
    Healthy,
    Suspect,
    Isolated {
        until: MonoTime,
        delay: Duration,
        owner: Option<PhysicalId>,
    },
}

#[derive(Default)]
struct RefModel {
    tcp: RefPassive,
    quic: RefPassive,
}

impl RefModel {
    fn slot(&self, transport: TransportKind) -> RefPassive {
        match transport {
            TransportKind::Tcp => self.tcp,
            TransportKind::Quic => self.quic,
            _ => unreachable!("unexpected transport kind"),
        }
    }

    fn slot_mut(&mut self, transport: TransportKind) -> &mut RefPassive {
        match transport {
            TransportKind::Tcp => &mut self.tcp,
            TransportKind::Quic => &mut self.quic,
            _ => unreachable!("unexpected transport kind"),
        }
    }

    fn eligibility(&self, transport: TransportKind, now: MonoTime) -> Eligibility {
        match self.slot(transport) {
            RefPassive::Healthy | RefPassive::Suspect => Eligibility::Ready,
            RefPassive::Isolated {
                owner: Some(id), ..
            } => Eligibility::Recovering(id),
            RefPassive::Isolated { until, .. } if now >= until => Eligibility::Due(until),
            RefPassive::Isolated { .. } => Eligibility::Cooling,
        }
    }

    fn start_recovery(&mut self, transport: TransportKind, id: PhysicalId, now: MonoTime) -> bool {
        if let RefPassive::Isolated { until, owner, .. } = self.slot_mut(transport)
            && owner.is_none()
            && now >= *until
        {
            *owner = Some(id);
            true
        } else {
            false
        }
    }

    fn connected(&mut self, transport: TransportKind) {
        let state = self.slot_mut(transport);
        if matches!(state, RefPassive::Suspect) {
            *state = RefPassive::Healthy;
        }
    }

    fn finish_recovery(
        &mut self,
        transport: TransportKind,
        id: PhysicalId,
        won: bool,
    ) -> RecoveryOutcome {
        let state = self.slot_mut(transport);
        let RefPassive::Isolated { owner, .. } = state else {
            return RecoveryOutcome::Ignored;
        };
        if *owner != Some(id) {
            return RecoveryOutcome::Ignored;
        }
        if won {
            *state = RefPassive::Healthy;
            RecoveryOutcome::Recovered
        } else {
            *owner = None;
            RecoveryOutcome::Released
        }
    }

    fn failed(
        &mut self,
        transport: TransportKind,
        cause: Failure,
        owner: Option<PhysicalId>,
        now: MonoTime,
    ) -> FailureOutcome {
        let state = self.slot_mut(transport);
        let (delay, outcome) = match *state {
            RefPassive::Healthy if cause == Failure::Transport => {
                *state = RefPassive::Suspect;
                return FailureOutcome::NoAction;
            }
            RefPassive::Healthy | RefPassive::Suspect => (INITIAL, FailureOutcome::Isolated(cause)),
            RefPassive::Isolated {
                owner: Some(id),
                delay,
                ..
            } if Some(id) == owner => ((delay * 2).min(LIMIT), FailureOutcome::Extended),
            RefPassive::Isolated { .. } => return FailureOutcome::NoAction,
        };
        *state = RefPassive::Isolated {
            until: now.saturating_add(delay),
            delay,
            owner: None,
        };
        outcome
    }
}

fn pick_transport(u: &mut Unstructured<'_>) -> TransportKind {
    if u.arbitrary::<bool>().unwrap_or(false) {
        TransportKind::Tcp
    } else {
        TransportKind::Quic
    }
}

fn pick_id(u: &mut Unstructured<'_>) -> PhysicalId {
    PhysicalId::from_raw(u.int_in_range(1..=4).unwrap_or(1))
}

fn pick_owner(u: &mut Unstructured<'_>) -> Option<PhysicalId> {
    u.arbitrary::<bool>().unwrap_or(true).then(|| pick_id(u))
}

fn pick_failure(u: &mut Unstructured<'_>) -> Failure {
    if u.arbitrary::<bool>().unwrap_or(false) {
        Failure::Transport
    } else {
        Failure::Identity
    }
}

pub(crate) fn run(u: &mut Unstructured<'_>) {
    let mut machine = IsolationMachine::default();
    let mut model = RefModel::default();
    let mut now = MonoTime::ZERO;

    let steps = u.int_in_range(1..=128).unwrap_or(24);
    for _ in 0..steps {
        let transport = pick_transport(u);
        match u.int_in_range(0..=5).unwrap_or(0) {
            0 | 1 => {
                let cause = pick_failure(u);
                let owner = pick_owner(u);
                let got = machine.failed(transport, cause, owner, now);
                let expected = model.failed(transport, cause, owner, now);
                assert_eq!(got, expected);
            }
            2 => {
                let id = pick_id(u);
                let got = machine.start_recovery(transport, id, now);
                let expected = model.start_recovery(transport, id, now);
                assert_eq!(got, expected);
            }
            3 => {
                let id = pick_id(u);
                let won = u.arbitrary::<bool>().unwrap_or(false);
                let got = machine.finish_recovery(transport, id, won);
                let expected = model.finish_recovery(transport, id, won);
                assert_eq!(got, expected);
            }
            4 => {
                machine.connected(transport);
                model.connected(transport);
            }
            _ => {
                let delta_ms = u.int_in_range(0..=6_000).unwrap_or(250);
                now = now.saturating_add(Duration::from_millis(delta_ms));
            }
        }

        // Verify strict parity AND TCP/QUIC transport independence on every step.
        for t in [TransportKind::Tcp, TransportKind::Quic] {
            let got_elig = machine.eligibility(t, now);
            let exp_elig = model.eligibility(t, now);
            assert_eq!(got_elig, exp_elig);
            for owner in [
                None,
                Some(PhysicalId::from_raw(1)),
                Some(PhysicalId::from_raw(2)),
                Some(PhysicalId::from_raw(3)),
                Some(PhysicalId::from_raw(4)),
            ] {
                let expected_setup = match exp_elig {
                    Eligibility::Ready => true,
                    Eligibility::Recovering(id) => Some(id) == owner,
                    Eligibility::Cooling | Eligibility::Due(_) => false,
                };
                assert_eq!(got_elig.allows_setup(owner), expected_setup);
            }
        }
    }
}
