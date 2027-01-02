//! Passive health for one endpoint generation. The pool supplies the transport,
//! logical recovery owner and monotonic time, and acts on the returned outcomes.

#![forbid(unsafe_code)]

use std::time::Duration;

use crate::core::time::MonoTime;
use crate::observer::TransportKind;
use crate::pool::scheduler::PhysicalId;

const INITIAL: Duration = Duration::from_millis(250);
const LIMIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Default)]
pub(in crate::pool::scheduler::membership) struct IsolationMachine {
    tcp: Passive,
    quic: Passive,
}

#[derive(Clone, Copy, Default)]
enum Passive {
    #[default]
    Healthy,
    Suspect,
    Isolated {
        until: MonoTime,
        delay: Duration,
        owner: Option<PhysicalId>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::pool::scheduler) enum Eligibility {
    Ready,
    Cooling,
    Due(MonoTime),
    Recovering(PhysicalId),
}

impl Eligibility {
    pub(in crate::pool::scheduler::membership) fn allows_setup(
        self,
        owner: Option<PhysicalId>,
    ) -> bool {
        match self {
            Self::Ready => true,
            Self::Recovering(id) => Some(id) == owner,
            Self::Cooling | Self::Due(_) => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::pool::scheduler) enum Failure {
    Transport,
    #[cfg(any(feature = "rustls", test, feature = "__fuzz"))]
    Identity,
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::pool::scheduler::membership) enum FailureOutcome {
    NoAction,
    Isolated(Failure),
    Extended,
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::pool::scheduler) enum RecoveryOutcome {
    Ignored,
    Released,
    Recovered,
}

impl IsolationMachine {
    fn state_mut(&mut self, transport: TransportKind) -> &mut Passive {
        match transport {
            TransportKind::Tcp => &mut self.tcp,
            TransportKind::Quic => &mut self.quic,
        }
    }

    pub(in crate::pool::scheduler::membership) fn eligibility(
        &self,
        transport: TransportKind,
        now: MonoTime,
    ) -> Eligibility {
        let state = match transport {
            TransportKind::Tcp => self.tcp,
            TransportKind::Quic => self.quic,
        };
        match state {
            Passive::Healthy | Passive::Suspect => Eligibility::Ready,
            Passive::Isolated {
                owner: Some(id), ..
            } => Eligibility::Recovering(id),
            Passive::Isolated { until, .. } if now >= until => Eligibility::Due(until),
            Passive::Isolated { .. } => Eligibility::Cooling,
        }
    }

    // The caller has reserved physical capacity. Never replace a live owner
    // or start a probe before its cooldown expires.
    pub(in crate::pool::scheduler::membership) fn start_recovery(
        &mut self,
        transport: TransportKind,
        id: PhysicalId,
        now: MonoTime,
    ) -> bool {
        if let Passive::Isolated { until, owner, .. } = self.state_mut(transport)
            && owner.is_none()
            && now >= *until
        {
            *owner = Some(id);
            return true;
        }
        false
    }

    // The first claim resets ordinary failures. A recovery still owns the
    // dial until the winning sender is published to waiting callers.
    pub(in crate::pool::scheduler::membership) fn connected(&mut self, transport: TransportKind) {
        let state = self.state_mut(transport);
        if matches!(state, Passive::Suspect) {
            *state = Passive::Healthy;
        }
    }

    pub(in crate::pool::scheduler::membership) fn finish_recovery(
        &mut self,
        transport: TransportKind,
        id: PhysicalId,
        won: bool,
    ) -> RecoveryOutcome {
        let state = self.state_mut(transport);
        let Passive::Isolated { owner, .. } = state else {
            return RecoveryOutcome::Ignored;
        };
        if *owner != Some(id) {
            return RecoveryOutcome::Ignored;
        }
        if won {
            *state = Passive::Healthy;
            RecoveryOutcome::Recovered
        } else {
            // Cancellation or another winner leaves the original deadline due.
            *owner = None;
            RecoveryOutcome::Released
        }
    }

    // Only the owner can extend a cooldown. Concurrent failures from the
    // previous cohort must not advance backoff or steal a recovery.
    pub(in crate::pool::scheduler::membership) fn failed(
        &mut self,
        transport: TransportKind,
        cause: Failure,
        owner: Option<PhysicalId>,
        now: MonoTime,
    ) -> FailureOutcome {
        let state = self.state_mut(transport);
        let (delay, outcome) = match *state {
            Passive::Healthy if cause == Failure::Transport => {
                *state = Passive::Suspect;
                return FailureOutcome::NoAction;
            }
            Passive::Healthy | Passive::Suspect => (INITIAL, FailureOutcome::Isolated(cause)),
            Passive::Isolated {
                owner: Some(id),
                delay,
                ..
            } if Some(id) == owner => ((delay * 2).min(LIMIT), FailureOutcome::Extended),
            Passive::Isolated { .. } => return FailureOutcome::NoAction,
        };
        *state = Passive::Isolated {
            until: now.saturating_add(delay),
            delay,
            owner: None,
        };
        outcome
    }
}

#[cfg(test)]
mod tests;
