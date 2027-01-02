//! Passive health is local to the client's origin, member generation and
//! transport. DNS publication can renew an existing permit without releasing
//! a recovery dial. No timer or background probe owns a connection slot.

#[cfg(feature = "__fuzz")]
pub(crate) mod machine;
#[cfg(not(feature = "__fuzz"))]
mod machine;

use super::PoolMembership;
use super::machine::PoolMember;
use crate::core::time::MonoTime;
use crate::observer::{EndpointEventKind, EndpointIsolationReason};
use crate::pool::scheduler::{
    AcquireRejection, CapacityKey, Effects, PhysicalId, Scheduler, State,
};
use crate::pool::{PoolKey, PooledConnection};
pub(in crate::pool::scheduler) use machine::{Eligibility, Failure};
pub(super) use machine::{FailureOutcome, IsolationMachine, RecoveryOutcome};

impl From<Failure> for EndpointIsolationReason {
    fn from(cause: Failure) -> Self {
        match cause {
            Failure::Transport => Self::Transport,
            #[cfg(any(feature = "rustls", test, feature = "__fuzz"))]
            Failure::Identity => Self::Identity,
        }
    }
}

impl PoolMembership {
    pub(in crate::pool::scheduler) fn eligibility(
        &self,
        key: &PoolKey,
        member: PoolMember,
        now: MonoTime,
    ) -> Eligibility {
        self.view(key).map_or(Eligibility::Cooling, |view| {
            view.machine.eligibility(key.transport(), member, now)
        })
    }

    pub(in crate::pool::scheduler) fn setup_window(
        &self,
        key: &PoolKey,
        member: PoolMember,
        now: MonoTime,
        owner: Option<PhysicalId>,
    ) -> Result<Option<MonoTime>, AcquireRejection> {
        self.view(key)
            .ok_or(AcquireRejection::Withdrawn)?
            .machine
            .setup_window(key.transport(), member, now, owner)
    }

    pub(in crate::pool::scheduler) fn start_recovery(
        &mut self,
        key: &PoolKey,
        member: PoolMember,
        id: PhysicalId,
        now: MonoTime,
    ) -> bool {
        self.by_origin.get_mut(&key.origin).is_some_and(|view| {
            view.machine
                .start_recovery(key.transport(), member, id, now)
        })
    }

    pub(in crate::pool::scheduler) fn finish_recovery(
        &mut self,
        key: &PoolKey,
        member: PoolMember,
        id: PhysicalId,
        winner: Option<PoolMember>,
    ) -> RecoveryOutcome {
        self.by_origin
            .get_mut(&key.origin)
            .map_or(RecoveryOutcome::Ignored, |view| {
                view.machine
                    .finish_recovery(key.transport(), member, id, winner)
            })
    }

    pub(in crate::pool::scheduler) fn connected(&mut self, key: &PoolKey, member: PoolMember) {
        if let Some(view) = self.by_origin.get_mut(&key.origin) {
            view.machine.connected(key.transport(), member);
        }
    }

    fn failed(
        &mut self,
        key: &PoolKey,
        member: PoolMember,
        cause: Failure,
        owner: Option<PhysicalId>,
        now: MonoTime,
    ) -> FailureOutcome {
        self.view_mut(key).map_or(FailureOutcome::NoAction, |view| {
            view.machine
                .failed(key.transport(), member, cause, owner, now)
        })
    }
}

/// The logical acquisition spans h2c redial and publication. Releasing
/// ownership before publishing the sender could start another QUIC dial.
pub(in crate::pool) struct Recovery {
    pub(in crate::pool) key: PoolKey,
    pub(in crate::pool) member: PoolMember,
    pub(in crate::pool) id: PhysicalId,
}

impl<T> Scheduler<T> {
    pub(in crate::pool) fn finish_recovery(&self, recovery: &Recovery, winner: Option<PoolMember>) {
        let Recovery {
            ref key,
            member,
            id,
        } = *recovery;
        let mut effects = Effects::default();
        {
            let mut state = self.lock_state();
            match state.members.finish_recovery(key, member, id, winner) {
                RecoveryOutcome::Ignored => return,
                RecoveryOutcome::Released => {}
                RecoveryOutcome::Recovered => {
                    state
                        .members
                        .observe_health(key, &mut effects, |transport| {
                            EndpointEventKind::Recovered {
                                endpoint: member.into(),
                                transport,
                            }
                        });
                }
            }
            state.health_changed(key, &mut effects);
        }
        effects.run();
    }
}

pub(in crate::pool::scheduler) enum FailureSource {
    Candidate(PhysicalId),
    #[cfg(any(
        all(test, any(feature = "tokio", feature = "smol", feature = "compio")),
        feature = "__fuzz"
    ))]
    Member(PoolMember),
}

impl<B> Scheduler<PooledConnection<B>> {
    pub(in crate::pool::scheduler) fn failed(
        &self,
        key: &PoolKey,
        source: FailureSource,
        owner: Option<PhysicalId>,
        cause: Failure,
    ) {
        let mut effects = Effects::default();
        let mut retired = Vec::new();
        {
            let mut state = self.lock_state();
            let now = state.now();
            let member = match source {
                FailureSource::Candidate(id) => state
                    .physical
                    .get(&id)
                    .filter(|record| !record.withdrawn)
                    .and_then(|record| record.member),
                #[cfg(any(
                    all(test, any(feature = "tokio", feature = "smol", feature = "compio")),
                    feature = "__fuzz"
                ))]
                FailureSource::Member(member) => Some(member),
            };
            if let Some(member) = member {
                match state.members.failed(key, member, cause, owner, now) {
                    FailureOutcome::NoAction => return,
                    FailureOutcome::Extended => {}
                    FailureOutcome::Isolated(reason) => {
                        state
                            .members
                            .observe_health(key, &mut effects, |transport| {
                                EndpointEventKind::Isolated {
                                    endpoint: member.into(),
                                    transport,
                                    reason: reason.into(),
                                }
                            });
                    }
                }
                // Cached senders and unclaimed offers cannot keep a healthy
                // backup or the later recovery out of a capped route.
                state.drain_members(
                    &key.origin,
                    Some((member, key)),
                    self,
                    &mut retired,
                    &mut effects,
                );
                state.health_changed(key, &mut effects);
            }
        }
        effects.run();
        for entry in retired {
            entry.dispose();
        }
    }
}

impl<T> State<T> {
    fn health_changed(&mut self, key: &PoolKey, effects: &mut Effects<T>) {
        let capacity = CapacityKey::from(key);
        effects.extend_notify(self.dial_capacity.remove(&capacity));
        // Joining a recovery does not opt a caller into ordinary queueing.
        // If the first exchange uses the only slot, even followers without
        // an immediate assignment must recheck their admission policy.
        for id in self.waiting.get(&capacity).into_iter().flatten() {
            if let Some(waiter) = self.waiters.get_mut(id)
                && waiter.balance.is_some()
                && let Some(waker) = waiter.waker.take()
            {
                effects.push_wake(waker);
            }
        }
        effects.insert_changed(capacity);
        self.schedule(self.now(), effects);
    }
}
