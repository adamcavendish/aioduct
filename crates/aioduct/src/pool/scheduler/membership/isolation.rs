//! Passive health is local to the client's origin, member generation and
//! transport. DNS publication can renew an existing permit without releasing
//! a recovery dial. No timer or background probe owns a connection slot.

mod machine;

use super::{Permit, PoolMember, PoolMembership};
use crate::core::time::MonoTime;
use crate::observer::{EndpointEventKind, EndpointIsolationReason};
use crate::pool::scheduler::{
    AcquireRejection, CapacityKey, Effects, PhysicalId, Scheduler, State,
};
use crate::pool::{PoolKey, PooledConnection};
pub(super) use machine::IsolationMachine;
pub(in crate::pool::scheduler) use machine::{Eligibility, Failure};
use machine::{FailureOutcome, RecoveryOutcome};

impl From<Failure> for EndpointIsolationReason {
    fn from(cause: Failure) -> Self {
        match cause {
            Failure::Transport => Self::Transport,
            #[cfg(any(feature = "rustls", test, feature = "__fuzz"))]
            Failure::Identity => Self::Identity,
        }
    }
}

impl Permit {
    pub(super) fn eligibility(&self, key: &PoolKey, now: MonoTime) -> Eligibility {
        self.health.eligibility(key.transport(), now)
    }
}

impl PoolMembership {
    fn health_mut(&mut self, key: &PoolKey, member: PoolMember) -> Option<&mut IsolationMachine> {
        self.by_origin
            .get_mut(&key.origin)?
            .permits
            .get_mut(&member)
            .map(|permit| &mut permit.health)
    }

    pub(in crate::pool::scheduler) fn eligibility(
        &self,
        key: &PoolKey,
        member: PoolMember,
        now: MonoTime,
    ) -> Eligibility {
        self.view(key)
            .and_then(|view| view.permits.get(&member))
            .map_or(Eligibility::Cooling, |permit| permit.eligibility(key, now))
    }

    pub(in crate::pool::scheduler) fn setup_window(
        &self,
        key: &PoolKey,
        member: PoolMember,
        now: MonoTime,
        owner: Option<PhysicalId>,
    ) -> Result<Option<MonoTime>, AcquireRejection> {
        let permit = self.permit(key, member, now)?;
        if permit.eligibility(key, now).allows_setup(owner) {
            Ok(permit.until)
        } else {
            Err(AcquireRejection::Isolated)
        }
    }

    pub(in crate::pool::scheduler) fn start_recovery(
        &mut self,
        key: &PoolKey,
        member: PoolMember,
        id: PhysicalId,
        now: MonoTime,
    ) -> bool {
        self.health_mut(key, member)
            .is_some_and(|health| health.start_recovery(key.transport(), id, now))
    }

    pub(in crate::pool::scheduler) fn finish_recovery(
        &mut self,
        key: &PoolKey,
        member: PoolMember,
        id: PhysicalId,
        winner: Option<PoolMember>,
    ) -> RecoveryOutcome {
        let Some(health) = self.health_mut(key, member) else {
            return RecoveryOutcome::Ignored;
        };
        health.finish_recovery(key.transport(), id, winner == Some(member))
    }

    pub(in crate::pool::scheduler) fn connected(&mut self, key: &PoolKey, member: PoolMember) {
        if let Some(health) = self.health_mut(key, member) {
            health.connected(key.transport());
        }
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
            if let Some(member) = member
                && state.members.permit(key, member, now).is_ok()
                && let Some(health) = state.members.health_mut(key, member)
            {
                match health.failed(key.transport(), cause, owner, now) {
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
