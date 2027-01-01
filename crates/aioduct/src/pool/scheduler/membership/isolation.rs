//! Passive health is local to the client's origin, member generation and
//! transport. DNS publication can renew an existing permit without releasing
//! a recovery dial. No timer or background probe owns a connection slot.

use std::time::Duration;

use super::{Permit, PoolMember, PoolMembership};
use crate::core::time::MonoTime;
use crate::observer::{EndpointEventKind, EndpointIsolationReason};
use crate::pool::scheduler::{
    AcquireRejection, CapacityKey, Effects, PhysicalId, Scheduler, State,
};
use crate::pool::{PoolKey, PooledConnection};

const INITIAL: Duration = Duration::from_millis(250);
const LIMIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Default)]
pub(super) struct Health {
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::pool::scheduler) enum Eligibility {
    Ready,
    Cooling,
    Due(MonoTime),
    Recovering(PhysicalId),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::pool::scheduler) enum Failure {
    Transport,
    #[cfg(any(feature = "rustls", test, feature = "__fuzz"))]
    Identity,
}

impl Passive {
    fn eligibility(self, now: MonoTime) -> Eligibility {
        match self {
            Self::Healthy | Self::Suspect => Eligibility::Ready,
            Self::Isolated {
                owner: Some(id), ..
            } => Eligibility::Recovering(id),
            Self::Isolated { until, .. } if now >= until => Eligibility::Due(until),
            Self::Isolated { .. } => Eligibility::Cooling,
        }
    }

    // Only the owner can extend a cooldown. Concurrent failures from the
    // previous cohort must not advance backoff or steal a recovery.
    fn failed(&mut self, cause: Failure, owner: Option<PhysicalId>, now: MonoTime) -> bool {
        let delay = match *self {
            Self::Healthy if cause == Failure::Transport => {
                *self = Self::Suspect;
                return false;
            }
            Self::Healthy | Self::Suspect => INITIAL,
            Self::Isolated {
                owner: Some(id),
                delay,
                ..
            } if Some(id) == owner => (delay * 2).min(LIMIT),
            Self::Isolated { .. } => return false,
        };
        *self = Self::Isolated {
            until: now.saturating_add(delay),
            delay,
            owner: None,
        };
        true
    }
}

impl Permit {
    fn passive(&mut self, key: &PoolKey) -> &mut Passive {
        if key.h3_endpoint.is_some() {
            &mut self.health.quic
        } else {
            &mut self.health.tcp
        }
    }

    pub(super) fn eligibility(&self, key: &PoolKey, now: MonoTime) -> Eligibility {
        if key.h3_endpoint.is_some() {
            self.health.quic
        } else {
            self.health.tcp
        }
        .eligibility(now)
    }
}

impl PoolMembership {
    fn passive(&mut self, key: &PoolKey, member: PoolMember) -> Option<&mut Passive> {
        Some(
            self.by_origin
                .get_mut(&key.origin)?
                .permits
                .get_mut(&member)?
                .passive(key),
        )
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
        match permit.eligibility(key, now) {
            Eligibility::Ready => Ok(permit.until),
            Eligibility::Recovering(id) if Some(id) == owner => Ok(permit.until),
            _ => Err(AcquireRejection::Isolated),
        }
    }

    pub(in crate::pool::scheduler) fn start_recovery(
        &mut self,
        key: &PoolKey,
        member: PoolMember,
        id: PhysicalId,
    ) {
        if let Some(Passive::Isolated { owner, .. }) = self.passive(key, member) {
            *owner = Some(id);
        }
    }

    pub(in crate::pool::scheduler) fn cancel_recovery(
        &mut self,
        key: &PoolKey,
        member: PoolMember,
        id: PhysicalId,
    ) -> bool {
        if let Some(Passive::Isolated { owner, .. }) = self.passive(key, member)
            && *owner == Some(id)
        {
            *owner = None;
            return true;
        }
        false
    }

    pub(in crate::pool::scheduler) fn connected(&mut self, key: &PoolKey, member: PoolMember) {
        if let Some(health @ Passive::Suspect) = self.passive(key, member) {
            *health = Passive::Healthy;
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
            if !state.members.cancel_recovery(key, member, id) {
                return;
            }
            if winner == Some(member)
                && let Some(health) = state.members.passive(key, member)
            {
                *health = Passive::Healthy;
                state
                    .members
                    .observe_health(key, &mut effects, |transport| {
                        EndpointEventKind::Recovered {
                            endpoint: member.into(),
                            transport,
                        }
                    });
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
                && state.members.setup_window(key, member, now, owner).is_ok()
                && let Some(health) = state.members.passive(key, member)
            {
                let entering = !matches!(health, Passive::Isolated { .. });
                if !health.failed(cause, owner, now) {
                    return;
                }
                if entering {
                    state
                        .members
                        .observe_health(key, &mut effects, |transport| {
                            EndpointEventKind::Isolated {
                                endpoint: member.into(),
                                transport,
                                reason: match cause {
                                    Failure::Transport => EndpointIsolationReason::Transport,
                                    #[cfg(any(feature = "rustls", test, feature = "__fuzz"))]
                                    Failure::Identity => EndpointIsolationReason::Identity,
                                },
                            }
                        });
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consecutive_failures_back_off_only_after_the_recovery_owner_fails() {
        let mut now = MonoTime::ZERO;
        let mut health = Passive::default();
        assert!(!health.failed(Failure::Transport, None, now));
        assert!(health.failed(Failure::Transport, None, now));
        for delay in [250, 500, 1000, 2000, 4000, 5000, 5000] {
            let end = now.plus(Duration::from_millis(delay));
            assert!(matches!(
                health.eligibility(end.minus(Duration::from_nanos(1))),
                Eligibility::Cooling
            ));
            assert!(matches!(health.eligibility(end), Eligibility::Due(t) if t == end));
            let Passive::Isolated { ref mut owner, .. } = health else {
                panic!()
            };
            *owner = Some(PhysicalId(1));
            now = end;
            assert!(!health.failed(Failure::Transport, None, now));
            assert!(!health.failed(Failure::Identity, Some(PhysicalId(2)), now));
            assert!(health.failed(Failure::Transport, Some(PhysicalId(1)), now));
        }
    }

    #[test]
    fn cooldown_near_mono_time_max_saturates_without_immediate_bypass() {
        let near_max = MonoTime::MAX.minus(Duration::from_millis(10));
        let mut health = Passive::default();
        assert!(health.failed(Failure::Identity, None, near_max));
        // Saturated cooldown must remain Cooling until MonoTime::MAX rather
        // than falling back to `now` and bypassing isolation immediately.
        assert!(matches!(health.eligibility(near_max), Eligibility::Cooling));
        assert!(matches!(
            health.eligibility(MonoTime::MAX.minus(Duration::from_nanos(1))),
            Eligibility::Cooling
        ));
        assert!(matches!(
            health.eligibility(MonoTime::MAX),
            Eligibility::Due(t) if t == MonoTime::MAX
        ));

        // Failing at exact MonoTime::MAX saturates without panicking.
        let mut at_max = Passive::default();
        assert!(at_max.failed(Failure::Identity, None, MonoTime::MAX));
        assert!(matches!(
            at_max.eligibility(MonoTime::MAX),
            Eligibility::Due(t) if t == MonoTime::MAX
        ));
    }
}
