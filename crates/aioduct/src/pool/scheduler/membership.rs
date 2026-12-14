//! TCP membership is a reuse constraint inside a route. It never partitions
//! the physical limit, idle retention, waiter budget or FIFO.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use super::{AcquireError, CapacityKey, Effects, HttpUse, Phase, Scheduler, State, WaiterId};
use crate::endpoint_discovery::membership::Member;
use crate::pool::{
    ConnectionPool, PoolInner, PoolKey, PoolOrigin, PooledConnection, ProxyRoute, RetiredIdle,
    SanIndex,
};

/// DNS source families can change while the same transport stays eligible.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in crate::pool) struct TcpMember {
    pub(super) address: SocketAddr,
    generation: u64,
}

impl From<&Member> for TcpMember {
    fn from(member: &Member) -> Self {
        Self {
            address: member.address,
            generation: member.generation,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Permit {
    position: usize,
    until: Option<Instant>,
}

impl Permit {
    fn valid(self, now: Instant) -> bool {
        self.until.is_none_or(|end| now < end)
    }

    fn shortens(self, previous: Self) -> bool {
        self.until
            .is_some_and(|end| previous.until.is_none_or(|old| end < old))
    }
}

#[derive(Default)]
pub(super) struct TcpMembership {
    by_origin: HashMap<PoolOrigin, HashMap<TcpMember, Permit>>,
}

impl TcpMembership {
    fn view(&self, key: &PoolKey) -> Option<&HashMap<TcpMember, Permit>> {
        if key.proxy_route != ProxyRoute::DIRECT
            || key.forced_addr.is_some()
            || key.h3_endpoint.is_some()
        {
            return None;
        }
        self.by_origin.get(&key.origin)
    }

    // Membership controls retention. Staleness only suspends new claims:
    // reconfirmation can make the existing sender eligible again.
    pub(super) fn current_member(&self, key: &PoolKey, member: Option<TcpMember>) -> bool {
        member.is_none_or(|member| {
            self.view(key)
                .is_some_and(|view| view.contains_key(&member))
        })
    }

    pub(super) fn claim_window(
        &self,
        key: &PoolKey,
        member: TcpMember,
        now: Instant,
    ) -> Result<Option<Instant>, AcquireError> {
        let permit = self
            .view(key)
            .and_then(|view| view.get(&member))
            .ok_or(AcquireError::Withdrawn)?;
        if !permit.valid(now) {
            return Err(AcquireError::Stale);
        }
        Ok(permit.until)
    }

    pub(super) fn first_eligible(&self, key: &PoolKey, now: Instant) -> Option<TcpMember> {
        self.view(key)?
            .iter()
            .filter(|(_, permit)| permit.valid(now))
            .min_by_key(|(_, permit)| permit.position)
            .map(|(member, _)| *member)
    }
}

impl<T> State<T> {
    // An offer carries no right to the transport. Keep this ticket in place
    // while returning the old offer and scheduling the first eligible member.
    pub(super) fn recheck_waiter(
        &mut self,
        id: WaiterId,
        now: Instant,
        effects: &mut Effects<T>,
    ) -> bool {
        let waiter = &self.waiters[&id];
        let Some(member) = waiter.member else {
            return true;
        };
        if self.members.claim_window(&waiter.key, member, now).is_ok() {
            return true;
        }
        let replacement = self.members.first_eligible(&waiter.key, now);
        let waiter = self
            .waiters
            .get_mut(&id)
            .unwrap_or_else(|| unreachable!("registered ticket"));
        waiter.h1_peer = None;
        waiter.needs_slot = false;
        if let Some(next) = replacement {
            waiter.member = Some(next);
        }
        if let Some(waker) = waiter.waker.take() {
            effects.wake.push(waker);
        }
        if let Some(assignment) = waiter.assignment.take() {
            self.return_assignment(assignment, effects);
        }
        replacement.is_some()
    }
}

/// A parked resolver must not keep the client's transports alive.
pub(crate) struct TcpPublisher<B> {
    pool: Weak<Mutex<PoolInner<B>>>,
    origin: PoolOrigin,
}

impl<B> ConnectionPool<B> {
    pub(crate) fn tcp_publisher(&self, origin: &PoolOrigin) -> TcpPublisher<B> {
        TcpPublisher {
            pool: Arc::downgrade(&self.inner),
            origin: origin.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) fn publish_tcp_members(&self, origin: &PoolOrigin, members: &[Member]) {
        self.tcp_publisher(origin)
            .publish(members.iter().map(|member| (member, None)))
            .run();
    }
}

impl<B> TcpPublisher<B> {
    pub(crate) fn origin(&self) -> &PoolOrigin {
        &self.origin
    }

    /// Serialize publication with checkout and claim. Run the returned effects
    /// after releasing the discovery lock, including any final pool drop.
    pub(crate) fn publish<'a>(
        &self,
        members: impl Iterator<Item = (&'a Member, Option<Instant>)>,
    ) -> Publication<B> {
        let current = members
            .enumerate()
            .map(|(position, (member, until))| {
                (TcpMember::from(member), Permit { position, until })
            })
            .collect::<HashMap<_, _>>();
        let origin = &self.origin;
        let pool = self.pool.upgrade();
        let mut effects = Effects::default();
        let mut retired = Vec::new();
        if let Some(pool) = &pool {
            let mut inner = pool.lock().unwrap_or_else(|e| e.into_inner());
            let inner = &mut *inner;
            let scheduler = &inner.physical;
            let mut state = scheduler.lock_state();
            let previous = state.members.by_origin.get(origin);
            if previous.map_or(!current.is_empty(), |old| *old != current) {
                // Renewing an unchanged set must not scan the transport
                // registry, touch active streams or disturb idle ordering.
                let mut withdrawn = false;
                let mut shortened = false;
                for (id, old) in previous.into_iter().flatten() {
                    let Some(new) = current.get(id) else {
                        withdrawn = true;
                        break;
                    };
                    shortened |= new.shortens(*old);
                }
                let previous = if current.is_empty() {
                    state.members.by_origin.remove(origin)
                } else {
                    state.members.by_origin.insert(origin.clone(), current)
                };
                // Later candidates wait outside the FIFO. Re-arm their
                // timers on shorter cutoffs even if capacity did not change.
                if (withdrawn || shortened)
                    && !state.dial_capacity.is_empty()
                    && let Some(event) = state.dial_capacity.remove(&CapacityKey {
                        origin: origin.clone(),
                        route: ProxyRoute::DIRECT,
                        forced_addr: None,
                        endpoint: None,
                    })
                {
                    effects.notify.push(event);
                }
                if withdrawn {
                    state.withdraw_members(
                        origin,
                        scheduler,
                        &mut inner.san_index,
                        &mut retired,
                        &mut effects,
                    );
                }
                // A ticket may still be parked across an empty view.
                state.refresh_tickets(origin, previous.as_ref(), &mut effects);
            }
        }
        Publication {
            effects,
            retired,
            pool,
        }
    }
}

#[must_use = "run the publication effects after releasing the discovery lock"]
pub(crate) struct Publication<B> {
    effects: Effects<PooledConnection<B>>,
    retired: Vec<RetiredIdle<B>>,
    pool: Option<Arc<Mutex<PoolInner<B>>>>,
}

impl<B> Publication<B> {
    pub(crate) fn run(self) {
        self.effects.run();
        for entry in self.retired {
            entry.dispose();
        }
        drop(self.pool);
    }
}

impl<B> State<PooledConnection<B>> {
    fn withdraw_members(
        &mut self,
        origin: &PoolOrigin,
        scheduler: &Scheduler<PooledConnection<B>>,
        index: &mut SanIndex,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        let current = self.members.by_origin.get(origin);
        let removed = |member: Option<TcpMember>| {
            member.is_some_and(|id| !current.is_some_and(|set| set.contains_key(&id)))
        };
        self.negotiating
            .retain(|(key, member), _| &key.origin != origin || !removed(*member));
        for (key, queue) in &mut self.cached {
            if &key.origin != origin {
                continue;
            }
            for _ in 0..queue.len() {
                let Some(entry) = queue.pop_front() else {
                    break;
                };
                if removed(entry.connection.member) {
                    retired.push(entry.retire(key, index, scheduler));
                } else {
                    queue.push_back(entry);
                }
            }
        }
        self.cached.retain(|_, queue| !queue.is_empty());
        let ids: Vec<_> = self
            .physical
            .iter()
            .filter_map(|(&id, record)| {
                (&record.capacity.origin == origin && removed(record.member)).then_some(id)
            })
            .collect();
        for id in ids {
            let record = &self.physical[&id];
            if record.phase == Phase::Attached {
                // Claimed work keeps its transport. H1 is rejected on return.
                // Revoke stream offers before scheduling any replacements.
                if let HttpUse::Multiplex(budget) = &record.http {
                    budget.withdraw();
                    self.withdraw_streams(id, effects);
                }
            } else {
                self.retire(id, effects);
            }
        }
    }

    fn refresh_tickets(
        &mut self,
        origin: &PoolOrigin,
        previous: Option<&HashMap<TcpMember, Permit>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        let now = Instant::now();
        let view = self.members.by_origin.get(origin);
        for waiter in self.waiters.values_mut() {
            let Some(member) = waiter.member else {
                continue;
            };
            if &waiter.key.origin != origin {
                continue;
            }
            // A live extension leaves the earlier timer armed. It will
            // recheck the renewed permission without waking the whole FIFO.
            // A stale destination may now have an eligible replacement.
            if let Some(current) = view.and_then(|set| set.get(&member))
                && let Some(old) = previous.and_then(|set| set.get(&member))
                && old.valid(now)
                && !current.shortens(*old)
            {
                continue;
            }
            if let Some(waker) = waiter.waker.take() {
                effects.wake.push(waker);
            }
            effects.changed.insert(CapacityKey::from(&waiter.key));
        }
        self.schedule(now, effects);
    }
}
