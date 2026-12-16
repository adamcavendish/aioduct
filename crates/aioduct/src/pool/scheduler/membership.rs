//! Direct TCP and QUIC reuse the same origin membership. It never partitions
//! the physical limit, idle retention, waiter budget or FIFO.

mod balance;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

#[cfg(all(feature = "http3", feature = "rustls"))]
use http::uri::Scheme;

use super::{
    Acquire, AcquireError, CapacityKey, Effects, HttpUse, Phase, Scheduler, State, WaiterId,
};
use crate::endpoint_discovery::membership::Member;
use crate::pool::{
    ConnectionPool, PoolInner, PoolKey, PoolOrigin, PooledConnection, ProtocolHint, ProxyRoute,
    RetiredIdle, SanIndex,
};
pub(super) use balance::Candidates;
use balance::Slot;

/// DNS source families can change while the same transport stays eligible.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in crate::pool) struct PoolMember {
    pub(super) address: SocketAddr,
    pub(super) generation: u64,
}

impl From<PoolMember> for SocketAddr {
    fn from(member: PoolMember) -> Self {
        member.address
    }
}

impl From<&Member> for PoolMember {
    fn from(member: &Member) -> Self {
        Self {
            address: member.address,
            generation: member.generation,
        }
    }
}

struct Permit {
    position: usize,
    until: Option<Instant>,
    // Only tickets already waiting when this generation negotiated H1
    // can follow that result, even if they were targeting another member.
    h1_followers: Option<(ProtocolHint, WaiterId)>,
    slot: Slot,
}

impl Permit {
    fn valid(&self, now: Instant) -> bool {
        self.until.is_none_or(|end| now < end)
    }

    fn shortens(&self, previous: &Self) -> bool {
        self.until
            .is_some_and(|end| previous.until.is_none_or(|old| end < old))
    }
}

#[derive(Default)]
pub(super) struct PoolMembership {
    by_origin: HashMap<PoolOrigin, View>,
}

struct View {
    permits: HashMap<PoolMember, Permit>,
    after: Option<u64>,
}

impl PoolMembership {
    fn view(&self, key: &PoolKey) -> Option<&View> {
        if key.proxy_route != ProxyRoute::DIRECT || key.forced_addr.is_some() {
            return None;
        }
        // Only an HTTPS service on the original host and port can use this
        // view. An alternate service needs its own discovery authority.
        if key.h3_endpoint.is_some() {
            #[cfg(all(feature = "http3", feature = "rustls"))]
            if key.origin.scheme != Scheme::HTTPS
                || !key
                    .origin
                    .port
                    .is_some_and(|port| key.matches_h3_service(None, port))
            {
                return None;
            }
            #[cfg(not(all(feature = "http3", feature = "rustls")))]
            return None;
        }
        self.by_origin.get(&key.origin)
    }

    pub(super) fn record_h1(&mut self, key: &PoolKey, member: PoolMember, next_id: WaiterId) {
        if let Some(view) = self.by_origin.get_mut(&key.origin)
            && let Some(permit) = view.permits.get_mut(&member)
        {
            permit.h1_followers = Some((key.protocol, next_id));
        }
    }

    pub(super) fn h1_peer(
        &self,
        key: &PoolKey,
        member: PoolMember,
        ticket: WaiterId,
    ) -> Option<SocketAddr> {
        if key.h3_endpoint.is_some() {
            return None;
        }
        let (protocol, end) = self.view(key)?.permits.get(&member)?.h1_followers?;
        (protocol == key.protocol && ticket < end).then_some(member.address)
    }

    // Membership controls retention. Staleness only suspends new claims:
    // reconfirmation can make the existing sender eligible again.
    pub(super) fn current_member(&self, key: &PoolKey, member: Option<PoolMember>) -> bool {
        member.is_none_or(|member| {
            self.view(key)
                .is_some_and(|view| view.permits.contains_key(&member))
        })
    }

    pub(super) fn claim_window(
        &self,
        key: &PoolKey,
        member: PoolMember,
        now: Instant,
    ) -> Result<Option<Instant>, AcquireError> {
        let permit = self
            .view(key)
            .and_then(|view| view.permits.get(&member))
            .ok_or(AcquireError::Withdrawn)?;
        if !permit.valid(now) {
            return Err(AcquireError::Stale);
        }
        Ok(permit.until)
    }

    pub(super) fn first_eligible(&self, key: &PoolKey, now: Instant) -> Option<PoolMember> {
        self.view(key)?
            .permits
            .iter()
            .filter(|(_, permit)| permit.valid(now))
            .min_by_key(|(_, permit)| permit.position)
            .map(|(member, _)| *member)
    }
}

impl<T> Acquire<T> {
    /// The scheduler just rechecked all older tickets and this ticket's
    /// offer. Only a new arrival needs a fresh selection here.
    pub(super) fn member_window(
        &mut self,
        state: &mut State<T>,
        capacity: &CapacityKey,
        now: Instant,
        auto_h1: Option<&PoolKey>,
    ) -> Result<Option<Instant>, AcquireError> {
        if self.ticket.is_none()
            && let Some(family) = self.balance
        {
            self.member = Some(state.select_member(
                &self.key,
                capacity,
                family,
                Candidates::for_request(self.reuse, auto_h1),
                None,
                now,
            )?);
        }
        let Some(selected) = self.member else {
            return Ok(None);
        };
        let member = if let Some(id) = self.ticket {
            state
                .waiters
                .get(&id)
                .ok_or(AcquireError::Timeout)?
                .member
                .unwrap_or(selected)
        } else {
            selected
        };
        let window = state.members.claim_window(&self.key, member, now);
        // If the previous member disappeared and schedule could find no
        // replacement, a remaining nonempty view has expired in full.
        if self.balance.is_some()
            && window == Err(AcquireError::Withdrawn)
            && state.members.view(&self.key).is_some()
        {
            return Err(AcquireError::Stale);
        }
        window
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
            effects.push_wake(waker);
        }
        if let Some(assignment) = waiter.assignment.take() {
            self.return_assignment(assignment, effects);
        }
        replacement.is_some()
    }
}

/// A parked resolver must not keep the client's transports alive.
pub(crate) struct MemberPublisher<B> {
    pool: Weak<Mutex<PoolInner<B>>>,
    origin: PoolOrigin,
}

impl<B> ConnectionPool<B> {
    pub(crate) fn member_publisher(&self, origin: &PoolOrigin) -> MemberPublisher<B> {
        MemberPublisher {
            pool: Arc::downgrade(&self.inner),
            origin: origin.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) fn publish_members(&self, origin: &PoolOrigin, members: &[Member]) {
        self.member_publisher(origin)
            .publish(members.iter().map(|member| (member, None)))
            .run();
    }
}

impl<B> MemberPublisher<B> {
    pub(crate) fn origin(&self) -> &PoolOrigin {
        &self.origin
    }

    /// Serialize publication with checkout and claim. Run the returned effects
    /// after releasing the discovery lock, including any final pool drop.
    pub(crate) fn publish<'a>(
        &self,
        members: impl Iterator<Item = (&'a Member, Option<Instant>)>,
    ) -> Publication<B> {
        let mut current = HashMap::with_capacity(members.size_hint().0);
        for (member, until) in members {
            let position = current.len();
            current.insert(
                PoolMember::from(member),
                Permit {
                    position,
                    until,
                    h1_followers: None,
                    slot: Slot::default(),
                },
            );
        }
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
            let unchanged = previous.is_some_and(|view| {
                view.permits.len() == current.len()
                    && current.iter().all(|(id, new)| {
                        view.permits.get(id).is_some_and(|old| {
                            old.until == new.until && old.position == new.position
                        })
                    })
            });
            if !unchanged && (previous.is_some() || !current.is_empty()) {
                // Renewing an unchanged set must not scan the transport
                // registry, touch active streams or disturb idle ordering.
                let mut withdrawn = false;
                let mut shortened = false;
                for (id, old) in previous.into_iter().flat_map(|view| &view.permits) {
                    let Some(new) = current.get(id) else {
                        withdrawn = true;
                        break;
                    };
                    shortened |= new.shortens(old);
                }
                let previous = if current.is_empty() {
                    state.members.by_origin.remove(origin)
                } else {
                    let view = View::renew(current, previous, state.members.by_origin.hasher());
                    state.members.by_origin.insert(origin.clone(), view)
                };
                // Later candidates wait outside the FIFO. Re-arm their
                // timers on shorter cutoffs even if capacity did not change.
                if (withdrawn || shortened) && !state.dial_capacity.is_empty() {
                    let capacity = CapacityKey {
                        origin: origin.clone(),
                        route: ProxyRoute::DIRECT,
                        forced_addr: None,
                        endpoint: None,
                    };
                    effects.extend_notify(state.dial_capacity.remove(&capacity));
                    #[cfg(all(feature = "http3", feature = "rustls"))]
                    if !state.dial_capacity.is_empty()
                        && origin.scheme == Scheme::HTTPS
                        && let Some(port) = origin.port
                    {
                        let capacity = CapacityKey {
                            endpoint: Some((origin.host.as_cow().into_owned(), port)),
                            ..capacity
                        };
                        effects.extend_notify(state.dial_capacity.remove(&capacity));
                    }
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
                state.refresh_tickets(
                    origin,
                    previous.as_ref().map(|view| &view.permits),
                    &mut effects,
                );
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
        let current = self.members.by_origin.get(origin).map(|view| &view.permits);
        let removed = |member: Option<PoolMember>| {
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
        previous: Option<&HashMap<PoolMember, Permit>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        let now = self.now();
        let view = self.members.by_origin.get(origin).map(|view| &view.permits);
        // A newly usable member can serve a balanced ticket even if its
        // previous destination is still eligible and busy.
        let added = view.is_some_and(|set| {
            set.iter().any(|(id, permit)| {
                permit.valid(now)
                    && !previous
                        .and_then(|old| old.get(id))
                        .is_some_and(|old| old.valid(now))
            })
        });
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
            if !(added && waiter.balance.is_some() && waiter.assignment.is_none())
                && let Some(current) = view.and_then(|set| set.get(&member))
                && let Some(old) = previous.and_then(|set| set.get(&member))
                && old.valid(now)
                && !current.shortens(old)
            {
                continue;
            }
            if let Some(waker) = waiter.waker.take() {
                effects.push_wake(waker);
            }
            effects.insert_changed(CapacityKey::from(&waiter.key));
        }
        self.schedule(now, effects);
    }
}
