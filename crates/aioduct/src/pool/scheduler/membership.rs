//! Direct TCP and QUIC reuse the same origin membership. It never partitions
//! the physical limit, idle retention, waiter budget or FIFO.

mod balance;
#[cfg(feature = "__fuzz")]
pub(crate) mod isolation;
#[cfg(not(feature = "__fuzz"))]
mod isolation;
#[cfg(feature = "__fuzz")]
pub(crate) mod machine;
#[cfg(not(feature = "__fuzz"))]
mod machine;
mod observation;

use std::collections::HashMap;
use std::mem;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use http::Version;
#[cfg(all(feature = "http3", feature = "rustls"))]
use http::uri::Scheme;

use super::{
    Acquire, AcquireRejection, CapacityKey, Effects, HttpUse, MemberLoad, Phase, Scheduler, State,
    WaiterId,
};
use crate::core::time::MonoTime;
#[cfg(any(test, feature = "__fuzz"))]
use crate::endpoint_discovery::membership::Member;
use crate::endpoint_discovery::membership::Membership;
use crate::observer::{EndpointEventKind, EndpointEvents, EndpointSubscription, TransportKind};
use crate::pool::{
    ConnectionPool, PoolKey, PoolOrigin, PoolShared, PooledConnection, ProxyRoute, RetiredIdle,
};
use crate::{AddressFamily, ClientSideLoadBalancingConfig};
pub(super) use balance::Candidates;
pub(in crate::pool) use isolation::Recovery;
pub(super) use isolation::{Eligibility, Failure, FailureSource};
pub(super) use machine::DialOutcome;
pub(in crate::pool) use machine::PoolMember;
use machine::{
    DialHistory, MembershipMachine, PublishOutcome, PublishedMember, SelectionFilter, WaiterRecheck,
};

/// One direct acquisition, including any FIFO tickets it needs after a
/// handshake failure. The first failure or cancelled dial allocates the history.
#[derive(Clone, Default)]
pub(crate) struct TriedMembers(Option<Arc<DialHistory>>);

impl TriedMembers {
    fn as_history(&self) -> Option<&DialHistory> {
        self.0.as_deref()
    }

    #[cfg(test)]
    pub(super) fn allows(&self, member: PoolMember) -> bool {
        self.0.as_ref().is_none_or(|history| history.allows(member))
    }

    pub(super) fn last_handoff(&self) -> Option<MonoTime> {
        self.0.as_ref()?.last_handoff()
    }

    pub(super) fn setup_failed(&mut self, member: PoolMember, handoff: MonoTime) {
        Arc::make_mut(self.0.get_or_insert_default()).setup_failed(member, handoff);
    }

    // If the second dial is interrupted by a stale cutoff, renewing the
    // same generation must not grant a third invocation.
    pub(super) fn consume_redial(&mut self, member: PoolMember) {
        if let Some(history) = &mut self.0 {
            Arc::make_mut(history).consume_redial(member);
        }
    }

    // Only a cancelled loser gets a second dial. Any second outcome
    // exhausts that generation for this acquisition.
    pub(super) fn record(&mut self, member: PoolMember, outcome: DialOutcome) {
        Arc::make_mut(self.0.get_or_insert_default()).record(member, outcome);
    }
}

/// Endpoint history for configured retries of the same finalized hop.
/// Keep the most recent selection inline until a retry is actually approved.
#[derive(Clone, Debug, Default)]
pub(crate) struct RetryPeers {
    previous: RecoveryPeers,
    last: Option<(PoolMember, TransportKind)>,
}

impl RetryPeers {
    pub(crate) fn previous(&self) -> RecoveryPeers {
        self.previous.clone()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.last.is_none() && self.previous.0.is_none()
    }

    pub(crate) fn sending<B>(&mut self, conn: &PooledConnection<B>, prior: &mut RecoveryPeers) {
        // Digest can send again within one configured attempt. Keep the
        // challenge sender for later retries without steering authentication
        // away from it. Transport recovery already recorded its sender.
        if let Some(last) = self.last {
            prior.insert(last);
            self.previous = prior.clone();
        }
        self.last = peer(conn);
    }

    pub(crate) fn advance(&mut self) {
        if let Some(peer) = self.last.take() {
            self.previous.insert(peer);
        }
    }
}

fn peer<B>(conn: &PooledConnection<B>) -> Option<(PoolMember, TransportKind)> {
    let member = conn.member?;
    let transport = if conn.version() == Version::HTTP_3 {
        TransportKind::Quic
    } else {
        TransportKind::Tcp
    };
    Some((member, transport))
}

/// Soft preferences for the same direct route. The replay owner, FIFO ticket
/// and dial race share the history only when there is an earlier attempt.
#[derive(Clone, Debug, Default)]
pub(crate) struct RecoveryPeers(Option<Arc<[(PoolMember, TransportKind)]>>);

impl RecoveryPeers {
    pub(crate) fn record<B>(&mut self, conn: &PooledConnection<B>) {
        if let Some(peer) = peer(conn) {
            self.insert(peer);
        }
    }

    fn insert(&mut self, peer: (PoolMember, TransportKind)) {
        let previous = self.0.as_deref().unwrap_or_default();
        if !previous.contains(&peer) {
            self.0 = Some(previous.iter().copied().chain([peer]).collect());
        }
    }

    fn as_slice(&self) -> &[(PoolMember, TransportKind)] {
        self.0.as_deref().unwrap_or(&[])
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn recovering_quic(&self) -> bool {
        self.0.as_ref().is_some_and(|peers| {
            peers
                .iter()
                .any(|(_, transport)| *transport == TransportKind::Quic)
        })
    }

    pub(super) fn contains(&self, key: &PoolKey, member: PoolMember) -> bool {
        self.as_slice().contains(&(member, key.transport()))
    }
}

#[derive(Clone)]
pub(in crate::pool) struct Balance {
    pub(in crate::pool) recovery_peers: RecoveryPeers,
    pub(in crate::pool) family: AddressFamily,
    pub(in crate::pool) tried: TriedMembers,
}

impl Balance {
    fn as_filter(&self) -> SelectionFilter<'_> {
        SelectionFilter {
            family: self.family,
            tried: self.tried.as_history(),
            recovery_peers: self.recovery_peers.as_slice(),
        }
    }
}

impl PoolKey {
    fn transport(&self) -> TransportKind {
        if self.h3_endpoint.is_some() {
            TransportKind::Quic
        } else {
            TransportKind::Tcp
        }
    }
}

#[derive(Default)]
pub(super) struct PoolMembership {
    by_origin: HashMap<PoolOrigin, OriginView>,
    // Lazily sampled on the first non-empty managed origin publication so
    // building a client never eagerly consumes entropy.
    rank_seed: Option<u64>,
    // Subscription is fixed at build time. Skip the extra origin lookup
    // entirely on the unobserved claim path.
    pub(super) observing: bool,
}

struct OriginView {
    machine: MembershipMachine<MemberLoad>,
    events: Option<Arc<EndpointEvents>>,
}

impl PoolMembership {
    fn is_managed(key: &PoolKey) -> bool {
        if key.proxy_route != ProxyRoute::DIRECT || key.forced_addr.is_some() {
            return false;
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
                return false;
            }
            #[cfg(not(all(feature = "http3", feature = "rustls")))]
            return false;
        }
        true
    }

    fn view(&self, key: &PoolKey) -> Option<&OriginView> {
        Self::is_managed(key)
            .then(|| self.by_origin.get(&key.origin))
            .flatten()
    }

    fn view_mut(&mut self, key: &PoolKey) -> Option<&mut OriginView> {
        Self::is_managed(key)
            .then(|| self.by_origin.get_mut(&key.origin))
            .flatten()
    }

    // An assignment, a dial reservation and an eligibility check can all be
    // revoked. Only a claimed sender or the winner of setup reaches here.
    pub(in crate::pool::scheduler) fn claimed<T>(
        &mut self,
        key: &PoolKey,
        member: PoolMember,
        claimed_at: MonoTime,
        effects: &mut Effects<T>,
    ) {
        if self.observing
            && let Some(view) = self.by_origin.get_mut(&key.origin)
            && let Some(change) = view.machine.claimed(member, claimed_at)
            && let Some(events) = &view.events
        {
            effects.push_endpoint(events.record(change));
        }
    }

    pub(super) fn observe_health<T>(
        &self,
        key: &PoolKey,
        effects: &mut Effects<T>,
        change: impl FnOnce(TransportKind) -> EndpointEventKind,
    ) {
        if self.observing
            && let Some(events) = self.view(key).and_then(|view| view.events.as_ref())
        {
            effects.push_endpoint(events.record(change(key.transport())));
        }
    }

    pub(super) fn record_h1(&mut self, key: &PoolKey, member: PoolMember, next_id: WaiterId) {
        if let Some(view) = self.by_origin.get_mut(&key.origin) {
            view.machine.record_h1(member, key.protocol, next_id);
        }
    }

    pub(super) fn h1_peer(
        &self,
        key: &PoolKey,
        member: PoolMember,
        ticket: WaiterId,
    ) -> Option<SocketAddr> {
        self.view(key)?
            .machine
            .h1_peer(key.transport(), member, key.protocol, ticket)
    }

    // Membership controls retention. Staleness only suspends new claims:
    // reconfirmation can make the existing sender eligible again.
    pub(super) fn current_member(&self, key: &PoolKey, member: Option<PoolMember>) -> bool {
        member.is_none_or(|member| {
            self.view(key)
                .is_some_and(|view| view.machine.contains(member))
        })
    }

    pub(super) fn claim_window(
        &self,
        key: &PoolKey,
        member: PoolMember,
        now: MonoTime,
    ) -> Result<Option<MonoTime>, AcquireRejection> {
        self.view(key)
            .ok_or(AcquireRejection::Withdrawn)?
            .machine
            .claim_window(key.transport(), member, now)
    }

    // Recovering members admit a waiting ticket but no competing setup or
    // stream claim. Due members require a fresh physical reservation.
    fn admission_window(
        &self,
        key: &PoolKey,
        member: PoolMember,
        now: MonoTime,
    ) -> Result<Option<MonoTime>, AcquireRejection> {
        self.view(key)
            .ok_or(AcquireRejection::Withdrawn)?
            .machine
            .admission_window(key.transport(), member, now)
    }

    // A withdrawn QUIC dial must free its own slot for a due recovery,
    // even though a due member cannot join a race as a backup.
    pub(in crate::pool::scheduler) fn can_redial(&self, key: &PoolKey, now: MonoTime) -> bool {
        self.view(key)
            .is_some_and(|view| view.machine.can_redial(key.transport(), now))
    }

    pub(super) fn first_eligible(&self, key: &PoolKey, now: MonoTime) -> Option<PoolMember> {
        self.view(key)?.machine.first_eligible(key.transport(), now)
    }
}

impl<T> Acquire<T> {
    /// The scheduler just rechecked all older tickets and this ticket's
    /// offer. Only a new arrival needs a fresh selection here.
    pub(super) fn member_window(
        &mut self,
        state: &mut State<T>,
        capacity: &CapacityKey,
        now: MonoTime,
        auto_h1: Option<&PoolKey>,
    ) -> Result<Option<MonoTime>, AcquireRejection> {
        if self.ticket.is_none()
            && let Some(balance) = &self.balance
        {
            self.member = Some(state.select_member(
                &self.key,
                capacity,
                balance,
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
                .ok_or(AcquireRejection::Timeout)?
                .member
                .unwrap_or(selected)
        } else {
            selected
        };
        self.member = Some(member);
        let window = state.members.admission_window(&self.key, member, now);
        // If the previous member disappeared and schedule could find no
        // replacement, distinguish stale permissions from isolation.
        if let Some(balance) = &self.balance
            && window.is_err()
            && let Some(view) = state.members.view(&self.key)
        {
            return Err(view.machine.unavailable(
                self.key.transport(),
                balance.family,
                balance.tried.as_history(),
                now,
            ));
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
        now: MonoTime,
        effects: &mut Effects<T>,
    ) -> bool {
        let waiter = &self.waiters[&id];
        let Some(member) = waiter.member else {
            return true;
        };
        let outcome = self
            .members
            .view(&waiter.key)
            .map_or(WaiterRecheck::Drop, |view| {
                view.machine.recheck_waiter(
                    waiter.key.transport(),
                    member,
                    waiter.assignment.as_ref().map(super::Assignment::id),
                    waiter.balance.as_ref().map(Balance::as_filter),
                    now,
                )
            });
        let replacement = match outcome {
            WaiterRecheck::Keep => return true,
            WaiterRecheck::Retarget(next) => Some(next),
            WaiterRecheck::Drop => None,
        };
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
    pool: Weak<PoolShared<B>>,
    origin: PoolOrigin,
    events: Option<Arc<EndpointEvents>>,
}

impl<B> ConnectionPool<B> {
    pub(crate) fn member_publisher(&self, origin: &PoolOrigin) -> MemberPublisher<B> {
        MemberPublisher {
            pool: Arc::downgrade(&self.inner),
            origin: origin.clone(),
            events: None,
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

    pub(crate) fn observe(mut self, subscription: Option<&EndpointSubscription>) -> Self {
        self.events = subscription.map(|subscription| {
            let origin = format!("{}://{}", self.origin.scheme, self.origin.authority());
            Arc::new(EndpointEvents::new(subscription.clone(), origin))
        });
        self
    }

    pub(crate) fn events(&self) -> Option<&Arc<EndpointEvents>> {
        self.events.as_ref()
    }

    pub(crate) fn publish_view(
        &self,
        table: &Membership,
        config: &ClientSideLoadBalancingConfig,
    ) -> Publication<B> {
        if self.pool.strong_count() == 0 {
            return Publication::empty();
        }
        if let Some(events) = self.events() {
            let members = table.admissions(config).zip(table.freshness(config)).map(
                |((member, until), (fresh_member, due))| {
                    debug_assert_eq!(PoolMember::from(member), PoolMember::from(fresh_member));
                    PublishedMember {
                        member: PoolMember::from(member),
                        until,
                        fresh_until: Some(due),
                    }
                },
            );
            self.publish_inner(members, Some(events))
        } else {
            let members = table
                .admissions(config)
                .map(|(member, until)| PublishedMember {
                    member: PoolMember::from(member),
                    until,
                    fresh_until: None,
                });
            self.publish_inner(members, None)
        }
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn publish<'a>(
        &self,
        members: impl Iterator<Item = (&'a Member, Option<MonoTime>)>,
    ) -> Publication<B> {
        if self.pool.strong_count() == 0 {
            return Publication::empty();
        }
        let published = members.map(|(member, until)| PublishedMember {
            member: PoolMember::from(member),
            until,
            fresh_until: None,
        });
        self.publish_inner(published, None)
    }

    /// Serialize publication with checkout and claim. Run the returned effects
    /// after releasing the discovery lock, including any final pool drop.
    fn publish_inner(
        &self,
        members: impl IntoIterator<Item = PublishedMember>,
        events: Option<&Arc<EndpointEvents>>,
    ) -> Publication<B> {
        if self.pool.strong_count() == 0 {
            return Publication::empty();
        }
        let published: Vec<PublishedMember> = members.into_iter().collect();
        let origin = &self.origin;
        let pool = self.pool.upgrade();
        let mut effects = Effects::default();
        let mut retired = Vec::new();
        if let Some(pool) = &pool {
            let mut inner = pool.lock().unwrap_or_else(|e| e.into_inner());
            let inner = &mut *inner;
            let scheduler = &inner.physical;
            let mut state = scheduler.lock_state();
            let now = state.now();
            let observed = events.is_some();
            let outcome = if let Some(view) = state.members.by_origin.get_mut(origin) {
                let mut outcome = view.machine.publish(published, observed, now);
                if let Some(events) = events {
                    for change in mem::take(&mut outcome.events) {
                        effects.push_endpoint(events.record(change));
                    }
                    view.events = Some(events.clone());
                }
                if outcome.empty {
                    state.members.by_origin.remove(origin);
                }
                Some(outcome)
            } else if published.is_empty() {
                None
            } else {
                let rank_seed = *state
                    .members
                    .rank_seed
                    .get_or_insert_with(crate::entropy::non_crypto_jitter_u64);
                let mut machine = MembershipMachine::new(rank_seed);
                let mut outcome = machine.publish(published, observed, now);
                if let Some(events) = events {
                    for change in mem::take(&mut outcome.events) {
                        effects.push_endpoint(events.record(change));
                    }
                }
                if !outcome.empty {
                    state.members.by_origin.insert(
                        origin.clone(),
                        OriginView {
                            machine,
                            events: events.cloned(),
                        },
                    );
                }
                Some(outcome)
            };
            if let Some(outcome) = outcome {
                if observed && !outcome.empty {
                    state.members.observing = true;
                }
                if outcome.changed {
                    // Later candidates wait outside the FIFO. Re-arm their
                    // timers on shorter cutoffs even if capacity did not change.
                    if (outcome.withdrawn || outcome.shortened) && !state.dial_capacity.is_empty() {
                        let capacity = CapacityKey {
                            origin: origin.clone(),
                            route: ProxyRoute::DIRECT,
                            forced_addr: None,
                            endpoint: None,
                            tcp_target: None,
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
                    if outcome.withdrawn {
                        state.drain_members(origin, None, scheduler, &mut retired, &mut effects);
                    }
                    // A ticket may still be parked across an empty view.
                    state.refresh_tickets(origin, &outcome, now, &mut effects);
                }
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
    pool: Option<Arc<PoolShared<B>>>,
}

impl<B> Publication<B> {
    fn empty() -> Self {
        Self {
            effects: Effects::default(),
            retired: Vec::new(),
            pool: None,
        }
    }

    pub(crate) fn run(self) {
        self.effects.run();
        for entry in self.retired {
            entry.dispose();
        }
        drop(self.pool);
    }
}

impl<B> State<PooledConnection<B>> {
    // A DNS withdrawal covers both transports. Passive isolation affects
    // just one transport of one generation. Managed senders never enter
    // the cross-origin SAN index.
    fn drain_members(
        &mut self,
        origin: &PoolOrigin,
        isolated: Option<(PoolMember, &PoolKey)>,
        scheduler: &Scheduler<PooledConnection<B>>,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        let current = self.members.by_origin.get(origin);
        let removed = |member: Option<PoolMember>, endpoint: Option<&(String, u16)>| {
            member.is_some_and(|id| match isolated {
                Some((target, key)) => id == target && endpoint == key.h3_endpoint.as_ref(),
                None => !current.is_some_and(|view| view.machine.contains(id)),
            })
        };
        self.negotiating.retain(|(key, member), _| {
            &key.origin != origin || !removed(*member, key.endpoint.as_ref())
        });
        for (key, queue) in &mut self.cached {
            if &key.origin != origin {
                continue;
            }
            for _ in 0..queue.len() {
                let Some(entry) = queue.pop_front() else {
                    break;
                };
                if removed(entry.connection.member, key.h3_endpoint.as_ref()) {
                    retired.push(RetiredIdle::new(entry.connection, scheduler));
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
                (&record.capacity.origin == origin
                    && removed(record.member, record.capacity.endpoint.as_ref()))
                .then_some(id)
            })
            .collect();
        for id in ids {
            let Some(record) = self.physical.get_mut(&id) else {
                continue;
            };
            // Even a closing dial can have a pending setup result. Do not
            // apply it to a later recovery of this same DNS generation.
            record.withdrawn = true;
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
        outcome: &PublishOutcome,
        now: MonoTime,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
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
            if !outcome.should_wake_waiter(
                member,
                waiter.balance.is_some(),
                waiter.assignment.is_some(),
            ) {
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
