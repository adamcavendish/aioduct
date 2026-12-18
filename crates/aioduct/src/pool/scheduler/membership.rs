//! Direct TCP and QUIC reuse the same origin membership. It never partitions
//! the physical limit, idle retention, waiter budget or FIFO.

mod balance;
mod isolation;
mod observation;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use http::Version;
#[cfg(all(feature = "http3", feature = "rustls"))]
use http::uri::Scheme;

use super::{
    Acquire, AcquireRejection, CapacityKey, Effects, HttpUse, Phase, Scheduler, State, WaiterId,
};
use crate::core::time::MonoTime;
use crate::endpoint_discovery::membership::{Member, Membership};
use crate::observer::{
    EndpointEventKind, EndpointEvents, EndpointIdentity, EndpointSubscription, TransportKind,
};
use crate::pool::{
    ConnectionPool, PoolKey, PoolOrigin, PoolShared, PooledConnection, ProtocolHint, ProxyRoute,
    RetiredIdle,
};
use crate::{AddressFamily, ClientSideLoadBalancingConfig};
pub(super) use balance::Candidates;
use balance::Slot;
use isolation::Health;
pub(in crate::pool) use isolation::Recovery;
pub(super) use isolation::{Eligibility, Failure, FailureSource};
use observation::ObservedMember;

/// DNS source families can change while the same transport stays eligible.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in crate::pool) struct PoolMember {
    pub(super) address: SocketAddr,
    pub(super) generation: u64,
}

#[cfg(test)]
impl PoolMember {
    pub(in crate::pool) fn for_test(address: SocketAddr, generation: u64) -> Self {
        Self {
            address,
            generation,
        }
    }
}

impl From<PoolMember> for EndpointIdentity {
    fn from(member: PoolMember) -> Self {
        Self {
            address: member.address,
            generation: member.generation,
        }
    }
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DialOutcome {
    Cancelled,
    Failed,
}

/// One direct acquisition, including any FIFO tickets it needs after a
/// handshake failure. The first failure or cancelled dial allocates the history.
#[derive(Clone, Default)]
pub(crate) struct TriedMembers(Option<Arc<DialHistory>>);

#[derive(Clone, Default)]
struct DialHistory {
    outcomes: HashMap<PoolMember, DialOutcome>,
    last_handoff: Option<MonoTime>,
}

impl TriedMembers {
    pub(super) fn allows(&self, member: PoolMember) -> bool {
        self.0
            .as_ref()
            .and_then(|history| history.outcomes.get(&member))
            != Some(&DialOutcome::Failed)
    }

    pub(super) fn last_handoff(&self) -> Option<MonoTime> {
        self.0.as_ref()?.last_handoff
    }

    pub(super) fn setup_failed(&mut self, member: PoolMember, handoff: MonoTime) {
        let history = Arc::make_mut(self.0.get_or_insert_default());
        history.outcomes.insert(member, DialOutcome::Failed);
        history.last_handoff = Some(handoff);
    }

    // If the second dial is interrupted by a stale cutoff, renewing the
    // same generation must not grant a third invocation.
    pub(super) fn consume_redial(&mut self, member: PoolMember) {
        if self
            .0
            .as_ref()
            .is_some_and(|history| history.outcomes.get(&member) == Some(&DialOutcome::Cancelled))
        {
            self.record(member, DialOutcome::Failed);
        }
    }

    // Only a cancelled loser gets a second dial. Any second outcome
    // exhausts that generation for this acquisition.
    pub(super) fn record(&mut self, member: PoolMember, outcome: DialOutcome) {
        Arc::make_mut(self.0.get_or_insert_default())
            .outcomes
            .entry(member)
            .and_modify(|attempt| *attempt = DialOutcome::Failed)
            .or_insert(outcome);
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

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn recovering_quic(&self) -> bool {
        self.0.as_ref().is_some_and(|peers| {
            peers
                .iter()
                .any(|(_, transport)| *transport == TransportKind::Quic)
        })
    }

    pub(super) fn contains(&self, key: &PoolKey, member: PoolMember) -> bool {
        self.0.as_ref().is_some_and(|peers| {
            let transport = if key.h3_endpoint.is_some() {
                TransportKind::Quic
            } else {
                TransportKind::Tcp
            };
            peers.contains(&(member, transport))
        })
    }
}

#[derive(Clone)]
pub(in crate::pool) struct Balance {
    pub(in crate::pool) recovery_peers: RecoveryPeers,
    pub(in crate::pool) family: AddressFamily,
    pub(in crate::pool) tried: TriedMembers,
}

impl Balance {
    pub(super) fn allows(&self, member: PoolMember) -> bool {
        member.compatible(self.family) && self.tried.allows(member)
    }
}

struct Permit {
    position: usize,
    until: Option<MonoTime>,
    // Only tickets already waiting when this generation negotiated H1
    // can follow that result, even if they were targeting another member.
    h1_followers: Option<(ProtocolHint, WaiterId)>,
    slot: Slot,
    health: Health,
}

impl Permit {
    fn valid(&self, now: MonoTime) -> bool {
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
    // Subscription is fixed at build time. Skip the extra origin lookup
    // entirely on the unobserved claim path.
    pub(super) observing: bool,
}

struct View {
    observation: Option<Observation>,
    permits: HashMap<PoolMember, Permit>,
    after: Option<u64>,
}

// Only subscribed views retain the publication order and the event sink.
struct Observation {
    events: Arc<EndpointEvents>,
    members: Vec<ObservedMember>,
}

impl Observation {
    fn renew<T>(
        &mut self,
        previous: Option<&View>,
        current: &HashMap<PoolMember, Permit>,
        now: MonoTime,
        effects: &mut Effects<T>,
    ) {
        // The maps are lookup indexes only. Number removals in the previous
        // publication order, then additions and recoveries in the new order.
        let prior =
            previous.and_then(|view| Some((&view.permits, &view.observation.as_ref()?.members)));
        if let Some((_, members)) = prior {
            for old in members {
                if !current.contains_key(&old.member) {
                    effects.push_endpoint(
                        self.events
                            .record(EndpointEventKind::MemberRemoved(old.member.into())),
                    );
                }
            }
        }
        for next in &mut self.members {
            let old = prior.and_then(|(permits, members)| {
                let position = permits.get(&next.member)?.position;
                Some(&members[position])
            });
            if let Some(change) = next.renew(old, now) {
                effects.push_endpoint(self.events.record(change));
            }
        }
    }
}

impl PoolMembership {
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
            && let Some(observation) = &mut view.observation
            && let Some(permit) = view.permits.get(&member)
            && let Some(change) = observation.members[permit.position].claim(claimed_at)
        {
            effects.push_endpoint(observation.events.record(change));
        }
    }

    pub(super) fn observe_health<T>(
        &self,
        key: &PoolKey,
        effects: &mut Effects<T>,
        change: impl FnOnce(TransportKind) -> EndpointEventKind,
    ) {
        if self.observing
            && let Some(observation) = self.view(key).and_then(|view| view.observation.as_ref())
        {
            let transport = if key.h3_endpoint.is_some() {
                TransportKind::Quic
            } else {
                TransportKind::Tcp
            };
            effects.push_endpoint(observation.events.record(change(transport)));
        }
    }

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
        now: MonoTime,
    ) -> Result<Option<MonoTime>, AcquireRejection> {
        self.setup_window(key, member, now, None)
    }

    fn permit(
        &self,
        key: &PoolKey,
        member: PoolMember,
        now: MonoTime,
    ) -> Result<&Permit, AcquireRejection> {
        let permit = self
            .view(key)
            .and_then(|view| view.permits.get(&member))
            .ok_or(AcquireRejection::Withdrawn)?;
        if !permit.valid(now) {
            return Err(AcquireRejection::Stale);
        }
        Ok(permit)
    }

    // Recovering members admit a waiting ticket but no competing setup or
    // stream claim. Due members require a fresh physical reservation.
    fn admission_window(
        &self,
        key: &PoolKey,
        member: PoolMember,
        now: MonoTime,
    ) -> Result<Option<MonoTime>, AcquireRejection> {
        let permit = self.permit(key, member, now)?;
        if permit.eligibility(key, now) == Eligibility::Cooling {
            return Err(AcquireRejection::Isolated);
        }
        Ok(permit.until)
    }

    // A withdrawn QUIC dial must free its own slot for a due recovery,
    // even though a due member cannot join a race as a backup.
    pub(in crate::pool::scheduler) fn can_redial(&self, key: &PoolKey, now: MonoTime) -> bool {
        self.view(key).is_some_and(|view| {
            view.permits.values().any(|permit| {
                permit.valid(now)
                    && matches!(
                        permit.eligibility(key, now),
                        Eligibility::Ready | Eligibility::Due(_)
                    )
            })
        })
    }

    pub(super) fn first_eligible(&self, key: &PoolKey, now: MonoTime) -> Option<PoolMember> {
        self.view(key)?
            .permits
            .iter()
            .filter(|(_, permit)| {
                permit.valid(now) && permit.eligibility(key, now) == Eligibility::Ready
            })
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
            return Err(view.unavailable(&self.key, balance, now));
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
        let valid = match &waiter.assignment {
            Some(assignment) => {
                self.members
                    .setup_window(&waiter.key, member, now, Some(assignment.id()))
            }
            None => self.members.admission_window(&waiter.key, member, now),
        };
        if valid.is_ok() {
            return true;
        }
        let replacement = self.members.view(&waiter.key).and_then(|view| {
            view.permits
                .iter()
                .filter(|(member, permit)| {
                    waiter
                        .balance
                        .as_ref()
                        .is_none_or(|balance| balance.allows(**member))
                        && permit.valid(now)
                        && permit.eligibility(&waiter.key, now) != Eligibility::Cooling
                })
                .min_by_key(|(_, permit)| permit.position)
                .map(|(member, _)| *member)
        });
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
        let observation = self.events().map(|events| Observation {
            events: events.clone(),
            members: table
                .freshness(config)
                .map(|(member, due)| ObservedMember::new(member.into(), due))
                .collect(),
        });
        self.publish_inner(table.admissions(config), observation)
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn publish<'a>(
        &self,
        members: impl Iterator<Item = (&'a Member, Option<MonoTime>)>,
    ) -> Publication<B> {
        self.publish_inner(members, None)
    }

    /// Serialize publication with checkout and claim. Run the returned effects
    /// after releasing the discovery lock, including any final pool drop.
    fn publish_inner<'a>(
        &self,
        members: impl Iterator<Item = (&'a Member, Option<MonoTime>)>,
        mut observation: Option<Observation>,
    ) -> Publication<B> {
        if self.pool.strong_count() == 0 {
            return Publication::empty();
        }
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
                    health: Health::default(),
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
            if let Some(observation) = &mut observation {
                observation.renew(previous, &current, state.now(), &mut effects);
            }
            let unchanged = previous.is_some_and(|view| {
                view.permits.len() == current.len()
                    && current.iter().all(|(id, new)| {
                        view.permits.get(id).is_some_and(|old| {
                            old.until == new.until && old.position == new.position
                        })
                    })
            });
            if unchanged {
                // A renewal can restore freshness even when max_stale is
                // unlimited and no admission window changes.
                if let Some(observation) = observation
                    && let Some(view) = state.members.by_origin.get_mut(origin)
                {
                    view.observation = Some(observation);
                }
            } else if previous.is_some() || !current.is_empty() {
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
                    let mut view = View::renew(current, previous, state.members.by_origin.hasher());
                    state.members.observing |= observation.is_some();
                    view.observation = observation;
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
                if withdrawn {
                    state.drain_members(origin, None, scheduler, &mut retired, &mut effects);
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
        let current = self.members.by_origin.get(origin).map(|view| &view.permits);
        let removed = |member: Option<PoolMember>, endpoint: Option<&(String, u16)>| {
            member.is_some_and(|id| match isolated {
                Some((target, key)) => id == target && endpoint == key.h3_endpoint.as_ref(),
                None => !current.is_some_and(|set| set.contains_key(&id)),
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
