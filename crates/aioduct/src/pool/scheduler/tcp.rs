//! Native dial candidate admission and TCP sender handoff.

mod race;

pub(crate) use race::BalancedDial;

#[cfg(feature = "rustls")]
use std::collections::VecDeque;
use std::io;
use std::iter::once;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::Mutex;

#[cfg(test)]
use super::Assignment;
use super::{
    Acquire, AcquireRejection, Balance, Candidate, CapacityKey, DialObservation, DialProtocol,
    Effects, IoDisposal, Lease, NativeAdmission, Phase, PhysicalId, PoolMember, Reservation,
    Scheduler, State,
};
use crate::AioductError;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::error::PoolLimitKind;
use crate::pool::{ActiveReservation, PoolKey, PooledConnection, ProtocolHint};
use crate::runtime::RuntimeCompletion;
use crate::runtime::task_group::TaskGroup;
use crate::runtime::transport::DialTicket;
use crate::timeout::race_deadline;

impl<T> Scheduler<T> {
    pub(in crate::pool) fn set_idle_limit(&self, limit: usize) {
        self.lock_state().limits.idle = limit;
    }

    pub(in crate::pool) fn set_idle_timeout(&self, timeout: Duration) {
        self.lock_state().limits.idle_timeout = timeout;
    }

    pub(in crate::pool) fn set_max_lifetime(&self, lifetime: Option<Duration>) {
        self.lock_state().limits.lifetime = lifetime;
    }

    pub(crate) fn set_connection_limit(&self, limit: Option<NonZeroUsize>) {
        self.lock_state().limits.connections = limit.map_or(0, NonZeroUsize::get);
    }

    pub(crate) fn begin_tcp(
        &self,
        key: &PoolKey,
        effects: &mut Effects<T>,
    ) -> Result<DialCandidates<T>, AioductError> {
        let mut state = self.lock_state();
        if state.closed {
            return Err(io::Error::other("connection pool is closed").into());
        }
        let now = state.now();
        let id = state
            .reserve(key, None, DialProtocol::Negotiate, now, effects)
            .ok_or_else(|| AioductError::PoolLimit {
                kind: PoolLimitKind::MaxConnectionsPerKey,
                limit: Some(state.limits.connections),
            })?;
        Ok(self.dial_candidates(
            key,
            Some(Reservation {
                recovery: None,
                member: None,
                h1_peer: None,
                pool: Arc::downgrade(&self.0),
                id,
                armed: true,
            }),
        ))
    }

    pub(in crate::pool) fn acquire_tcp(
        &self,
        key: PoolKey,
        reuse: bool,
        deadline: Option<MonoTime>,
        queue: bool,
    ) -> Acquire<T> {
        let mut acquire = self.acquire(key, deadline);
        acquire.reuse = reuse;
        acquire.queue = queue;
        acquire
    }

    pub(in crate::pool) fn dial_candidates(
        &self,
        key: &PoolKey,
        first: Option<Reservation<T>>,
    ) -> DialCandidates<T> {
        DialCandidates {
            recovery: first.as_ref().and_then(|r| r.recovery),
            balance: None,
            failed_setup: OnceLock::new(),
            prior_failure: OnceLock::new(),
            reuse: false,
            auto_h1: None,
            member: first.as_ref().and_then(|r| r.member),
            dial_protocol: DialProtocol::Negotiate,
            pool: self.clone(),
            key: key.clone(),
            first: Mutex::new(first),
            #[cfg(feature = "rustls")]
            started: Mutex::new(Vec::new()),
        }
    }

    pub(in crate::pool) fn configure_tcp(
        &self,
        waiters: usize,
        expand_to: NonZeroUsize,
        idle_timeout: Duration,
        lifetime: Option<Duration>,
        native: NativeAdmission<T>,
    ) {
        let mut state = self.lock_state();
        state.limits.waiters = waiters;
        state.h2_limit = expand_to;
        state.limits.idle_timeout = idle_timeout;
        state.limits.lifetime = lifetime;
        state.native = Some(native);
    }

    pub(in crate::pool) fn latest_ticket(&self) -> Arc<AtomicU64> {
        let mut state = self.lock_state();
        let current = state.latest_ticket_value;
        Arc::clone(
            state
                .latest_ticket
                .get_or_insert_with(|| Arc::new(AtomicU64::new(current))),
        )
    }
}

impl<B> State<PooledConnection<B>> {
    pub(in crate::pool) fn publish_streams(
        &mut self,
        key: &PoolKey,
        id: PhysicalId,
        #[cfg(feature = "rustls")] rejections: &mut crate::pool::coalescing::Rejections,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        if !self
            .physical
            .get(&id)
            .is_some_and(|r| r.phase == Phase::Attached)
        {
            return;
        }
        #[cfg(feature = "rustls")]
        {
            let Some(source) = Self::cached_entry_by_stream_id(&self.cached, key, id) else {
                return;
            };
            if source.connection.member.is_none() {
                self.aliases.match_published(
                    key,
                    &source.connection,
                    rejections,
                    &mut self.waiters,
                    effects,
                );
                let now = self.now();
                self.offer_alias_streams(id, None, now, effects);
            }
        }
        let capacity = CapacityKey::from(key);
        effects.extend_notify(self.dial_capacity.remove(&capacity));
        effects.insert_changed(capacity);
        let now = self.now();
        self.schedule(now, effects);
    }
}

impl<T> Scheduler<T> {
    pub(in crate::pool) fn withdraw_streams(&self, id: PhysicalId) {
        let mut effects = Effects::default();
        {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let now = state.now();
            state.withdraw_streams(id, &mut effects);
            state.schedule(now, &mut effects);
        }
        effects.run();
    }
}

impl<T> State<T> {
    /// Service older compatible tickets before a fast checkout. Returns `true`
    /// when fast checkout may proceed without overtaking queued waiters. A new
    /// alias also respects the target FIFO while an older ticket awaits routing
    /// evidence.
    pub(super) fn allows_fast_stream_checkout(
        &mut self,
        owner: &PoolKey,
        alias: Option<&PoolKey>,
        physical: Option<PhysicalId>,
        effects: &mut Effects<T>,
    ) -> bool {
        if !self.waiting.is_empty() {
            let now = self.now();
            #[cfg(feature = "rustls")]
            if let Some(id) = physical {
                self.offer_alias_streams(id, None, now, effects);
            } else {
                let mut stream_owner = owner.clone();
                for protocol in owner.stream_hints() {
                    stream_owner.protocol = protocol;
                    if let Some(len) = self.cached.get(&stream_owner).map(VecDeque::len) {
                        for index in (0..len).rev() {
                            if let Some(id) = self.cached[&stream_owner][index].stream_id {
                                self.offer_alias_streams(id, None, now, effects);
                            }
                        }
                    }
                }
            }
            #[cfg(not(feature = "rustls"))]
            let _ = physical;
            for key in once(owner).chain(alias) {
                let capacity = CapacityKey::from(key);
                if self.waiting.contains_key(&capacity) {
                    effects.insert_changed(capacity);
                }
            }
            self.schedule(now, effects);
            if self.awaits_reuse(owner, None) {
                return false;
            }
            if let Some(target) = alias
                && self
                    .waiting
                    .get(&CapacityKey::from(target))
                    .is_some_and(|tickets| {
                        tickets.iter().any(|id| {
                            let waiter = &self.waiters[id];
                            #[cfg(feature = "rustls")]
                            if self.aliases.registered(*id) {
                                return false;
                            }
                            waiter.reuse && &waiter.key == target && waiter.assignment.is_none()
                        })
                    })
            {
                return false;
            }
        }
        true
    }

    pub(super) fn needs_spare(&self, cap: &CapacityKey, keep_for_reuse: Option<&PoolKey>) -> bool {
        let Some(usage) = self.counts.get(cap) else {
            return false;
        };
        if self.limits.connections == 0 || usage.total < self.limits.connections {
            return false;
        }
        // Each pending disposal covers one request for capacity. A live
        // exchange draining after withdrawal does not promise a free slot.
        self.waiting.get(cap).is_some_and(|tickets| {
            tickets
                .iter()
                .filter(|id| {
                    let waiter = &self.waiters[id];
                    if waiter.assignment.is_some() {
                        return false;
                    }
                    // An ordinary H3 waiter can use any sender under its key.
                    // Managed requests may need the slot for a different member.
                    if cap.endpoint.is_some() && waiter.member.is_none() {
                        return !waiter.reuse || keep_for_reuse != Some(&waiter.key);
                    }
                    waiter.needs_slot
                })
                .nth(usage.reclaiming)
                .is_some()
        })
    }

    pub(super) fn reclaim_spare(&mut self, id: PhysicalId) {
        if let Some(record) = self.physical.get_mut(&id)
            && (record.capacity.endpoint.is_none() || record.member.is_some())
            && record.io != IoDisposal::Unconfirmed
            && !record.reclaiming
            && let Some(usage) = self.counts.get_mut(&record.capacity)
        {
            record.reclaiming = true;
            usage.reclaiming += 1;
        }
    }

    pub(super) fn schedule_key(
        &mut self,
        key: &PoolKey,
        _id: Option<PhysicalId>,
        effects: &mut Effects<T>,
    ) {
        if self.waiting.is_empty() && self.dial_capacity.is_empty() {
            return;
        }
        let now = self.now();
        #[cfg(feature = "rustls")]
        if let Some(id) = _id {
            self.offer_alias_streams(id, None, now, effects);
        }
        let capacity = CapacityKey::from(key);
        effects.extend_notify(self.dial_capacity.remove(&capacity));
        if self.waiting.contains_key(&capacity) {
            effects.insert_changed(capacity);
            self.schedule(now, effects);
        }
    }
}

impl<T> Scheduler<T> {
    pub(in crate::pool) fn finish_negotiation(
        &self,
        key: &PoolKey,
        id: PhysicalId,
        member: Option<PoolMember>,
        h1_peer: Option<SocketAddr>,
    ) {
        let mut effects = Effects::default();
        {
            let mut state = self.lock_state();
            let capacity = CapacityKey::from(key);
            if state.clear_negotiation(key, member, id) {
                if let Some(member) = member {
                    if h1_peer == Some(member.address) {
                        let next_id = state.next_id;
                        state.members.record_h1(key, member, next_id);
                    }
                } else if let Some(peer) = h1_peer {
                    let State {
                        waiting, waiters, ..
                    } = &mut *state;
                    for ticket in waiting.get(&capacity).into_iter().flatten() {
                        if let Some(waiter) = waiters.get_mut(ticket)
                            && waiter.reuse
                            && waiter.member.is_none()
                            && waiter.key.protocol == key.protocol
                            && waiter.assignment.is_none()
                        {
                            waiter.h1_peer = Some(peer);
                        }
                    }
                }
                effects.insert_changed(capacity);
                let now = state.now();
                state.schedule(now, &mut effects);
            }
        }
        effects.run();
    }

    #[cfg(test)]
    pub(in crate::pool) fn evict_handoffs(&self, key: &PoolKey, effects: &mut Effects<T>) {
        let mut state = self.lock_state();
        let capacity = CapacityKey::from(key);
        let Some(waiters) = state.waiting.get(&capacity) else {
            return;
        };
        let assigned: Vec<_> = waiters
            .iter()
            .filter_map(|id| {
                let waiter = &state.waiters[id];
                match waiter.assignment {
                    Some(Assignment::Reuse(id)) if &waiter.key == key => Some(id),
                    _ => None,
                }
            })
            .collect();
        for id in assigned {
            state.retire(id, effects);
        }
        let now = state.now();
        state.schedule(now, effects);
    }
}

impl<T> State<T> {
    /// Called under the scheduler lock before insertion or idle trimming.
    /// The caller has checked the physical lifetime at `now`. A sender either
    /// moves to one waiter, stays with the caller, or retires.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn offer_h1(
        &mut self,
        id: PhysicalId,
        key: &PoolKey,
        mut value: T,
        since: MonoTime,
        now: MonoTime,
        prepare_handoff: impl FnOnce(&mut T),
        effects: &mut Effects<T>,
    ) -> H1Offer<T> {
        let Some(record) = self.physical.get_mut(&id) else {
            return H1Offer::Retire(value);
        };
        record.load = None;
        if record.withdrawn
            || !self.members.current_member(key, record.member)
            || record.phase != Phase::Attached
            || !record.capacity.matches(key)
            || record.group.is_closing()
            || since
                .checked_add(self.limits.idle_timeout)
                .is_some_and(|end| now >= end)
        {
            return H1Offer::Retire(value);
        }
        let waiting = !self.waiting.is_empty() && self.waiting.contains_key(&record.capacity);
        // A later balanced request can take a cached H1 directly into a
        // revocable handoff. Keep its return path even without current waiters.
        if waiting || record.member.is_some() {
            prepare_handoff(&mut value);
        }
        if record.member.is_some() {
            effects.extend_notify(self.dial_capacity.remove(&record.capacity));
        }
        if !waiting {
            return H1Offer::Idle(value);
        }
        let capacity = record.capacity.clone();

        let record = self
            .physical
            .get_mut(&id)
            .unwrap_or_else(|| unreachable!("the attached record was just checked under the lock"));
        record.lookup = key.clone();
        record.idle_since = since;
        record.value = Some(value);
        record.phase = Phase::Idle;
        self.idle.entry(key.clone()).or_default().push_back(id);
        effects.insert_changed(capacity.clone());
        self.schedule(now, effects);

        let Some(record) = self
            .physical
            .get_mut(&id)
            .filter(|r| r.phase == Phase::Idle)
        else {
            return H1Offer::Transferred(
                self.physical
                    .get(&id)
                    .filter(|record| record.phase == Phase::Assigned)
                    .and_then(|record| self.handoff_deadline(record)),
            );
        };
        record.phase = Phase::Attached;
        let value = record
            .value
            .take()
            .unwrap_or_else(|| unreachable!("an unassigned H1 offer still owns its sender"));
        self.remove_idle(id, key);
        // A queued request requiring a different connection can use the slot
        // only after we retire this spare sender and receive disposal receipts.
        if self.needs_spare(&capacity, None) {
            self.reclaim_spare(id);
            H1Offer::Retire(value)
        } else {
            H1Offer::Idle(value)
        }
    }
}

pub(in crate::pool) enum H1Offer<T> {
    Transferred(Option<MonoTime>),
    Idle(T),
    Retire(T),
}

impl<T> Lease<T> {
    pub(in crate::pool) fn into_attached(mut self) -> (T, PoolKey) {
        self.owned
            .take()
            .unwrap_or_else(|| unreachable!("a newly claimed exclusive lease owns its sender"))
    }
}

/// A logical establishment owns one or more candidate reservations. Each
/// candidate is charged separately, while a full cap only postpones the next
/// candidate and does not stop already running attempts.
pub(crate) struct DialCandidates<T> {
    recovery: Option<PhysicalId>,
    member: Option<PoolMember>,
    // A version retry can reclaim a warm Auto H1 during the initial race.
    // Its own reservations and any FIFO ticket still use the HTTP/1.1 key.
    pub(in crate::pool) auto_h1: Option<Box<PoolKey>>,
    // Race futures must exclude a refusal from the next warm selection,
    // even before this race returns to the caller.
    balance: Option<Mutex<Balance>>,
    failed_setup: OnceLock<PhysicalId>,
    prior_failure: OnceLock<Box<AioductError>>,
    reuse: bool,
    dial_protocol: DialProtocol,
    pool: Scheduler<T>,
    key: PoolKey,
    first: Mutex<Option<Reservation<T>>>,
    #[cfg(feature = "rustls")]
    started: Mutex<Vec<PhysicalId>>,
}

impl<T> DialCandidates<T> {
    /// Sample the current [`MonoTime`] on this pool's [`MonoClock`].
    #[inline]
    pub(crate) fn now(&self) -> MonoTime {
        self.pool.now()
    }

    /// Resolve this pool's shared [`MonoClock`] for runtime `R`.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[inline]
    pub(crate) fn clock_for_runtime<R: RuntimeCompletion>(&self) -> MonoClock {
        self.pool.clock_for_runtime::<R>()
    }

    pub(in crate::pool) fn set_balance(&mut self, balance: Option<Balance>, reuse: bool) {
        self.reuse = reuse && balance.is_some();
        self.balance = balance.map(Mutex::new);
    }

    /// A displaced waiter can have a different destination at claim time.
    pub(crate) fn member_address(&self) -> Option<SocketAddr> {
        self.member.map(|member| member.address)
    }

    /// Direct h2c rejection pins the next H1 dial to the TCP winner.
    /// Keep the acquisition history in case that new dial itself fails.
    pub(crate) fn prepare_direct_h1_redial(&mut self) {
        self.dial_protocol = DialProtocol::Http1Only;
        self.reuse = false;
    }

    /// A rejected probe is retried on the same endpoint. Use a fresh physical
    /// charge without changing the protocol of later proxy target attempts.
    pub(crate) fn h1_redial(&self) -> Self {
        Self {
            member: self.member,
            recovery: self.recovery,
            dial_protocol: DialProtocol::Http1Only,
            ..self.pool.dial_candidates(&self.key, None)
        }
    }

    async fn reserve<R: RuntimeCompletion>(&self) -> io::Result<Reservation<T>> {
        self.pool.assert_runtime::<R>();
        if let Some(first) = self.first.lock().take() {
            return Ok(first);
        }
        let clock = self.pool.clock_for_runtime::<R>();

        loop {
            let mut effects = Effects::default();
            let outcome = {
                let mut state = self.pool.lock_state();
                if state.closed {
                    return Err(io::Error::other("connection pool is closed"));
                }
                let now = clock.now();
                let until = match self.member {
                    Some(member) => state
                        .members
                        .setup_window(&self.key, member, now, self.recovery)
                        .map_err(|_| io::Error::from(io::ErrorKind::AddrNotAvailable))?,
                    None => None,
                };
                if let Some(id) = state.reserve(
                    &self.key,
                    self.member,
                    self.dial_protocol,
                    now,
                    &mut effects,
                ) {
                    Ok(Reservation {
                        recovery: self.recovery,
                        member: self.member,
                        h1_peer: None,
                        pool: Arc::downgrade(&self.pool.0),
                        id,
                        armed: true,
                    })
                } else {
                    let listener = state
                        .dial_capacity
                        .entry(CapacityKey::from(&self.key))
                        .or_default()
                        .listen();
                    Err((listener, until))
                }
            };
            effects.run();
            match outcome {
                Ok(reservation) => return Ok(reservation),
                Err((listener, None)) => listener.await,
                Err((listener, Some(until))) => {
                    // Renewal may have moved the cutoff. Recheck under the
                    // same lock as the reservation whichever wakes us first.
                    let timer = clock.sleep_until::<R>(until);
                    let _ = race_deadline(listener, timer).await;
                }
            }
        }
    }

    /// Synchronously drop any unstarted initial reservation held by this handle.
    #[cfg(feature = "rustls")]
    pub(crate) fn release_unstarted(&self) {
        drop(self.first.lock().take());
    }

    pub(crate) async fn start<R: RuntimeCompletion>(
        &self,
    ) -> io::Result<(Candidate<T>, DialTicket, DialObservation<T>)> {
        let (candidate, ticket, observe) =
            self.reserve::<R>()
                .await?
                .begin()
                .map_err(|error| match error {
                    AcquireRejection::Withdrawn
                    | AcquireRejection::Stale
                    | AcquireRejection::Isolated => {
                        io::Error::from(io::ErrorKind::AddrNotAvailable)
                    }
                    _ => io::Error::other("connection pool is closed"),
                })?;
        #[cfg(feature = "rustls")]
        self.started.lock().push(candidate.physical_id());
        Ok((candidate, ticket, observe))
    }

    #[cfg(test)]
    pub(crate) fn start_first_for_test(
        &self,
    ) -> Option<(Candidate<T>, DialTicket, DialObservation<T>)> {
        self.first.lock().take()?.begin().ok()
    }
}

impl<B> DialCandidates<PooledConnection<B>> {
    /// A DNS change or an address race must still run endpoint-specific probes.
    /// A matching singleton can release the negotiation slot before TCP connect,
    /// so the next follower can dial concurrently without bypassing the H2 limit.
    pub(crate) fn direct_protocol(
        &mut self,
        addrs: &[SocketAddr],
        active: &mut ActiveReservation<B>,
        can_follow: impl FnOnce(SocketAddr) -> bool,
    ) -> ProtocolHint {
        let Some(first) = self.first.get_mut() else {
            return self.key.protocol;
        };
        if !first
            .h1_peer
            .is_some_and(|peer| addrs == [peer] && can_follow(peer))
        {
            return self.key.protocol;
        }
        self.dial_protocol = DialProtocol::Http1Only;
        let mut effects = Effects::default();
        self.pool.lock_state().commit_h1(first.id, &mut effects);
        effects.run();
        // This was a follower, not a new observation for later arrivals.
        active.finish_negotiation(None);
        ProtocolHint::Http1
    }
}

impl<T> Candidate<T> {
    /// The connected endpoint is known H1 even if proxy setup is still pending.
    pub(crate) fn commit_h1(&self) {
        if let Some(pool) = self.completion.pool.upgrade() {
            let mut effects = Effects::default();
            pool.lock()
                .unwrap_or_else(|e| e.into_inner())
                .commit_h1(self.completion.id, &mut effects);
            effects.run();
        }
    }

    pub(crate) fn physical_id(&self) -> PhysicalId {
        self.completion.id
    }

    pub(crate) fn group(&self) -> TaskGroup {
        self.completion.group.clone()
    }
}

impl<B> Candidate<PooledConnection<B>> {
    /// Transfer setup ownership to the registered protocol driver. A response
    /// body or an upgrade may continue using the I/O after its sender is gone.
    /// Managed callers claim their first exchange here, after the handshake.
    /// A withdrawn or mismatched endpoint cannot transfer ownership.
    pub(crate) fn attach(mut self, connection: &mut PooledConnection<B>) -> bool {
        let id = self.completion.id;
        let Some(pool) = self.completion.pool.upgrade() else {
            return false;
        };
        let mut effects = Effects::default();
        {
            let mut state = pool.lock().unwrap_or_else(|error| error.into_inner());
            let now = state.now();
            let Some(record) = state.physical.get(&id) else {
                return false;
            };
            if record.phase != Phase::Dialing || record.group.is_closing() {
                return false;
            }
            if let Some(member) = record.member
                && (state
                    .members
                    .setup_window(&record.lookup, member, now, self.recovery)
                    .is_err()
                    || connection.remote_addr != Some(member.address))
            {
                return false;
            }
            if let Some(member) = record.member {
                let State {
                    members, physical, ..
                } = &mut *state;
                let key = &physical[&id].lookup;
                members.connected(key, member);
                members.claimed(key, member, now, &mut effects);
            }
            let record = state
                .physical
                .get_mut(&id)
                .unwrap_or_else(|| unreachable!("verified candidate"));
            connection.physical_id = Some(id);
            connection.created_at = record.created;
            connection.member = record.member;
            record.setup_owned = false;
            if record.phase == Phase::Dialing {
                record.phase = Phase::Attached;
            }
            state.release_if_disposed(id, &mut effects);
            state.schedule(now, &mut effects);
        }
        effects.run();
        self.armed = false;
        true
    }
}
