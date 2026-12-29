//! Cache operations encapsulated inside [`Scheduler`] so no lock guard leaves
//! the scheduler module tree.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::mem;
#[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use http::Version;

use super::{Assignment, CapacityKey, Effects, H1Offer, PhysicalId, PoolMember, Scheduler, State};
use crate::core::time::MonoTime;
#[cfg(feature = "rustls")]
use crate::pool::coalescing::AliasRoute;
#[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
use crate::pool::coalescing::{
    AliasCandidate, RejectedAlias, Rejections, san_lookup_name, wildcard_san_suffix,
};
use crate::pool::{
    ExchangeBudget, Expiry, IdleConnection, PoolCounters, PoolInner, PoolKey, PoolOrigin,
    PooledConnection, ProtocolHint, ProxyRoute, RetiredIdle, SanIndex,
};

const MAX_RECYCLED_QUEUE_CAP: usize = 64;

#[derive(Clone, Copy)]
pub(in crate::pool) enum SpareDemand {
    Queued,
    StaleH3,
}

pub(super) fn recycle_queue<T>(mut queue: VecDeque<T>, recycled: &mut Option<VecDeque<T>>) {
    queue.clear();
    let cap = queue.capacity();
    if cap > 0
        && cap <= MAX_RECYCLED_QUEUE_CAP
        && recycled
            .as_ref()
            .is_none_or(|existing| cap > existing.capacity())
    {
        *recycled = Some(queue);
    }
}

#[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
fn with_wildcard_name<R>(
    origin: &PoolOrigin,
    lookup: &str,
    f: impl FnOnce(&str) -> R,
) -> Option<R> {
    let suffix = wildcard_san_suffix(origin, lookup)?;
    let total = 2 + suffix.len();
    if total <= 256 {
        let mut buf = [0u8; 256];
        buf[0] = b'*';
        buf[1] = b'.';
        buf[2..total].copy_from_slice(suffix.as_bytes());
        let name = std::str::from_utf8(&buf[..total]).unwrap_or_default();
        Some(f(name))
    } else {
        let owned = format!("*.{suffix}");
        Some(f(&owned))
    }
}

// Collect once per H1 bucket. Ordinary routes do not allocate a member set.
#[derive(Default)]
struct H1Waiters {
    ordinary: bool,
    members: HashSet<PoolMember>,
}

impl H1Waiters {
    fn contains(&self, member: Option<PoolMember>) -> bool {
        member.map_or(self.ordinary, |id| self.members.contains(&id))
    }
}

impl<T> State<T> {
    fn schedule_expiry_locked(
        &self,
        end: Option<MonoTime>,
        next_expiry: &mut Option<MonoTime>,
        effects: &mut Effects<T>,
    ) {
        if let Some(end) = end
            && next_expiry.is_none_or(|at| end < at)
        {
            *next_expiry = Some(end);
            effects.extend_notify(self.deadline_changed.iter().cloned());
        }
    }

    fn h1_waiters(&self, capacity: &CapacityKey, hint: ProtocolHint, now: MonoTime) -> H1Waiters {
        let mut eligible = H1Waiters::default();
        for id in self.waiting.get(capacity).into_iter().flatten() {
            let waiter = &self.waiters[id];
            // Balanced tickets inspect the entire compatible cache in schedule().
            if waiter.balance.is_some()
                || !waiter.reuse
                || waiter.key.h1_reuse_protocol() != Some(hint)
            {
                continue;
            }
            // A stale DNS offer is returned by schedule() during handoff.
            // Include its replacement before the idle cache is inspected.
            if let Some(member) = waiter.member
                && self.members.claim_window(&waiter.key, member, now).is_err()
            {
                if let Some(next) = self.members.first_eligible(&waiter.key, now) {
                    eligible.members.insert(next);
                }
                continue;
            }
            // A stale exclusive offer is revoked by schedule() during the
            // handoff. Its ticket has first refusal on a cached replacement.
            match waiter.assignment {
                Some(Assignment::Stream(..)) => continue,
                Some(Assignment::Reuse(id)) if !self.expired(&self.physical[&id], now) => continue,
                _ => {}
            }
            if let Some(member) = waiter.member {
                eligible.members.insert(member);
            } else {
                eligible.ordinary = true;
            }
        }
        eligible
    }
}

/// Snapshot of pool cache limits passed into [`Scheduler`] cache methods.
#[derive(Clone, Copy)]
pub(in crate::pool) struct CachePolicy {
    pub(in crate::pool) idle_timeout: Duration,
    pub(in crate::pool) max_lifetime: Option<Duration>,
    pub(in crate::pool) max_idle_per_host: usize,
    pub(in crate::pool) max_active_per_host: Option<NonZeroUsize>,
}

/// Shared pool cache metadata passed alongside [`CachePolicy`] under the
/// `PoolInner -> Scheduler` lock hierarchy.
pub(in crate::pool) struct CacheMetadata<'a> {
    policy: CachePolicy,
    counters: &'a PoolCounters,
    san_index: &'a mut SanIndex,
}

impl<'a> CacheMetadata<'a> {
    pub(in crate::pool) fn new(
        policy: CachePolicy,
        counters: &'a PoolCounters,
        san_index: &'a mut SanIndex,
    ) -> Self {
        Self {
            policy,
            counters,
            san_index,
        }
    }
}

/// Borrowed pool metadata updated alongside the scheduler cache under the
/// `PoolInner -> Scheduler` lock hierarchy.
pub(in crate::pool) struct CacheCheckout<'a, B, M, L> {
    pub(in crate::pool) pool_weak: &'a Weak<Mutex<PoolInner<B>>>,
    pub(in crate::pool) meta: CacheMetadata<'a>,
    pub(in crate::pool) active: &'a mut HashMap<PoolKey, usize>,
    pub(in crate::pool) next_expiry: &'a mut Option<MonoTime>,
    pub(in crate::pool) matches: M,
    pub(in crate::pool) exchange_limit: L,
}

pub(in crate::pool) enum CheckinResult<B> {
    Transferred,
    Retire(RetiredIdle<B>),
    Cached {
        admitted: Option<crate::observer::EligibilityChange>,
        displaced: Vec<RetiredIdle<B>>,
        evicted: Option<RetiredIdle<B>>,
    },
}

#[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
pub(in crate::pool) struct AliasCheckout<'a, B, L> {
    pub(in crate::pool) target: &'a PoolKey,
    pub(in crate::pool) now: MonoTime,
    pub(in crate::pool) policy: CachePolicy,
    pub(in crate::pool) at_capacity: bool,
    pub(in crate::pool) pool_weak: &'a Weak<Mutex<PoolInner<B>>>,
    pub(in crate::pool) exchange_limit: L,
}

#[derive(Clone, Copy)]
enum KeyMatch {
    /// Exact pool key: accepts both exclusive H1 and multiplexed connections.
    Exact,
    /// A compatible TCP hint on the same origin permits only HTTP/2 streams.
    Http2Only,
    /// H1 fallback or an exact lookup that may not bypass queued stream requests.
    Http1Only,
}

impl<B> Scheduler<PooledConnection<B>> {
    fn origin_active_locked(
        state: &State<PooledConnection<B>>,
        origin: &PoolOrigin,
        now: MonoTime,
    ) -> bool {
        state.cached.iter().any(|(key, entries)| {
            &key.origin == origin
                && key.proxy_route == ProxyRoute::DIRECT
                && key.forced_addr.is_none()
                && entries.iter().any(|entry| {
                    entry
                        .expiry(now, state.limits.idle_timeout, state.limits.lifetime)
                        .is_none()
                })
        })
    }

    pub(in crate::pool) fn discovery_activity(
        &self,
    ) -> impl Fn(&PoolOrigin, Instant) -> bool + use<B> {
        let pool = Arc::downgrade(&self.0);
        let clock = self.1.clone();
        move |origin, now| {
            let Some(pool) = pool.upgrade() else {
                return false;
            };
            let state = pool.lock().unwrap_or_else(|e| e.into_inner());
            if state.cached.is_empty() {
                return false;
            }
            Self::origin_active_locked(&state, origin, clock.at(now))
        }
    }

    #[cfg(feature = "__fuzz")]
    pub(super) fn discovery_activity_mono(
        &self,
    ) -> impl Fn(&PoolOrigin, MonoTime) -> bool + use<B> {
        let pool = Arc::downgrade(&self.0);
        move |origin, now| {
            let Some(pool) = pool.upgrade() else {
                return false;
            };
            let state = pool.lock().unwrap_or_else(|e| e.into_inner());
            Self::origin_active_locked(&state, origin, now)
        }
    }

    pub(in crate::pool) fn remove_idle_transport(
        &self,
        key: &PoolKey,
        connection: &PooledConnection<B>,
        san_index: &mut SanIndex,
    ) -> Option<RetiredIdle<B>> {
        let mut state = self.lock_state();
        let queue = state.cached.get_mut(key)?;
        let index = queue
            .iter()
            .position(|entry| match connection.physical_id {
                Some(id) => entry.connection.physical_id == Some(id),
                None => Arc::ptr_eq(&entry.connection.metrics, &connection.metrics),
            })?;
        let entry = queue.remove(index)?;
        if queue.is_empty()
            && let Some(queue) = state.cached.remove(key)
        {
            recycle_queue(queue, &mut state.recycled_queue);
        }
        Some(entry.retire(key, san_index, self))
    }

    pub(in crate::pool) fn take_all_cached(
        &self,
    ) -> HashMap<PoolKey, VecDeque<IdleConnection<PooledConnection<B>>>> {
        let mut state = self.lock_state();
        state.recycled_queue = None;
        mem::take(&mut state.cached)
    }
}

impl<B: 'static> Scheduler<PooledConnection<B>> {
    /// Offer any idle H1 senders cached under `key` to waiting tickets in FIFO
    /// order, updating `next_expiry` under the same lock if any transferred.
    pub(in crate::pool) fn offer_cached_h1(
        &self,
        key: &PoolKey,
        pool_weak: &Weak<Mutex<PoolInner<B>>>,
        meta: &mut CacheMetadata<'_>,
        next_expiry: &mut Option<MonoTime>,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        let mut state = self.lock_state();
        let handoff_deadline =
            state.offer_cached_h1_locked(self, key, pool_weak, meta, retired, effects);
        state.schedule_expiry_locked(handoff_deadline, next_expiry, effects);
    }

    /// Checkout a ready connection for `key`, offering cached H1 connections to
    /// older waiters first under a single lock acquisition.
    pub(in crate::pool) fn checkout_cached<M, L>(
        &self,
        key: &PoolKey,
        ctx: &mut CacheCheckout<'_, B, M, L>,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) -> Option<PooledConnection<B>>
    where
        M: Fn(&PooledConnection<B>) -> bool,
        L: Fn(Version) -> NonZeroUsize,
    {
        let mut state = self.lock_state();
        let has_waiters = !state.waiting.is_empty();
        let h1_key = has_waiters.then(|| key.h1_reuse_key()).flatten();
        if let Some(owner) = h1_key.as_deref() {
            let handoff_deadline = state.offer_cached_h1_locked(
                self,
                owner,
                ctx.pool_weak,
                &mut ctx.meta,
                retired,
                effects,
            );
            state.schedule_expiry_locked(handoff_deadline, ctx.next_expiry, effects);
        }
        let allow_stream = !has_waiters
            || !key.allows_multiplex()
            || state.allows_fast_stream_checkout(key, None, None, effects);
        let exact = if allow_stream {
            KeyMatch::Exact
        } else {
            KeyMatch::Http1Only
        };
        let mut found = state.checkout_from_key(self, key, exact, ctx, retired);

        if found.is_none() && allow_stream && key.allows_tcp_h2() {
            let mut owner = key.clone();
            for protocol in key.stream_hints().skip(1) {
                owner.protocol = protocol;
                found = state.checkout_from_key(self, &owner, KeyMatch::Http2Only, ctx, retired);
                if found.is_some() {
                    break;
                }
            }
        }

        if found.is_none() {
            let fallback = h1_key.or_else(|| key.h1_reuse_key());
            if let Some(owner) = fallback.as_deref()
                && owner.protocol != key.protocol
            {
                found = state.checkout_from_key(self, owner, KeyMatch::Http1Only, ctx, retired);
            }
        }

        found
    }

    /// Admit, hand off, or cache a returning connection under a single
    /// scheduler lock acquisition.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::pool) fn checkin_cached(
        &self,
        pool: &Arc<Mutex<PoolInner<B>>>,
        key: PoolKey,
        mut connection: PooledConnection<B>,
        since: MonoTime,
        now: MonoTime,
        meta: &mut CacheMetadata<'_>,
        next_expiry: &mut Option<MonoTime>,
        #[cfg(feature = "rustls")] rejections: &mut Rejections,
        effects: &mut Effects<PooledConnection<B>>,
    ) -> CheckinResult<B> {
        let mut state = self.lock_state();
        let multiplexed = connection.exchange_budget.is_some();
        let max_idle = meta.policy.max_idle_per_host;
        let mut displaced = Vec::new();

        // The first exchange may have been claimed before withdrawal.
        // Do not publish its sender to either transport's reuse queue.
        if multiplexed
            && connection.member.is_some()
            && (!state.members.current_member(&key, connection.member)
                || connection
                    .physical_id
                    .and_then(|id| state.physical.get(&id))
                    .is_none_or(|record| record.withdrawn))
        {
            return CheckinResult::Retire(RetiredIdle::new(connection, self));
        }
        if multiplexed
            && key.allows_tcp_h2()
            && !state.admit_h2_sender_locked(
                self,
                &key,
                connection.member,
                meta.san_index,
                &mut displaced,
            )
        {
            return CheckinResult::Retire(RetiredIdle::new(connection, self));
        }

        if connection.is_h1()
            && let Some(id) = connection.physical_id
        {
            match state.offer_h1(
                id,
                &key,
                connection,
                since,
                now,
                |conn| conn.pool = Arc::downgrade(pool),
                effects,
            ) {
                H1Offer::Transferred(end) => {
                    state.schedule_expiry_locked(end, next_expiry, effects);
                    return CheckinResult::Transferred;
                }
                H1Offer::Retire(conn) => {
                    return CheckinResult::Retire(RetiredIdle::new(conn, self));
                }
                H1Offer::Idle(idle) => connection = idle,
            }
        }

        if max_idle == 0 && !multiplexed {
            return CheckinResult::Retire(RetiredIdle::new(connection, self));
        }

        if connection.member.is_none() && connection.is_h2_or_h3() {
            for san in connection.sans.iter() {
                *meta
                    .san_index
                    .entry(san.clone())
                    .or_default()
                    .entry(key.clone())
                    .or_default() += 1;
            }
        }

        let admitted = connection.metrics.reserve_eligibility(true);
        let can_multiplex = key.allows_multiplex();
        let stream_id = connection.physical_id.filter(|_| multiplexed);
        let entry = IdleConnection {
            stream_id,
            connection,
            idle_since: since,
        };
        state.schedule_expiry_locked(
            entry.deadline(meta.policy.idle_timeout, meta.policy.max_lifetime),
            next_expiry,
            effects,
        );

        let publish = entry.stream_id.map(|id| (key.clone(), id));
        let State {
            cached,
            recycled_queue,
            ..
        } = &mut *state;
        let evicted = match cached.entry(key) {
            Entry::Vacant(slot) => {
                if max_idle == 0 && can_multiplex && entry.idle_since().is_some() {
                    meta.counters
                        .capacity_evictions
                        .fetch_add(1, Ordering::Relaxed);
                    Some(entry.retire(slot.key(), meta.san_index, self))
                } else {
                    let mut queue = recycled_queue
                        .take()
                        .unwrap_or_else(|| VecDeque::with_capacity(1));
                    queue.push_back(entry);
                    slot.insert(queue);
                    None
                }
            }
            Entry::Occupied(mut slot) => {
                let queue = slot.get_mut();
                if queue.back().is_none_or(|last| last.idle_since <= since) {
                    queue.push_back(entry);
                } else {
                    let index = queue.partition_point(|existing| existing.idle_since <= since);
                    queue.insert(index, entry);
                }
                if can_multiplex && queue.len() > max_idle {
                    for existing in queue.iter() {
                        if let Some(budget) = &existing.connection.exchange_budget {
                            budget.mark_reconcile_on_idle();
                        }
                    }
                }
                let evicted = if can_multiplex {
                    trim_idle(queue, max_idle)
                } else if queue.len() > max_idle {
                    queue.pop_front()
                } else {
                    None
                };
                let evicted = evicted.map(|evicted| {
                    meta.counters
                        .capacity_evictions
                        .fetch_add(1, Ordering::Relaxed);
                    evicted.retire(slot.key(), meta.san_index, self)
                });
                if slot.get().is_empty() {
                    recycle_queue(slot.remove(), recycled_queue);
                }
                evicted
            }
        };

        if let Some((publish_key, id)) = publish {
            state.publish_streams(
                &publish_key,
                id,
                #[cfg(feature = "rustls")]
                rejections,
                effects,
            );
        }

        CheckinResult::Cached {
            admitted,
            displaced,
            evicted,
        }
    }

    pub(in crate::pool) fn take_spare(
        &self,
        key: &PoolKey,
        san_index: &mut SanIndex,
        demand: SpareDemand,
    ) -> Option<RetiredIdle<B>> {
        let mut state = self.lock_state();
        let capacity = CapacityKey::from(key);
        match demand {
            SpareDemand::Queued if !state.needs_spare(&capacity, None) => return None,
            SpareDemand::StaleH3 => {
                // A fail-fast request has no ticket. Start one disposal so
                // later requests can reach the remaining live members.
                let usage = state.counts.get(&capacity)?;
                if usage.reclaiming != 0 || usage.total < state.limits.connections {
                    return None;
                }
            }
            SpareDemand::Queued => {}
        }
        let mut source = key.clone();
        let multiplexed = [
            ProtocolHint::Auto,
            ProtocolHint::Http2,
            ProtocolHint::H2c,
            ProtocolHint::AdaptiveH2c,
            ProtocolHint::Http3,
        ]
        .into_iter()
        .find_map(|hint| {
            source.protocol = hint;
            let queue = state.cached.get(&source)?;
            if source.h3_endpoint.is_some()
                && matches!(demand, SpareDemand::Queued)
                && !state.needs_spare(&capacity, Some(&source))
            {
                return None;
            }
            queue.iter().position(|entry| {
                state.can_reclaim_sender(&capacity, &source, &entry.connection, demand)
            })
        });
        // A different member or protocol can strand an idle H1 under the
        // same physical cap. Preserve senders still eligible for a handoff.
        let index = multiplexed.or_else(|| {
            if key.h3_endpoint.is_some() {
                return None;
            }
            [ProtocolHint::Http1, ProtocolHint::Auto]
                .into_iter()
                .find_map(|hint| {
                    source.protocol = hint;
                    let queue = state.cached.get(&source)?;
                    let eligible = state.h1_waiters(&capacity, hint, state.now());
                    queue.iter().position(|entry| {
                        entry.connection.is_h1()
                            && entry.connection.physical_id.is_some()
                            && !eligible.contains(entry.connection.member)
                    })
                })
        })?;
        let queue = state.cached.get_mut(&source)?;
        let entry = queue.remove(index)?;
        if queue.is_empty()
            && let Some(queue) = state.cached.remove(&source)
        {
            recycle_queue(queue, &mut state.recycled_queue);
        }
        if let Some(id) = entry.connection.physical_id {
            state.reclaim_spare(id);
        }
        Some(entry.retire(&source, san_index, self))
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::pool) fn reconcile_multiplex_cache(
        &self,
        key: &PoolKey,
        id: Option<PhysicalId>,
        budget: &Arc<ExchangeBudget>,
        withdraw: bool,
        meta: &mut CacheMetadata<'_>,
        next_expiry: &mut Option<MonoTime>,
        effects: &mut Effects<PooledConnection<B>>,
    ) -> Option<RetiredIdle<B>> {
        let mut state = self.lock_state();
        state.schedule_key(key, id, effects);
        let now = state.now();
        let mut queue_len = 0;
        let mut present_in_cache = false;
        let entry = state.cached.get_mut(key).and_then(|queue| {
            let removed = if withdraw
                && let Some(i) = queue.iter().position(|entry| {
                    entry
                        .connection
                        .exchange_budget
                        .as_ref()
                        .is_some_and(|existing| Arc::ptr_eq(existing, budget))
                }) {
                let entry = queue.remove(i)?;
                if let Some(expiry) =
                    entry.expiry(now, meta.policy.idle_timeout, meta.policy.max_lifetime)
                {
                    expiry.record(meta.counters);
                }
                Some(entry)
            } else {
                let evicted = trim_idle(queue, meta.policy.max_idle_per_host);
                if evicted.is_some() {
                    meta.counters
                        .capacity_evictions
                        .fetch_add(1, Ordering::Relaxed);
                }
                present_in_cache = queue.iter().any(|entry| {
                    entry
                        .connection
                        .exchange_budget
                        .as_ref()
                        .is_some_and(|existing| Arc::ptr_eq(existing, budget))
                });
                evicted
            };
            queue_len = queue.len();
            removed
        });
        if queue_len == 0
            && state.cached.get(key).is_some_and(VecDeque::is_empty)
            && let Some(queue) = state.cached.remove(key)
        {
            recycle_queue(queue, &mut state.recycled_queue);
        }
        if !withdraw && present_in_cache {
            let idle_end = budget
                .idle_since()
                .and_then(|since| since.checked_add(meta.policy.idle_timeout));
            if let Some(end) = idle_end {
                state.schedule_expiry_locked(Some(end), next_expiry, effects);
                if meta.policy.max_active_per_host.is_none()
                    && meta.policy.max_idle_per_host > 0
                    && !meta.policy.idle_timeout.is_zero()
                    && meta.policy.max_lifetime.is_none()
                    && state.waiting.is_empty()
                    && queue_len <= meta.policy.max_idle_per_host
                {
                    budget.clear_reconcile_on_idle();
                }
            }
        }
        entry.map(|entry| entry.retire(key, meta.san_index, self))
    }

    fn prune_expired_locked(
        &self,
        state: &mut State<PooledConnection<B>>,
        now: MonoTime,
        meta: &mut CacheMetadata<'_>,
        next_expiry: &mut Option<MonoTime>,
        retired: &mut Vec<RetiredIdle<B>>,
    ) {
        let State {
            cached,
            recycled_queue,
            ..
        } = &mut *state;
        for (key, queue) in cached.iter_mut() {
            let count = queue.len();
            for _ in 0..count {
                let Some(entry) = queue.pop_front() else {
                    break;
                };
                let idle_since = match &entry.connection.exchange_budget {
                    Some(budget) => budget.idle_since_and_mark_reconcile(),
                    None => Some(entry.idle_since),
                };
                let idle_end =
                    idle_since.and_then(|since| since.checked_add(meta.policy.idle_timeout));
                let lifetime_end = entry.connection.lifetime_deadline(meta.policy.max_lifetime);
                let expiry = if idle_end.is_some_and(|end| now >= end) {
                    Some(Expiry::Idle)
                } else if lifetime_end.is_some_and(|end| now >= end) {
                    Some(Expiry::Lifetime)
                } else {
                    None
                };
                if let Some(expiry) = expiry {
                    expiry.record(meta.counters);
                    retired.push(entry.retire(key, meta.san_index, self));
                } else {
                    let deadline = idle_end.into_iter().chain(lifetime_end).min();
                    *next_expiry = (*next_expiry).into_iter().chain(deadline).min();
                    queue.push_back(entry);
                }
            }
        }
        cached.retain(|_, queue| !queue.is_empty());
        if cached.is_empty() {
            *recycled_queue = None;
        }
    }

    #[cfg(any(all(test, feature = "tokio"), feature = "__fuzz"))]
    pub(in crate::pool) fn prune_expired(
        &self,
        now: MonoTime,
        meta: &mut CacheMetadata<'_>,
        next_expiry: &mut Option<MonoTime>,
        retired: &mut Vec<RetiredIdle<B>>,
    ) {
        let mut state = self.lock_state();
        self.prune_expired_locked(&mut state, now, meta, next_expiry, retired);
    }

    /// Prune expired cached idle connections and expire warm H1 handoffs and
    /// due waiters in one scheduler lock acquisition using one consistent `now`.
    pub(in crate::pool) fn reap_expired(
        &self,
        now: MonoTime,
        meta: &mut CacheMetadata<'_>,
        next_expiry: &mut Option<MonoTime>,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        let mut state = self.lock_state();
        self.prune_expired_locked(&mut state, now, meta, next_expiry, retired);
        let next_handoff = state.expire(now, effects);
        state.schedule(now, effects);
        *next_expiry = (*next_expiry).into_iter().chain(next_handoff).min();
    }

    #[cfg(test)]
    pub(in crate::pool) fn evict_key(
        &self,
        key: &PoolKey,
        san_index: &mut SanIndex,
        effects: &mut Effects<PooledConnection<B>>,
    ) -> Vec<RetiredIdle<B>> {
        self.evict_handoffs(key, effects);
        self.lock_state()
            .cached
            .remove(key)
            .into_iter()
            .flatten()
            .map(|entry| entry.retire(key, san_index, self))
            .collect()
    }

    #[cfg(feature = "rustls")]
    pub(in crate::pool) fn has_alias_candidate(
        &self,
        route: AliasRoute<'_>,
        san_index: &SanIndex,
        rejected_aliases: &mut Rejections,
    ) -> bool {
        if san_index.is_empty() {
            return false;
        }
        let target = route.target;
        let host = san_lookup_name(&target.origin);
        let state = self.lock_state();
        let idle = &state.cached;
        let mut eligible = |san: &str| {
            san_index.get(san).is_some_and(|keys| {
                keys.keys().any(|key| {
                    key.matches_alias_route(target, route.alternate)
                        && idle.get(key).is_some_and(|entries| {
                            entries.iter().any(|entry| {
                                let conn = &entry.connection;
                                conn.peer_chain.is_some()
                                    && conn.sans.iter().any(|name| name == san)
                                    && conn.matches_alias_transport(
                                        target,
                                        route.alternate,
                                        route.excluded.map(Arc::as_ref),
                                    )
                                    && !rejected_aliases
                                        .contains(conn.metrics.association(), &target.origin)
                            })
                        })
                })
            })
        };
        eligible(&host) || with_wildcard_name(&target.origin, &host, eligible).unwrap_or(false)
    }

    #[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
    pub(in crate::pool) fn collect_alias_candidates(
        &self,
        target: &PoolKey,
        addrs: &[SocketAddr],
        alternate: bool,
        excluded: Option<&RejectedAlias>,
        san_index: &SanIndex,
        rejected_aliases: &mut Rejections,
    ) -> Vec<AliasCandidate> {
        let host = san_lookup_name(&target.origin);
        let state = self.lock_state();
        let mut candidates = Vec::new();
        let mut collect_for = |san: &str| {
            let Some(keys) = san_index.get(san) else {
                return;
            };
            for key in keys.keys() {
                if !key.matches_alias_route(target, alternate) {
                    continue;
                }
                let Some(entries) = state.cached.get(key) else {
                    continue;
                };
                for entry in entries.iter().rev() {
                    let conn = &entry.connection;
                    if !conn.matches_alias(target, addrs, alternate, excluded)
                        || !conn.sans.iter().any(|name| name == san)
                    {
                        continue;
                    }
                    candidates.push(AliasCandidate {
                        key: key.clone(),
                        connection: conn.metrics.association(),
                        #[cfg(feature = "rustls")]
                        chain: conn.peer_chain.clone(),
                    });
                }
            }
        };
        collect_for(&host);
        with_wildcard_name(&target.origin, &host, collect_for);
        drop(state);
        if !rejected_aliases.is_empty() {
            candidates.retain(|c| !rejected_aliases.contains(c.connection, &target.origin));
        }
        candidates
    }

    #[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
    pub(in crate::pool) fn checkout_alias_candidate<L>(
        &self,
        candidate: &AliasCandidate,
        ctx: &AliasCheckout<'_, B, L>,
        effects: &mut Effects<PooledConnection<B>>,
    ) -> Option<PooledConnection<B>>
    where
        L: Fn(Version) -> NonZeroUsize,
    {
        let key = &candidate.key;
        let mut state = self.lock_state();
        if state.waiting.is_empty() {
            let entry = state.cached.get_mut(key).and_then(|queue| {
                queue
                    .iter_mut()
                    .find(|entry| entry.connection.metrics.association() == candidate.connection)
            })?;
            let conn = &entry.connection;
            if entry
                .expiry(ctx.now, ctx.policy.idle_timeout, ctx.policy.max_lifetime)
                .is_some()
                || (ctx.at_capacity && conn.physical_id.is_none())
                || !conn.is_ready()
            {
                return None;
            }
            let mut stream =
                conn.clone_for_multiplex_with_limit((ctx.exchange_limit)(conn.version()))?;
            stream.pool = ctx.pool_weak.clone();
            stream.key = Some(key.clone());
            entry.idle_since = ctx.now;
            return Some(stream);
        }
        let entry = state.cached.get(key).and_then(|queue| {
            queue
                .iter()
                .find(|entry| entry.connection.metrics.association() == candidate.connection)
        })?;
        let conn = &entry.connection;
        if entry
            .expiry(ctx.now, ctx.policy.idle_timeout, ctx.policy.max_lifetime)
            .is_some()
            || (ctx.at_capacity && conn.physical_id.is_none())
            || !conn.is_ready()
        {
            return None;
        }
        let id = conn.physical_id;
        let allowed = state.allows_fast_stream_checkout(key, Some(ctx.target), id, effects);
        state
            .cached
            .get_mut(key)
            .and_then(|queue| {
                queue
                    .iter_mut()
                    .find(|entry| entry.connection.metrics.association() == candidate.connection)
            })
            .filter(|_| allowed)
            .and_then(|entry| {
                let conn = &entry.connection;
                let mut stream =
                    conn.clone_for_multiplex_with_limit((ctx.exchange_limit)(conn.version()))?;
                stream.pool = ctx.pool_weak.clone();
                stream.key = Some(key.clone());
                entry.idle_since = ctx.now;
                Some(stream)
            })
    }
}

impl<B: 'static> State<PooledConnection<B>> {
    fn can_reclaim_sender(
        &self,
        capacity: &CapacityKey,
        key: &PoolKey,
        conn: &PooledConnection<B>,
        demand: SpareDemand,
    ) -> bool {
        let Some(budget) = &conn.exchange_budget else {
            return false;
        };
        if budget.idle_since().is_none() {
            return false;
        }
        let Some(member) = conn.member.filter(|_| key.h3_endpoint.is_some()) else {
            return matches!(demand, SpareDemand::Queued);
        };
        if self.members.claim_window(key, member, self.now()).is_err() {
            return true;
        }
        if matches!(demand, SpareDemand::StaleH3) {
            return false;
        }
        // An unopened stream can return its credit after scheduling and
        // before this lock. Give compatible tickets first refusal.
        !conn.is_ready()
            || !self.waiting.get(capacity).is_some_and(|tickets| {
                tickets.iter().any(|id| {
                    self.waiters[id].awaits_stream(key, Some(member))
                        && budget.availability(Some(*id)).is_ok()
                })
            })
    }

    /// Fresh dials bypass stream checkout. Prefer the fresh sender over an
    /// idle one, but never displace a connection with live exchanges.
    fn admit_h2_sender_locked(
        &mut self,
        scheduler: &Scheduler<PooledConnection<B>>,
        key: &PoolKey,
        member: Option<PoolMember>,
        san_index: &mut SanIndex,
        retired: &mut Vec<RetiredIdle<B>>,
    ) -> bool {
        let mut remaining = self.h2_limit.get();
        let mut idle = None;
        // Look up the compatible buckets without scanning unrelated origins.
        let mut owner = key.clone();
        'buckets: for protocol in key.stream_hints() {
            owner.protocol = protocol;
            for (index, entry) in self.cached.get(&owner).into_iter().flatten().enumerate() {
                if entry.connection.member != member
                    || entry.stream_id.is_none()
                    || !entry.connection.is_ready()
                {
                    continue;
                }
                if idle.is_none() && entry.idle_since().is_some() {
                    idle = Some((protocol, index));
                }
                remaining -= 1;
                if remaining == 0 {
                    break 'buckets;
                }
            }
        }
        if remaining > 0 {
            return true;
        }
        let Some((protocol, index)) = idle else {
            return false;
        };
        owner.protocol = protocol;
        let Some(queue) = self.cached.get_mut(&owner) else {
            return false;
        };
        let Some(entry) = queue.remove(index) else {
            return false;
        };
        if queue.is_empty()
            && let Some(queue) = self.cached.remove(&owner)
        {
            recycle_queue(queue, &mut self.recycled_queue);
        }
        retired.push(entry.retire(&owner, san_index, scheduler));
        true
    }

    fn offer_cached_h1_locked(
        &mut self,
        scheduler: &Scheduler<PooledConnection<B>>,
        key: &PoolKey,
        pool_weak: &Weak<Mutex<PoolInner<B>>>,
        meta: &mut CacheMetadata<'_>,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) -> Option<MonoTime> {
        if self.waiting.is_empty() {
            return None;
        }
        let len = self.cached.get(key).map(VecDeque::len)?;
        let now = self.now();
        let eligible = self.h1_waiters(&CapacityKey::from(key), key.protocol, now);
        if !eligible.ordinary && eligible.members.is_empty() {
            return None;
        }
        let mut handoff_deadline = None;
        for index in (0..len).rev() {
            let Some(queue) = self.cached.get_mut(key) else {
                break;
            };
            // A previous offer may have scheduled other cached H1 senders.
            let Some(entry) = queue.get(index) else {
                continue;
            };
            let member = entry.connection.member;
            let Some(id) = entry
                .connection
                .physical_id
                .filter(|_| entry.connection.is_h1())
            else {
                continue;
            };
            if !eligible.contains(member) {
                continue;
            }
            let Some(entry) = self
                .cached
                .get_mut(key)
                .and_then(|queue| queue.remove(index))
            else {
                continue;
            };
            if let Some(reason) =
                entry.expiry(now, meta.policy.idle_timeout, meta.policy.max_lifetime)
            {
                reason.record(meta.counters);
                retired.push(entry.retire(key, meta.san_index, scheduler));
                continue;
            }
            if !entry.connection.is_ready() {
                meta.counters
                    .checkout_not_ready_evictions
                    .fetch_add(1, Ordering::Relaxed);
                retired.push(entry.retire(key, meta.san_index, scheduler));
                continue;
            }
            let since = entry.idle_since;
            match self.offer_h1(
                id,
                key,
                entry.connection,
                since,
                now,
                |conn| conn.pool = pool_weak.clone(),
                effects,
            ) {
                H1Offer::Transferred(end) => {
                    handoff_deadline = handoff_deadline.into_iter().chain(end).min();
                }
                H1Offer::Retire(conn) => retired.push(RetiredIdle::new(conn, scheduler)),
                H1Offer::Idle(connection) => {
                    let idle_entry = IdleConnection {
                        stream_id: None,
                        connection,
                        idle_since: since,
                    };
                    let queue = self.cached.entry(key.clone()).or_default();
                    queue.insert(index.min(queue.len()), idle_entry);
                }
            }
        }
        if self.cached.get(key).is_some_and(VecDeque::is_empty)
            && let Some(queue) = self.cached.remove(key)
        {
            recycle_queue(queue, &mut self.recycled_queue);
        }
        handoff_deadline
    }

    fn checkout_from_key<M, L>(
        &mut self,
        scheduler: &Scheduler<PooledConnection<B>>,
        owner: &PoolKey,
        mode: KeyMatch,
        ctx: &mut CacheCheckout<'_, B, M, L>,
        retired: &mut Vec<RetiredIdle<B>>,
    ) -> Option<PooledConnection<B>>
    where
        M: Fn(&PooledConnection<B>) -> bool,
        L: Fn(Version) -> NonZeroUsize,
    {
        let legacy_at_capacity = ctx
            .meta
            .policy
            .max_active_per_host
            .is_some_and(|max| ctx.active.get(owner).copied().unwrap_or(0) >= max.get());

        let (result, remove_idle_key) = {
            let Self {
                clock,
                cached,
                recycled_queue,
                members,
                ..
            } = self;
            let queue = cached.get_mut(owner)?;

            // Fast path: check out a ready multiplexed sender in place without
            // moving the cached IdleConnection out of and back into its queue.
            if let Some(entry) = queue.back_mut()
                && entry.connection.is_h2_or_h3()
                && entry.connection.member.is_none()
            {
                let protocol_ok = match mode {
                    KeyMatch::Exact => true,
                    KeyMatch::Http2Only => entry.connection.version() == Version::HTTP_2,
                    KeyMatch::Http1Only => false,
                };
                let matched = protocol_ok
                    && (ctx.matches)(&entry.connection)
                    && !(legacy_at_capacity && entry.connection.physical_id.is_none());
                if matched && entry.connection.is_ready() {
                    let now = clock.now();
                    let stream = if let Some(budget) = &entry.connection.exchange_budget {
                        let lifetime_end = entry
                            .connection
                            .lifetime_deadline(ctx.meta.policy.max_lifetime);
                        budget
                            .reserve_checked(now, ctx.meta.policy.idle_timeout, lifetime_end)
                            .and_then(|permit| {
                                entry.connection.clone_multiplex_sender(Some(permit))
                            })
                    } else if entry
                        .expiry(
                            now,
                            ctx.meta.policy.idle_timeout,
                            ctx.meta.policy.max_lifetime,
                        )
                        .is_none()
                    {
                        let limit = (ctx.exchange_limit)(entry.connection.version());
                        entry.connection.clone_for_multiplex_with_limit(limit)
                    } else {
                        None
                    };
                    if let Some(mut cloned) = stream {
                        cloned.pool = ctx.pool_weak.clone();
                        cloned.key = Some(owner.clone());
                        if entry.connection.key.is_some() {
                            entry.connection.pool = Weak::new();
                            entry.connection.key = None;
                        }
                        entry.idle_since = now;
                        increment_active(ctx.active, owner);
                        return Some(cloned);
                    }
                }
            }

            let mut retained_unavailable = Vec::new();
            let mut result = None;
            let mut remove_idle_key = false;

            while let Some(entry) = queue.pop_back() {
                let protocol_ok = match mode {
                    KeyMatch::Exact => true,
                    KeyMatch::Http2Only => entry.connection.version() == Version::HTTP_2,
                    KeyMatch::Http1Only => entry.connection.is_h1(),
                };
                let matched = protocol_ok
                    && (ctx.matches)(&entry.connection)
                    && !(legacy_at_capacity && entry.connection.physical_id.is_none());
                let ready = matched && entry.connection.is_ready();
                // Readiness can observe the budget's deadline. Sample expiry afterwards
                // so a boundary crossing keeps its time-based eviction reason.
                let now = clock.now();
                if let Some(expiry) = entry.expiry(
                    now,
                    ctx.meta.policy.idle_timeout,
                    ctx.meta.policy.max_lifetime,
                ) {
                    expiry.record(ctx.meta.counters);
                    retired.push(entry.retire(owner, ctx.meta.san_index, scheduler));
                    continue;
                }
                // The exclusive H1 fast path bypasses the ticket scheduler.
                // Sample its DNS permission under this same checkout lock.
                if !matched
                    || entry
                        .connection
                        .member
                        .is_some_and(|member| members.claim_window(owner, member, now).is_err())
                {
                    retained_unavailable.push(entry);
                    continue;
                }
                if ready {
                    if entry.connection.is_h2_or_h3() {
                        let mut entry = entry;
                        let limit = (ctx.exchange_limit)(entry.connection.version());
                        let stream = entry.connection.clone_for_multiplex_with_limit(limit);
                        if let Some(mut cloned) = stream {
                            cloned.pool = ctx.pool_weak.clone();
                            cloned.key = Some(owner.clone());
                            entry.connection.pool = Weak::new();
                            entry.connection.key = None;
                            entry.idle_since = now;
                            if !retained_unavailable.is_empty() {
                                queue.extend(retained_unavailable.drain(..).rev());
                            }
                            queue.push_back(entry);
                            result = Some(cloned);
                            break;
                        }
                        entry.idle_since = now;
                        retained_unavailable.push(entry);
                        continue;
                    }
                    if !retained_unavailable.is_empty() {
                        queue.extend(retained_unavailable.drain(..).rev());
                    }
                    remove_idle_key = queue.is_empty();
                    let mut conn = entry.connection;
                    if let Some(member) = conn.member
                        && let Some(id) = conn.physical_id
                        && let Some(record) = self.physical.get_mut(&id)
                    {
                        record.load = members.charge(owner, member);
                    }
                    conn.pool = ctx.pool_weak.clone();
                    conn.key = Some(owner.clone());
                    result = Some(conn);
                    break;
                }
                ctx.meta
                    .counters
                    .checkout_not_ready_evictions
                    .fetch_add(1, Ordering::Relaxed);
                retired.push(entry.retire(owner, ctx.meta.san_index, scheduler));
            }

            if result.is_none() {
                if !retained_unavailable.is_empty() {
                    queue.extend(retained_unavailable.drain(..).rev());
                }
                remove_idle_key = queue.is_empty();
            }

            if remove_idle_key {
                recycle_queue(mem::take(queue), recycled_queue);
            }

            (result, remove_idle_key)
        };

        if remove_idle_key {
            if self.cached.len() == 1 {
                self.cached.clear();
            } else {
                self.cached.remove(owner);
            }
        }
        if result.is_some() {
            increment_active(ctx.active, owner);
        }
        result
    }
}

fn increment_active(active: &mut HashMap<PoolKey, usize>, owner: &PoolKey) {
    if !active.is_empty()
        && let Some(count) = active.get_mut(owner)
    {
        *count += 1;
        return;
    }
    active.insert(owner.clone(), 1);
}

// Busy multiplexed senders stay available even at idle limit zero.
// The common not-full case performs no queue scan.
fn trim_idle<B>(
    queue: &mut VecDeque<IdleConnection<PooledConnection<B>>>,
    max: usize,
) -> Option<IdleConnection<PooledConnection<B>>> {
    if queue.len() <= max {
        return None;
    }
    let mut idle = queue
        .iter()
        .enumerate()
        .filter_map(|(i, entry)| Some((entry.idle_since()?, i)));
    let first = idle.next()?;
    let (count, oldest) = idle.fold((1, first), |(count, oldest), next| {
        (count + 1, oldest.min(next))
    });
    if count <= max {
        return None;
    }
    queue.remove(oldest.1)
}
