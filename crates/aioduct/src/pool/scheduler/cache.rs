//! Cache operations encapsulated inside [`Scheduler`] so no lock guard leaves
//! the scheduler module tree.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(any(feature = "rustls", test, feature = "__bench"))]
use std::iter::once;
use std::mem;
#[cfg(any(feature = "rustls", test, feature = "__bench"))]
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use http::Version;

use super::{Assignment, CapacityKey, Effects, H1Offer, PhysicalId, Scheduler, State, TcpMember};
#[cfg(feature = "rustls")]
use crate::pool::coalescing::AliasRoute;
#[cfg(any(feature = "rustls", test, feature = "__bench"))]
use crate::pool::coalescing::{AliasCandidate, RejectedAlias, Rejections};
use crate::pool::{
    ExchangeBudget, IdleConnection, PoolCounters, PoolInner, PoolKey, PoolOrigin, PooledConnection,
    ProtocolHint, ProxyRoute, RetiredIdle, SanIndex,
};

// Collect once per H1 bucket. Ordinary routes do not allocate a member set.
#[derive(Default)]
struct H1Waiters {
    ordinary: bool,
    members: HashSet<TcpMember>,
}

impl H1Waiters {
    fn contains(&self, member: Option<TcpMember>) -> bool {
        member.map_or(self.ordinary, |id| self.members.contains(&id))
    }
}

impl<T> State<T> {
    fn h1_waiters(&self, capacity: &CapacityKey, hint: ProtocolHint, now: Instant) -> H1Waiters {
        let mut eligible = H1Waiters::default();
        for id in self.waiting.get(capacity).into_iter().flatten() {
            let waiter = &self.waiters[id];
            if !waiter.reuse || waiter.key.h1_reuse_protocol() != Some(hint) {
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
    pub(in crate::pool) matches: M,
    pub(in crate::pool) exchange_limit: L,
}

#[cfg(any(feature = "rustls", test, feature = "__bench"))]
pub(in crate::pool) struct AliasCheckout<'a, B, L> {
    pub(in crate::pool) target: &'a PoolKey,
    pub(in crate::pool) now: Instant,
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
    pub(in crate::pool) fn discovery_activity(
        &self,
    ) -> impl Fn(&PoolOrigin, Instant) -> bool + use<B> {
        let pool = Arc::downgrade(&self.0);
        move |origin, now| {
            let Some(pool) = pool.upgrade() else {
                return false;
            };
            let state = pool.lock().unwrap_or_else(|e| e.into_inner());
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
        if queue.is_empty() {
            state.cached.remove(key);
        }
        Some(entry.retire(key, san_index, self))
    }

    pub(in crate::pool) fn take_all_cached(
        &self,
    ) -> HashMap<PoolKey, VecDeque<IdleConnection<PooledConnection<B>>>> {
        mem::take(&mut self.lock_state().cached)
    }
}

impl<B: 'static> Scheduler<PooledConnection<B>> {
    /// Offer any idle H1 senders cached under `key` to waiting tickets in FIFO
    /// order, returning the earliest handoff expiry deadline if any transferred.
    pub(in crate::pool) fn offer_cached_h1(
        &self,
        key: &PoolKey,
        meta: &mut CacheMetadata<'_>,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) -> Option<Instant> {
        let mut state = self.lock_state();
        state.offer_cached_h1_locked(self, key, meta, retired, effects)
    }

    /// Checkout a ready connection for `key`, offering cached H1 connections to
    /// older waiters first under a single lock acquisition.
    pub(in crate::pool) fn checkout_cached<M, L>(
        &self,
        key: &PoolKey,
        ctx: &mut CacheCheckout<'_, B, M, L>,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) -> (Option<PooledConnection<B>>, Option<Instant>)
    where
        M: Fn(&PooledConnection<B>) -> bool,
        L: Fn(Version) -> NonZeroUsize,
    {
        let mut state = self.lock_state();
        let h1_key = key.h1_reuse_key();
        let handoff_deadline = h1_key.as_deref().and_then(|owner| {
            state.offer_cached_h1_locked(self, owner, &mut ctx.meta, retired, effects)
        });
        let allow_stream =
            !key.allows_multiplex() || state.allows_fast_stream_checkout(key, None, None, effects);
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

        if found.is_none()
            && let Some(owner) = h1_key.as_deref()
            && owner.protocol != key.protocol
        {
            found = state.checkout_from_key(self, owner, KeyMatch::Http1Only, ctx, retired);
        }

        if let Some((connection, owner)) = found {
            *ctx.active.entry(owner).or_insert(0) += 1;
            return (Some(connection), handoff_deadline);
        }
        (None, handoff_deadline)
    }

    /// Fresh dials bypass stream checkout. Prefer the fresh sender over an
    /// idle one, but never displace a connection with live exchanges. The
    /// caller holds the check-in metadata lock through publication.
    pub(in crate::pool) fn admit_h2_sender(
        &self,
        key: &PoolKey,
        member: Option<TcpMember>,
        san_index: &mut SanIndex,
        retired: &mut Vec<RetiredIdle<B>>,
    ) -> bool {
        let mut state = self.lock_state();
        if !state.members.current_member(key, member) {
            return false;
        }
        let mut remaining = state.h2_limit.get();
        let mut idle = None;
        // Look up the compatible buckets without scanning unrelated origins.
        let mut owner = key.clone();
        'buckets: for protocol in key.stream_hints() {
            owner.protocol = protocol;
            for (index, entry) in state.cached.get(&owner).into_iter().flatten().enumerate() {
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
        let Some(queue) = state.cached.get_mut(&owner) else {
            return false;
        };
        let Some(entry) = queue.remove(index) else {
            return false;
        };
        if queue.is_empty() {
            state.cached.remove(&owner);
        }
        retired.push(entry.retire(&owner, san_index, self));
        true
    }

    pub(in crate::pool) fn insert_cached_and_publish(
        &self,
        key: PoolKey,
        entry: IdleConnection<PooledConnection<B>>,
        can_multiplex: bool,
        meta: &mut CacheMetadata<'_>,
        #[cfg(feature = "rustls")] rejections: &mut Rejections,
        effects: &mut Effects<PooledConnection<B>>,
    ) -> Option<RetiredIdle<B>> {
        let mut state = self.lock_state();
        let since = entry.idle_since;
        let max_idle = meta.policy.max_idle_per_host;
        let publish = entry.stream_id.map(|id| (key.clone(), id));
        let mut slot = match state.cached.entry(key) {
            Entry::Occupied(slot) => slot,
            Entry::Vacant(slot) => slot.insert_entry(VecDeque::new()),
        };
        let queue = slot.get_mut();
        if queue.back().is_none_or(|last| last.idle_since <= since) {
            queue.push_back(entry);
        } else {
            let index = queue.partition_point(|existing| existing.idle_since <= since);
            queue.insert(index, entry);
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
            slot.remove();
        }
        if let Some((publish_key, id)) = publish {
            state.publish_streams(
                &publish_key,
                id,
                #[cfg(feature = "rustls")]
                rejections,
                effects,
            );
        }
        evicted
    }

    pub(in crate::pool) fn take_spare(
        &self,
        key: &PoolKey,
        san_index: &mut SanIndex,
    ) -> Option<RetiredIdle<B>> {
        let mut state = self.lock_state();
        let capacity = CapacityKey::from(key);
        if !state.needs_spare(&capacity, None) {
            return None;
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
            if source.h3_endpoint.is_some() && !state.needs_spare(&capacity, Some(&source)) {
                return None;
            }
            state.cached.get(&source)?.iter().position(|entry| {
                entry.connection.exchange_budget.is_some() && entry.idle_since().is_some()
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
                    let eligible = state.h1_waiters(&capacity, hint, Instant::now());
                    queue.iter().position(|entry| {
                        entry.connection.is_h1()
                            && entry.connection.physical_id.is_some()
                            && !eligible.contains(entry.connection.member)
                    })
                })
        })?;
        let queue = state.cached.get_mut(&source)?;
        let entry = queue.remove(index)?;
        if queue.is_empty() {
            state.cached.remove(&source);
        }
        if let Some(id) = entry.connection.physical_id {
            state.reclaim_spare(id);
        }
        Some(entry.retire(&source, san_index, self))
    }

    pub(in crate::pool) fn reconcile_multiplex_cache(
        &self,
        key: &PoolKey,
        id: Option<PhysicalId>,
        budget: &Arc<ExchangeBudget>,
        withdraw: bool,
        meta: &mut CacheMetadata<'_>,
        effects: &mut Effects<PooledConnection<B>>,
    ) -> Option<RetiredIdle<B>> {
        let mut state = self.lock_state();
        state.schedule_key(key, id, effects);
        let entry = state.cached.get_mut(key).and_then(|queue| {
            if withdraw
                && let Some(i) = queue.iter().position(|entry| {
                    entry
                        .connection
                        .exchange_budget
                        .as_ref()
                        .is_some_and(|existing| Arc::ptr_eq(existing, budget))
                })
            {
                let entry = queue.remove(i)?;
                if let Some(expiry) = entry.expiry(
                    Instant::now(),
                    meta.policy.idle_timeout,
                    meta.policy.max_lifetime,
                ) {
                    expiry.record(meta.counters);
                }
                return Some(entry);
            }
            let evicted = trim_idle(queue, meta.policy.max_idle_per_host)?;
            meta.counters
                .capacity_evictions
                .fetch_add(1, Ordering::Relaxed);
            Some(evicted)
        });
        if state.cached.get(key).is_some_and(VecDeque::is_empty) {
            state.cached.remove(key);
        }
        entry.map(|entry| entry.retire(key, meta.san_index, self))
    }

    pub(in crate::pool) fn prune_expired(
        &self,
        now: Instant,
        meta: &mut CacheMetadata<'_>,
        next_expiry: &mut Option<Instant>,
        retired: &mut Vec<RetiredIdle<B>>,
    ) {
        let mut state = self.lock_state();
        for (key, queue) in &mut state.cached {
            let count = queue.len();
            for _ in 0..count {
                let Some(entry) = queue.pop_front() else {
                    break;
                };
                if let Some(expiry) =
                    entry.expiry(now, meta.policy.idle_timeout, meta.policy.max_lifetime)
                {
                    expiry.record(meta.counters);
                    retired.push(entry.retire(key, meta.san_index, self));
                } else {
                    *next_expiry = (*next_expiry)
                        .into_iter()
                        .chain(entry.deadline(meta.policy.idle_timeout, meta.policy.max_lifetime))
                        .min();
                    queue.push_back(entry);
                }
            }
        }
        state.cached.retain(|_, queue| !queue.is_empty());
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
        eligible(&target.origin.host) || target.wildcard_name().is_some_and(|name| eligible(&name))
    }

    #[cfg(any(feature = "rustls", test, feature = "__bench"))]
    pub(in crate::pool) fn collect_alias_candidates(
        &self,
        target: &PoolKey,
        addrs: &[SocketAddr],
        alternate: bool,
        excluded: Option<&RejectedAlias>,
        san_index: &SanIndex,
        rejected_aliases: &mut Rejections,
    ) -> Vec<AliasCandidate> {
        let host = &target.origin.host;
        let wildcard = target.wildcard_name();
        let state = self.lock_state();
        let mut candidates = Vec::new();
        for san in once(host.as_str()).chain(wildcard.as_deref()) {
            let Some(keys) = san_index.get(san) else {
                continue;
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
        }
        drop(state);
        candidates.retain(|c| !rejected_aliases.contains(c.connection, &target.origin));
        candidates
    }

    #[cfg(any(feature = "rustls", test, feature = "__bench"))]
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
    fn offer_cached_h1_locked(
        &mut self,
        scheduler: &Scheduler<PooledConnection<B>>,
        key: &PoolKey,
        meta: &mut CacheMetadata<'_>,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) -> Option<Instant> {
        if self.waiting.is_empty() {
            return None;
        }
        let len = self.cached.get(key).map(VecDeque::len)?;
        let now = Instant::now();
        let eligible = self.h1_waiters(&CapacityKey::from(key), key.protocol, now);
        if !eligible.ordinary && eligible.members.is_empty() {
            return None;
        }
        let mut handoff_deadline = None;
        for index in (0..len).rev() {
            let Some(queue) = self.cached.get_mut(key) else {
                break;
            };
            let entry = &queue[index];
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
            match self.offer_h1(id, key, entry.connection, since, now, effects) {
                H1Offer::Transferred(end) => {
                    handoff_deadline = handoff_deadline.into_iter().chain(end).min();
                }
                H1Offer::Retire(conn) => retired.push(RetiredIdle::new(conn, scheduler)),
                H1Offer::Idle(connection) => {
                    self.cached.entry(key.clone()).or_default().insert(
                        index,
                        IdleConnection {
                            stream_id: None,
                            connection,
                            idle_since: since,
                        },
                    );
                }
            }
        }
        if self.cached.get(key).is_some_and(VecDeque::is_empty) {
            self.cached.remove(key);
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
    ) -> Option<(PooledConnection<B>, PoolKey)>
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
            let queue = self.cached.get_mut(owner)?;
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
                let now = Instant::now();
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
                    || entry.connection.member.is_some_and(|member| {
                        self.members.claim_window(owner, member, now).is_err()
                    })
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
                            // drain avoids double-move; after drain the vec is empty
                            queue.extend(retained_unavailable.drain(..).rev());
                            queue.push_back(entry);
                            result = Some(cloned);
                            break;
                        }
                        entry.idle_since = now;
                        retained_unavailable.push(entry);
                        continue;
                    }
                    queue.extend(retained_unavailable.drain(..).rev());
                    remove_idle_key = queue.is_empty();
                    let mut conn = entry.connection;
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
                queue.extend(retained_unavailable.drain(..).rev());
                remove_idle_key = queue.is_empty();
            }

            (result, remove_idle_key)
        };

        if remove_idle_key {
            self.cached.remove(owner);
        }
        result.map(|conn| (conn, owner.clone()))
    }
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
