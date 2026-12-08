//! Native dial candidate admission and TCP sender handoff.

use super::{
    Candidate, CapacityKey, Effects, Lease, NativeCache, Phase, PhysicalId, Reservation, Scheduler,
};
use crate::error::PoolLimitKind;
use crate::pool::{PoolKey, PooledConnection};
use crate::runtime::transport::DialTicket;
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

impl<T> Scheduler<T> {
    pub(crate) fn set_connection_limit(&self, limit: Option<std::num::NonZeroUsize>) {
        self.0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .limits
            .connections = limit.map_or(0, std::num::NonZeroUsize::get);
    }

    pub(crate) fn begin_tcp(
        &self,
        key: &super::super::PoolKey,
    ) -> Result<DialCandidates<T>, crate::AioductError> {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if state.closed {
            return Err(std::io::Error::other("connection pool is closed").into());
        }
        let id =
            state
                .reserve(key, Instant::now())
                .ok_or_else(|| crate::AioductError::PoolLimit {
                    kind: PoolLimitKind::MaxConnectionsPerKey,
                    limit: Some(state.limits.connections),
                })?;
        Ok(self.dial_candidates(
            key,
            Some(Reservation {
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
        deadline: Option<Instant>,
        queue: bool,
    ) -> super::Acquire<T> {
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
            pool: self.clone(),
            key: key.clone(),
            first: parking_lot::Mutex::new(first),
        }
    }

    pub(in crate::pool) fn configure_tcp(
        &self,
        waiters: usize,
        idle_timeout: std::time::Duration,
        lifetime: Option<std::time::Duration>,
        ready: fn(&T) -> bool,
        put: fn(T, PoolKey, Instant),
        stream: fn(&T, Option<u64>) -> Option<T>,
    ) {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        state.limits.waiters = waiters;
        state.limits.idle_timeout = idle_timeout;
        state.limits.lifetime = lifetime;
        state.cache = Some(NativeCache { ready, put, stream });
    }

    pub(in crate::pool) fn latest_ticket(&self) -> Arc<std::sync::atomic::AtomicU64> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .latest_ticket
            .clone()
    }
}

impl<B> Scheduler<PooledConnection<B>> {
    pub(in crate::pool) fn publish_streams(
        &self,
        key: &PoolKey,
        id: PhysicalId,
        source: PooledConnection<B>,
        #[cfg(feature = "rustls")] rejections: &mut crate::pool::coalescing::Rejections,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(record) = state.physical.get_mut(&id)
            && record.phase == Phase::Attached
        {
            debug_assert!(record.value.is_none());
            record.lookup = key.clone();
            record.value = Some(source);
            state.multiplex.entry(key.clone()).or_default().push(id);
            #[cfg(feature = "rustls")]
            {
                let super::State {
                    aliases,
                    physical,
                    waiters,
                    ..
                } = &mut *state;
                let source = physical[&id]
                    .value
                    .as_ref()
                    .unwrap_or_else(|| unreachable!("published sender"));
                aliases.match_published(key, source, rejections, waiters, effects);
                state.offer_alias_streams(id, None, Instant::now(), effects);
            }
            effects.changed.insert(CapacityKey::from(key));
            state.schedule(Instant::now(), effects);
        } else {
            effects.dispose.push(source);
        }
    }
}

impl<T> Scheduler<T> {
    pub(in crate::pool) fn withdraw_streams(&self, id: PhysicalId) {
        let mut effects = Effects::default();
        {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let Some(record) = state.physical.get(&id) else {
                return;
            };
            let key = record.lookup.clone();
            state.withdraw_streams(&key, id, &mut effects);
            state.schedule(Instant::now(), &mut effects);
        }
        effects.run();
    }

    /// Service older compatible tickets before a fast checkout. A new alias
    /// also respects the target FIFO while an older ticket awaits routing evidence.
    pub(in crate::pool) fn checkout_stream(
        &self,
        owner: &PoolKey,
        alias: Option<&PoolKey>,
        physical: Option<PhysicalId>,
        source: &T,
        effects: &mut Effects<T>,
    ) -> Option<T> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if !state.waiting.is_empty() {
            #[cfg(feature = "rustls")]
            if let Some(id) = physical {
                state.offer_alias_streams(id, None, Instant::now(), effects);
            }
            #[cfg(not(feature = "rustls"))]
            let _ = physical;
            for key in std::iter::once(owner).chain(alias) {
                let capacity = CapacityKey::from(key);
                if state.waiting.contains_key(&capacity) {
                    effects.changed.insert(capacity);
                }
            }
            state.schedule(Instant::now(), effects);
            if state.awaits_reuse(owner) {
                return None;
            }
            if let Some(target) = alias
                && state
                    .waiting
                    .get(&CapacityKey::from(target))
                    .is_some_and(|tickets| {
                        tickets.iter().any(|id| {
                            let waiter = &state.waiters[id];
                            #[cfg(feature = "rustls")]
                            if state.aliases.registered(*id) {
                                return false;
                            }
                            waiter.reuse && &waiter.key == target && waiter.assignment.is_none()
                        })
                    })
            {
                return None;
            }
        }
        (state.cache.as_ref()?.stream)(source, None)
    }

    pub(in crate::pool) fn has_h1_waiter(&self, key: &PoolKey) -> bool {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        !state.waiting.is_empty()
            && state
                .waiting
                .get(&CapacityKey::from(key))
                .is_some_and(|tickets| {
                    tickets.iter().any(|id| {
                        let waiter = &state.waiters[id];
                        waiter.reuse && &waiter.key == key
                    })
                })
    }

    pub(in crate::pool) fn pending_at_cap(
        &self,
        key: &PoolKey,
        keep_for_reuse: Option<&PoolKey>,
    ) -> bool {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let cap = CapacityKey::from(key);
        state.limits.connections != 0
            && state
                .counts
                .get(&cap)
                .is_some_and(|n| *n >= state.limits.connections)
            && state.waiting.get(&cap).is_some_and(|tickets| {
                tickets.iter().any(|id| {
                    let waiter = &state.waiters[id];
                    waiter.assignment.is_none()
                        && (!waiter.reuse || keep_for_reuse != Some(&waiter.key))
                })
            })
    }

    pub(in crate::pool) fn schedule_key(
        &self,
        key: &PoolKey,
        _id: Option<PhysicalId>,
        effects: &mut Effects<T>,
    ) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(feature = "rustls")]
        if let Some(id) = _id {
            state.offer_alias_streams(id, None, Instant::now(), effects);
        }
        let capacity = CapacityKey::from(key);
        if state.waiting.contains_key(&capacity) {
            effects.changed.insert(capacity);
            state.schedule(Instant::now(), effects);
        }
    }

    pub(in crate::pool) fn negotiated(&self, key: &PoolKey, id: PhysicalId) {
        let mut effects = Effects::default();
        {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if state.negotiating.get(key) == Some(&id) {
                state.negotiating.remove(key);
                effects.changed.insert(CapacityKey::from(key));
                state.schedule(Instant::now(), &mut effects);
            }
        }
        effects.run();
    }

    #[cfg(test)]
    pub(in crate::pool) fn evict_handoffs(&self, key: &PoolKey, effects: &mut Effects<T>) {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let capacity = CapacityKey::from(key);
        let Some(waiters) = state.waiting.get(&capacity) else {
            return;
        };
        let assigned: Vec<_> = waiters
            .iter()
            .filter_map(|id| {
                let waiter = &state.waiters[id];
                match waiter.assignment {
                    Some(super::Assignment::Reuse(id)) if &waiter.key == key => Some(id),
                    _ => None,
                }
            })
            .collect();
        for id in assigned {
            state.retire(id, effects);
        }
        state.schedule(Instant::now(), effects);
    }

    /// Called under the ordinary idle lock before insertion or idle trimming.
    /// The caller has checked the physical lifetime at `now`. A sender either
    /// moves to one waiter, stays with the caller, or retires.
    pub(in crate::pool) fn offer_h1(
        &self,
        id: PhysicalId,
        key: &PoolKey,
        value: T,
        since: Instant,
        now: Instant,
        effects: &mut Effects<T>,
    ) -> H1Offer<T> {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let Some(record) = state.physical.get(&id) else {
            return H1Offer::Retire(value);
        };
        if record.phase != Phase::Attached
            || record.capacity != CapacityKey::from(key)
            || record.group.is_closing()
            || now.saturating_duration_since(since) >= state.limits.idle_timeout
        {
            return H1Offer::Retire(value);
        }
        let capacity = record.capacity.clone();
        if !state.waiting.contains_key(&capacity) {
            return H1Offer::Idle(value);
        }

        let record = state
            .physical
            .get_mut(&id)
            .unwrap_or_else(|| unreachable!("the attached record was just checked under the lock"));
        record.lookup = key.clone();
        record.idle_since = since;
        record.value = Some(value);
        record.phase = Phase::Idle;
        state.idle.entry(key.clone()).or_default().push_back(id);
        effects.changed.insert(capacity.clone());
        state.schedule(now, effects);

        let Some(record) = state
            .physical
            .get_mut(&id)
            .filter(|r| r.phase == Phase::Idle)
        else {
            return H1Offer::Transferred(
                state
                    .physical
                    .get(&id)
                    .filter(|record| record.phase == Phase::Assigned)
                    .and_then(|record| state.handoff_deadline(record)),
            );
        };
        record.phase = Phase::Attached;
        let value = record
            .value
            .take()
            .unwrap_or_else(|| unreachable!("an unassigned H1 offer still owns its sender"));
        state.remove_idle(id, key);
        // A queued request requiring a different connection can use the slot
        // only after we retire this spare sender and receive disposal receipts.
        if state
            .waiting
            .get(&capacity)
            .is_some_and(|ids| ids.iter().any(|id| state.waiters[id].assignment.is_none()))
        {
            H1Offer::Retire(value)
        } else {
            H1Offer::Idle(value)
        }
    }
}

pub(in crate::pool) enum H1Offer<T> {
    Transferred(Option<Instant>),
    Idle(T),
    Retire(T),
}

impl<T> Lease<T> {
    pub(in crate::pool) fn into_attached(mut self) -> T {
        self.value
            .take()
            .unwrap_or_else(|| unreachable!("a newly claimed exclusive lease owns its sender"))
    }
}

/// A logical establishment owns one or more candidate reservations. Each
/// candidate is charged separately, while a full cap only postpones the next
/// candidate and does not stop already running attempts.
pub(crate) struct DialCandidates<T> {
    pool: Scheduler<T>,
    key: super::super::PoolKey,
    first: parking_lot::Mutex<Option<Reservation<T>>>,
}

impl<T> DialCandidates<T> {
    async fn reserve(&self) -> std::io::Result<Reservation<T>> {
        if let Some(first) = self.first.lock().take() {
            return Ok(first);
        }

        loop {
            let listener = {
                let mut state = self
                    .pool
                    .0
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                if state.closed {
                    return Err(std::io::Error::other("connection pool is closed"));
                }
                if let Some(id) = state.reserve(&self.key, Instant::now()) {
                    return Ok(Reservation {
                        pool: Arc::downgrade(&self.pool.0),
                        id,
                        armed: true,
                    });
                }
                state
                    .dial_capacity
                    .entry(CapacityKey::from(&self.key))
                    .or_default()
                    .listen()
            };
            listener.await;
        }
    }

    pub(crate) async fn start(
        &self,
    ) -> std::io::Result<(Candidate<T>, DialTicket, impl Future<Output = ()> + use<T>)> {
        let (candidate, ticket, observe) = self
            .reserve()
            .await?
            .start_with_ticket()
            .map_err(|_| std::io::Error::other("connection pool is closed"))?;
        let completion = candidate.completion();
        Ok((candidate, ticket, async move {
            observe.await;
            completion.tasks_disposed().await;
        }))
    }
}

impl<T> Candidate<T> {
    pub(crate) fn group(&self) -> crate::runtime::task_group::TaskGroup {
        self.completion.group.clone()
    }
}

impl<B> Candidate<PooledConnection<B>> {
    /// Transfer setup ownership to the registered protocol driver. A response
    /// body or an upgrade may continue using the I/O after its sender is gone.
    pub(crate) fn attach(mut self, connection: &mut PooledConnection<B>) {
        let id = self.completion.id;
        connection.physical_id = Some(id);
        if let Some(pool) = self.completion.pool.upgrade() {
            let mut effects = Effects::default();
            {
                let mut state = pool.lock().unwrap_or_else(|error| error.into_inner());
                if let Some(record) = state.physical.get_mut(&id) {
                    connection.created_at = record.created;
                    record.setup_owned = false;
                    if record.phase == Phase::Dialing {
                        record.phase = Phase::Attached;
                    }
                    state.release_if_disposed(id, &mut effects);
                    state.schedule(Instant::now(), &mut effects);
                }
            }
            effects.run();
        }
        self.armed = false;
    }
}
