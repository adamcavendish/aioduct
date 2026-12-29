//! Read occupancy from physical owners, even after their cached senders leave.
use std::collections::HashMap;
use std::sync::Arc;

use super::{Effects, HttpUse, Phase, PhysicalId, Scheduler, State};
use crate::pool::{ExchangeBudget, PoolInner, PoolKey, PooledConnection};

#[derive(Default)]
pub(in crate::pool) struct Inventory {
    pub(in crate::pool) connections: usize,
    pub(in crate::pool) reusable_connections: usize,
    pub(in crate::pool) in_flight_requests: usize,
    pub(in crate::pool) draining_connections: usize,
    pub(in crate::pool) waiters: usize,
}

impl<T> State<T> {
    /// Charge a physical attempt exactly once, whether the protocol became
    /// known at reservation, endpoint selection, or final attachment.
    pub(super) fn commit_h1(&mut self, id: PhysicalId, effects: &mut Effects<T>) {
        let Some(record) = self.physical.get_mut(&id) else {
            return;
        };
        if !matches!(record.http, HttpUse::Establishing) {
            return;
        }
        record.http = HttpUse::H1Establishing;
        let capacity = record.capacity.clone();
        self.counts
            .get_mut(&capacity)
            .unwrap_or_else(|| unreachable!("a physical attempt owns a slot"))
            .h1_bound += 1;
        self.wake_h1_capped_waiters(&capacity, effects);
    }
}

impl<B> Scheduler<PooledConnection<B>> {
    #[cfg(test)]
    pub(in crate::pool) fn set_physical_created_at(
        &self,
        id: PhysicalId,
        created: crate::core::time::MonoTime,
    ) {
        if let Some(record) = self.lock_state().physical.get_mut(&id) {
            record.created = created;
        }
    }

    pub(in crate::pool) fn attach_h1(
        &self,
        id: PhysicalId,
        key: &PoolKey,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        let mut state = self.lock_state();
        state.commit_h1(id, effects);
        let Some(record) = state.physical.get_mut(&id) else {
            return;
        };
        record.lookup = key.clone();
        record.http = HttpUse::H1;
    }

    pub(in crate::pool) fn detach_h1(&self, id: PhysicalId) {
        if let Some(record) = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .physical
            .get_mut(&id)
        {
            record.load = None;
            record.http = HttpUse::Upgraded;
        }
    }

    pub(in crate::pool) fn track_budget(
        &self,
        id: PhysicalId,
        key: &PoolKey,
        budget: Arc<ExchangeBudget>,
    ) {
        let mut state = self.lock_state();
        if let Some(record) = state.physical.get(&id)
            && (record.withdrawn || !state.members.current_member(key, record.member))
        {
            // Withdrawal between the first claim and sender publication.
            budget.withdraw();
        }
        if let Some(record) = state.physical.get_mut(&id) {
            record.lookup = key.clone();
            if let Some(load) = record.load.take() {
                budget.track_member(load.0.clone());
            }
            record.http = HttpUse::Multiplex(budget);
        }
    }

    pub(in crate::pool) fn inventory(&self, pool: &PoolInner<B>) -> HashMap<PoolKey, Inventory> {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = state.now();
        let cached: HashMap<_, _> = state
            .cached
            .values()
            .flatten()
            .filter_map(|entry| Some((entry.connection.physical_id?, entry)))
            .collect();
        let mut rows = HashMap::<PoolKey, Inventory>::new();
        for (id, record) in &state.physical {
            let row = rows.entry(record.lookup.clone()).or_default();
            row.connections += 1;
            let closing = record.phase == Phase::Closing || record.group.is_closing();
            let mut draining = closing
                || record.withdrawn
                || !state.members.current_member(&record.lookup, record.member);
            let eligible = record
                .member
                .is_none_or(|id| state.members.claim_window(&record.lookup, id, now).is_ok());
            let entry = cached.get(id);
            match &record.http {
                HttpUse::Establishing | HttpUse::H1Establishing => {}
                HttpUse::Upgraded => draining = true,
                HttpUse::H1 => {
                    let idle_since = entry.map(|e| e.idle_since).or_else(|| {
                        matches!(record.phase, Phase::Idle | Phase::Assigned)
                            .then_some(record.idle_since)
                    });
                    let expired = pool
                        .max_lifetime
                        .and_then(|life| record.created.checked_add(life))
                        .is_some_and(|end| now >= end)
                        || idle_since
                            .and_then(|since| since.checked_add(pool.idle_timeout))
                            .is_some_and(|end| now >= end);
                    let ready = if let Some(entry) = entry {
                        entry.connection.is_ready_at(now)
                    } else if matches!(record.phase, Phase::Idle | Phase::Assigned) {
                        record
                            .value
                            .as_ref()
                            .is_none_or(|conn| conn.is_ready_at(now))
                    } else {
                        true
                    };
                    draining |= expired || !ready;
                    if entry.is_some() {
                        row.reusable_connections += usize::from(eligible && !draining);
                    } else if record.phase == Phase::Attached && !closing {
                        row.in_flight_requests += 1;
                    }
                }
                HttpUse::Multiplex(budget) => {
                    let (charged, accepting, spare) = budget.inventory_at(now);
                    row.in_flight_requests += charged;
                    draining |= !accepting;
                    if let Some(entry) = entry {
                        let ready = entry.connection.is_ready_at(now);
                        draining |= !ready;
                        row.reusable_connections += usize::from(eligible && !draining && spare);
                    }
                }
            }
            row.draining_connections += usize::from(draining);
        }
        for waiter in state.waiters.values() {
            rows.entry(waiter.key.clone()).or_default().waiters += 1;
        }
        for ((deadline, _), key) in &state.discovery {
            if deadline.is_none_or(|end| end > now) {
                rows.entry(key.clone()).or_default().waiters += 1;
            }
        }
        rows
    }
}
