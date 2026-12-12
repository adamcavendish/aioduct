//! Read occupancy from physical owners, even after their cached senders leave.
use super::*;
use crate::pool::{ExchangeBudget, PoolInner, PooledConnection};

#[derive(Default)]
pub(in crate::pool) struct Inventory {
    pub(in crate::pool) connections: usize,
    pub(in crate::pool) reusable_connections: usize,
    pub(in crate::pool) in_flight_requests: usize,
    pub(in crate::pool) draining_connections: usize,
    pub(in crate::pool) waiters: usize,
}

impl<B> Scheduler<PooledConnection<B>> {
    pub(in crate::pool) fn attach_h1(&self, id: PhysicalId, key: &PoolKey) {
        let mut state = self.lock();
        let State {
            physical, counts, ..
        } = &mut *state;
        if let Some(record) = physical.get_mut(&id) {
            // Adaptive h2c fallback can rekey the same H1 transport.
            if matches!(record.http, HttpUse::Establishing) {
                counts
                    .get_mut(&record.capacity)
                    .unwrap_or_else(|| unreachable!("attached H1 owns a physical slot"))
                    .http1 += 1;
            }
            record.lookup = key.clone();
            record.http = HttpUse::H1;
        }
    }

    pub(in crate::pool) fn detach_h1(&self, id: PhysicalId) {
        if let Some(record) = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .physical
            .get_mut(&id)
        {
            record.http = HttpUse::Upgraded;
        }
    }

    pub(in crate::pool) fn track_budget(
        &self,
        id: PhysicalId,
        key: &PoolKey,
        budget: Arc<ExchangeBudget>,
    ) {
        if let Some(record) = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .physical
            .get_mut(&id)
        {
            record.lookup = key.clone();
            record.http = HttpUse::Multiplex(budget);
        }
    }

    pub(in crate::pool) fn inventory(&self, pool: &PoolInner<B>) -> HashMap<PoolKey, Inventory> {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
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
            let mut draining = closing;
            let entry = cached.get(id);
            match &record.http {
                HttpUse::Establishing => {}
                HttpUse::Upgraded => draining = true,
                HttpUse::H1 => {
                    let expired = pool
                        .max_lifetime
                        .is_some_and(|life| now.duration_since(record.created) >= life)
                        || entry
                            .is_some_and(|e| now.duration_since(e.idle_since) >= pool.idle_timeout);
                    draining |= expired;
                    if let Some(entry) = entry {
                        row.reusable_connections +=
                            usize::from(!draining && entry.connection.is_ready());
                    } else if record.phase == Phase::Attached && !closing {
                        row.in_flight_requests += 1;
                    }
                }
                HttpUse::Multiplex(budget) => {
                    let (charged, accepting, spare) = budget.inventory();
                    row.in_flight_requests += charged;
                    draining |= !accepting;
                    if let Some(entry) = entry {
                        let ready = entry.connection.is_ready();
                        draining |= !ready;
                        row.reusable_connections += usize::from(!draining && spare);
                    }
                }
            }
            row.draining_connections += usize::from(draining);
        }
        for waiter in state.waiters.values() {
            rows.entry(waiter.key.clone()).or_default().waiters += 1;
        }
        rows
    }
}
