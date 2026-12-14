//! TCP membership is a reuse constraint inside a route. It never partitions
//! the physical limit, idle retention, waiter budget or FIFO.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Instant;

use super::{CapacityKey, Effects, HttpUse, Phase, Scheduler, State};
use crate::endpoint_discovery::membership::Member;
use crate::pool::{
    ConnectionPool, PoolKey, PoolOrigin, PooledConnection, ProxyRoute, RetiredIdle, SanIndex,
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

impl<T> State<T> {
    pub(super) fn current_member(&self, key: &PoolKey, member: Option<TcpMember>) -> bool {
        member.is_none_or(|member| {
            key.proxy_route == ProxyRoute::DIRECT
                && key.forced_addr.is_none()
                && key.h3_endpoint.is_none()
                && self
                    .members
                    .get(&key.origin)
                    .is_some_and(|set| set.contains(&member))
        })
    }
}

impl<B: 'static> ConnectionPool<B> {
    /// Publish a complete view in discovery order. A displaced ticket can
    /// take the first surviving member without giving up its FIFO position.
    /// A failed lookup is not a publication.
    #[allow(dead_code, reason = "called by endpoint-aware TCP admission")]
    pub(crate) fn publish_tcp_members(&self, origin: &PoolOrigin, members: &[Member]) {
        let current = members.iter().map(TcpMember::from).collect::<HashSet<_>>();
        let fallback = members.first().map(TcpMember::from);
        let mut effects = Effects::default();
        let mut retired = Vec::new();
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let inner = &mut *inner;
            let scheduler = &inner.physical;
            let mut state = scheduler.lock_state();
            if state
                .members
                .get(origin)
                .map_or(current.is_empty(), |previous| *previous == current)
            {
                return;
            }
            if current.is_empty() {
                state.members.remove(origin);
            } else {
                state.members.insert(origin.clone(), current);
            }
            state.withdraw_members(
                origin,
                fallback,
                scheduler,
                &mut inner.san_index,
                &mut retired,
                &mut effects,
            );
        }
        effects.run();
        for entry in retired {
            entry.dispose();
        }
    }
}

impl<B> State<PooledConnection<B>> {
    fn withdraw_members(
        &mut self,
        origin: &PoolOrigin,
        fallback: Option<TcpMember>,
        scheduler: &Scheduler<PooledConnection<B>>,
        index: &mut SanIndex,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        let current = self.members.get(origin);
        let removed = |member: Option<TcpMember>| {
            member.is_some_and(|id| !current.is_some_and(|set| set.contains(&id)))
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
        for waiter in self.waiters.values_mut() {
            if &waiter.key.origin == origin && removed(waiter.member) {
                waiter.h1_peer = None;
                waiter.needs_slot = false;
                if let Some(next) = fallback {
                    waiter.member = Some(next);
                }
                if let Some(waker) = waiter.waker.take() {
                    effects.wake.push(waker);
                }
                effects.changed.insert(CapacityKey::from(&waiter.key));
            }
        }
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
        self.dial_capacity.retain(|key, event| {
            if &key.origin != origin {
                return true;
            }
            effects.notify.push(event.clone());
            false
        });
        self.schedule(Instant::now(), effects);
    }
}
