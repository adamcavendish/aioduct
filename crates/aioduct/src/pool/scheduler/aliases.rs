//! Queue membership is scoped to live requests and physical connections. A
//! publication looks up the certificate names. A credit return uses only the
//! tickets already matched to that physical ID and its exact-owner FIFO.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::mem;
use std::sync::{Arc, Mutex, Weak};

use rustls::pki_types::CertificateDer;

use super::{
    Acquire, Assignment, CapacityKey, Effects, PhysicalId, Scheduler, State, Waiter, WaiterId,
};
use crate::core::time::MonoTime;
use crate::pool::coalescing::{AliasAdmission, Rejections};
use crate::pool::{PoolInner, PoolKey, PooledConnection};

type Chain = Arc<[CertificateDer<'static>]>;

#[derive(Default)]
pub(super) struct AliasWaiters {
    names: HashMap<String, BTreeSet<WaiterId>>,
    requests: HashMap<WaiterId, Subscription>,
    sources: HashMap<PhysicalId, Source>,
}

struct Subscription {
    admission: Arc<AliasAdmission>,
    sources: Vec<PhysicalId>,
    checking: Option<PhysicalId>,
    retry: bool,
}

struct Source {
    chain: Chain,
    tickets: BTreeSet<WaiterId>,
}

impl AliasWaiters {
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.names.is_empty() && self.requests.is_empty() && self.sources.is_empty()
    }

    fn link<B>(
        &mut self,
        ticket: WaiterId,
        owner: &PoolKey,
        conn: &PooledConnection<B>,
        rejections: &mut Rejections,
    ) {
        let (Some(id), Some(chain)) = (conn.physical_id, &conn.peer_chain) else {
            return;
        };
        let sub = self
            .requests
            .get_mut(&ticket)
            .unwrap_or_else(|| unreachable!("alias index references a registered waiter"));
        let admission = &sub.admission;
        if !owner.matches_alias_route(&admission.target, admission.alternate)
            || !conn.matches_alias(
                &admission.target,
                &admission.addrs,
                admission.alternate,
                admission.excluded.as_deref(),
            )
            || rejections.contains(conn.metrics.association(), &admission.target.origin)
        {
            return;
        }
        let source = self.sources.entry(id).or_insert_with(|| Source {
            chain: chain.clone(),
            tickets: BTreeSet::new(),
        });
        if source.tickets.insert(ticket) {
            sub.sources.push(id);
        }
    }

    fn remove_names(&mut self, ticket: WaiterId, key: &PoolKey) {
        for name in key.names() {
            if let Some(tickets) = self.names.get_mut(&name) {
                tickets.remove(&ticket);
                if tickets.is_empty() {
                    self.names.remove(&name);
                }
            }
        }
    }

    pub(super) fn remove(&mut self, ticket: WaiterId, key: &PoolKey, discovering: bool) {
        let sub = self.requests.remove(&ticket);
        if discovering || sub.is_some() {
            self.remove_names(ticket, key);
        }
        if let Some(sub) = sub {
            for id in sub.sources {
                self.remove_ticket(id, ticket);
            }
        }
    }

    fn remove_ticket(&mut self, id: PhysicalId, ticket: WaiterId) {
        if let Some(source) = self.sources.get_mut(&id) {
            source.tickets.remove(&ticket);
            if source.tickets.is_empty() {
                self.sources.remove(&id);
            }
        }
    }

    pub(super) fn retry(&mut self, ticket: WaiterId) {
        if let Some(sub) = self.requests.get_mut(&ticket) {
            sub.retry = true;
        }
    }

    pub(super) fn checking(&self, ticket: WaiterId) -> bool {
        self.requests
            .get(&ticket)
            .is_some_and(|sub| sub.checking.is_some())
    }

    pub(super) fn registered(&self, ticket: WaiterId) -> bool {
        self.requests.contains_key(&ticket)
    }
}

pub(super) struct Check<T> {
    pool: Weak<Mutex<State<T>>>,
    ticket: WaiterId,
    id: PhysicalId,
    admission: Arc<AliasAdmission>,
    chain: Chain,
}

impl<T> Check<T> {
    pub(super) fn run(self, effects: &mut Effects<T>) {
        let host = self.admission.target.origin.host_str();
        let verified = self.admission.tls.verifies_origin(&self.chain, &host);
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let mut state = pool.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sub) = state.aliases.requests.get_mut(&self.ticket) else {
            return;
        };
        if sub.checking != Some(self.id) {
            return;
        }
        sub.checking = None;
        if verified {
            if let Some(waker) = state
                .waiters
                .get_mut(&self.ticket)
                .and_then(|w| w.waker.take())
            {
                effects.push_wake(waker);
            }
        } else {
            state.unlink_alias(self.id, self.ticket, effects);
            let now = state.now();
            state.schedule(now, effects);
        }
    }
}

impl<B> Scheduler<PooledConnection<B>> {
    /// Index an unresolved ticket by certificate name. Only a resolved
    /// subscription may enter a physical connection's stream queue.
    pub(in crate::pool) fn watch_alias(
        &self,
        acquire: &Acquire<PooledConnection<B>>,
        alternate: Option<bool>,
    ) {
        let Some(ticket) = acquire.ticket else { return };
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let Some(waiter) = state.waiters.get_mut(&ticket) else {
            return;
        };
        waiter.discover_alternate = alternate;
        if alternate.is_some() {
            for name in acquire.key.names() {
                state.aliases.names.entry(name).or_default().insert(ticket);
            }
        } else {
            state.aliases.remove_names(ticket, &acquire.key);
        }
    }

    /// Enrollment and publication both hold the idle mutex before the
    /// scheduler mutex. Whichever comes second installs the matching edge.
    pub(in crate::pool) fn register_alias(
        &self,
        acquire: &Acquire<PooledConnection<B>>,
        admission: AliasAdmission,
        inner: &mut PoolInner<B>,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        let Some(ticket) = acquire.ticket else { return };
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if !state.waiters.contains_key(&ticket) || admission.target != acquire.key {
            return;
        }
        let names = admission.target.names().collect::<Vec<_>>();
        state.aliases.requests.insert(
            ticket,
            Subscription {
                admission: Arc::new(admission),
                sources: Vec::new(),
                checking: None,
                retry: false,
            },
        );
        for name in names {
            state
                .aliases
                .names
                .entry(name.clone())
                .or_default()
                .insert(ticket);
            for key in inner
                .san_index
                .get(&name)
                .into_iter()
                .flat_map(HashMap::keys)
            {
                let State {
                    aliases,
                    cached,
                    physical,
                    ..
                } = &mut *state;
                for entry in cached.get(key).into_iter().flatten() {
                    let conn = &entry.connection;
                    if conn.sans.contains(&name)
                        && entry.stream_id.is_some_and(|id| physical.contains_key(&id))
                    {
                        aliases.link(ticket, key, conn, &mut inner.rejected_aliases);
                    }
                }
            }
        }
        let now = state.now();
        for id in state.aliases.requests[&ticket].sources.clone() {
            state.offer_alias_streams(id, None, now, effects);
        }
    }

    pub(in crate::pool) fn reject_queued_alias(
        &self,
        id: PhysicalId,
        target: &PoolKey,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let Some(source) = state.aliases.sources.get(&id) else {
            return;
        };
        let tickets: Vec<_> = source
            .tickets
            .iter()
            .copied()
            .filter(|t| state.waiters[t].key.origin == target.origin)
            .collect();
        for ticket in tickets {
            state.unlink_alias(id, ticket, effects);
        }
        let now = state.now();
        state.schedule(now, effects);
    }
}

impl AliasWaiters {
    pub(super) fn match_published<B>(
        &mut self,
        key: &PoolKey,
        conn: &PooledConnection<B>,
        rejections: &mut Rejections,
        waiters: &mut BTreeMap<WaiterId, Waiter<PooledConnection<B>>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        if self.names.is_empty() || conn.peer_chain.is_none() {
            return;
        }
        for name in conn.sans.iter() {
            if let Some(tickets) = self.names.get(name).cloned() {
                for ticket in tickets {
                    let waiter = waiters
                        .get_mut(&ticket)
                        .unwrap_or_else(|| unreachable!("indexed alias ticket"));
                    if let Some(alternate) = waiter.discover_alternate {
                        if key.matches_alias_route(&waiter.key, alternate)
                            && let Some(waker) = waiter.waker.take()
                        {
                            effects.push_wake(waker);
                        }
                    } else {
                        self.link(ticket, key, conn, rejections);
                    }
                }
            }
        }
    }
}

impl<T> State<T> {
    pub(super) fn retry_alias_assignment(
        &mut self,
        ticket: WaiterId,
        now: MonoTime,
        effects: &mut Effects<T>,
    ) -> bool {
        if let Some(sub) = self.aliases.requests.get_mut(&ticket)
            && mem::take(&mut sub.retry)
        {
            for id in sub.sources.clone() {
                self.offer_alias_streams(id, ticket.checked_add(1), now, effects);
                if self.waiters[&ticket].assignment.is_some() {
                    return true;
                }
            }
        }
        false
    }

    fn unlink_alias(&mut self, id: PhysicalId, ticket: WaiterId, effects: &mut Effects<T>) {
        self.aliases.remove_ticket(id, ticket);
        if let Some(sub) = self.aliases.requests.get_mut(&ticket) {
            sub.sources.retain(|other| *other != id);
            if sub.checking == Some(id) {
                sub.checking = None;
            }
        }
        if let Some(waiter) = self.waiters.get_mut(&ticket)
            && matches!(&waiter.assignment, Some(Assignment::Stream(owner, _)) if *owner == id)
            && let Some(Assignment::Stream(_, stream)) = waiter.assignment.take()
        {
            self.aliases.retry(ticket);
            effects.return_stream(self.native.as_ref(), stream);
            effects.insert_changed(CapacityKey::from(&waiter.key));
        }
    }

    pub(super) fn withdraw_aliases(&mut self, id: PhysicalId, effects: &mut Effects<T>) {
        if let Some(source) = self.aliases.sources.remove(&id) {
            for ticket in source.tickets {
                self.unlink_alias(id, ticket, effects);
            }
        }
    }

    /// Service the oldest compatible tickets before granting this credit to
    /// a later exact or fast-path checkout. Never wake a provisional TLS offer.
    pub(super) fn offer_alias_streams(
        &mut self,
        id: PhysicalId,
        before: Option<WaiterId>,
        now: MonoTime,
        effects: &mut Effects<T>,
    ) {
        let Some(aliases) = self.aliases.sources.get(&id) else {
            return;
        };
        let Some(record) = self.physical.get(&id) else {
            return;
        };
        let Some(source) = Self::cached_entry_by_stream_id(&self.cached, &record.lookup, id)
            .map(|entry| &entry.connection)
        else {
            return;
        };
        let Some(cache) = &self.native else { return };
        if !(cache.ready)(source) {
            return;
        }
        let mut aliases_due = aliases.tickets.iter().copied().peekable();
        let mut owners_due = self
            .waiting
            .get(&record.capacity)
            .into_iter()
            .flatten()
            .copied()
            .peekable();
        loop {
            let is_alias = match (aliases_due.peek(), owners_due.peek()) {
                (Some(alias), Some(owner)) => alias < owner,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            let ticket = if is_alias {
                aliases_due.next()
            } else {
                owners_due.next()
            }
            .unwrap_or_else(|| unreachable!("selected a nonempty ticket queue"));
            if before.is_some_and(|end| ticket >= end) {
                break;
            }
            let waiter = self
                .waiters
                .get_mut(&ticket)
                .unwrap_or_else(|| unreachable!("stream index references a registered waiter"));
            // Owner tickets share this queue with aliases, including tickets
            // explicitly bound to a different endpoint on the same route.
            if waiter.member != record.member
                || (!is_alias && !waiter.key.shares_streams_with(&record.lookup))
                || !waiter.reuse
                || waiter.assignment.is_some()
                || waiter.deadline.is_some_and(|end| now >= end)
            {
                continue;
            }
            let Ok(stream) = (cache.stream)(source, Some(ticket)) else {
                break;
            };
            waiter.assignment = Some(Assignment::Stream(id, stream));
            if is_alias {
                let sub =
                    self.aliases.requests.get_mut(&ticket).unwrap_or_else(|| {
                        unreachable!("alias index references a registered waiter")
                    });
                sub.checking = Some(id);
                effects.push_alias_check(Check {
                    pool: self.this.clone(),
                    ticket,
                    id,
                    admission: sub.admission.clone(),
                    chain: aliases.chain.clone(),
                });
            } else if let Some(waker) = waiter.waker.take() {
                effects.push_wake(waker);
            }
        }
    }
}
