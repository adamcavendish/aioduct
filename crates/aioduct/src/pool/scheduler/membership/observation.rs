//! Track stale use only for subscribed clients. The soft deadline is indexed
//! by the same publication order as the permit, never by the dial order.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use super::{Effects, Permit, PoolMember, PoolMembership, View};
use crate::observer::{EndpointEventKind, EndpointEvents, TransportKind};
use crate::pool::PoolKey;

pub(super) struct Observation {
    events: Arc<EndpointEvents>,
    freshness: Vec<Freshness>,
}

enum Freshness {
    FreshUntil(Option<Instant>),
    ServingStale,
}

impl Observation {
    pub(super) fn new(
        events: &Arc<EndpointEvents>,
        deadlines: impl Iterator<Item = Option<Instant>>,
    ) -> Self {
        Self {
            events: events.clone(),
            freshness: deadlines.map(Freshness::FreshUntil).collect(),
        }
    }

    pub(super) fn renew<T>(
        &mut self,
        previous: Option<&View>,
        current: &HashMap<PoolMember, Permit>,
        now: Instant,
        effects: &mut Effects<T>,
    ) {
        for member in previous.into_iter().flat_map(|view| view.permits.keys()) {
            if !current.contains_key(member) {
                self.record(EndpointEventKind::MemberRemoved((*member).into()), effects);
            }
        }
        for (&member, permit) in current {
            let Some(old) = previous.and_then(|view| view.permits.get(&member)) else {
                self.record(EndpointEventKind::MemberAdded(member.into()), effects);
                continue;
            };
            if let Some(prior) = previous.and_then(|view| view.observation.as_ref())
                && matches!(prior.freshness[old.position], Freshness::ServingStale)
            {
                if matches!(self.freshness[permit.position], Freshness::FreshUntil(Some(end)) if now >= end)
                {
                    self.freshness[permit.position] = Freshness::ServingStale;
                } else {
                    self.record(EndpointEventKind::FreshAgain(member.into()), effects);
                }
            }
        }
    }

    fn record<T>(&self, kind: EndpointEventKind, effects: &mut Effects<T>) {
        effects
            .inner_mut()
            .endpoint_events
            .push(self.events.record(kind));
    }
}

impl PoolMembership {
    // An assignment, a dial reservation and an eligibility check can all be
    // revoked. Only a claimed sender or the winner of setup reaches here.
    pub(in crate::pool::scheduler) fn claimed<T>(
        &mut self,
        key: &PoolKey,
        member: PoolMember,
        clock: impl FnOnce() -> Instant,
        effects: &mut Effects<T>,
    ) {
        if self.observing
            && let Some(view) = self.by_origin.get_mut(&key.origin)
            && let Some(observation) = &mut view.observation
            && let Some(permit) = view.permits.get(&member)
        {
            let freshness = &mut observation.freshness[permit.position];
            if let Freshness::FreshUntil(Some(end)) = freshness
                && permit.until.is_none_or(|cutoff| *end < cutoff)
                && clock() >= *end
            {
                *freshness = Freshness::ServingStale;
                observation.record(EndpointEventKind::StaleStarted(member.into()), effects);
            }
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
            observation.record(change(transport), effects);
        }
    }
}
