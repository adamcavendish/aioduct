//! Per-round DNS evidence shared by resolver selection and membership publication.

#![forbid(unsafe_code)]

use crate::core::time::MonoTime;
use crate::endpoint_discovery::types::{
    EndpointAnswer, EndpointFamilies, EndpointOutcome, EndpointScope,
};

/// Buffered [`EndpointAnswer`] anchored at its exact monotonic receipt time so
/// buffering across families or fallback probes never extends its TTL.
pub(crate) struct BufferedAnswer {
    pub(crate) answer: EndpointAnswer,
    pub(crate) received_at: MonoTime,
    pub(crate) valid_until: Option<MonoTime>,
}

impl BufferedAnswer {
    pub(crate) fn new(answer: EndpointAnswer, now: MonoTime) -> Self {
        let valid_until = answer.ttl.map(|ttl| now.saturating_add(ttl));
        Self {
            answer,
            received_at: now,
            valid_until,
        }
    }

    /// Convert back into an [`EndpointAnswer`] at `now`, deducting any time
    /// spent buffered from `ttl`.
    pub(crate) fn into_answer(mut self, now: MonoTime) -> EndpointAnswer {
        self.answer.ttl = self
            .valid_until
            .map(|end| end.saturating_duration_since(now));
        self.answer
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FamilyCoverage {
    ipv4: bool,
    ipv6: bool,
}

impl FamilyCoverage {
    pub(crate) fn overlaps(self, families: EndpointFamilies) -> bool {
        (self.ipv4 && families.contains(EndpointFamilies::Ipv4))
            || (self.ipv6 && families.contains(EndpointFamilies::Ipv6))
    }

    pub(crate) fn record(&mut self, families: EndpointFamilies) {
        match families {
            EndpointFamilies::Ipv4 => self.ipv4 = true,
            EndpointFamilies::Ipv6 => self.ipv6 = true,
            EndpointFamilies::Both => {
                self.ipv4 = true;
                self.ipv6 = true;
            }
        }
    }

    pub(crate) fn remove(&mut self, other: Self) {
        self.ipv4 &= !other.ipv4;
        self.ipv6 &= !other.ipv6;
    }

    pub(crate) fn missing(self, target: EndpointFamilies) -> Option<EndpointFamilies> {
        match (
            target.contains(EndpointFamilies::Ipv4) && !self.ipv4,
            target.contains(EndpointFamilies::Ipv6) && !self.ipv6,
        ) {
            (true, true) => Some(EndpointFamilies::Both),
            (true, false) => Some(EndpointFamilies::Ipv4),
            (false, true) => Some(EndpointFamilies::Ipv6),
            (false, false) => None,
        }
    }

    pub(crate) fn covers(self, target: EndpointFamilies) -> bool {
        match target {
            EndpointFamilies::Ipv4 => self.ipv4,
            EndpointFamilies::Ipv6 => self.ipv6,
            EndpointFamilies::Both => self.ipv4 && self.ipv6,
        }
    }
}

// One entry per name and view in this round. Coverage is a promise of
// the source, so changing it cannot reopen a retired or incomplete view.
pub(crate) struct ScopeEvidence {
    pub(crate) scope: EndpointScope,
    seen: FamilyCoverage,
    pub(crate) pending: Vec<BufferedAnswer>,
    closed: bool,
}

impl ScopeEvidence {
    pub(crate) fn new(scope: EndpointScope) -> Self {
        Self {
            scope,
            seen: FamilyCoverage::default(),
            pending: Vec::new(),
            closed: false,
        }
    }

    pub(crate) fn same_source(&self, scope: &EndpointScope) -> bool {
        self.scope.view == scope.view && self.scope.fqdn == scope.fqdn
    }

    pub(crate) fn retire(&mut self) {
        self.closed = true;
    }

    pub(crate) fn complete_negative(&self) -> bool {
        self.confirms_empty(self.scope.families)
    }

    // Explicit emptiness and NODATA apply to the usable families. NXDOMAIN
    // asserts that the name is absent and still requires the whole scope.
    pub(crate) fn confirms_empty(&self, policy: EndpointFamilies) -> bool {
        !self.closed
            && self
                .scope
                .families
                .intersection(policy)
                .is_some_and(|f| self.seen.covers(f))
            && self.pending.iter().all(|item| match &item.answer.outcome {
                EndpointOutcome::NoData => true,
                EndpointOutcome::NxDomain => self.seen.covers(self.scope.families),
                EndpointOutcome::Addresses(addresses) => addresses.is_empty(),
                EndpointOutcome::Failed(_) => false,
            })
    }

    pub(crate) fn record(&mut self, answer: &EndpointAnswer) -> bool {
        if self.closed || self.scope.families != answer.scope.families {
            return false;
        }
        if self.seen.overlaps(answer.families) {
            self.retire();
            return false;
        }
        self.seen.record(answer.families);
        true
    }

    pub(crate) fn has_usable_address(&self) -> bool {
        self.pending.iter().any(|item| has_address(&item.answer))
            && !self
                .pending
                .iter()
                .any(|item| matches!(item.answer.outcome, EndpointOutcome::NxDomain))
    }

    pub(crate) fn can_replace(&self) -> bool {
        !self.closed
            && self.seen.covers(self.scope.families)
            && self.has_usable_address()
            && !self
                .pending
                .iter()
                .any(|item| matches!(item.answer.outcome, EndpointOutcome::Failed(_)))
    }
}

pub(crate) fn project_answer(
    mut answer: EndpointAnswer,
    allowed: EndpointFamilies,
    policy: EndpointFamilies,
) -> Option<EndpointAnswer> {
    if !answer.scope.families.contains(answer.families) {
        return None;
    }
    // Narrow the observation, never the scope a replacement must cover.
    let reported = answer.families;
    answer.families = reported.intersection(allowed)?;
    if let EndpointOutcome::Addresses(addresses) = &mut answer.outcome
        && !addresses.is_empty()
    {
        answer
            .families
            .filter_addresses(addresses, policy, reported);
        if addresses.is_empty() {
            // An unusable address list is not an explicit empty override.
            return None;
        }
    }
    Some(answer)
}

pub(crate) fn has_address(answer: &EndpointAnswer) -> bool {
    matches!(&answer.outcome, EndpointOutcome::Addresses(addrs) if !addrs.is_empty())
}
