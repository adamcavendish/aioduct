//! DNS membership of one origin. The owner serializes publication with admission.
//! Polling a resolver or waiting for a refresh never requires a borrow of the table.

mod schedule;
pub(crate) use schedule::{NextRefresh, Schedule};

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use crate::runtime::endpoint_resolution::evidence::{
    FamilyCoverage, ScopeEvidence, has_address, project_answer,
};
use crate::{
    AddressFamily, AioductError, EndpointAnswer, EndpointFamilies, EndpointOutcome, EndpointScope,
    EndpointSelection, NoEndpointsReason,
};

/// Stable until the address disappears, even when the resolver reorders it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Member {
    pub(crate) address: SocketAddr,
    pub(crate) generation: u64,
    // An A record and a mapped AAAA record can confirm the same transport.
    pub(crate) sources: FamilyCoverage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Confirmation {
    pub(crate) received_at: Instant,
    pub(crate) valid_until: Option<Instant>,
}

#[derive(Default)]
struct View {
    scope: Option<EndpointScope>,
    ipv4: Option<Confirmation>,
    ipv6: Option<Confirmation>,
    members: Vec<Member>,
    generation: u64,
}

impl View {
    fn eligible_families(&self, policy: EndpointFamilies) -> Option<EndpointFamilies> {
        self.scope.as_ref()?.families.intersection(policy)
    }

    fn pinned(&self, policy: EndpointFamilies) -> bool {
        self.members.is_empty()
            && self.eligible_families(policy).is_some_and(|families| {
                (!families.contains(EndpointFamilies::Ipv4) || self.ipv4.is_some())
                    && (!families.contains(EndpointFamilies::Ipv6) || self.ipv6.is_some())
            })
    }

    // Replace just the confirmed families. Reconcile the union once, so even a
    // switch between views cannot transiently retire and re-add an address.
    fn publish(&mut self, evidence: &Evidence, now: Instant) -> FamilyCoverage {
        let scope = &evidence.answers.scope;
        let switching = self.scope.as_ref() != Some(scope);
        if switching {
            self.scope = Some(scope.clone());
            self.ipv4 = None;
            self.ipv6 = None;
        }

        let mut confirmed = FamilyCoverage::default();
        for (_, answer) in evidence.confirmed() {
            confirmed.record(answer.families);
        }
        let mut positions = HashMap::with_capacity(self.members.len());
        for (index, member) in self.members.iter_mut().enumerate() {
            positions.insert(member.address, index);
            if switching {
                member.sources = FamilyCoverage::default();
            } else {
                member.sources.remove(confirmed);
            }
        }

        for (index, answer) in evidence.confirmed() {
            let confirmation = Some(Confirmation {
                received_at: if index == 0 {
                    evidence.first_received.unwrap_or(now)
                } else {
                    now
                },
                valid_until: answer.valid_until,
            });
            if answer.families.contains(EndpointFamilies::Ipv4) {
                self.ipv4 = confirmation;
            }
            if answer.families.contains(EndpointFamilies::Ipv6) {
                self.ipv6 = confirmation;
            }
            let EndpointOutcome::Addresses(addresses) = &answer.outcome else {
                continue;
            };
            for &address in addresses {
                let source = match answer.families {
                    EndpointFamilies::Both if address.is_ipv4() => EndpointFamilies::Ipv4,
                    EndpointFamilies::Both => EndpointFamilies::Ipv6,
                    family => family,
                };
                let address = canonical_address(address);
                let index = positions.entry(address).or_insert_with(|| {
                    self.generation = self
                        .generation
                        .checked_add(1)
                        .unwrap_or_else(|| unreachable!("endpoint generation space exhausted"));
                    self.members.push(Member {
                        address,
                        generation: self.generation,
                        sources: FamilyCoverage::default(),
                    });
                    self.members.len() - 1
                });
                self.members[*index].sources.record(source);
            }
        }
        self.members
            .retain(|m| m.sources.overlaps(EndpointFamilies::Both));
        confirmed
    }
}

/// Member identity ignores IPv6 flow info but retains the interface scope and port.
pub(crate) fn canonical_address(mut address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = &mut address {
        if let Some(ip) = v6.ip().to_ipv4_mapped() {
            return SocketAddr::new(ip.into(), v6.port());
        }
        v6.set_flowinfo(0);
    }
    address
}

struct Evidence {
    answers: ScopeEvidence,
    first_received: Option<Instant>,
}

impl Evidence {
    fn new(scope: EndpointScope) -> Self {
        Self {
            answers: ScopeEvidence::new(scope),
            first_received: None,
        }
    }

    fn observe(&mut self, now: Instant, answer: EndpointAnswer, role: Role) -> Publication {
        if !self.answers.record(&answer) {
            return Publication::Ignored;
        }
        self.first_received.get_or_insert(now);
        let positive = has_address(&answer);
        let family_answer = matches!(
            answer.outcome,
            EndpointOutcome::Addresses(_) | EndpointOutcome::NoData
        );
        self.answers.pending.push(answer);

        // RFC 2308 distinguishes name-wide NXDOMAIN from per-type NODATA.
        // The initial and current views can publish useful families early.
        let ready = match role {
            Role::Current => family_answer || self.answers.complete_negative(),
            Role::Initial(policy) => positive || self.answers.confirms_empty(policy),
            Role::Replacement => self.answers.can_replace(),
        };
        if ready {
            Publication::Published
        } else {
            Publication::Pending
        }
    }

    // Each scope has at most two disjoint observations. Keep the original
    // receipt time of a buffered family when the other one arrives later.
    fn confirmed(&self) -> impl Iterator<Item = (usize, &EndpointAnswer)> {
        let negative = self.answers.complete_negative();
        self.answers
            .pending
            .iter()
            .enumerate()
            .filter(move |(_, a)| match a.outcome {
                EndpointOutcome::NxDomain => negative,
                EndpointOutcome::Failed(_) => false,
                EndpointOutcome::Addresses(_) | EndpointOutcome::NoData => true,
            })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RoundId(u64);

enum Role {
    Initial(EndpointFamilies),
    Current,
    Replacement,
}

struct Round {
    requested: EndpointFamilies,
    pinned: bool,
    confirmed: FamilyCoverage,
    deadline: Option<Instant>,
    scopes: Vec<Evidence>,
    current: Option<usize>,
    error: Option<AioductError>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Publication {
    Ignored,
    Pending,
    Published,
}

pub(crate) struct RoundResult {
    requested: EndpointFamilies,
    pub(crate) retry: Option<EndpointFamilies>,
    pub(crate) failure: Option<AioductError>,
}

pub(crate) struct Membership {
    policy: EndpointFamilies,
    view: View,
    id: RoundId,
    round: Option<Round>,
}

impl Membership {
    pub(crate) fn new(family: AddressFamily, local: Option<IpAddr>) -> Result<Self, AioductError> {
        Ok(Self {
            policy: EndpointFamilies::for_client(family, local)?,
            view: View::default(),
            id: RoundId(0),
            round: None,
        })
    }

    pub(crate) fn members(&self) -> &[Member] {
        &self.view.members
    }

    // A caller that arrives after an early answer expired needs a lookup
    // that can still refresh a retained address. Finishing the other family
    // of the old round is insufficient evidence of a refresh failure.
    pub(crate) fn refreshing_members(&self) -> Option<RoundId> {
        let round = self.round.as_ref()?;
        let pending = round.confirmed.missing(round.requested)?;
        if self.confirmed_empty() && !round.pinned {
            // This round already published the empty view. It is not a recheck.
            return None;
        }
        (self.members().is_empty()
            || self
                .members()
                .iter()
                .any(|member| member.sources.overlaps(pending)))
        .then_some(self.id)
    }

    pub(crate) fn selection(&self) -> EndpointSelection {
        match &self.view.scope {
            None => EndpointSelection::Initial,
            Some(scope) if self.view.pinned(self.policy) => {
                EndpointSelection::Pinned(scope.clone())
            }
            Some(scope) => EndpointSelection::Refresh(scope.clone()),
        }
    }

    /// Supersedes outstanding observations without disturbing the published view.
    pub(crate) fn begin(
        &mut self,
        requested: EndpointFamilies,
        deadline: Option<Instant>,
    ) -> RoundId {
        let RoundId(previous) = self.id;
        self.id = RoundId(
            previous
                .checked_add(1)
                .unwrap_or_else(|| unreachable!("discovery round space exhausted")),
        );
        // Remember the original scope even if its first answer arrives
        // only after a replacement was published.
        let scopes = self
            .view
            .scope
            .clone()
            .into_iter()
            .map(Evidence::new)
            .collect();
        self.round = Some(Round {
            requested: if self.policy.contains(requested) {
                requested
            } else {
                self.policy
            },
            pinned: self.view.pinned(self.policy),
            confirmed: FamilyCoverage::default(),
            deadline,
            scopes,
            current: self.view.scope.as_ref().map(|_| 0),
            error: None,
        });
        self.id
    }

    pub(crate) fn observe(
        &mut self,
        id: RoundId,
        now: Instant,
        item: Result<EndpointAnswer, AioductError>,
    ) -> Publication {
        let Some(round) = &mut self.round else {
            return Publication::Ignored;
        };
        if id != self.id {
            return Publication::Ignored;
        }
        if round.deadline.is_some_and(|end| now >= end) {
            // A resolver can deliver its own timeout at the deadline. Never
            // install late data, but keep the cause for an unanswered lookup.
            if !round.confirmed.overlaps(EndpointFamilies::Both) {
                round.error.get_or_insert(AioductError::Timeout);
            }
            return Publication::Ignored;
        }
        let answer = match item {
            Ok(answer) => answer,
            Err(error) => {
                round.error = Some(error);
                return Publication::Pending;
            }
        };
        let current = self.view.scope.as_ref() == Some(&answer.scope);
        if !current && (round.pinned || self.view.pinned(self.policy)) {
            return Publication::Ignored;
        }

        // A partial refresh narrows only the current view. Apply the binding
        // policy to transport addresses, retaining the DNS family as evidence.
        let allowed = if current {
            round.requested
        } else {
            self.policy
        };
        let positive = has_address(&answer);
        let Some(answer) = project_answer(answer, allowed, self.policy) else {
            if positive
                && self.policy != EndpointFamilies::Both
                && (current || self.view.scope.is_none())
            {
                round.error = Some(AioductError::NoAvailableEndpoints {
                    reason: NoEndpointsReason::AddressFamilyMismatch,
                });
            }
            return Publication::Ignored;
        };
        let index = round
            .scopes
            .iter()
            .position(|s| s.answers.same_source(&answer.scope))
            .unwrap_or_else(|| {
                round.scopes.push(Evidence::new(answer.scope.clone()));
                round.scopes.len() - 1
            });
        let role = if current {
            Role::Current
        } else if self.view.scope.is_none() && index == 0 {
            Role::Initial(self.policy)
        } else {
            Role::Replacement
        };
        let evidence = &mut round.scopes[index];
        let publication = evidence.observe(now, answer, role);
        if publication != Publication::Published {
            return publication;
        }

        round.confirmed = self.view.publish(evidence, now);
        if let Some(old) = round.current.replace(index)
            && old != index
        {
            round.scopes[old].answers.retire();
            round.requested = self.policy;
        }
        Publication::Published
    }

    pub(crate) fn finish(&mut self, id: RoundId) -> Option<RoundResult> {
        if id != self.id {
            return None;
        }
        let round = self.round.take()?;
        let mut failure = round.error;
        let mut conflict = false;
        if let Some(evidence) = round.scopes.into_iter().nth(round.current.unwrap_or(0)) {
            for answer in evidence.answers.pending {
                match answer.outcome {
                    EndpointOutcome::Failed(error) => failure = Some(error),
                    EndpointOutcome::NxDomain if !round.confirmed.covers(answer.families) => {
                        conflict = true;
                    }
                    _ => {}
                }
            }
        }
        let target = self
            .view
            .eligible_families(self.policy)
            .unwrap_or(self.policy);
        let retry = if conflict {
            Some(target)
        } else if self.view.scope.is_none() {
            Some(self.policy)
        } else {
            let requested = if target.contains(round.requested) {
                round.requested
            } else {
                target
            };
            round.confirmed.missing(requested)
        };
        if retry.is_none() {
            failure = None;
        }
        Some(RoundResult {
            requested: round.requested,
            retry,
            failure,
        })
    }
}

#[cfg(test)]
mod tests;
