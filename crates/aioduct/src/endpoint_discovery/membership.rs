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
    AddressFamily, AioductError, EndpointAnswer, EndpointDiscoveryErrorKind, EndpointFamilies,
    EndpointOutcome, EndpointScope, EndpointSelection, NoEndpointsReason,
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

#[derive(Clone, Copy)]
pub(crate) enum RefreshStep {
    Published,
    Finished { timed_out: bool },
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

    // Report only the selected scope. A confirmation can be published
    // early, but a replacement scope can still supersede a failure. Read
    // each family's cause before finish folds them into one request error.
    pub(crate) fn refresh_result(
        &self,
        id: RoundId,
        family: EndpointFamilies,
        step: RefreshStep,
    ) -> Option<Result<(), EndpointDiscoveryErrorKind>> {
        let round = self.round.as_ref()?;
        if self.id != id {
            return None;
        }
        if round.confirmed.covers(family) {
            return Some(Ok(()));
        }
        let RefreshStep::Finished { timed_out } = step else {
            return None;
        };
        let source = round.scopes.get(round.current.unwrap_or(0));
        if !round.requested.contains(family)
            || source.is_some_and(|s| !s.answers.scope.families.contains(family))
        {
            return None;
        }
        if let Some(answer) = source.and_then(|s| {
            s.answers
                .pending
                .iter()
                .find(|answer| answer.families.contains(family))
        }) {
            return Some(match &answer.outcome {
                EndpointOutcome::Failed(error) => Err(EndpointDiscoveryErrorKind::classify(error)),
                // A conflicting or incomplete name-wide denial cannot
                // establish this family's absence.
                EndpointOutcome::NxDomain => Err(EndpointDiscoveryErrorKind::Transient),
                // A cold lookup can buffer a valid empty answer when
                // another family fails. The service still has no usable view.
                EndpointOutcome::NoData | EndpointOutcome::Addresses(_) => Ok(()),
            });
        }
        Some(Err(match &round.error {
            Some(error) => EndpointDiscoveryErrorKind::classify(error),
            None if timed_out => EndpointDiscoveryErrorKind::Timeout,
            None => EndpointDiscoveryErrorKind::Transient,
        }))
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

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::cell::Cell;
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
    use std::time::{Duration, Instant};

    use super::{Membership, NextRefresh, Publication, RoundId, Schedule, canonical_address};
    use crate::{
        AddressFamily, AioductError, ClientSideLoadBalancingConfig, EndpointAnswer,
        EndpointFamilies, EndpointOutcome, EndpointScope, EndpointSelection, EndpointView,
    };

    thread_local! {
        static MEMBERSHIP_CLOCK: Cell<Option<Instant>> = const { Cell::new(None) };
    }

    fn fuzz_now() -> Instant {
        MEMBERSHIP_CLOCK.with(|cell| {
            let current = cell.get().unwrap_or_else(Instant::now);
            cell.set(Some(current));
            current
        })
    }

    fn reset_clock() {
        MEMBERSHIP_CLOCK.with(|cell| cell.set(Some(Instant::now())));
    }

    fn advance_clock(delta: Duration) {
        MEMBERSHIP_CLOCK.with(|cell| {
            let base = cell.get().unwrap_or_else(Instant::now);
            if let Some(next) = base.checked_add(delta) {
                cell.set(Some(next));
            }
        });
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzAddrSpec {
        V4(u8),
        V6 { host: u8, flowinfo: u32 },
        V4MappedV6(u8),
    }

    impl FuzzAddrSpec {
        fn into_socket_addr(self) -> SocketAddr {
            match self {
                Self::V4(n) => {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1 + (n % 8))), 443)
                }
                Self::V6 { host, flowinfo } => SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1 + u16::from(host % 8)),
                    443,
                    flowinfo,
                    0,
                )),
                Self::V4MappedV6(n) => SocketAddr::V6(SocketAddrV6::new(
                    Ipv4Addr::new(192, 0, 2, 1 + (n % 8)).to_ipv6_mapped(),
                    443,
                    7,
                    0,
                )),
            }
        }
    }

    #[derive(Clone, Debug)]
    pub enum FuzzOutcomeSpec {
        Addresses(Vec<FuzzAddrSpec>),
        NoData,
        NxDomain,
        FailedTimeout,
        StreamErrorTimeout,
    }

    #[derive(Clone, Debug)]
    pub enum FuzzMembershipOp {
        BeginRound {
            requested: EndpointFamilies,
            deadline_ms: Option<u64>,
        },
        Observe {
            use_stale_round: bool,
            scope_idx: u8,
            scope_families: EndpointFamilies,
            answer_families: EndpointFamilies,
            valid_until_ms: Option<u64>,
            outcome: FuzzOutcomeSpec,
        },
        FinishRound {
            use_stale_round: bool,
        },
        QueryState,
        AdvanceClock {
            ms: u64,
        },
    }

    fn assert_membership_invariants(
        membership: &Membership,
        schedule: &Schedule,
        config: &ClientSideLoadBalancingConfig,
        prev_generations: &HashMap<SocketAddr, u64>,
        now: Instant,
    ) {
        let mut seen_addrs = HashSet::new();
        let mut seen_gens = HashSet::new();
        for member in membership.members() {
            assert_eq!(
                canonical_address(member.address),
                member.address,
                "stored member address must already be canonical: {:?}",
                member.address
            );
            assert!(
                seen_addrs.insert(member.address),
                "duplicate member address in view: {:?}",
                member.address
            );
            assert!(
                member.generation > 0,
                "member generation must be strictly positive"
            );
            assert!(
                seen_gens.insert(member.generation),
                "duplicate member generation {}",
                member.generation
            );
            assert!(
                member.sources.overlaps(EndpointFamilies::Both),
                "retained member must have at least one confirming family"
            );
            if let Some(&prev_gen) = prev_generations.get(&member.address) {
                assert_eq!(
                    member.generation, prev_gen,
                    "retained member {:?} changed generation from {prev_gen} to {}",
                    member.address, member.generation
                );
            }
        }

        if membership.confirmed_empty() {
            assert!(
                membership.members().is_empty(),
                "confirmed_empty must imply empty members()"
            );
            assert!(
                matches!(membership.selection(), EndpointSelection::Pinned(_)),
                "confirmed_empty must report EndpointSelection::Pinned"
            );
        }

        let admitted: HashSet<SocketAddr> = membership
            .admissions(config)
            .map(|(m, _)| m.address)
            .collect();
        for eligible in membership.eligible(now, config) {
            assert!(
                admitted.contains(&eligible.address),
                "eligible member {:?} missing from admissions()",
                eligible.address
            );
        }

        let _ = membership.refreshing_members();
        let next = schedule.next(membership, config, now);
        if let NextRefresh::Start(families) = next {
            assert!(
                membership.policy.contains(families),
                "NextRefresh::Start({families:?}) violated policy {:?}",
                membership.policy
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_membership_sequence(
        family: AddressFamily,
        local_ip: Option<IpAddr>,
        refresh_ms: u64,
        min_refresh_ms: u64,
        max_stale_ms: Option<u64>,
        ops: &[FuzzMembershipOp],
    ) {
        reset_clock();
        let Ok(mut membership) = Membership::new(family, local_ip) else {
            return;
        };

        let mut config = ClientSideLoadBalancingConfig::default()
            .refresh_interval(Duration::from_millis(refresh_ms.clamp(1, 60_000)))
            .min_refresh_interval(Duration::from_millis(min_refresh_ms.clamp(1, 10_000)));
        if let Some(stale) = max_stale_ms {
            config = config.max_stale(Duration::from_millis(stale.min(60_000)));
        }

        let mut schedule = Schedule::default();
        let views = [
            EndpointView::new(),
            EndpointView::new(),
            EndpointView::default(),
        ];
        let fqdns = [
            Some("svc.example.".to_owned()),
            Some("alt.example.".to_owned()),
            None,
        ];

        let mut active_round: Option<RoundId> = None;
        let mut stale_round: Option<RoundId> = None;

        for op in ops.iter().take(48) {
            let prev_gens: HashMap<SocketAddr, u64> = membership
                .members()
                .iter()
                .map(|m| (m.address, m.generation))
                .collect();

            match op {
                FuzzMembershipOp::BeginRound {
                    requested,
                    deadline_ms,
                } => {
                    if let Some(prev) = active_round {
                        stale_round = Some(prev);
                    }
                    let now = fuzz_now();
                    let deadline = deadline_ms
                        .and_then(|ms| now.checked_add(Duration::from_millis(ms.min(60_000))));
                    let id = membership.begin(*requested, deadline);
                    schedule.last_start = Some(now);
                    active_round = Some(id);
                }
                FuzzMembershipOp::Observe {
                    use_stale_round,
                    scope_idx,
                    scope_families,
                    answer_families,
                    valid_until_ms,
                    outcome,
                } => {
                    let target_id = if *use_stale_round {
                        stale_round.unwrap_or(RoundId(0))
                    } else {
                        active_round.unwrap_or(RoundId(0))
                    };
                    let now = fuzz_now();
                    let item = match outcome {
                        FuzzOutcomeSpec::StreamErrorTimeout => Err(AioductError::Timeout),
                        other => {
                            let idx = usize::from(*scope_idx) % views.len();
                            let scope = EndpointScope {
                                fqdn: fqdns[idx].clone(),
                                view: views[idx].clone(),
                                families: *scope_families,
                            };
                            let valid_until = valid_until_ms.and_then(|ms| {
                                now.checked_add(Duration::from_millis(ms.min(60_000)))
                            });
                            let ep_outcome = match other {
                                FuzzOutcomeSpec::Addresses(specs) => EndpointOutcome::Addresses(
                                    specs.iter().take(6).map(|s| s.into_socket_addr()).collect(),
                                ),
                                FuzzOutcomeSpec::NoData => EndpointOutcome::NoData,
                                FuzzOutcomeSpec::NxDomain => EndpointOutcome::NxDomain,
                                FuzzOutcomeSpec::FailedTimeout => {
                                    EndpointOutcome::Failed(AioductError::Timeout)
                                }
                                FuzzOutcomeSpec::StreamErrorTimeout => EndpointOutcome::NoData,
                            };
                            Ok(EndpointAnswer {
                                scope,
                                families: *answer_families,
                                outcome: ep_outcome,
                                valid_until,
                            })
                        }
                    };

                    let pub_res = membership.observe(target_id, now, item);
                    if *use_stale_round && stale_round != active_round {
                        assert_eq!(
                            pub_res,
                            Publication::Ignored,
                            "stale round observation must always be ignored"
                        );
                    }
                }
                FuzzMembershipOp::FinishRound { use_stale_round } => {
                    let target_id = if *use_stale_round {
                        stale_round.unwrap_or(RoundId(0))
                    } else {
                        active_round.unwrap_or(RoundId(0))
                    };
                    let res = membership.finish(target_id);
                    if *use_stale_round && stale_round != active_round {
                        assert!(res.is_none(), "finishing a stale round must return None");
                    } else if let Some(round_result) = res {
                        schedule.finish(&round_result, fuzz_now());
                        stale_round = active_round.take();
                    }
                }
                FuzzMembershipOp::QueryState => {}
                FuzzMembershipOp::AdvanceClock { ms } => {
                    advance_clock(Duration::from_millis((*ms).min(120_000)));
                }
            }

            assert_membership_invariants(&membership, &schedule, &config, &prev_gens, fuzz_now());
        }
    }
}

#[cfg(test)]
mod tests;
