//! Initial DNS response planning for [`DnssecValidatorMachine`]: `CNAME` /
//! `DNAME` chaining, `QTYPE=ANY`, `RCODE=YXDOMAIN`, RFC 4035 §5.3.2 zone-cut
//! `NSEC` partitioning, and terminal negative/referral classification.

use std::collections::{BTreeSet, VecDeque};

use super::{DnssecValidatorMachine, PositiveRrsetFilter, ValidatedAnswerKind, ValidationStep};
use crate::dns::dnssec::{BogusReason, CanonicalName, SecurityStatus};
use crate::dns::wire::{
    DnsClass, Name, Rcode, Rdata, Record, RecordType, is_pseudo_or_reserved_rtype,
    is_reserved_or_meta_class,
};
use crate::dns::{DnsError, DnsWireKind};

/// Tracks `CNAME`/`DNAME` hop count and visited names to detect loops and
/// enforce `max_cname_hops` across response planning and `ChildDs` redirects.
pub(super) struct ChainTracker {
    visited: BTreeSet<CanonicalName>,
    hops: usize,
    max_hops: usize,
}

impl ChainTracker {
    pub(super) fn new(start: &Name, max_hops: usize) -> Self {
        let mut visited = BTreeSet::new();
        visited.insert(CanonicalName::new(start));
        Self {
            visited,
            hops: 0,
            max_hops,
        }
    }

    pub(super) fn advance_lowercase(&mut self, lower: Name) -> Result<Name, BogusReason> {
        self.hops += 1;
        if self.hops > self.max_hops
            || !self
                .visited
                .insert(CanonicalName::from_lowercase(lower.clone()))
        {
            return Err(BogusReason::InvalidCnameChain);
        }
        Ok(lower)
    }
}

fn push_non_nsec_step(
    pending_steps: &mut VecDeque<ValidationStep>,
    owner: Name,
    rtype: RecordType,
) {
    pending_steps.push_back(ValidationStep::VerifyPositiveRrset {
        owner,
        rtype,
        filter: PositiveRrsetFilter::All,
    });
}

fn advance_dname_hop(
    pending_steps: &mut VecDeque<ValidationStep>,
    current: &Name,
    dname_owner: Name,
    dname_targets: &[&Name],
    cname_targets: &[&Name],
    chain: &mut ChainTracker,
) -> Result<Name, BogusReason> {
    let synthesized = validate_dname_synthesis(current, &dname_owner, dname_targets, cname_targets)
        .ok_or(BogusReason::InvalidDnameSynthesis)?;
    push_non_nsec_step(pending_steps, dname_owner, RecordType::Dname);
    chain.advance_lowercase(synthesized)
}

fn advance_cname_hop(
    pending_steps: &mut VecDeque<ValidationStep>,
    current: Name,
    cname_targets: &[&Name],
    chain: &mut ChainTracker,
) -> Result<Name, BogusReason> {
    if cname_targets.len() != 1 {
        return Err(BogusReason::InvalidCnameChain);
    }
    let next_target = cname_targets[0].to_lowercase();
    push_non_nsec_step(pending_steps, current, RecordType::Cname);
    chain.advance_lowercase(next_target)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StuffedAnyFilter {
    All,
    SkipSynthesizedCname,
}

impl DnssecValidatorMachine {
    /// Queue positive Answer validation step(s) for `(owner, rtype)`.
    ///
    /// For `RecordType::Nsec`, partitions Answer NSEC records into independent
    /// apex (`SOA`), parent-delegation (`NS && !SOA`), and in-zone (`!SOA && !NS`)
    /// steps per RFC 4035 §§3, 5.3.2 so every received NSEC RR is validated
    /// against its own authoritative zone regardless of cache state. Rejects
    /// resilient-decoded malformed `Rdata::Unknown { rtype: Nsec }` fail-closed.
    fn push_positive_rrset_steps(
        &mut self,
        owner: Name,
        rtype: RecordType,
    ) -> Result<(), BogusReason> {
        if rtype != RecordType::Nsec {
            push_non_nsec_step(&mut self.pending_steps, owner, rtype);
            return Ok(());
        }

        let mut has_apex = false;
        let mut has_parent_deleg = false;
        let mut has_in_zone = false;
        for rr in &self.initial_message.answers {
            if rr.class != self.qclass || rr.name != owner || rr.rtype() != RecordType::Nsec {
                continue;
            }
            let Rdata::Nsec(nsec) = &rr.rdata else {
                return Err(BogusReason::CanonicalizationFailed(
                    DnsWireKind::OpaqueKnownRdata {
                        rtype: RecordType::Nsec.to_u16(),
                    },
                ));
            };
            if nsec.contains_type(RecordType::Soa) {
                has_apex = true;
            } else if nsec.contains_type(RecordType::Ns) {
                has_parent_deleg = true;
            } else {
                has_in_zone = true;
            }
        }
        if has_apex {
            self.pending_steps
                .push_back(ValidationStep::VerifyPositiveRrset {
                    owner: owner.clone(),
                    rtype: RecordType::Nsec,
                    filter: PositiveRrsetFilter::ApexNsec,
                });
        }
        if has_parent_deleg {
            self.pending_steps
                .push_back(ValidationStep::VerifyPositiveRrset {
                    owner: owner.clone(),
                    rtype: RecordType::Nsec,
                    filter: PositiveRrsetFilter::ParentDelegationNsec,
                });
        }
        if has_in_zone {
            self.pending_steps
                .push_back(ValidationStep::VerifyPositiveRrset {
                    owner,
                    rtype: RecordType::Nsec,
                    filter: PositiveRrsetFilter::InZoneNsec,
                });
        }
        Ok(())
    }

    fn push_stuffed_any_rrsets(
        &mut self,
        owner: &Name,
        filter: StuffedAnyFilter,
    ) -> Result<(), BogusReason> {
        for code in self.collect_answer_rtypes(owner) {
            let rtype = RecordType::from_u16(code);
            if filter == StuffedAnyFilter::SkipSynthesizedCname && rtype == RecordType::Cname {
                continue;
            }
            self.push_positive_rrset_steps(owner.clone(), rtype)?;
        }
        Ok(())
    }

    fn plan_terminal_negative_or_referral(&mut self, current: Name, rcode: Rcode) {
        if rcode == Rcode::NxDomain {
            self.pending_steps
                .push_back(ValidationStep::VerifyNegative {
                    target: current.clone(),
                    qtype: self.qtype,
                    rcode: Rcode::NxDomain,
                    allow_verified_referral: false,
                });
            self.answer_kind = Some(ValidatedAnswerKind::NxDomain {
                final_name: current,
            });
            return;
        }

        if current != self.qname && !self.has_enclosing_soa(&current) {
            self.answer_kind = Some(ValidatedAnswerKind::CnameReferral {
                target: current.clone(),
            });
            if self.has_authority_denial() {
                self.pending_steps
                    .push_back(ValidationStep::VerifyNegative {
                        target: current,
                        qtype: self.qtype,
                        rcode: Rcode::NoError,
                        allow_verified_referral: true,
                    });
            }
            return;
        }

        self.pending_steps
            .push_back(ValidationStep::VerifyNegative {
                target: current.clone(),
                qtype: self.qtype,
                rcode: Rcode::NoError,
                allow_verified_referral: false,
            });
        self.answer_kind = Some(ValidatedAnswerKind::NoData {
            final_name: current,
        });
    }

    pub(super) fn plan_initial_steps(&mut self) {
        if let Err(reason) = self.plan_initial_steps_inner() {
            self.terminal = Some(SecurityStatus::Bogus(reason));
        }
    }

    fn plan_initial_steps_inner(&mut self) -> Result<(), BogusReason> {
        if self.initial_message.header.tc {
            return Err(BogusReason::TruncatedMessage);
        }

        let rcode = self.initial_message.rcode();
        if !matches!(rcode, Rcode::NoError | Rcode::NxDomain | Rcode::YxDomain) {
            return Err(BogusReason::UnexpectedRcode(rcode.raw_u16()));
        }

        let qclass_code = self.qclass.to_u16();
        if is_reserved_or_meta_class(qclass_code) {
            return Err(BogusReason::UnsignableQueryClass(qclass_code));
        }

        // Reject unsignable query types (RRSIG, TYPE0, OPT, reserved meta-types
        // other than ANY per RFC 6840 §4.2).
        let qtype_code = self.qtype.to_u16();
        let unsignable = self.qtype == RecordType::Rrsig
            || (self.qtype != RecordType::Any && is_pseudo_or_reserved_rtype(qtype_code));
        if unsignable {
            return Err(BogusReason::UnsignableQueryType(qtype_code));
        }

        if rcode == Rcode::YxDomain {
            return self.plan_yxdomain();
        }

        if self.qtype == RecordType::Any {
            return self.plan_qtype_any(rcode);
        }

        let mut current = self.qname.clone();
        let mut chain = ChainTracker::new(&current, self.limits.max_cname_hops);

        loop {
            let has_target_type = self.initial_message.answers.iter().any(|rr| {
                rr.class == self.qclass && rr.name == current && rr.rtype() == self.qtype
            });
            let cname_targets =
                collect_distinct_cnames(&self.initial_message.answers, &current, self.qclass)
                    .map_err(BogusReason::CanonicalizationFailed)?;
            let closest_dname =
                find_closest_dname(&self.initial_message.answers, &current, self.qclass)
                    .map_err(BogusReason::CanonicalizationFailed)?;

            // For `QTYPE=CNAME`, check for a strictly enclosing `DNAME` before
            // `has_target_type` so an RFC 6672 §5.3 unsigned synthesized `CNAME`
            // is authenticated via its generating `DNAME` RRset rather than
            // rejected for lacking `RRSIG(CNAME)`.
            if self.qtype == RecordType::Cname
                && let Some((dname_owner, dname_targets)) = closest_dname
            {
                if rcode == Rcode::NxDomain {
                    return Err(BogusReason::InvalidNxdomainProof);
                }
                if validate_dname_synthesis(&current, &dname_owner, &dname_targets, &cname_targets)
                    .is_none()
                {
                    return Err(BogusReason::InvalidDnameSynthesis);
                }
                push_non_nsec_step(&mut self.pending_steps, dname_owner, RecordType::Dname);
                self.answer_kind = Some(ValidatedAnswerKind::Positive {
                    canonical_name: current,
                });
                return Ok(());
            }

            if has_target_type {
                if rcode == Rcode::NxDomain {
                    return Err(BogusReason::InvalidNxdomainProof);
                }
                // RFC 4035 §2.5 permits `NSEC` to coexist with `CNAME` at the same owner.
                if !matches!(self.qtype, RecordType::Cname | RecordType::Nsec)
                    && !cname_targets.is_empty()
                {
                    return Err(BogusReason::InvalidCnameChain);
                }
                self.push_positive_rrset_steps(current.clone(), self.qtype)?;
                self.answer_kind = Some(ValidatedAnswerKind::Positive {
                    canonical_name: current,
                });
                return Ok(());
            }

            // Check strictly enclosing `DNAME` before `CNAME` (applies to
            // `QTYPE=DNAME` as well because `find_closest_dname` requires a
            // strict ancestor, RFC 6672 §§3.2, 5.3).
            if let Some((dname_owner, dname_targets)) = closest_dname {
                current = advance_dname_hop(
                    &mut self.pending_steps,
                    &current,
                    dname_owner,
                    &dname_targets,
                    &cname_targets,
                    &mut chain,
                )?;
                continue;
            }

            if self.qtype != RecordType::Cname && !cname_targets.is_empty() {
                current = advance_cname_hop(
                    &mut self.pending_steps,
                    current,
                    &cname_targets,
                    &mut chain,
                )?;
                continue;
            }

            self.plan_terminal_negative_or_referral(current, rcode);
            return Ok(());
        }
    }

    /// Validate an RFC 6672 §2.2 `RCODE=YXDOMAIN` response by verifying any
    /// preceding `CNAME`/`DNAME` hops and the proving `DNAME` RRset whose
    /// synthesized target exceeds 255 wire octets.
    fn plan_yxdomain(&mut self) -> Result<(), BogusReason> {
        let mut current = self.qname.clone();
        let mut chain = ChainTracker::new(&current, self.limits.max_cname_hops);

        loop {
            let cname_targets =
                collect_distinct_cnames(&self.initial_message.answers, &current, self.qclass)
                    .map_err(BogusReason::CanonicalizationFailed)?;
            let closest_dname =
                find_closest_dname(&self.initial_message.answers, &current, self.qclass)
                    .map_err(BogusReason::CanonicalizationFailed)?;

            if let Some((dname_owner, dname_targets)) = closest_dname {
                if dname_targets.len() != 1 {
                    return Err(BogusReason::InvalidDnameSynthesis);
                }
                match current.synthesize_dname_target(&dname_owner, dname_targets[0]) {
                    Err(DnsError::Wire(DnsWireKind::NameTooLong { .. })) => {
                        if !cname_targets.is_empty() {
                            return Err(BogusReason::InvalidDnameSynthesis);
                        }
                        push_non_nsec_step(
                            &mut self.pending_steps,
                            dname_owner.clone(),
                            RecordType::Dname,
                        );
                        // RFC 6840 §4.2 / RFC 6672 §2.4: for `QTYPE=ANY`,
                        // validate any unexpected RRsets stuffed at `current`.
                        if self.qtype == RecordType::Any {
                            self.push_stuffed_any_rrsets(&current, StuffedAnyFilter::All)?;
                        }
                        self.answer_kind = Some(ValidatedAnswerKind::YxDomain { dname_owner });
                        return Ok(());
                    }
                    _ => {
                        // RFC 6672 §3.1 & RFC 1034 §4.3.2 Step 3A: a non-overflowing
                        // `DNAME` satisfies `QTYPE=CNAME` (`NOERROR`) and MUST NOT
                        // be chased into a subsequent `YXDOMAIN` hop.
                        if self.qtype == RecordType::Cname {
                            return Err(BogusReason::UnexpectedRcode(Rcode::YxDomain.raw_u16()));
                        }
                        let next = advance_dname_hop(
                            &mut self.pending_steps,
                            &current,
                            dname_owner,
                            &dname_targets,
                            &cname_targets,
                            &mut chain,
                        )?;
                        if self.qtype == RecordType::Any {
                            self.push_stuffed_any_rrsets(
                                &current,
                                StuffedAnyFilter::SkipSynthesizedCname,
                            )?;
                        }
                        current = next;
                        continue;
                    }
                }
            }

            // RFC 1034 §4.3.2 & RFC 6672 §3.2 Step 3A: never follow an explicit
            // `CNAME` for `QTYPE=CNAME` or `QTYPE=ANY` (at any hop), and reject
            // contradictory target-type RRs coexisting with `CNAME`.
            let may_follow_cname = !matches!(self.qtype, RecordType::Cname | RecordType::Any);
            if may_follow_cname && !cname_targets.is_empty() {
                let has_target_type = self.initial_message.answers.iter().any(|rr| {
                    rr.class == self.qclass && rr.name == current && rr.rtype() == self.qtype
                });
                if has_target_type {
                    return Err(BogusReason::InvalidCnameChain);
                }
                current = advance_cname_hop(
                    &mut self.pending_steps,
                    current,
                    &cname_targets,
                    &mut chain,
                )?;
                continue;
            }

            return Err(BogusReason::UnexpectedRcode(Rcode::YxDomain.raw_u16()));
        }
    }

    fn plan_qtype_any(&mut self, rcode: Rcode) -> Result<(), BogusReason> {
        //= references/rfc/rfc6840.txt#section-4.2
        //# When validating a response to QTYPE=*, all received RRsets that match
        //# QNAME and QCLASS MUST be validated.  If any of those RRsets fail
        //# validation, the answer is considered Bogus.  If there are no RRsets
        //# matching QNAME and QCLASS, that fact MUST be validated according to
        //# the rules in Section 5.4 of [RFC4035] (as clarified in this
        //# document).
        let mut current = self.qname.clone();
        let mut chain = ChainTracker::new(&current, self.limits.max_cname_hops);

        loop {
            let rtypes = self.collect_answer_rtypes(&current);
            let closest_dname =
                find_closest_dname(&self.initial_message.answers, &current, self.qclass)
                    .map_err(BogusReason::CanonicalizationFailed)?;

            // RFC 6672 §§3.2, 5.3.3: if a strictly enclosing `DNAME` redirects
            // `current`, authenticate the `DNAME` RRset (and any unexpected
            // non-CNAME RRsets stuffed at `current`) and continue validating
            // the synthesized canonical target.
            if let Some((dname_owner, dname_targets)) = closest_dname {
                let cname_targets =
                    collect_distinct_cnames(&self.initial_message.answers, &current, self.qclass)
                        .map_err(BogusReason::CanonicalizationFailed)?;
                let next = advance_dname_hop(
                    &mut self.pending_steps,
                    &current,
                    dname_owner,
                    &dname_targets,
                    &cname_targets,
                    &mut chain,
                )?;
                self.push_stuffed_any_rrsets(&current, StuffedAnyFilter::SkipSynthesizedCname)?;
                current = next;
                continue;
            }

            if rtypes.is_empty() {
                self.plan_terminal_negative_or_referral(current, rcode);
                return Ok(());
            }

            // If `current` carries ONLY a `CNAME` and the response chased that
            // `CNAME` (target RRsets present, enclosing `DNAME` for target,
            // `NXDOMAIN`, or enclosing `SOA` asserting terminal NODATA), follow
            // and validate the target as well (RFC 6840 §4.2, RFC 6672 §5.3.3).
            if rtypes.len() == 1 && rtypes.contains(&RecordType::Cname.to_u16()) {
                let cname_targets =
                    collect_distinct_cnames(&self.initial_message.answers, &current, self.qclass)
                        .map_err(BogusReason::CanonicalizationFailed)?;
                if cname_targets.len() != 1 {
                    return Err(BogusReason::InvalidCnameChain);
                }
                let next_name = cname_targets[0].to_lowercase();
                let target_has_dname =
                    find_closest_dname(&self.initial_message.answers, &next_name, self.qclass)
                        .map_err(BogusReason::CanonicalizationFailed)?
                        .is_some();
                let chased_next = rcode == Rcode::NxDomain
                    || !self.collect_answer_rtypes(&next_name).is_empty()
                    || target_has_dname
                    || self.has_enclosing_soa(&next_name);
                if chased_next {
                    push_non_nsec_step(&mut self.pending_steps, current, RecordType::Cname);
                    current = chain.advance_lowercase(next_name)?;
                    continue;
                }
            }

            if rcode == Rcode::NxDomain {
                return Err(BogusReason::InvalidNxdomainProof);
            }

            for code in rtypes {
                self.push_positive_rrset_steps(current.clone(), RecordType::from_u16(code))?;
            }
            self.answer_kind = Some(ValidatedAnswerKind::Positive {
                canonical_name: current,
            });
            return Ok(());
        }
    }

    fn collect_answer_rtypes(&self, owner: &Name) -> BTreeSet<u16> {
        let mut rtypes = BTreeSet::new();
        for rr in &self.initial_message.answers {
            if rr.class == self.qclass && rr.name == *owner && rr.rtype() != RecordType::Rrsig {
                rtypes.insert(rr.rtype().to_u16());
            }
        }
        rtypes
    }

    fn has_enclosing_soa(&self, target: &Name) -> bool {
        self.initial_message.authorities.iter().any(|rr| {
            rr.class == self.qclass
                && rr.rtype() == RecordType::Soa
                && target.is_subdomain_of(&rr.name)
        })
    }

    fn has_authority_denial(&self) -> bool {
        self.initial_message.authorities.iter().any(|rr| {
            rr.class == self.qclass
                && (matches!(rr.rtype(), RecordType::Nsec | RecordType::Nsec3)
                    || matches!(
                        &rr.rdata,
                        Rdata::Rrsig(sig)
                            if matches!(sig.type_covered, RecordType::Nsec | RecordType::Nsec3)
                    ))
        })
    }
}

/// Validate an RFC 6672 §3.2 / §5.3 enclosing `DNAME` redirection for `name`
/// and check any accompanying synthesized `CNAME` targets against the
/// synthesized canonical name.
pub(super) fn validate_dname_synthesis(
    name: &Name,
    dname_owner: &Name,
    dname_targets: &[&Name],
    cname_targets: &[&Name],
) -> Option<Name> {
    if dname_targets.len() != 1 {
        return None;
    }
    let synthesized = match name.synthesize_dname_target(dname_owner, dname_targets[0]) {
        Ok(Some(target)) => target.to_lowercase(),
        _ => return None,
    };
    if !cname_targets.is_empty() && (cname_targets.len() != 1 || *cname_targets[0] != synthesized) {
        return None;
    }
    Some(synthesized)
}

pub(super) fn collect_distinct_cnames<'a>(
    records: &'a [Record],
    owner: &Name,
    class: DnsClass,
) -> Result<Vec<&'a Name>, DnsWireKind> {
    let mut targets = Vec::new();
    for rr in records {
        if rr.class == class && rr.name == *owner && rr.rtype() == RecordType::Cname {
            let Rdata::Cname(target) = &rr.rdata else {
                return Err(DnsWireKind::OpaqueKnownRdata {
                    rtype: RecordType::Cname.to_u16(),
                });
            };
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
    }
    Ok(targets)
}

pub(super) fn find_closest_dname<'a>(
    records: &'a [Record],
    name: &Name,
    class: DnsClass,
) -> Result<Option<(Name, Vec<&'a Name>)>, DnsWireKind> {
    let mut best: Option<(&'a Name, Vec<&'a Name>)> = None;
    for rr in records {
        if rr.class != class
            || rr.rtype() != RecordType::Dname
            || !name.is_strict_subdomain_of(&rr.name)
        {
            continue;
        }
        let Rdata::Dname(target) = &rr.rdata else {
            return Err(DnsWireKind::OpaqueKnownRdata {
                rtype: RecordType::Dname.to_u16(),
            });
        };
        match &mut best {
            Some((best_owner, targets)) if rr.name.label_count() == best_owner.label_count() => {
                if !targets.contains(&target) {
                    targets.push(target);
                }
            }
            Some((best_owner, _)) if rr.name.label_count() < best_owner.label_count() => {}
            _ => {
                best = Some((&rr.name, vec![target]));
            }
        }
    }
    Ok(best.map(|(owner, targets)| (owner.to_lowercase(), targets)))
}
