//! Sub-query response handlers (`AnchorDnskey`, `ChildDs`, and `ChildDnskey`)
//! for [`DnssecValidatorMachine`].

use std::sync::Arc;

use super::denial::{
    DelegationDenialVerdict, DenialAuthScope, DenialVerdict, evaluate_delegation_denial,
    verify_authority_denial_records, verify_wildcard_expansion_proof,
};
use super::plan::ChainTracker;
use super::{
    DnssecValidatorMachine, EvalCtx, LifetimeBounds, PendingSubquery, SessionZoneStatus,
    SubqueryPurpose, TimedBounds, ZoneTrust, active_secure_zone,
};
use crate::core::time::UnixTime;
use crate::dns::dnssec::algorithms::{DnssecCrypto, DsSelection, select_preferred_ds_records};
use crate::dns::dnssec::rrsig::{
    DnskeyAuthOutcome, RrsetTarget, RrsigVerifyOutcome, VerifyCtx, WildcardPolicy,
    verify_dnskey_rrset_against_ds, verify_dnskey_rrset_against_trust_anchors,
    verify_rrset_signatures,
};
use crate::dns::dnssec::{
    BogusReason, CanonicalName, InsecureReason, SecurityStatus, ValidatedZoneKeys,
};
use crate::dns::wire::{
    DnsClass, DnskeyRecord, DsRecord, Message, Name, Rcode, Rdata, Record, RecordType,
    collect_distinct_cnames, find_closest_dname, validate_dname_synthesis,
};
use crate::dns::{DnsError, DnsWireKind};

struct DsQueryContext<'a> {
    qclass: DnsClass,
    parent_zone: &'a Name,
    child_zone: &'a Name,
    parent_keys: &'a [DnskeyRecord],
    parent_bounds: LifetimeBounds,
}

enum ChildDsOutcome {
    NeedChildDnskey {
        parent_ds: Vec<DsRecord>,
        parent_bounds: TimedBounds,
    },
    LearnedInsecure {
        reason: InsecureReason,
        ttl: u32,
    },
    InZone,
    Bogus(BogusReason),
}

/// Preserve fatal clock/budget/time-window/canonicalization reasons from a
/// `DS` RRSIG failure while collapsing other signature failures to
/// [`BogusReason::InvalidDsProof`].
const fn map_ds_rrsig_bogus(reason: BogusReason) -> BogusReason {
    if reason.is_clock_or_budget_fatal()
        || matches!(
            reason,
            BogusReason::SignatureTimeInvalid | BogusReason::CanonicalizationFailed(_)
        )
    {
        reason
    } else {
        BogusReason::InvalidDsProof
    }
}

impl DnssecValidatorMachine {
    pub(super) fn handle_anchor_dnskey_response(
        &mut self,
        zone: &CanonicalName,
        message: &Message,
        now: UnixTime,
        crypto: &dyn DnssecCrypto,
    ) {
        if message.rcode() != Rcode::NoError {
            self.terminal = Some(SecurityStatus::Bogus(
                BogusReason::DnskeyAuthenticationFailed,
            ));
            return;
        }
        let Some(anchors) = self.trust_anchors.anchors_at(zone.as_name(), self.qclass) else {
            self.terminal = Some(SecurityStatus::Insecure(InsecureReason::NoTrustAnchor));
            return;
        };

        let mut ctx = VerifyCtx::new(now, crypto, &mut self.limits.rrsig);
        let outcome = verify_dnskey_rrset_against_trust_anchors(
            zone.as_name(),
            self.qclass,
            &message.answers,
            anchors,
            &mut ctx,
        );
        self.apply_dnskey_auth_outcome(zone, outcome, None, now);
    }

    pub(super) fn handle_child_ds_response(
        &mut self,
        parent_zone: &CanonicalName,
        child_zone: CanonicalName,
        message: &Message,
        now: UnixTime,
        crypto: &dyn DnssecCrypto,
    ) {
        let outcome = self.evaluate_child_ds_response(
            parent_zone,
            child_zone.as_name(),
            message,
            now,
            crypto,
        );
        match outcome {
            ChildDsOutcome::NeedChildDnskey {
                parent_ds,
                parent_bounds,
            } => {
                if self
                    .active_walk
                    .as_ref()
                    .is_some_and(|w| w.delegation_depth + 1 > self.limits.max_chain_depth)
                    || self.reserve_subquery_slot().is_err()
                {
                    self.terminal = Some(SecurityStatus::Bogus(BogusReason::ChainBudgetExceeded));
                    return;
                }
                self.pending_query = Some(PendingSubquery {
                    name: child_zone,
                    rtype: RecordType::Dnskey,
                    purpose: SubqueryPurpose::ChildDnskey {
                        parent_ds,
                        parent_bounds,
                    },
                });
            }
            ChildDsOutcome::LearnedInsecure { reason, ttl } => {
                self.record_learned_zone(&child_zone, ZoneTrust::Insecure { reason, ttl }, now);
            }
            ChildDsOutcome::InZone => {
                self.known_zones
                    .insert(child_zone, SessionZoneStatus::InZone);
            }
            ChildDsOutcome::Bogus(reason) => {
                self.terminal = Some(SecurityStatus::Bogus(reason));
            }
        }
    }

    fn evaluate_child_ds_response(
        &mut self,
        parent_zone: &CanonicalName,
        child_zone: &Name,
        message: &Message,
        now: UnixTime,
        crypto: &dyn DnssecCrypto,
    ) -> ChildDsOutcome {
        // Ensure every active `Secure` ancestor above `parent_zone` is still
        // valid at `now` and bound child lifetimes by the entire ancestor chain.
        let ancestor_bounds = match self.active_ancestor_chain_bounds(now) {
            Ok(bounds) => bounds,
            Err(reason) => return ChildDsOutcome::Bogus(reason),
        };
        let (parent_keys, parent_bounds) =
            match active_secure_zone(&self.known_zones, parent_zone, self.session_start, now) {
                Ok((keys, bounds)) => (keys, ancestor_bounds.map_or(bounds, |anc| anc.min(bounds))),
                Err(reason) => return ChildDsOutcome::Bogus(reason),
            };
        let target = DsQueryContext {
            qclass: self.qclass,
            parent_zone: parent_zone.as_name(),
            child_zone,
            parent_keys: &parent_keys.keys,
            parent_bounds,
        };
        let mut eval = EvalCtx {
            now,
            crypto,
            limits: &mut self.limits,
        };

        let rcode = message.rcode();
        if !matches!(rcode, Rcode::NoError | Rcode::NxDomain | Rcode::YxDomain) {
            return ChildDsOutcome::Bogus(BogusReason::InvalidDsProof);
        }

        // RFC 6672 §§2.2, 2.4, 3.2: an enclosing signed `DNAME` or signed
        // `CNAME` at `child_zone` in `parent_zone` leading to `RCODE=YXDOMAIN`
        // proves no delegation cut exists at `child_zone`.
        if rcode == Rcode::YxDomain {
            return try_evaluate_child_ds_redirect(&target, message, &mut eval)
                .unwrap_or(ChildDsOutcome::Bogus(BogusReason::InvalidDsProof));
        }

        // 1. Positive `DS` RRset at `child_zone` (matched by `rr.rtype()` so
        //    resilient-decoded malformed `Rdata::Unknown { rtype: Ds }` records
        //    remain in the RRset and fail closed with `OpaqueKnownRdata`).
        let ds_rrs: Vec<&Record> = message
            .answers
            .iter()
            .filter(|rr| {
                rr.class == self.qclass && rr.name == *child_zone && rr.rtype() == RecordType::Ds
            })
            .collect();
        if !ds_rrs.is_empty() {
            return evaluate_child_ds_positive(&target, &ds_rrs, message, &mut eval);
        }

        // 2. Signed `DNAME` or `CNAME` redirect in `parent_zone` (allowed with
        //    either `NOERROR` or dangling-target `NXDOMAIN` per RFC 2308 §2.1 /
        //    RFC 6672 §3.2).
        if let Some(redirect) = try_evaluate_child_ds_redirect(&target, message, &mut eval) {
            return redirect;
        }

        // 3. Authenticated Authority `NSEC` / `NSEC3` denial proof.
        evaluate_child_ds_denial(&target, &message.authorities, &mut eval)
    }

    pub(super) fn handle_child_dnskey_response(
        &mut self,
        child_zone: &CanonicalName,
        parent_ds: &[DsRecord],
        parent_bounds: TimedBounds,
        message: &Message,
        now: UnixTime,
        crypto: &dyn DnssecCrypto,
    ) {
        // RFC 4035 §§5.2, 5.3.1, 5.3.3: verify the entire active ancestor chain
        // and the authenticating parent `DS` have not expired — nor stepped
        // backward before verification — while awaiting the child `DNSKEY`.
        let ancestor_bounds = match self.active_ancestor_chain_bounds(now) {
            Ok(bounds) => bounds,
            Err(reason) => {
                self.terminal = Some(SecurityStatus::Bogus(reason));
                return;
            }
        };
        let parent_bounds = match parent_bounds.remaining_at(now) {
            Ok(bounds) => ancestor_bounds.map_or(bounds, |anc| anc.min(bounds)),
            Err(reason) => {
                self.terminal = Some(SecurityStatus::Bogus(reason));
                return;
            }
        };
        if message.rcode() != Rcode::NoError {
            self.terminal = Some(SecurityStatus::Bogus(
                BogusReason::DnskeyAuthenticationFailed,
            ));
            return;
        }
        let mut ctx = VerifyCtx::new(now, crypto, &mut self.limits.rrsig);
        let outcome = verify_dnskey_rrset_against_ds(
            child_zone.as_name(),
            self.qclass,
            &message.answers,
            parent_ds,
            &mut ctx,
        );
        self.apply_dnskey_auth_outcome(child_zone, outcome, Some(parent_bounds), now);
    }

    fn apply_dnskey_auth_outcome(
        &mut self,
        zone: &CanonicalName,
        outcome: DnskeyAuthOutcome,
        parent_bounds: Option<LifetimeBounds>,
        now: UnixTime,
    ) {
        match outcome {
            DnskeyAuthOutcome::Secure(verified) => {
                let raw_bounds = LifetimeBounds::new(
                    verified.meta.clamped_ttl,
                    verified.meta.sig_remaining_secs,
                );
                let bounds = match parent_bounds {
                    Some(cap) => raw_bounds.min(cap),
                    None => raw_bounds,
                };
                let zone_keys = ValidatedZoneKeys {
                    keys: Arc::from(verified.keys),
                    ttl: bounds.ttl,
                    sig_remaining_secs: bounds.sig_remaining_secs,
                };
                self.record_learned_zone(zone, ZoneTrust::Secure(zone_keys), now);
            }
            DnskeyAuthOutcome::Insecure(reason) => {
                self.record_learned_zone(zone, ZoneTrust::Insecure { reason, ttl: 0 }, now);
            }
            DnskeyAuthOutcome::Bogus(reason) => {
                self.terminal = Some(SecurityStatus::Bogus(reason));
            }
        }
    }
}

fn evaluate_child_ds_positive(
    target: &DsQueryContext<'_>,
    ds_rrs: &[&Record],
    message: &Message,
    eval: &mut EvalCtx<'_>,
) -> ChildDsOutcome {
    if message.rcode() == Rcode::NxDomain {
        return ChildDsOutcome::Bogus(BogusReason::InvalidDsProof);
    }

    let mut ctx = eval.rrsig_ctx();
    match verify_rrset_signatures(
        RrsetTarget {
            owner: target.child_zone,
            class: target.qclass,
            rtype: RecordType::Ds,
        },
        ds_rrs,
        &message.answers,
        target.parent_zone,
        target.parent_keys,
        WildcardPolicy::Forbid,
        &mut ctx,
    ) {
        RrsigVerifyOutcome::Verified(meta) => {
            let ds_records = ds_rrs.iter().filter_map(|rr| match &rr.rdata {
                Rdata::Ds(ds) => Some(ds),
                _ => None,
            });
            match select_preferred_ds_records(ds_records) {
                DsSelection::NoSupportedAlgorithmOrDigest => ChildDsOutcome::LearnedInsecure {
                    reason: InsecureReason::UnsupportedAlgorithmOrDigest,
                    ttl: meta.clamped_ttl.min(target.parent_bounds.ttl),
                },
                DsSelection::Selected(preferred) => {
                    let ds_bounds = LifetimeBounds::new(meta.clamped_ttl, meta.sig_remaining_secs)
                        .min(target.parent_bounds);
                    ChildDsOutcome::NeedChildDnskey {
                        parent_ds: preferred.into_iter().map(|s| s.record.clone()).collect(),
                        parent_bounds: TimedBounds::new(ds_bounds, eval.now),
                    }
                }
            }
        }
        RrsigVerifyOutcome::Bogus(reason) => ChildDsOutcome::Bogus(map_ds_rrsig_bogus(reason)),
    }
}

fn try_evaluate_child_ds_redirect(
    target: &DsQueryContext<'_>,
    message: &Message,
    eval: &mut EvalCtx<'_>,
) -> Option<ChildDsOutcome> {
    let is_yxdomain = message.rcode() == Rcode::YxDomain;

    // Enclosing signed `DNAME` in `parent_zone` above `child_zone` proves
    // no delegation cut exists below `dname_owner` (RFC 6672 §2.4).
    let cname_targets =
        match collect_distinct_cnames(&message.answers, target.child_zone, target.qclass) {
            Ok(targets) => targets,
            Err(kind) => {
                return Some(ChildDsOutcome::Bogus(BogusReason::CanonicalizationFailed(
                    kind,
                )));
            }
        };
    let closest_dname = match find_closest_dname(&message.answers, target.child_zone, target.qclass)
    {
        Ok(found) => found,
        Err(kind) => {
            return Some(ChildDsOutcome::Bogus(BogusReason::CanonicalizationFailed(
                kind,
            )));
        }
    };
    if let Some(dname) = closest_dname
        && dname.owner.is_subdomain_of(target.parent_zone)
    {
        let (dname_owner, dname_targets) = (dname.owner, dname.targets);
        let direct_overflow = is_yxdomain
            && dname_targets.len() == 1
            && cname_targets.is_empty()
            && matches!(
                target
                    .child_zone
                    .synthesize_dname_target(&dname_owner, dname_targets[0]),
                Err(DnsError::Wire(DnsWireKind::NameTooLong { .. }))
            );
        let dname_valid = if direct_overflow {
            true
        } else if let Some(synthesized) = validate_dname_synthesis(
            target.child_zone,
            &dname_owner,
            &dname_targets,
            &cname_targets,
        ) {
            if is_yxdomain {
                match answer_chain_reaches_yxdomain_overflow(
                    &message.answers,
                    target.child_zone,
                    synthesized,
                    target.qclass,
                    eval.limits.max_cname_hops,
                ) {
                    Ok(valid) => valid,
                    Err(kind) => {
                        return Some(ChildDsOutcome::Bogus(BogusReason::CanonicalizationFailed(
                            kind,
                        )));
                    }
                }
            } else {
                true
            }
        } else {
            false
        };
        if !dname_valid {
            return Some(ChildDsOutcome::Bogus(BogusReason::InvalidDsProof));
        }
        let dname_rrs: Vec<&Record> = message
            .answers
            .iter()
            .filter(|rr| {
                rr.class == target.qclass
                    && rr.name == dname_owner
                    && rr.rtype() == RecordType::Dname
            })
            .collect();
        let mut ctx = eval.rrsig_ctx();
        let outcome = verify_rrset_signatures(
            RrsetTarget {
                owner: &dname_owner,
                class: target.qclass,
                rtype: RecordType::Dname,
            },
            &dname_rrs,
            &message.answers,
            target.parent_zone,
            target.parent_keys,
            WildcardPolicy::Forbid,
            &mut ctx,
        );
        return Some(finish_ds_redirect_outcome(
            target,
            &dname_owner,
            outcome,
            &message.authorities,
            eval,
        ));
    }

    // Verified `CNAME` at `child_zone` signed by `parent_zone` cannot coexist
    // with `NS` (even when a downstream hop hits `NXDOMAIN` or `YXDOMAIN`,
    // provided `YXDOMAIN` is backed by a downstream overflowing `DNAME`).
    // Wildcard-expanded `CNAME`s must also carry a valid wildcard proof.
    let cname_rrs: Vec<&Record> = message
        .answers
        .iter()
        .filter(|rr| {
            rr.class == target.qclass
                && rr.name == *target.child_zone
                && rr.rtype() == RecordType::Cname
        })
        .collect();
    if !cname_rrs.is_empty() {
        if is_yxdomain {
            if cname_targets.len() != 1 {
                return Some(ChildDsOutcome::Bogus(BogusReason::InvalidDsProof));
            }
            match answer_chain_reaches_yxdomain_overflow(
                &message.answers,
                target.child_zone,
                cname_targets[0].to_lowercase(),
                target.qclass,
                eval.limits.max_cname_hops,
            ) {
                Ok(true) => {}
                Ok(false) => return Some(ChildDsOutcome::Bogus(BogusReason::InvalidDsProof)),
                Err(kind) => {
                    return Some(ChildDsOutcome::Bogus(BogusReason::CanonicalizationFailed(
                        kind,
                    )));
                }
            }
        }
        let mut ctx = eval.rrsig_ctx();
        let outcome = verify_rrset_signatures(
            RrsetTarget {
                owner: target.child_zone,
                class: target.qclass,
                rtype: RecordType::Cname,
            },
            &cname_rrs,
            &message.answers,
            target.parent_zone,
            target.parent_keys,
            WildcardPolicy::Allow,
            &mut ctx,
        );
        return Some(finish_ds_redirect_outcome(
            target,
            target.child_zone,
            outcome,
            &message.authorities,
            eval,
        ));
    }

    None
}

fn evaluate_child_ds_denial(
    target: &DsQueryContext<'_>,
    authorities: &[Record],
    eval: &mut EvalCtx<'_>,
) -> ChildDsOutcome {
    let scope = DenialAuthScope {
        qclass: target.qclass,
        zone: target.parent_zone,
        zone_keys: target.parent_keys,
        authorities,
    };
    let mut ctx = eval.rrsig_ctx();
    let verified_auth = match verify_authority_denial_records(&scope, &mut ctx) {
        Ok(records) => records,
        Err(reason) => return ChildDsOutcome::Bogus(reason),
    };

    match evaluate_delegation_denial(target.parent_zone, target.child_zone, &verified_auth, eval) {
        DelegationDenialVerdict::UnsignedDelegation(bounds) => ChildDsOutcome::LearnedInsecure {
            reason: InsecureReason::UnsignedDelegation,
            ttl: bounds.ttl.min(target.parent_bounds.ttl),
        },
        DelegationDenialVerdict::InZone => ChildDsOutcome::InZone,
        DelegationDenialVerdict::Bogus(reason) => ChildDsOutcome::Bogus(reason),
        DelegationDenialVerdict::Failed => ChildDsOutcome::Bogus(BogusReason::InvalidDsProof),
    }
}

fn finish_ds_redirect_outcome(
    target: &DsQueryContext<'_>,
    redirect_owner: &Name,
    outcome: RrsigVerifyOutcome,
    authorities: &[Record],
    eval: &mut EvalCtx<'_>,
) -> ChildDsOutcome {
    match outcome {
        RrsigVerifyOutcome::Verified(meta) => {
            if let Some(wildcard_source) = &meta.wildcard_source {
                let (verdict, _) = verify_wildcard_expansion_proof(
                    &DenialAuthScope {
                        qclass: target.qclass,
                        zone: target.parent_zone,
                        zone_keys: target.parent_keys,
                        authorities,
                    },
                    redirect_owner,
                    wildcard_source,
                    eval,
                );
                match verdict {
                    DenialVerdict::Secure(_) => ChildDsOutcome::InZone,
                    DenialVerdict::OptOutInsecure(opt_out_bounds) => {
                        // Opt-Out NSEC3 covering `next_closer` cannot distinguish
                        // an unsigned delegation from non-existence (RFC 5155 §8.9).
                        ChildDsOutcome::LearnedInsecure {
                            reason: InsecureReason::UnsignedDelegation,
                            ttl: meta
                                .clamped_ttl
                                .min(opt_out_bounds.ttl)
                                .min(target.parent_bounds.ttl),
                        }
                    }
                    DenialVerdict::Bogus(reason) => ChildDsOutcome::Bogus(reason),
                }
            } else {
                ChildDsOutcome::InZone
            }
        }
        RrsigVerifyOutcome::Bogus(reason) => ChildDsOutcome::Bogus(map_ds_rrsig_bogus(reason)),
    }
}

/// Confirm that a multi-hop `RCODE=YXDOMAIN` `DS` reply carries a downstream
/// overflowing `DNAME` reachable from `next_name` (RFC 6672 §2.2), rejecting
/// spurious `YXDOMAIN` responses backed only by non-overflowing redirects.
fn answer_chain_reaches_yxdomain_overflow(
    answers: &[Record],
    child_zone: &Name,
    next_name: Name,
    class: DnsClass,
    max_hops: usize,
) -> Result<bool, DnsWireKind> {
    // Allow `max_hops` downstream hops in addition to hop 0 (`child_zone -> next_name`).
    let mut chain = ChainTracker::new(child_zone, max_hops.saturating_add(1));
    let Ok(mut current) = chain.advance_lowercase(next_name) else {
        return Ok(false);
    };

    loop {
        let cname_targets = collect_distinct_cnames(answers, &current, class)?;
        if let Some(dname) = find_closest_dname(answers, &current, class)? {
            let (dname_owner, dname_targets) = (dname.owner, dname.targets);
            if dname_targets.len() != 1 {
                return Ok(false);
            }
            match current.synthesize_dname_target(&dname_owner, dname_targets[0]) {
                Err(DnsError::Wire(DnsWireKind::NameTooLong { .. })) => {
                    return Ok(cname_targets.is_empty());
                }
                _ => {
                    let Some(next) = validate_dname_synthesis(
                        &current,
                        &dname_owner,
                        &dname_targets,
                        &cname_targets,
                    ) else {
                        return Ok(false);
                    };
                    let Ok(advanced) = chain.advance_lowercase(next) else {
                        return Ok(false);
                    };
                    current = advanced;
                    continue;
                }
            }
        }
        if cname_targets.len() == 1 {
            let Ok(advanced) = chain.advance_lowercase(cname_targets[0].to_lowercase()) else {
                return Ok(false);
            };
            current = advanced;
            continue;
        }
        return Ok(false);
    }
}
