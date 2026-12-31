//! Authority-section `NSEC` / `NSEC3` signature authentication, wildcard
//! expansion proof checks, denial evaluation, and authenticated unsigned
//! delegation referral verification.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use super::{EvalCtx, LifetimeBounds};
use crate::dns::DnsWireKind;
use crate::dns::dnssec::BogusReason;
use crate::dns::dnssec::nsec::{
    NsecDelegationOutcome, NsecProofOutcome, VerifiedNsec, find_nsec_wildcard_proof_entry,
    verify_nsec_insecure_delegation,
};
use crate::dns::dnssec::nsec3::{
    Nsec3DelegationOutcome, Nsec3ProofOutcome, Nsec3VerifyCtx, VerifiedNsec3,
    verify_nsec3_insecure_delegation, verify_nsec3_wildcard_expansion,
};
use crate::dns::dnssec::rrsig::{
    RrsetTarget, RrsigVerifyOutcome, VerifiedRrsetMeta, VerifyCtx, WildcardPolicy,
    verify_rrset_signatures,
};
use crate::dns::wire::{DnsClass, DnskeyRecord, Name, NsecRecord, Rdata, Record, RecordType};

/// Borrowed RFC 4034 §6.1 canonical ordering key over `&Name` for short-lived
/// `BTreeMap` / `BTreeSet` grouping without intermediate heap allocations.
#[derive(Clone, Copy)]
struct BorrowedCanonicalName<'a>(&'a Name);

impl PartialEq for BorrowedCanonicalName<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for BorrowedCanonicalName<'_> {}

impl Ord for BorrowedCanonicalName<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp_canonical(other.0)
    }
}

impl PartialOrd for BorrowedCanonicalName<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Distinguishes child-apex (`SOA`-bearing) from non-apex Authority `NSEC`
/// records sharing an owner name at a zone cut (RFC 4035 §5.3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum NsecCutRole {
    ChildApex,
    NonApex,
}

impl NsecCutRole {
    pub(super) fn from_nsec(nsec: &NsecRecord) -> Self {
        if nsec.contains_type(RecordType::Soa) {
            Self::ChildApex
        } else {
            Self::NonApex
        }
    }
}

/// Denial RRset kind and RFC 4035 §5.3.2 cut role key for Authority-section
/// denial tracking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DenialRrKey {
    Nsec(NsecCutRole),
    Nsec3,
}

/// Denial RR type covered by an Authority `RRSIG`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DenialRrsigType {
    Nsec,
    Nsec3,
}

impl DenialRrsigType {
    const fn from_record_type(rtype: RecordType) -> Option<Self> {
        match rtype {
            RecordType::Nsec => Some(Self::Nsec),
            RecordType::Nsec3 => Some(Self::Nsec3),
            _ => None,
        }
    }
}

/// Set of Authority-section denial RRsets (`NSEC` / `NSEC3` and their
/// `RRSIG`s) already explained by verified wildcard-expansion proofs or
/// authenticated under a zone during this validation session.
///
/// Backed by small deduplicated vectors matched via case-insensitive `Name::eq`
/// so read-only `is_unconsumed` probes incur zero heap allocations.
#[derive(Clone, Debug, Default)]
pub(super) struct ConsumedAuthorityDenials {
    rrs: Vec<(Name, DenialRrKey)>,
    rrsigs: Vec<(Name, DenialRrsigType, Name)>,
}

impl ConsumedAuthorityDenials {
    pub(super) fn mark_nsec(&mut self, owner: &Name, role: NsecCutRole, signer: &Name) {
        self.insert_rr(owner, DenialRrKey::Nsec(role));
        self.insert_rrsig(owner, DenialRrsigType::Nsec, signer);
    }

    pub(super) fn mark_nsec3(&mut self, owner: &Name, signer: &Name) {
        self.insert_rr(owner, DenialRrKey::Nsec3);
        self.insert_rrsig(owner, DenialRrsigType::Nsec3, signer);
    }

    fn insert_rr(&mut self, owner: &Name, key: DenialRrKey) {
        if !self.rrs.iter().any(|(o, k)| o == owner && *k == key) {
            self.rrs.push((owner.to_lowercase(), key));
        }
    }

    fn insert_rrsig(&mut self, owner: &Name, covered: DenialRrsigType, signer: &Name) {
        if !self
            .rrsigs
            .iter()
            .any(|(o, c, s)| o == owner && *c == covered && s == signer)
        {
            self.rrsigs
                .push((owner.to_lowercase(), covered, signer.to_lowercase()));
        }
    }

    pub(super) fn extend(&mut self, other: Self) {
        for (owner, key) in other.rrs {
            if !self.rrs.iter().any(|(o, k)| *o == owner && *k == key) {
                self.rrs.push((owner, key));
            }
        }
        for (owner, covered, signer) in other.rrsigs {
            if !self
                .rrsigs
                .iter()
                .any(|(o, c, s)| *o == owner && *c == covered && *s == signer)
            {
                self.rrsigs.push((owner, covered, signer));
            }
        }
    }

    /// Return `true` if `rr` is a denial-related Authority record (`NSEC`,
    /// `NSEC3`, resilient-decoded `Unknown { rtype: Nsec | Nsec3 }`, or
    /// `RRSIG` covering `NSEC` / `NSEC3`) not explained by `self`.
    pub(super) fn is_unconsumed(&self, rr: &Record, qclass: DnsClass) -> bool {
        if rr.class != qclass {
            return false;
        }
        match &rr.rdata {
            Rdata::Nsec(nsec) => {
                let key = DenialRrKey::Nsec(NsecCutRole::from_nsec(nsec));
                !self.rrs.iter().any(|(o, k)| *o == rr.name && *k == key)
            }
            Rdata::Nsec3(_) => !self
                .rrs
                .iter()
                .any(|(o, k)| *o == rr.name && *k == DenialRrKey::Nsec3),
            Rdata::Unknown {
                rtype: RecordType::Nsec | RecordType::Nsec3,
                ..
            } => true,
            Rdata::Rrsig(sig) => {
                DenialRrsigType::from_record_type(sig.type_covered).is_some_and(|covered| {
                    !self
                        .rrsigs
                        .iter()
                        .any(|(o, c, s)| *o == rr.name && *c == covered && *s == sig.signer_name)
                })
            }
            _ => false,
        }
    }
}

pub(super) struct VerifiedAuthorityDenial<'a> {
    pub(super) nsecs: Vec<VerifiedNsec<'a>>,
    pub(super) nsec3s: Vec<VerifiedNsec3<'a>>,
    pub(super) verified_denials: ConsumedAuthorityDenials,
    min_nsec_sig_remaining_secs: u32,
    min_nsec3_sig_remaining_secs: u32,
}

impl VerifiedAuthorityDenial<'_> {
    pub(super) fn min_nsec_ttl(&self) -> u32 {
        self.nsecs.iter().map(|n| n.ttl).min().unwrap_or(0)
    }

    pub(super) fn min_nsec3_ttl(&self) -> u32 {
        self.nsec3s.iter().map(|n| n.ttl).min().unwrap_or(0)
    }
}

pub(super) enum DenialVerdict {
    Secure(LifetimeBounds),
    OptOutInsecure(LifetimeBounds),
    Bogus(BogusReason),
}

pub(super) enum DelegationDenialVerdict {
    UnsignedDelegation(LifetimeBounds),
    InZone,
    Bogus(BogusReason),
    Failed,
}

pub(super) struct DenialAuthScope<'a> {
    pub(super) qclass: DnsClass,
    pub(super) zone: &'a Name,
    pub(super) zone_keys: &'a [DnskeyRecord],
    pub(super) authorities: &'a [Record],
}

fn map_nsec3_proof_outcome(
    outcome: Nsec3ProofOutcome,
    verified_auth: &VerifiedAuthorityDenial<'_>,
) -> Option<DenialVerdict> {
    match outcome {
        Nsec3ProofOutcome::ProvenSecure => Some(DenialVerdict::Secure(LifetimeBounds::new(
            verified_auth.min_nsec3_ttl(),
            verified_auth.min_nsec3_sig_remaining_secs,
        ))),
        Nsec3ProofOutcome::ProvenOptOut => {
            Some(DenialVerdict::OptOutInsecure(LifetimeBounds::new(
                verified_auth.min_nsec3_ttl(),
                verified_auth.min_nsec3_sig_remaining_secs,
            )))
        }
        Nsec3ProofOutcome::ExcessiveIterations { iterations, max } => {
            Some(DenialVerdict::Bogus(BogusReason::Nsec3IterationsExceeded {
                iterations,
                max,
            }))
        }
        Nsec3ProofOutcome::HashBudgetExceeded => {
            Some(DenialVerdict::Bogus(BogusReason::Nsec3HashBudgetExceeded))
        }
        Nsec3ProofOutcome::Failed => None,
    }
}

pub(super) fn verify_wildcard_expansion_proof(
    scope: &DenialAuthScope<'_>,
    expanded_owner: &Name,
    wildcard_source: &Name,
    eval: &mut EvalCtx<'_>,
) -> (DenialVerdict, ConsumedAuthorityDenials) {
    let mut auth_ctx = eval.rrsig_ctx();
    let verified_auth = match verify_authority_denial_records(scope, &mut auth_ctx) {
        Ok(records) => records,
        Err(reason) => {
            return (
                DenialVerdict::Bogus(reason),
                ConsumedAuthorityDenials::default(),
            );
        }
    };

    if !verified_auth.nsecs.is_empty()
        && let Some(proving_nsec) = find_nsec_wildcard_proof_entry(
            scope.zone,
            expanded_owner,
            wildcard_source,
            &verified_auth.nsecs,
        )
    {
        let mut consumed = ConsumedAuthorityDenials::default();
        consumed.mark_nsec(
            proving_nsec.owner,
            NsecCutRole::from_nsec(proving_nsec.record),
            scope.zone,
        );
        return (
            DenialVerdict::Secure(LifetimeBounds::new(
                verified_auth.min_nsec_ttl(),
                verified_auth.min_nsec_sig_remaining_secs,
            )),
            consumed,
        );
    }

    if !verified_auth.nsec3s.is_empty() {
        let mut nsec3_ctx = eval.nsec3_ctx();
        let (outcome, proving_owners) = verify_nsec3_wildcard_expansion(
            scope.zone,
            expanded_owner,
            wildcard_source,
            &verified_auth.nsec3s,
            &mut nsec3_ctx,
        );
        if let Some(verdict) = map_nsec3_proof_outcome(outcome, &verified_auth) {
            let mut consumed = ConsumedAuthorityDenials::default();
            if matches!(
                verdict,
                DenialVerdict::Secure(_) | DenialVerdict::OptOutInsecure(_)
            ) {
                for owner in proving_owners {
                    consumed.mark_nsec3(owner, scope.zone);
                }
            }
            return (verdict, consumed);
        }
    }

    (
        DenialVerdict::Bogus(BogusReason::InvalidWildcardProof),
        ConsumedAuthorityDenials::default(),
    )
}

pub(super) fn verify_authority_denial_records<'a>(
    scope: &DenialAuthScope<'a>,
    ctx: &mut VerifyCtx<'_>,
) -> Result<VerifiedAuthorityDenial<'a>, BogusReason> {
    // Partition NSEC records by `(canonical_owner, cut_role)` per
    // RFC 4035 §5.3.2 so parent delegation NSEC and child apex NSEC at the
    // same owner name are never combined into one RRset. Fail closed on
    // resilient-decoded malformed `Rdata::Unknown { rtype: Nsec | Nsec3 }`
    // so corrupt denial records are never silently dropped from their RRset.
    let mut nsec_groups: BTreeMap<(BorrowedCanonicalName<'a>, NsecCutRole), Vec<&'a Record>> =
        BTreeMap::new();
    let mut nsec3_groups: BTreeMap<BorrowedCanonicalName<'a>, Vec<&'a Record>> = BTreeMap::new();

    for rr in scope.authorities {
        if rr.class != scope.qclass {
            continue;
        }
        match &rr.rdata {
            Rdata::Nsec(nsec) => {
                //= references/rfc/rfc4035.txt#section-5.3.2
                //# When reconstructing the original NSEC RRset for the delegation from
                //# the parent zone, the NSEC RRs MUST NOT be combined with NSEC RRs from
                //# the child zone.  When reconstructing the original NSEC RRset for the
                //# apex of the child zone, the NSEC RRs MUST NOT be combined with NSEC
                //# RRs from the parent zone.
                let role = NsecCutRole::from_nsec(nsec);
                nsec_groups
                    .entry((BorrowedCanonicalName(&rr.name), role))
                    .or_default()
                    .push(rr);
            }
            Rdata::Nsec3(_) => {
                nsec3_groups
                    .entry(BorrowedCanonicalName(&rr.name))
                    .or_default()
                    .push(rr);
            }
            Rdata::Unknown {
                rtype: rtype @ (RecordType::Nsec | RecordType::Nsec3),
                ..
            } if rr.name.is_subdomain_of(scope.zone) => {
                return Err(BogusReason::CanonicalizationFailed(
                    DnsWireKind::OpaqueKnownRdata {
                        rtype: rtype.to_u16(),
                    },
                ));
            }
            _ => {}
        }
    }

    let mut verified_denials = ConsumedAuthorityDenials::default();
    let (verified_nsecs, min_nsec_sig_remaining_secs) = verify_denial_groups(
        scope,
        RecordType::Nsec,
        nsec_groups,
        ctx,
        |(owner_key, _)| owner_key.0,
        |rr, ttl| match &rr.rdata {
            Rdata::Nsec(record) => Some(VerifiedNsec {
                owner: &rr.name,
                record,
                ttl,
            }),
            _ => None,
        },
        |(owner_key, role)| {
            verified_denials.mark_nsec(owner_key.0, *role, scope.zone);
        },
    )?;

    let (verified_nsec3s, min_nsec3_sig_remaining_secs) = verify_denial_groups(
        scope,
        RecordType::Nsec3,
        nsec3_groups,
        ctx,
        |owner_key| owner_key.0,
        |rr, ttl| match &rr.rdata {
            Rdata::Nsec3(record) => Some(VerifiedNsec3 {
                owner: &rr.name,
                record,
                ttl,
            }),
            _ => None,
        },
        |owner_key| {
            verified_denials.mark_nsec3(owner_key.0, scope.zone);
        },
    )?;

    Ok(VerifiedAuthorityDenial {
        nsecs: verified_nsecs,
        nsec3s: verified_nsec3s,
        verified_denials,
        min_nsec_sig_remaining_secs,
        min_nsec3_sig_remaining_secs,
    })
}

fn verify_denial_groups<'a, K, T, FKey, FExtract, FMark>(
    scope: &DenialAuthScope<'a>,
    rtype: RecordType,
    groups: BTreeMap<K, Vec<&'a Record>>,
    ctx: &mut VerifyCtx<'_>,
    owner_of: FKey,
    extract: FExtract,
    mut mark_verified: FMark,
) -> Result<(Vec<T>, u32), BogusReason>
where
    FKey: Fn(&K) -> &Name,
    FExtract: Fn(&'a Record, u32) -> Option<T>,
    FMark: FnMut(&K),
{
    let mut verified = Vec::new();
    let mut min_sig_rem: Option<u32> = None;
    for (key, rrset) in groups {
        if let Some(meta) = verify_denial_rrset_group(scope, owner_of(&key), rtype, &rrset, ctx)? {
            mark_verified(&key);
            min_sig_rem = Some(
                min_sig_rem.map_or(meta.sig_remaining_secs, |m| m.min(meta.sig_remaining_secs)),
            );
            for rr in rrset {
                if let Some(item) = extract(rr, meta.clamped_ttl) {
                    verified.push(item);
                }
            }
        }
    }
    Ok((verified, min_sig_rem.unwrap_or(0)))
}

fn verify_denial_rrset_group(
    scope: &DenialAuthScope<'_>,
    owner: &Name,
    rtype: RecordType,
    rrset: &[&Record],
    ctx: &mut VerifyCtx<'_>,
) -> Result<Option<VerifiedRrsetMeta>, BogusReason> {
    match verify_rrset_signatures(
        RrsetTarget {
            owner,
            class: scope.qclass,
            rtype,
        },
        rrset,
        scope.authorities,
        scope.zone,
        scope.zone_keys,
        WildcardPolicy::Forbid,
        ctx,
    ) {
        RrsigVerifyOutcome::Verified(meta) => Ok(Some(meta)),
        RrsigVerifyOutcome::Bogus(reason) if reason.is_clock_or_budget_fatal() => Err(reason),
        // Disregard denial RRsets signed by another zone or failing signature
        // checks; if the proof cannot succeed without them, the caller fails closed.
        RrsigVerifyOutcome::Bogus(_) => Ok(None),
    }
}

pub(super) fn evaluate_denial<'a, FNsec, FNsec3>(
    verified_auth: &VerifiedAuthorityDenial<'a>,
    check_nsec: FNsec,
    check_nsec3: FNsec3,
    fallback_reason: BogusReason,
    nsec3_ctx: &mut Nsec3VerifyCtx<'_>,
) -> DenialVerdict
where
    FNsec: FnOnce(&[VerifiedNsec<'a>]) -> NsecProofOutcome,
    FNsec3: FnOnce(&[VerifiedNsec3<'a>], &mut Nsec3VerifyCtx<'_>) -> Nsec3ProofOutcome,
{
    if !verified_auth.nsecs.is_empty()
        && check_nsec(&verified_auth.nsecs) == NsecProofOutcome::Proven
    {
        return DenialVerdict::Secure(LifetimeBounds::new(
            verified_auth.min_nsec_ttl(),
            verified_auth.min_nsec_sig_remaining_secs,
        ));
    }

    if !verified_auth.nsec3s.is_empty()
        && let Some(verdict) =
            map_nsec3_proof_outcome(check_nsec3(&verified_auth.nsec3s, nsec3_ctx), verified_auth)
    {
        return verdict;
    }

    DenialVerdict::Bogus(fallback_reason)
}

pub(super) fn evaluate_delegation_denial(
    zone: &Name,
    cut_name: &Name,
    verified_auth: &VerifiedAuthorityDenial<'_>,
    eval: &mut EvalCtx<'_>,
) -> DelegationDenialVerdict {
    if !verified_auth.nsecs.is_empty() {
        match verify_nsec_insecure_delegation(zone, cut_name, &verified_auth.nsecs) {
            NsecDelegationOutcome::UnsignedDelegation => {
                return DelegationDenialVerdict::UnsignedDelegation(LifetimeBounds::new(
                    verified_auth.min_nsec_ttl(),
                    verified_auth.min_nsec_sig_remaining_secs,
                ));
            }
            NsecDelegationOutcome::InZone => return DelegationDenialVerdict::InZone,
            NsecDelegationOutcome::Failed => {}
        }
    }

    if !verified_auth.nsec3s.is_empty() {
        let mut nsec3_ctx = eval.nsec3_ctx();
        match verify_nsec3_insecure_delegation(
            zone,
            cut_name,
            &verified_auth.nsec3s,
            &mut nsec3_ctx,
        ) {
            Nsec3DelegationOutcome::UnsignedDelegation => {
                return DelegationDenialVerdict::UnsignedDelegation(LifetimeBounds::new(
                    verified_auth.min_nsec3_ttl(),
                    verified_auth.min_nsec3_sig_remaining_secs,
                ));
            }
            Nsec3DelegationOutcome::InZone => return DelegationDenialVerdict::InZone,
            Nsec3DelegationOutcome::ExcessiveIterations { iterations, max } => {
                return DelegationDenialVerdict::Bogus(BogusReason::Nsec3IterationsExceeded {
                    iterations,
                    max,
                });
            }
            Nsec3DelegationOutcome::HashBudgetExceeded => {
                return DelegationDenialVerdict::Bogus(BogusReason::Nsec3HashBudgetExceeded);
            }
            Nsec3DelegationOutcome::Failed => {}
        }
    }

    DelegationDenialVerdict::Failed
}

/// Return `Ok(Some(bounds))` if `scope.authorities` proves a legitimate
/// unsigned delegation referral strictly below `scope.zone` enclosing `target`
/// AND every Authority denial record not already consumed by earlier wildcard
/// proofs is authenticated under `scope.zone`.
///
/// Never treats a parent `DS` RRset as excusing Authority `NSEC`/`NSEC3`
/// records: a signed delegation referral carries no child denial records, so
/// any Authority `NSEC`/`NSEC3` accompanying a signed zone MUST still be
/// validated against that child zone.
pub(super) fn has_authenticated_delegation_referral(
    scope: &DenialAuthScope<'_>,
    target: &Name,
    verified_auth: &VerifiedAuthorityDenial<'_>,
    consumed: &ConsumedAuthorityDenials,
    eval: &mut EvalCtx<'_>,
) -> Result<Option<LifetimeBounds>, BogusReason> {
    let has_unexplained_denial = scope.authorities.iter().any(|rr| {
        consumed.is_unconsumed(rr, scope.qclass)
            && verified_auth
                .verified_denials
                .is_unconsumed(rr, scope.qclass)
    });
    if has_unexplained_denial {
        return Ok(None);
    }

    let mut delegation_cuts = BTreeSet::new();
    for rr in scope.authorities {
        if rr.class == scope.qclass
            && rr.rtype() == RecordType::Ns
            && target.is_subdomain_of(&rr.name)
            && rr.name.is_strict_subdomain_of(scope.zone)
        {
            delegation_cuts.insert(BorrowedCanonicalName(&rr.name));
        }
    }

    for cut in delegation_cuts {
        match evaluate_delegation_denial(scope.zone, cut.0, verified_auth, eval) {
            DelegationDenialVerdict::UnsignedDelegation(bounds) => return Ok(Some(bounds)),
            DelegationDenialVerdict::Bogus(reason) => return Err(reason),
            DelegationDenialVerdict::InZone | DelegationDenialVerdict::Failed => {}
        }
    }

    Ok(None)
}
