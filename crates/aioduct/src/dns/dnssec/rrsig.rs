//! RFC 4035 §§5.2–5.3 and RFC 6840 §§5.4/5.11/5.12 RRSIG signature
//! verification, RFC 1982 time validity checks, TTL clamping, DNSKEY
//! authentication against DS/trust anchors, and KeyTrap (CVE-2023-50387)
//! cryptographic work budgets.

use super::algorithms::{
    DnssecCrypto, DsDigest, DsSelection, SelectedDs, SignatureVerifyOutcome, ct_eq,
    is_supported_signing_algorithm, select_preferred_ds_records,
};
use super::trust_anchor::{TrustAnchor, TrustAnchorKind};
use super::{BogusReason, InsecureReason};
use crate::core::time::UnixTime;
use crate::dns::wire::{
    DnsClass, DnskeyRecord, DsRecord, Name, Rdata, Record, RecordType, RrsigRecord, effective_ttl,
    encode_rrsig_signed_data,
};
use crate::dns::{DnsError, DnsWireKind};

/// Default maximum cryptographic signature verifications permitted per RRset.
pub(crate) const DEFAULT_MAX_SIG_CHECKS_PER_RRSET: usize = 16;

/// Default maximum cumulative cryptographic signature verifications permitted
/// across an entire validation session (KeyTrap / CVE-2023-50387 guard).
pub(crate) const DEFAULT_MAX_TOTAL_SIG_CHECKS: usize = 64;

/// Default maximum distinct zone-signing DNSKEYs considered for a single zone.
pub(crate) const DEFAULT_MAX_DNSKEYS_PER_ZONE: usize = 32;

/// Default maximum distinct RRSIG records considered for a single RRset.
pub(crate) const DEFAULT_MAX_RRSIGS_PER_RRSET: usize = 16;

/// Mutable cryptographic work budget carried across a validation session to
/// prevent CPU exhaustion from colliding key tags or excessive RRSIGs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RrsigBudget {
    /// Maximum signature verifications allowed for any single RRset.
    pub(crate) max_sig_checks_per_rrset: usize,
    /// Maximum cumulative signature verifications allowed across the session.
    pub(crate) max_total_sig_checks: usize,
    /// Maximum distinct valid zone-signing DNSKEYs considered per zone.
    pub(crate) max_dnskeys_per_zone: usize,
    /// Maximum distinct candidate RRSIGs considered per RRset.
    pub(crate) max_rrsigs_per_rrset: usize,
    /// Cumulative cryptographic verification operations performed so far.
    pub(crate) total_sig_checks: usize,
}

impl Default for RrsigBudget {
    fn default() -> Self {
        Self {
            max_sig_checks_per_rrset: DEFAULT_MAX_SIG_CHECKS_PER_RRSET,
            max_total_sig_checks: DEFAULT_MAX_TOTAL_SIG_CHECKS,
            max_dnskeys_per_zone: DEFAULT_MAX_DNSKEYS_PER_ZONE,
            max_rrsigs_per_rrset: DEFAULT_MAX_RRSIGS_PER_RRSET,
            total_sig_checks: 0,
        }
    }
}

/// Controls whether wildcard-expanded signatures (`rrsig.labels <
/// owner.dnssec_label_count()`) are permitted for the RRset being verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WildcardPolicy {
    /// Permit wildcard-expanded RRSIGs (still preferring exact-match RRSIGs
    /// first during pre-cap selection).
    Allow,
    /// Reject wildcard-expanded RRSIGs before `max_rrsigs_per_rrset` bounding
    /// (required for `DNSKEY`, `DS`, `DNAME` per RFC 6672 §8, and Authority
    /// `NSEC`/`NSEC3` records).
    Forbid,
}

/// Borrowed validation context grouping wall-clock time, cryptographic backend,
/// and mutable RRSIG work budget across signature verification calls.
pub(crate) struct VerifyCtx<'a> {
    /// Validation wall-clock timestamp.
    pub(crate) now: UnixTime,
    /// Backend-neutral cryptographic verification provider.
    pub(crate) crypto: &'a dyn DnssecCrypto,
    /// Mutable signature verification work budget.
    pub(crate) budget: &'a mut RrsigBudget,
}

impl<'a> VerifyCtx<'a> {
    /// Construct a borrowed verification context.
    pub(crate) fn new(
        now: UnixTime,
        crypto: &'a dyn DnssecCrypto,
        budget: &'a mut RrsigBudget,
    ) -> Self {
        Self {
            now,
            crypto,
            budget,
        }
    }
}

/// Metadata produced by verifying an RRset with a matching valid `RRSIG`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedRrsetMeta {
    /// Effective clamped TTL in seconds (RFC 4035 §5.3.3).
    pub(crate) clamped_ttl: u32,
    /// Remaining lifetime in seconds until `rrsig.expiration` from `now`.
    pub(crate) sig_remaining_secs: u32,
    /// Synthesizing wildcard owner name (`*.<closest_encloser>`) if the
    /// verified RRSIG had `labels < owner.dnssec_label_count()` (RFC 4035 §5.3.4).
    pub(crate) wildcard_source: Option<Name>,
}

/// Outcome of verifying an RRset against trusted zone `DNSKEY`s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RrsigVerifyOutcome {
    /// At least one RRSIG verified cryptographically within its validity window.
    Verified(VerifiedRrsetMeta),
    /// Verification failed closed with a structured [`BogusReason`].
    Bogus(BogusReason),
}

/// Authenticated `DNSKEY` RRset for a single signed zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedDnskeySet {
    /// All valid non-revoked supported-algorithm zone-signing keys
    /// (`protocol == 3`, `ZONE` flag set, not revoked) present in the
    /// authenticated `DNSKEY` RRset.
    pub(crate) keys: Vec<DnskeyRecord>,
    /// Verification metadata from the authenticating `RRSIG(DNSKEY)`.
    pub(crate) meta: VerifiedRrsetMeta,
}

/// Outcome of authenticating a zone's `DNSKEY` RRset against parent `DS`
/// records or configured trust anchors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DnskeyAuthOutcome {
    /// `DNSKEY` RRset was cryptographically authenticated.
    Secure(VerifiedDnskeySet),
    /// All `DS` records / trust anchors used unsupported algorithms or digests
    /// (RFC 4035 §5.2, RFC 6840 §5.2).
    Insecure(InsecureReason),
    /// `DNSKEY` authentication failed closed.
    Bogus(BogusReason),
}

/// Check RFC 4034 §3.1.5 / RFC 4035 §5.3.1 signature inception and expiration
/// against `now` using RFC 1982 serial arithmetic.
///
/// Returns `Ok(remaining_secs)` when `inception <= expiration`,
/// `inception <= now`, and `now <= expiration` in 32-bit serial arithmetic.
pub(crate) fn check_rrsig_time_window(
    rrsig: &RrsigRecord,
    now: UnixTime,
) -> Result<u32, BogusReason> {
    if now < UnixTime::UNIX_EPOCH {
        return Err(BogusReason::ClockBeforeUnixEpoch);
    }

    //= references/rfc/rfc4035.txt#section-5.3.1
    //# o  The validator's notion of the current time MUST be less than or
    //#    equal to the time listed in the RRSIG RR's Expiration field.
    //#
    //# o  The validator's notion of the current time MUST be greater than or
    //#    equal to the time listed in the RRSIG RR's Inception field.
    rrsig
        .remaining_validity_secs(now.seconds() as u64)
        .ok_or(BogusReason::SignatureTimeInvalid)
}

/// Collect deduplicated valid supported-algorithm zone-signing keys up to
/// `max_keys`.
fn collect_eligible_keys<'a>(
    keys: impl IntoIterator<Item = &'a DnskeyRecord>,
    max_keys: usize,
) -> Vec<(&'a DnskeyRecord, u16)> {
    let mut eligible: Vec<(&'a DnskeyRecord, u16)> = Vec::new();
    for key in keys {
        // RFC 6840 §6.2: never require SEP flag; accept any non-revoked
        // Protocol 3 Zone Key with a supported signing algorithm before
        // counting toward `max_dnskeys_per_zone`.
        if !key.is_valid_zone_signing_key() || !is_supported_signing_algorithm(key.algorithm) {
            continue;
        }
        if eligible.iter().any(|(existing, _)| *existing == key) {
            continue;
        }
        if eligible.len() >= max_keys {
            break;
        }
        eligible.push((key, key.key_tag()));
    }
    eligible
}

/// Insert `(rrsig, sig_ttl, sig_remaining_secs)` into `bucket`, deduplicating
/// with minimum received TTL (RFC 2181 §5.2 & RFC 4035 §5.3.3) and capping
/// distinct entries at `max_entries`.
fn push_candidate_rrsig<'a>(
    bucket: &mut Vec<(&'a RrsigRecord, u32, u32)>,
    rrsig: &'a RrsigRecord,
    sig_ttl: u32,
    sig_remaining_secs: u32,
    max_entries: usize,
) {
    if let Some((_, existing_ttl, _)) = bucket
        .iter_mut()
        .find(|(existing, _, _)| *existing == rrsig)
    {
        *existing_ttl = (*existing_ttl).min(sig_ttl);
        return;
    }
    if bucket.len() < max_entries {
        bucket.push((rrsig, sig_ttl, sig_remaining_secs));
    }
}

/// Identifies the RRset `(owner, class, rtype)` being verified against
/// candidate `RRSIG` records.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RrsetTarget<'a> {
    /// Owner domain name of the RRset.
    pub(crate) owner: &'a Name,
    /// DNS class of the RRset.
    pub(crate) class: DnsClass,
    /// Resource record type covered by the RRSIG.
    pub(crate) rtype: RecordType,
}

/// Verify an RRset `(owner, class, rtype)` using candidate `RRSIG` records from
/// `rrsig_records` and trusted zone `DNSKEY`s for `expected_zone`
/// (RFC 4035 §§5.3.1–5.3.3, RFC 6672 §8, RFC 6840 §§5.4, 5.12).
pub(crate) fn verify_rrset_signatures<'a, K>(
    target: RrsetTarget<'_>,
    rrset: &[&Record],
    rrsig_records: &[Record],
    expected_zone: &Name,
    trusted_keys: K,
    wildcard_policy: WildcardPolicy,
    ctx: &mut VerifyCtx<'_>,
) -> RrsigVerifyOutcome
where
    K: IntoIterator<Item = &'a DnskeyRecord>,
{
    let RrsetTarget {
        owner,
        class,
        rtype,
    } = target;
    if rrset.is_empty() {
        return RrsigVerifyOutcome::Bogus(BogusReason::CanonicalizationFailed(
            DnsWireKind::RrsigSignedDataEmptyRrset,
        ));
    }

    // Enforce zone scope for the covered RRset owner name:
    // - Zone-key `DNSKEY` records (bit 7 `ZONE` set, RFC 4034 §2.1.1) live
    //   strictly at the zone apex, whereas non-zone `DNSKEY` RRs (RFC 4035 §2.1)
    //   may live at non-apex names inside `expected_zone`,
    // - `DS` lives strictly in a parent zone (never signed by the child itself),
    // - all other RRsets must lie at or below `expected_zone`.
    let has_zone_dnskey = rtype == RecordType::Dnskey
        && rrset
            .iter()
            .any(|rr| matches!(&rr.rdata, Rdata::Dnskey(key) if key.is_zone_key()));
    let scope_valid = match rtype {
        RecordType::Dnskey if has_zone_dnskey => *owner == *expected_zone,
        RecordType::Ds => owner.is_strict_subdomain_of(expected_zone),
        _ => owner.is_subdomain_of(expected_zone),
    };
    if !scope_valid {
        return RrsigVerifyOutcome::Bogus(BogusReason::SignerZoneMismatch);
    }

    // RFC 4035 §5.2 (zone-key `DNSKEY`, `DS`) and RFC 6672 §8 (`DNAME`) MUST
    // NOT be wildcard-expanded regardless of caller policy.
    let forbid_wildcard = wildcard_policy == WildcardPolicy::Forbid
        || has_zone_dnskey
        || matches!(rtype, RecordType::Ds | RecordType::Dname);

    let eligible_keys = collect_eligible_keys(trusted_keys, ctx.budget.max_dnskeys_per_zone);
    let owner_dnssec_labels = owner.dnssec_label_count();
    let max_rrsigs = ctx.budget.max_rrsigs_per_rrset;

    let mut saw_any_rrsig = false;
    let mut saw_signer_match = false;
    let mut saw_time_valid = false;
    let mut saw_time_invalid = false;
    let mut last_canon_err: Option<DnsWireKind> = None;

    // Separate exact-match and wildcard RRSIG buckets during pre-cap scanning
    // so prepended bogus wildcard RRSIGs can never evict a legitimate
    // exact-match RRSIG behind `max_rrsigs_per_rrset` (RFC 6840 §§5.4, 5.12).
    let mut exact_sigs: Vec<(&RrsigRecord, u32, u32)> = Vec::new();
    let mut wildcard_sigs: Vec<(&RrsigRecord, u32, u32)> = Vec::new();

    for sig_rr in rrsig_records {
        if sig_rr.class != class || sig_rr.name != *owner {
            continue;
        }
        let Rdata::Rrsig(rrsig) = &sig_rr.rdata else {
            continue;
        };
        if rrsig.type_covered != rtype {
            continue;
        }
        saw_any_rrsig = true;

        // RFC 4035 §5.3.1: RRSIG Signer's Name MUST equal the authoritative
        // zone, and wildcard expansion MUST NOT reference a wildcard strictly
        // above `expected_zone` (`rrsig.labels < expected_zone.label_count()`).
        let rrsig_labels = usize::from(rrsig.labels);
        if rrsig.signer_name != *expected_zone
            || (rrsig_labels < owner_dnssec_labels && rrsig_labels < expected_zone.label_count())
        {
            continue;
        }
        saw_signer_match = true;

        if rrsig_labels > owner_dnssec_labels {
            last_canon_err = Some(DnsWireKind::RrsigLabelsExceedOwner {
                labels: rrsig.labels,
                owner_labels: owner_dnssec_labels,
            });
            continue;
        }
        let is_wildcard = rrsig_labels < owner_dnssec_labels;
        if is_wildcard && forbid_wildcard {
            continue;
        }

        let sig_remaining_secs = match check_rrsig_time_window(rrsig, ctx.now) {
            Ok(rem) => rem,
            Err(BogusReason::ClockBeforeUnixEpoch) => {
                return RrsigVerifyOutcome::Bogus(BogusReason::ClockBeforeUnixEpoch);
            }
            Err(_) => {
                saw_time_invalid = true;
                continue;
            }
        };
        saw_time_valid = true;

        //= references/rfc/rfc6840.txt#section-5.12
        //# Validating resolvers MUST disregard RRSIGs in a zone that do not
        //# (currently) have a corresponding DNSKEY in the zone.  Similarly, a
        //# validating resolver MUST disregard RRSIGs with algorithm types that
        //# don't exist in the DNSKEY RRset.
        if !eligible_keys
            .iter()
            .any(|(key, tag)| key.algorithm == rrsig.algorithm && *tag == rrsig.key_tag)
        {
            continue;
        }

        let bucket = if is_wildcard {
            &mut wildcard_sigs
        } else {
            &mut exact_sigs
        };
        push_candidate_rrsig(bucket, rrsig, sig_rr.ttl(), sig_remaining_secs, max_rrsigs);
    }

    if !saw_any_rrsig {
        return RrsigVerifyOutcome::Bogus(BogusReason::MissingRrsig);
    }

    let remaining_slots = max_rrsigs.saturating_sub(exact_sigs.len());
    let candidate_sigs = exact_sigs
        .into_iter()
        .chain(wildcard_sigs.into_iter().take(remaining_slots));

    let min_rr_ttl = rrset.iter().map(|rr| rr.ttl()).min().unwrap_or(0);
    let mut per_rrset_checks = 0usize;
    let mut saw_crypto_attempt = false;

    //= references/rfc/rfc6840.txt#section-5.4
    //# This document specifies that a resolver SHOULD accept any valid RRSIG
    //# as sufficient, and only determine that an RRset is Bogus if all
    //# RRSIGs fail validation.
    for (rrsig, rrsig_rr_ttl, sig_remaining_secs) in candidate_sigs {
        let signed_data = match encode_rrsig_signed_data(owner, class, rrsig, rrset) {
            Ok(bytes) => bytes,
            Err(err) => {
                if let DnsError::Wire(kind) = err {
                    last_canon_err = Some(kind);
                }
                continue;
            }
        };

        for &(key, tag) in &eligible_keys {
            if key.algorithm != rrsig.algorithm || tag != rrsig.key_tag {
                continue;
            }
            if per_rrset_checks >= ctx.budget.max_sig_checks_per_rrset
                || ctx.budget.total_sig_checks >= ctx.budget.max_total_sig_checks
            {
                return RrsigVerifyOutcome::Bogus(BogusReason::SignatureBudgetExceeded);
            }
            per_rrset_checks += 1;
            ctx.budget.total_sig_checks += 1;
            saw_crypto_attempt = true;

            if ctx.crypto.verify_signature(
                rrsig.algorithm,
                &key.public_key,
                &signed_data,
                &rrsig.signature,
            ) == SignatureVerifyOutcome::Valid
            {
                //= references/rfc/rfc4035.txt#section-5.3.3
                //# If the resolver accepts the RRset as authentic, the validator MUST
                //# set the TTL of the RRSIG RR and each RR in the authenticated RRset to
                //# a value no greater than the minimum of:
                //#
                //# o  the RRset's TTL as received in the response;
                //#
                //# o  the RRSIG RR's TTL as received in the response;
                //#
                //# o  the value in the RRSIG RR's Original TTL field; and
                //#
                //# o  the difference of the RRSIG RR's Signature Expiration time and the
                //#    current time.
                let clamped_ttl = min_rr_ttl
                    .min(rrsig_rr_ttl)
                    .min(effective_ttl(rrsig.orig_ttl))
                    .min(sig_remaining_secs);

                let wildcard_source = if usize::from(rrsig.labels) < owner_dnssec_labels {
                    owner.canonical_owner_for_rrsig_labels(rrsig.labels)
                } else {
                    None
                };

                return RrsigVerifyOutcome::Verified(VerifiedRrsetMeta {
                    clamped_ttl,
                    sig_remaining_secs,
                    wildcard_source,
                });
            }
        }
    }

    if !saw_signer_match {
        return RrsigVerifyOutcome::Bogus(BogusReason::SignerZoneMismatch);
    }
    if !saw_time_valid && saw_time_invalid {
        return RrsigVerifyOutcome::Bogus(BogusReason::SignatureTimeInvalid);
    }
    if !saw_crypto_attempt && let Some(kind) = last_canon_err {
        return RrsigVerifyOutcome::Bogus(BogusReason::CanonicalizationFailed(kind));
    }
    RrsigVerifyOutcome::Bogus(BogusReason::SignatureVerificationFailed)
}

/// Authenticate a zone's `DNSKEY` RRset against an already-authenticated parent
/// `DS` RRset (RFC 4035 §5.2, RFC 4509 §3, RFC 6840 §§5.2, 5.11, 6.2).
pub(crate) fn verify_dnskey_rrset_against_ds<'a, I>(
    zone: &Name,
    class: DnsClass,
    answer_records: &[Record],
    parent_ds: I,
    ctx: &mut VerifyCtx<'_>,
) -> DnskeyAuthOutcome
where
    I: IntoIterator<Item = &'a DsRecord>,
{
    let selected_ds = match select_preferred_ds_records(parent_ds) {
        DsSelection::Selected(ds) => ds,
        DsSelection::NoSupportedAlgorithmOrDigest => {
            return DnskeyAuthOutcome::Insecure(InsecureReason::UnsupportedAlgorithmOrDigest);
        }
    };

    authenticate_dnskey_rrset(zone, class, answer_records, &selected_ds, &[], ctx)
}

/// Authenticate a zone's `DNSKEY` RRset directly against configured
/// [`TrustAnchor`]s (`DS` and/or `DNSKEY` anchors) at `(zone, class)`.
pub(crate) fn verify_dnskey_rrset_against_trust_anchors(
    zone: &Name,
    class: DnsClass,
    answer_records: &[Record],
    anchors: &[TrustAnchor],
    ctx: &mut VerifyCtx<'_>,
) -> DnskeyAuthOutcome {
    let mut saw_matching_anchor = false;
    let mut saw_supported_key_anchor_alg = false;
    let mut ds_anchors: Vec<&DsRecord> = Vec::new();
    let mut supported_key_anchors: Vec<&DnskeyRecord> = Vec::new();

    for anchor in anchors {
        if anchor.class != class || anchor.zone != *zone {
            continue;
        }
        saw_matching_anchor = true;
        match &anchor.kind {
            TrustAnchorKind::Ds(ds) => ds_anchors.push(ds),
            TrustAnchorKind::Dnskey(key) => {
                if is_supported_signing_algorithm(key.algorithm) {
                    saw_supported_key_anchor_alg = true;
                    if key.is_valid_zone_signing_key() {
                        supported_key_anchors.push(key);
                    }
                }
            }
        }
    }

    if !saw_matching_anchor {
        return DnskeyAuthOutcome::Insecure(InsecureReason::NoTrustAnchor);
    }

    let selected_ds = match select_preferred_ds_records(ds_anchors) {
        DsSelection::Selected(ds) => ds,
        DsSelection::NoSupportedAlgorithmOrDigest => Vec::new(),
    };

    if selected_ds.is_empty() && supported_key_anchors.is_empty() {
        // If a configured DNSKEY trust anchor used a supported algorithm but
        // was revoked, non-ZONE, or carried a non-3 protocol, fail closed
        // instead of silently downgrading the anchored zone to `Insecure`.
        if saw_supported_key_anchor_alg {
            return DnskeyAuthOutcome::Bogus(BogusReason::DnskeyAuthenticationFailed);
        }
        return DnskeyAuthOutcome::Insecure(InsecureReason::UnsupportedAlgorithmOrDigest);
    }

    authenticate_dnskey_rrset(
        zone,
        class,
        answer_records,
        &selected_ds,
        &supported_key_anchors,
        ctx,
    )
}

fn authenticate_dnskey_rrset(
    zone: &Name,
    class: DnsClass,
    answer_records: &[Record],
    selected_ds: &[SelectedDs<'_>],
    direct_key_anchors: &[&DnskeyRecord],
    ctx: &mut VerifyCtx<'_>,
) -> DnskeyAuthOutcome {
    let all_zone_keys = extract_valid_zone_keys(zone, class, answer_records, ctx.budget);
    if all_zone_keys.is_empty() {
        return DnskeyAuthOutcome::Bogus(BogusReason::DnskeyAuthenticationFailed);
    }

    let mut matched_keys = match_dnskeys_against_ds(
        zone,
        &all_zone_keys,
        selected_ds,
        ctx.crypto,
        ctx.budget.max_dnskeys_per_zone,
    );
    for &key in &all_zone_keys {
        if direct_key_anchors.contains(&key) && !matched_keys.contains(&key) {
            matched_keys.push(key);
        }
    }

    verify_dnskey_self_signature(
        zone,
        class,
        answer_records,
        &matched_keys,
        &all_zone_keys,
        ctx,
    )
}

fn extract_valid_zone_keys<'a>(
    zone: &Name,
    class: DnsClass,
    dnskey_records: &'a [Record],
    budget: &RrsigBudget,
) -> Vec<&'a DnskeyRecord> {
    let raw_keys = dnskey_records.iter().filter_map(|rr| {
        if rr.class != class || rr.name != *zone {
            return None;
        }
        match &rr.rdata {
            Rdata::Dnskey(key) => Some(key),
            _ => None,
        }
    });
    collect_eligible_keys(raw_keys, budget.max_dnskeys_per_zone)
        .into_iter()
        .map(|(key, _)| key)
        .collect()
}

fn match_dnskeys_against_ds<'a>(
    zone: &Name,
    zone_keys: &[&'a DnskeyRecord],
    selected_ds: &[SelectedDs<'_>],
    crypto: &dyn DnssecCrypto,
    max_ds_records: usize,
) -> Vec<&'a DnskeyRecord> {
    // Deduplicate and bound candidate DS records to cap digest work under
    // adversarial responses.
    let mut bounded_ds: Vec<SelectedDs<'_>> =
        Vec::with_capacity(selected_ds.len().min(max_ds_records));
    for &ds in selected_ds {
        if bounded_ds.len() >= max_ds_records {
            break;
        }
        if !bounded_ds
            .iter()
            .any(|existing| existing.record == ds.record)
        {
            bounded_ds.push(ds);
        }
    }

    //= references/rfc/rfc6840.txt#section-5.11
    //# Validators SHOULD accept any single valid path.  They SHOULD NOT
    //# insist that all algorithms signaled in the DS RRset work, and they
    //# MUST NOT insist that all algorithms signaled in the DNSKEY RRset
    //# work.
    let mut matched = Vec::new();
    for &key in zone_keys {
        let key_tag = key.key_tag();
        // Lazily build the canonical DS input once per key and memoize each DS
        // digest algorithm at most once on the stack via `compute_ds_digest_from_input`.
        let mut ds_input: Option<Vec<u8>> = None;
        let mut digests: [Option<DsDigest>; 3] = [None, None, None];

        let mut matches_any = false;
        for &ds in &bounded_ds {
            if ds.record.algorithm != key.algorithm || ds.record.key_tag != key_tag {
                continue;
            }
            let computed = digests[ds.digest_alg.index()].get_or_insert_with(|| {
                let input = ds_input.get_or_insert_with(|| key.ds_digest_input(zone));
                ds.digest_alg.compute(crypto, input)
            });
            if ct_eq(computed.as_slice(), &ds.record.digest) {
                matches_any = true;
                break;
            }
        }
        if matches_any {
            matched.push(key);
        }
    }
    matched
}

fn verify_dnskey_self_signature(
    zone: &Name,
    class: DnsClass,
    answer_records: &[Record],
    matched_keys: &[&DnskeyRecord],
    all_zone_keys: &[&DnskeyRecord],
    ctx: &mut VerifyCtx<'_>,
) -> DnskeyAuthOutcome {
    if matched_keys.is_empty() {
        return DnskeyAuthOutcome::Bogus(BogusReason::DnskeyAuthenticationFailed);
    }

    // Match by `rr.rtype() == RecordType::Dnskey` (not just `Rdata::Dnskey(_)`)
    // so resilient-decoded malformed `Rdata::Unknown { rtype: Dnskey }` records
    // remain in the RRset and fail closed with `OpaqueKnownRdata`.
    let apex_dnskey_rrset: Vec<&Record> = answer_records
        .iter()
        .filter(|rr| rr.class == class && rr.name == *zone && rr.rtype() == RecordType::Dnskey)
        .collect();

    match verify_rrset_signatures(
        RrsetTarget {
            owner: zone,
            class,
            rtype: RecordType::Dnskey,
        },
        &apex_dnskey_rrset,
        answer_records,
        zone,
        matched_keys.iter().copied(),
        WildcardPolicy::Forbid,
        ctx,
    ) {
        RrsigVerifyOutcome::Verified(meta) => DnskeyAuthOutcome::Secure(VerifiedDnskeySet {
            keys: all_zone_keys.iter().map(|&key| key.clone()).collect(),
            meta,
        }),
        RrsigVerifyOutcome::Bogus(
            reason @ (BogusReason::ClockBeforeUnixEpoch
            | BogusReason::SignatureTimeInvalid
            | BogusReason::SignatureBudgetExceeded
            | BogusReason::MissingRrsig
            | BogusReason::CanonicalizationFailed(_)),
        ) => DnskeyAuthOutcome::Bogus(reason),
        RrsigVerifyOutcome::Bogus(_) => {
            DnskeyAuthOutcome::Bogus(BogusReason::DnskeyAuthenticationFailed)
        }
    }
}
