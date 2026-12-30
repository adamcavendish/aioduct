//! RFC 4035 §5.4 and RFC 6840 §§4.1/4.3/4.4 authenticated NSEC denial of
//! existence, wildcard non-existence, and insecure delegation proofs.

use std::cmp::Ordering;

use super::algorithms::WILDCARD_LABEL;
use crate::dns::wire::{Name, NsecRecord, RecordType};

/// A cryptographically authenticated `NSEC` record belonging to a verified
/// signed zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedNsec<'a> {
    /// Authenticated `NSEC` owner name.
    pub(crate) owner: &'a Name,
    /// Authenticated `NSEC` payload.
    pub(crate) record: &'a NsecRecord,
    /// Effective clamped TTL in seconds from the verifying `RRSIG(NSEC)`.
    pub(crate) ttl: u32,
}

/// Outcome of an NSEC denial-of-existence or wildcard expansion check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NsecProofOutcome {
    /// Authenticated NSEC records proved the assertion.
    Proven,
    /// Authenticated NSEC records failed to prove the assertion (or
    /// contradicted it).
    Failed,
}

/// Outcome of evaluating authenticated parent `NSEC` records for a `DS` query
/// at `child_name` under signed `zone`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NsecDelegationOutcome {
    /// Proven unsigned (insecure) delegation at `child_name` (`NS` set, `SOA`
    /// clear, `DS` clear, `CNAME` clear per RFC 6840 §4.4).
    UnsignedDelegation,
    /// Proven in-zone name with no delegation cut at `child_name` (either
    /// `!NS` with `DS`, `SOA`, and `CNAME` clear, ENT, or NXDOMAIN inside
    /// `zone`).
    InZone,
    /// Authenticated NSEC records failed to prove either state.
    Failed,
}

/// Return `true` if `nsec` is an RFC 6840 §4.1 "ancestor delegation" NSEC
/// (`NS` bit set, `SOA` bit clear, owner strictly below `zone` apex).
fn is_ancestor_delegation(zone: &Name, owner: &Name, nsec: &NsecRecord) -> bool {
    //= references/rfc/rfc6840.txt#section-4.1
    //# An "ancestor delegation" NSEC RR (or NSEC3 RR) is one with:
    //#
    //# o  the NS bit set,
    //#
    //# o  the Start of Authority (SOA) bit clear, and
    //#
    //# o  a signer field that is shorter than the owner name of the NSEC RR,
    //#    or the original owner name for the NSEC3 RR.
    nsec.contains_type(RecordType::Ns)
        && !nsec.contains_type(RecordType::Soa)
        && owner.is_strict_subdomain_of(zone)
}

/// Return `true` if the NSEC interval `(owner, next)` inside `zone` covers
/// `target` in RFC 4034 §6.1 canonical DNS name order.
///
/// Handles normal intervals (`owner < target < next`), wrap-around last-in-zone
/// intervals (`owner > next && next == zone && target > owner`), and
/// single-name apex-only zones (`owner == next == zone && target strictly below
/// zone`).
pub(crate) fn nsec_covers(zone: &Name, owner: &Name, next: &Name, target: &Name) -> bool {
    if !target.is_subdomain_of(zone) || !owner.is_subdomain_of(zone) || !next.is_subdomain_of(zone)
    {
        return false;
    }

    match owner.cmp_canonical(next) {
        Ordering::Less => {
            owner.cmp_canonical(target) == Ordering::Less
                && target.cmp_canonical(next) == Ordering::Less
        }
        Ordering::Greater => {
            *next == *zone
                && target.is_strict_subdomain_of(zone)
                && owner.cmp_canonical(target) == Ordering::Less
        }
        Ordering::Equal => *owner == *zone && target.is_strict_subdomain_of(zone),
    }
}

/// Return `true` if `entry` covers `target` inside `zone` without violating
/// RFC 6840 §4.1 ancestor delegation or ancestor `DNAME` restrictions.
fn nsec_covers_in_zone(zone: &Name, entry: &VerifiedNsec<'_>, target: &Name) -> bool {
    if !nsec_covers(zone, entry.owner, &entry.record.next_domain_name, target) {
        return false;
    }
    //= references/rfc/rfc6840.txt#section-4.1
    //# Ancestor delegation NSEC or NSEC3 RRs MUST NOT be used to assume
    //# nonexistence of any RRs below that zone cut, which include all RRs at
    //# that (original) owner name other than DS RRs, and all RRs below that
    //# owner name regardless of type.
    if target.is_subdomain_of(entry.owner)
        && is_ancestor_delegation(zone, entry.owner, entry.record)
    {
        return false;
    }
    //= references/rfc/rfc6840.txt#section-4.1
    //# An NSEC or NSEC3 RR with the DNAME bit set MUST NOT be used
    //# to assume the nonexistence of any subdomain of that NSEC/NSEC3 RR's
    //# (original) owner name.
    if target.is_strict_subdomain_of(entry.owner) && entry.record.contains_type(RecordType::Dname) {
        return false;
    }
    true
}

/// Return `true` if `entry` proves that `target` does not exist (and is NOT an
/// Empty Non-Terminal).
fn nsec_covers_nonexistent(zone: &Name, entry: &VerifiedNsec<'_>, target: &Name) -> bool {
    nsec_covers_in_zone(zone, entry, target)
        && !entry.record.next_domain_name.is_strict_subdomain_of(target)
}

/// Return `true` if `entry` proves that `target` is an Empty Non-Terminal
/// (ENT): `owner < target < next` and `next` is a strict descendant of `target`.
fn nsec_proves_ent(zone: &Name, entry: &VerifiedNsec<'_>, target: &Name) -> bool {
    nsec_covers_in_zone(zone, entry, target)
        && entry.record.next_domain_name.is_strict_subdomain_of(target)
}

/// Compute the closest encloser of `target` implied by covering NSEC `entry`:
/// the deeper of `LCA(target, entry.owner)` and `LCA(target, entry.next)`.
fn closest_encloser_for_covering_nsec(entry: &VerifiedNsec<'_>, target: &Name) -> Name {
    let lca_owner = target.longest_common_ancestor(entry.owner);
    let lca_next = target.longest_common_ancestor(&entry.record.next_domain_name);
    if lca_owner.label_count() >= lca_next.label_count() {
        lca_owner
    } else {
        lca_next
    }
}

/// Find the direct child of `encloser` along the ancestry path of `target`
/// (`target` must be a strict subdomain of `encloser`).
pub(crate) fn next_closer_name(target: &Name, encloser: &Name) -> Option<Name> {
    if !target.is_strict_subdomain_of(encloser) {
        return None;
    }
    target.suffix_lowercase(encloser.label_count() + 1)
}

/// Verify an RFC 4035 §5.4 + RFC 6840 §4.1 authenticated `NSEC` `NXDOMAIN`
/// proof for `qname` in `zone`:
/// 1. At least one authenticated NSEC covers `qname` (proving `qname` does not
///    exist and is not an ENT), and
/// 2. At least one authenticated NSEC covers `*.<closest_encloser>` (proving no
///    wildcard could have synthesized `qname`).
pub(crate) fn verify_nsec_nxdomain(
    zone: &Name,
    qname: &Name,
    nsecs: &[VerifiedNsec<'_>],
) -> NsecProofOutcome {
    if !qname.is_subdomain_of(zone) {
        return NsecProofOutcome::Failed;
    }

    // Reject if any verified NSEC matches `qname` directly (contradicts NXDOMAIN).
    if nsecs.iter().any(|entry| *entry.owner == *qname) {
        return NsecProofOutcome::Failed;
    }

    for covering in nsecs {
        if !nsec_covers_nonexistent(zone, covering, qname) {
            continue;
        }
        let ce = closest_encloser_for_covering_nsec(covering, qname);
        let wildcard = match ce.prepend_label(WILDCARD_LABEL) {
            Ok(name) => name,
            // If `*.<ce>` exceeds 255 wire octets, no wildcard can exist in DNS.
            Err(_) => return NsecProofOutcome::Proven,
        };
        if nsecs.iter().any(|entry| *entry.owner == wildcard) {
            continue;
        }
        if nsecs
            .iter()
            .any(|wc_cover| nsec_covers_nonexistent(zone, wc_cover, &wildcard))
        {
            return NsecProofOutcome::Proven;
        }
    }

    NsecProofOutcome::Failed
}

/// Return `true` if an authenticated `NSEC` RR directly owned by `owner`
/// proves `qtype` does not exist at `owner` (RFC 4035 §5.4, RFC 6840 §§4.1–4.3).
///
/// Rejects `QTYPE=ANY` (any non-ENT owner carrying an `NSEC` RR owns RRsets)
/// and `QTYPE=NSEC`/`QTYPE=RRSIG` (RFC 4035 §5.4 requires ignoring the `NSEC`
/// and `RRSIG` bitmap bits because the authenticated `NSEC` RR proves both
/// itself and its covering `RRSIG`).
fn nsec_owner_denies_type(
    zone: &Name,
    owner: &Name,
    qtype: RecordType,
    nsecs: &[VerifiedNsec<'_>],
) -> bool {
    //= references/rfc/rfc4035.txt#section-5.4
    //# Since a validated NSEC RR proves the existence of both itself and its
    //# corresponding RRSIG RR, a validator MUST ignore the settings of the
    //# NSEC and RRSIG bits in an NSEC RR.
    if matches!(
        qtype,
        RecordType::Any | RecordType::Nsec | RecordType::Rrsig
    ) {
        return false;
    }

    for entry in nsecs {
        if *entry.owner != *owner {
            continue;
        }
        // RFC 6840 §4.1: an ancestor delegation NSEC (`NS` without `SOA`)
        // can deny `DS` at the delegation name itself, never any other type.
        if qtype != RecordType::Ds && is_ancestor_delegation(zone, entry.owner, entry.record) {
            continue;
        }
        //= references/rfc/rfc6840.txt#section-4.3
        //# When validating a NOERROR/NODATA response, validators MUST check the
        //# CNAME bit in the matching NSEC or NSEC3 RR's type bitmap in addition
        //# to the bit for the query type.
        if !entry.record.contains_type(qtype) && !entry.record.contains_type(RecordType::Cname) {
            return true;
        }
    }
    false
}

/// Verify an RFC 4035 §5.4 + RFC 4592 §2.2.2 + RFC 6840 §§4.1–4.3 authenticated
/// `NSEC` `NOERROR` / `NODATA` proof for `(qname, qtype)` in `zone`.
///
/// Covers:
/// 1. Direct owner match for concrete non-`NSEC`/non-`RRSIG` `qtype` (checking
///    `!qtype` and `!CNAME`; never valid for `QTYPE=ANY`, `NSEC`, or `RRSIG`),
/// 2. Empty Non-Terminal (ENT) match (valid for all `qtype`, including `ANY`
///    and `NSEC`),
/// 3. Wildcard NODATA (`covering(qname)` + wildcard ENT or matching
///    `*.<closest_encloser>` without `qtype`/`CNAME`).
pub(crate) fn verify_nsec_nodata(
    zone: &Name,
    qname: &Name,
    qtype: RecordType,
    nsecs: &[VerifiedNsec<'_>],
) -> NsecProofOutcome {
    if !qname.is_subdomain_of(zone) {
        return NsecProofOutcome::Failed;
    }

    // 1. Direct owner match (RFC 4035 §5.4, RFC 6840 §§4.1, 4.3).
    if nsec_owner_denies_type(zone, qname, qtype, nsecs) {
        return NsecProofOutcome::Proven;
    }

    // If any authenticated NSEC matches `qname` directly, `qname` exists as a
    // non-ENT node and cannot be proved NODATA via ENT or wildcard fallback.
    if nsecs.iter().any(|entry| *entry.owner == *qname) {
        return NsecProofOutcome::Failed;
    }

    // 2. Empty Non-Terminal (ENT) match: `owner < qname < next` with `next` a
    //    strict descendant of `qname`. Valid for every `qtype` including `ANY`
    //    and `NSEC`.
    if nsecs
        .iter()
        .any(|entry| nsec_proves_ent(zone, entry, qname))
    {
        return NsecProofOutcome::Proven;
    }

    // 3. Wildcard NODATA (RFC 4035 §5.4, RFC 4592 §2.2.2, RFC 6840 §4.3):
    //    `qname` is covered as non-existent and `*.<closest_encloser>` is
    //    either an ENT (for any `qtype`, including `ANY`/`NSEC`) or exists
    //    without `qtype`/`CNAME` (for non-`ANY`/non-`NSEC`).
    for covering in nsecs {
        if !nsec_covers_nonexistent(zone, covering, qname) {
            continue;
        }
        let ce = closest_encloser_for_covering_nsec(covering, qname);
        let Ok(wildcard) = ce.prepend_label(WILDCARD_LABEL) else {
            continue;
        };
        if nsecs
            .iter()
            .any(|entry| nsec_proves_ent(zone, entry, &wildcard))
        {
            return NsecProofOutcome::Proven;
        }
        if nsec_owner_denies_type(zone, &wildcard, qtype, nsecs) {
            return NsecProofOutcome::Proven;
        }
    }

    NsecProofOutcome::Failed
}

/// Find the authenticated `NSEC` entry proving RFC 4035 §5.3.4 wildcard
/// non-existence for `qname` synthesized from `wildcard_source`
/// (`*.<closest_encloser>`).
///
/// Proves that `next_closer` (the direct child of `closest_encloser` along the
/// path to `qname`) does not exist — not even as an Empty Non-Terminal — which
/// simultaneously proves `qname` does not exist and no closer wildcard exists
/// (RFC 4592 §3.3.2).
pub(crate) fn find_nsec_wildcard_proof_entry<'a>(
    zone: &Name,
    qname: &Name,
    wildcard_source: &Name,
    nsecs: &[VerifiedNsec<'a>],
) -> Option<VerifiedNsec<'a>> {
    let encloser = wildcard_source.parent()?;
    if !encloser.is_subdomain_of(zone) {
        return None;
    }
    let next_closer = next_closer_name(qname, &encloser)?;
    if nsecs.iter().any(|entry| *entry.owner == next_closer) {
        return None;
    }

    nsecs
        .iter()
        .copied()
        .find(|entry| nsec_covers_nonexistent(zone, entry, &next_closer))
}

/// Evaluate authenticated parent-zone `NSEC` records for a `DS` query at
/// `child_name` under signed `zone` (RFC 4035 §5.2, RFC 6840 §4.4).
pub(crate) fn verify_nsec_insecure_delegation(
    zone: &Name,
    child_name: &Name,
    nsecs: &[VerifiedNsec<'_>],
) -> NsecDelegationOutcome {
    if !child_name.is_strict_subdomain_of(zone) {
        return NsecDelegationOutcome::Failed;
    }

    // 1. Direct NSEC at `child_name`.
    for entry in nsecs {
        if *entry.owner != *child_name {
            continue;
        }
        // If `DS`, `SOA`, or `CNAME` is set in the matching parent NSEC bitmap,
        // fail closed: `DS` means the DS RRset was stripped (RFC 4035 §5.2),
        // `SOA` means the NSEC is a child-apex RR rather than a parent RR
        // (RFC 4035 §5.2), and `CNAME` contradicts `NOERROR/NODATA`
        // (RFC 6840 §4.3).
        if entry.record.contains_type(RecordType::Ds)
            || entry.record.contains_type(RecordType::Soa)
            || entry.record.contains_type(RecordType::Cname)
        {
            return NsecDelegationOutcome::Failed;
        }
        //= references/rfc/rfc6840.txt#section-4.4
        //# Section 5.2 of [RFC4035] specifies that a validator, when proving a
        //# delegation is not secure, needs to check for the absence of the DS
        //# and SOA bits in the NSEC (or NSEC3) type bitmap.  The validator also
        //# MUST check for the presence of the NS bit in the matching NSEC (or
        //# NSEC3) RR (proving that there is, indeed, a delegation), or
        //# alternately make sure that the delegation is covered by an NSEC3 RR
        //# with the Opt-Out flag set.
        if entry.record.contains_type(RecordType::Ns) {
            return NsecDelegationOutcome::UnsignedDelegation;
        }
        // `NS`, `DS`, `SOA`, and `CNAME` all clear: `child_name` is an in-zone
        // node rather than a delegation cut.
        return NsecDelegationOutcome::InZone;
    }

    // 2. ENT at `child_name`: exists inside `zone` with no RRsets (no NS/DS).
    if nsecs
        .iter()
        .any(|entry| nsec_proves_ent(zone, entry, child_name))
    {
        return NsecDelegationOutcome::InZone;
    }

    // 3. `child_name` covered as non-existent in `zone`: not a delegation cut.
    if nsecs
        .iter()
        .any(|entry| nsec_covers_nonexistent(zone, entry, child_name))
    {
        return NsecDelegationOutcome::InZone;
    }

    NsecDelegationOutcome::Failed
}
