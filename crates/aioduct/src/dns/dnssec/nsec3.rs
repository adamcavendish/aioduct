//! RFC 5155 and RFC 9276 NSEC3 base32hex encoding, iterated SHA-1 hashing
//! with DoS iteration/work budgets, closest-encloser proofs, Opt-Out handling,
//! and authenticated denial of existence.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ops::ControlFlow;

use super::algorithms::{DnssecCrypto, WILDCARD_LABEL};
use super::nsec::next_closer_name;
use super::{BogusReason, CanonicalName};
use crate::dns::wire::{NSEC3_HASH_SHA1, Name, Nsec3Record, RecordType};

/// Default maximum NSEC3 additional iterations accepted (RFC 9276 §3.2 & §4).
///
/// Enforcing a single ceiling for fail-closed rejection eliminates the MITM
/// downgrade gap warned against in RFC 9276 §4 while capping SHA-1 work.
pub(crate) const DEFAULT_MAX_NSEC3_ITERATIONS: u16 = 100;

/// Default maximum total SHA-1 hash invocations permitted across a single
/// DNSSEC validation session.
pub(crate) const DEFAULT_MAX_NSEC3_HASH_OPS: usize = 2048;

/// Exact byte length of an NSEC3 SHA-1 hash digest (`20` bytes = `32` base32hex chars).
const SHA1_HASH_LEN: usize = 20;

/// Maximum wire salt length in RFC 5155 (`u8::MAX` = 255 octets).
const MAX_NSEC3_SALT_LEN: usize = 255;

#[cfg(any(test, feature = "__fuzz"))]
const BASE32HEX_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";

/// Mutable NSEC3 work and iteration budget carried across a validation session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Nsec3HashBudget {
    /// Maximum permitted NSEC3 `Iterations` field value (default `100`).
    pub(crate) max_iterations: u16,
    /// Maximum cumulative SHA-1 compression invocations across the session.
    pub(crate) max_hash_ops: usize,
    /// Cumulative SHA-1 invocations performed so far.
    pub(crate) used_hash_ops: usize,
}

impl Default for Nsec3HashBudget {
    fn default() -> Self {
        Self {
            max_iterations: DEFAULT_MAX_NSEC3_ITERATIONS,
            max_hash_ops: DEFAULT_MAX_NSEC3_HASH_OPS,
            used_hash_ops: 0,
        }
    }
}

/// Bundled NSEC3 hash context carried through proof evaluation helpers.
pub(crate) struct Nsec3VerifyCtx<'a> {
    /// Cryptographic SHA-1 provider.
    pub(crate) crypto: &'a dyn DnssecCrypto,
    /// Mutable NSEC3 iteration and cumulative hash work budget.
    pub(crate) budget: &'a mut Nsec3HashBudget,
}

impl<'a> Nsec3VerifyCtx<'a> {
    /// Construct an [`Nsec3VerifyCtx`] borrowing `crypto` and `budget`.
    pub(crate) fn new(crypto: &'a dyn DnssecCrypto, budget: &'a mut Nsec3HashBudget) -> Self {
        Self { crypto, budget }
    }
}

/// A cryptographically authenticated `NSEC3` record belonging to a verified
/// signed zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedNsec3<'a> {
    /// Authenticated `NSEC3` owner name (`<base32hex>.<zone>`).
    pub(crate) owner: &'a Name,
    /// Authenticated `NSEC3` payload.
    pub(crate) record: &'a Nsec3Record,
    /// Effective clamped TTL in seconds from the verifying `RRSIG(NSEC3)`.
    pub(crate) ttl: u32,
}

/// Outcome of an NSEC3 denial-of-existence or wildcard expansion check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Nsec3ProofOutcome {
    /// Authenticated NSEC3 records proved the assertion without Opt-Out.
    ProvenSecure,
    /// Authenticated NSEC3 records proved the assertion, but the NSEC3 covering
    /// the next closer name carried the Opt-Out flag so `AD` MUST NOT be set
    /// (RFC 5155 §9.2).
    ProvenOptOut,
    /// At least one authenticated NSEC3 exceeded the configured iteration
    /// limit and no valid within-limit proof succeeded (RFC 9276 §§3.2, 4).
    ExcessiveIterations {
        /// Highest observed authenticated NSEC3 iteration count.
        iterations: u16,
        /// Configured maximum iterations permitted.
        max: u16,
    },
    /// Cumulative SHA-1 hash work budget was exhausted.
    HashBudgetExceeded,
    /// Authenticated NSEC3 records failed to prove the assertion.
    Failed,
}

/// Outcome of evaluating authenticated parent `NSEC3` records for a `DS` query
/// at `child_name` under signed `zone`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Nsec3DelegationOutcome {
    /// Proven unsigned delegation at `child_name` (direct `NS && !SOA && !DS`
    /// match or Opt-Out closest-encloser proof per RFC 5155 §§8.6, 8.9).
    UnsignedDelegation,
    /// Proven in-zone name with no delegation cut at `child_name`.
    InZone,
    /// At least one authenticated NSEC3 exceeded the configured iteration cap.
    ExcessiveIterations {
        /// Highest observed authenticated NSEC3 iteration count.
        iterations: u16,
        /// Configured maximum iterations permitted.
        max: u16,
    },
    /// Cumulative SHA-1 hash work budget was exhausted.
    HashBudgetExceeded,
    /// Authenticated NSEC3 records failed to prove either state.
    Failed,
}

/// Encode raw bytes using RFC 4648 §7 Extended Hex Base32 (`0-9`, `A-V`)
/// without padding, as required for NSEC3 hashed owner labels (RFC 5155 §1.3).
#[cfg(any(test, feature = "__fuzz"))]
pub(super) fn encode_base32hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(8).div_ceil(5));
    let mut buffer: u16 = 0;
    let mut bits: u8 = 0;

    for &byte in bytes {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1F) as usize;
            out.push(char::from(BASE32HEX_ALPHABET[idx]));
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(char::from(BASE32HEX_ALPHABET[idx]));
    }
    out
}

/// Exact base32hex character length of a 20-byte SHA-1 NSEC3 owner label.
const SHA1_BASE32HEX_LEN: usize = 32;

const fn base32hex_val(ch: u8) -> Option<u8> {
    match ch {
        b'0'..=b'9' => Some(ch - b'0'),
        b'A'..=b'V' => Some(ch - b'A' + 10),
        b'a'..=b'v' => Some(ch - b'a' + 10),
        _ => None,
    }
}

/// Shared RFC 4648 §7 Extended Hex Base32 bit-unpacking helper writing decoded
/// octets into `out` and returning the exact number of bytes written.
///
/// Rejects empty input, invalid alphabet characters, dangling 1/3/6-character
/// remainders, non-zero trailing pad bits, and outputs overflowing `out`.
fn decode_base32hex_into(label: &[u8], out: &mut [u8]) -> Option<usize> {
    if label.is_empty() || matches!(label.len() % 8, 1 | 3 | 6) {
        return None;
    }

    let mut out_idx = 0usize;
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    for &ch in label {
        let val = base32hex_val(ch)?;
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            *out.get_mut(out_idx)? = ((buffer >> bits) & 0xFF) as u8;
            out_idx += 1;
        }
    }

    // Any remaining pad bits MUST be zero.
    if bits > 0 {
        let mask = (1u32 << bits) - 1;
        if (buffer & mask) != 0 {
            return None;
        }
    }
    Some(out_idx)
}

/// Decode an unpadded 32-character RFC 4648 §7 Extended Hex Base32 label
/// directly into a stack-allocated 20-byte SHA-1 NSEC3 digest.
pub(super) fn decode_base32hex_sha1(label: &[u8]) -> Option<[u8; SHA1_HASH_LEN]> {
    if label.len() != SHA1_BASE32HEX_LEN {
        return None;
    }
    let mut out = [0u8; SHA1_HASH_LEN];
    let written = decode_base32hex_into(label, &mut out)?;
    (written == SHA1_HASH_LEN).then_some(out)
}

/// Decode an unpadded RFC 4648 §7 Extended Hex Base32 label (`0-9`, `A-V`,
/// ASCII case-insensitive) into raw bytes.
///
/// Rejects empty input, invalid alphabet characters, non-zero trailing pad
/// bits, and lengths that cannot represent whole octets.
#[cfg(any(test, feature = "__fuzz"))]
pub(super) fn decode_base32hex(label: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0u8; label.len().saturating_mul(5) / 8];
    let written = decode_base32hex_into(label, &mut out)?;
    out.truncate(written);
    Some(out)
}

/// Compute the RFC 5155 §5 iterated SHA-1 hash `IH(salt, x, iterations)` of
/// canonical lowercase uncompressed `name`, accounting against `budget`.
pub(crate) fn nsec3_hash(
    crypto: &dyn DnssecCrypto,
    name: &Name,
    salt: &[u8],
    iterations: u16,
    budget: &mut Nsec3HashBudget,
) -> Result<[u8; SHA1_HASH_LEN], BogusReason> {
    if iterations > budget.max_iterations {
        return Err(BogusReason::Nsec3IterationsExceeded {
            iterations,
            max: budget.max_iterations,
        });
    }
    let needed = usize::from(iterations).saturating_add(1);
    let next_used = budget
        .used_hash_ops
        .checked_add(needed)
        .ok_or(BogusReason::Nsec3HashBudgetExceeded)?;
    if next_used > budget.max_hash_ops {
        return Err(BogusReason::Nsec3HashBudgetExceeded);
    }
    budget.used_hash_ops = next_used;

    //= references/rfc/rfc5155.txt#section-5
    //# Define H(x) to be the hash of x using the Hash Algorithm selected by
    //# the NSEC3 RR, k to be the number of Iterations, and || to indicate
    //# concatenation.  Then define:
    //#
    //#    IH(salt, x, 0) = H(x || salt), and
    //#
    //#    IH(salt, x, k) = H(IH(salt, x, k-1) || salt), if k > 0
    let mut buf = Vec::with_capacity(name.as_wire().len().max(SHA1_HASH_LEN) + salt.len());
    name.encode_lowercase_uncompressed(&mut buf);
    buf.extend_from_slice(salt);
    let mut digest = crypto.sha1(&buf);

    for _ in 0..iterations {
        buf.clear();
        buf.extend_from_slice(&digest);
        buf.extend_from_slice(salt);
        digest = crypto.sha1(&buf);
    }
    Ok(digest)
}

/// Parsed, filtered NSEC3 entry ready for interval matching inside one
/// `(iterations, salt)` chain.
struct ParsedNsec3<'a> {
    owner: &'a Name,
    owner_hash: [u8; SHA1_HASH_LEN],
    next_hash: [u8; SHA1_HASH_LEN],
    record: &'a Nsec3Record,
}

impl ParsedNsec3<'_> {
    /// Return `true` if this NSEC3 RR covers `target_hash` strictly in the
    /// cyclic hash ring `(owner_hash, next_hash)` (RFC 5155 §7.1).
    fn covers(&self, target_hash: &[u8; SHA1_HASH_LEN]) -> bool {
        match self.owner_hash.cmp(&self.next_hash) {
            Ordering::Less => self.owner_hash < *target_hash && *target_hash < self.next_hash,
            Ordering::Greater => *target_hash > self.owner_hash || *target_hash < self.next_hash,
            Ordering::Equal => *target_hash != self.owner_hash,
        }
    }

    fn matches(&self, target_hash: &[u8; SHA1_HASH_LEN]) -> bool {
        self.owner_hash == *target_hash
    }
}

/// Result of grouping usable authenticated NSEC3 records by `(iterations, salt)`.
struct Nsec3Groups<'a> {
    groups: BTreeMap<(u16, &'a [u8]), Vec<ParsedNsec3<'a>>>,
    max_excessive_iterations: Option<u16>,
}

fn group_usable_nsec3<'a>(
    zone: &Name,
    nsec3s: &[VerifiedNsec3<'a>],
    max_iterations: u16,
) -> Nsec3Groups<'a> {
    let mut groups: BTreeMap<(u16, &'a [u8]), Vec<ParsedNsec3<'a>>> = BTreeMap::new();
    let mut max_excessive_iterations: Option<u16> = None;

    let zone_label_count = zone.label_count();
    for entry in nsec3s {
        let rec = entry.record;
        //= references/rfc/rfc5155.txt#section-8.1
        //# A validator MUST ignore NSEC3 RRs with unknown hash types.
        if rec.hash_algorithm != NSEC3_HASH_SHA1 {
            continue;
        }
        //= references/rfc/rfc5155.txt#section-8.2
        //# A validator MUST ignore NSEC3 RRs with a Flag fields value other than
        //# zero or one.
        if rec.has_unknown_flags() {
            continue;
        }
        if rec.salt.len() > MAX_NSEC3_SALT_LEN {
            continue;
        }
        let Ok(next_hash) = <[u8; SHA1_HASH_LEN]>::try_from(rec.next_hashed_owner_name.as_slice())
        else {
            continue;
        };

        // Owner name MUST be `<base32hex(20B)>.<zone>` (single label child of `zone`).
        if entry.owner.label_count() != zone_label_count + 1
            || !entry.owner.is_strict_subdomain_of(zone)
        {
            continue;
        }
        let Some(first_label) = entry.owner.labels().next() else {
            continue;
        };
        let Some(owner_hash) = decode_base32hex_sha1(first_label) else {
            continue;
        };

        //= references/rfc/rfc9276.txt#section-3.2
        //# Validating resolvers MAY also return a SERVFAIL response when
        //# processing NSEC3 records with iterations larger than 0.
        //
        //= references/rfc/rfc9276.txt#section-4
        //# Thus, validating resolver operators and software implementers SHOULD
        //# set the point above which a zone is treated as insecure for certain
        //# values of NSEC3 iterations to the same as the point where a
        //# validating resolver begins returning SERVFAIL.
        if rec.iterations > max_iterations {
            max_excessive_iterations = Some(
                max_excessive_iterations.map_or(rec.iterations, |prev| prev.max(rec.iterations)),
            );
            continue;
        }

        groups
            .entry((rec.iterations, rec.salt.as_slice()))
            .or_default()
            .push(ParsedNsec3 {
                owner: entry.owner,
                owner_hash,
                next_hash,
                record: rec,
            });
    }

    Nsec3Groups {
        groups,
        max_excessive_iterations,
    }
}

/// Memoized NSEC3 hash lookup for a single `(iterations, salt)` parameter set.
struct HashMemo<'a> {
    crypto: &'a dyn DnssecCrypto,
    salt: &'a [u8],
    iterations: u16,
    cache: BTreeMap<CanonicalName, [u8; SHA1_HASH_LEN]>,
}

impl<'a> HashMemo<'a> {
    fn new(crypto: &'a dyn DnssecCrypto, salt: &'a [u8], iterations: u16) -> Self {
        Self {
            crypto,
            salt,
            iterations,
            cache: BTreeMap::new(),
        }
    }

    fn hash(
        &mut self,
        name: &Name,
        budget: &mut Nsec3HashBudget,
    ) -> Result<[u8; SHA1_HASH_LEN], BogusReason> {
        let key = CanonicalName::new(name);
        if let Some(&digest) = self.cache.get(&key) {
            return Ok(digest);
        }
        let digest = nsec3_hash(self.crypto, name, self.salt, self.iterations, budget)?;
        self.cache.insert(key, digest);
        Ok(digest)
    }
}

/// Return `true` when an NSEC3 Type Bit Maps field marks a delegation cut
/// (`NS` set and `SOA` clear, RFC 5155 §§8.3, 8.9, RFC 6840 §4.1).
fn is_delegation_bitmap(record: &Nsec3Record) -> bool {
    record.contains_type(RecordType::Ns) && !record.contains_type(RecordType::Soa)
}

/// Per-`(iterations, salt)` group outcome returned by the `check_group`
/// closure passed to [`run_nsec3_proof_groups`].
enum GroupProof {
    /// Non-Opt-Out authenticated proof succeeded (short-circuits immediately).
    Secure,
    /// Opt-Out authenticated proof succeeded (remembered while checking other groups).
    OptOut,
    /// This group did not satisfy the proof.
    NoMatch,
}

impl GroupProof {
    const fn from_opt_out(is_opt_out: bool) -> Self {
        if is_opt_out {
            Self::OptOut
        } else {
            Self::Secure
        }
    }
}

/// Outcome of scanning all `(iterations, salt)` NSEC3 groups in a zone.
enum Nsec3GroupScan<T> {
    /// A group terminated the scan early with `T`.
    Matched(T),
    /// The cumulative SHA-1 hash work budget was exhausted.
    HashBudgetExceeded,
    /// No group matched; records the highest excessive iteration count observed.
    Exhausted {
        max_excessive_iterations: Option<u16>,
    },
}

/// Shared iterator over usable `(iterations, salt)` NSEC3 groups with memoized
/// hashing and unified work-budget / excessive-iteration tracking.
fn scan_nsec3_groups<'a, T, F>(
    zone: &Name,
    nsec3s: &[VerifiedNsec3<'a>],
    ctx: &mut Nsec3VerifyCtx<'_>,
    mut visit_group: F,
) -> Nsec3GroupScan<T>
where
    F: FnMut(
        &[ParsedNsec3<'a>],
        &mut HashMemo<'_>,
        &mut Nsec3HashBudget,
    ) -> Result<ControlFlow<T>, BogusReason>,
{
    let grouped = group_usable_nsec3(zone, nsec3s, ctx.budget.max_iterations);
    for ((iterations, salt), records) in grouped.groups {
        let mut memo = HashMemo::new(ctx.crypto, salt, iterations);
        match visit_group(&records, &mut memo, ctx.budget) {
            Ok(ControlFlow::Break(value)) => return Nsec3GroupScan::Matched(value),
            Ok(ControlFlow::Continue(())) => {}
            Err(_) => return Nsec3GroupScan::HashBudgetExceeded,
        }
    }
    Nsec3GroupScan::Exhausted {
        max_excessive_iterations: grouped.max_excessive_iterations,
    }
}

/// Shared driver for NSEC3 proof checks across `(iterations, salt)` groups.
fn run_nsec3_proof_groups<'a, F>(
    zone: &Name,
    nsec3s: &[VerifiedNsec3<'a>],
    ctx: &mut Nsec3VerifyCtx<'_>,
    mut check_group: F,
) -> Nsec3ProofOutcome
where
    F: FnMut(
        &[ParsedNsec3<'a>],
        &mut HashMemo<'_>,
        &mut Nsec3HashBudget,
    ) -> Result<GroupProof, BogusReason>,
{
    let mut saw_opt_out = false;
    match scan_nsec3_groups(
        zone,
        nsec3s,
        ctx,
        |records, memo, budget| match check_group(records, memo, budget)? {
            GroupProof::Secure => Ok(ControlFlow::Break(())),
            GroupProof::OptOut => {
                saw_opt_out = true;
                Ok(ControlFlow::Continue(()))
            }
            GroupProof::NoMatch => Ok(ControlFlow::Continue(())),
        },
    ) {
        Nsec3GroupScan::Matched(()) => Nsec3ProofOutcome::ProvenSecure,
        Nsec3GroupScan::HashBudgetExceeded => Nsec3ProofOutcome::HashBudgetExceeded,
        Nsec3GroupScan::Exhausted {
            max_excessive_iterations,
        } => {
            if saw_opt_out {
                Nsec3ProofOutcome::ProvenOptOut
            } else if let Some(iterations) = max_excessive_iterations {
                Nsec3ProofOutcome::ExcessiveIterations {
                    iterations,
                    max: ctx.budget.max_iterations,
                }
            } else {
                Nsec3ProofOutcome::Failed
            }
        }
    }
}

/// Return `true` if `record`'s Type Bit Maps deny `qtype` for a `NOERROR/NODATA`
/// response (RFC 5155 §§8.5–8.7, RFC 6840 §§4.2–4.3, 6.4).
fn nsec3_denies_qtype(record: &Nsec3Record, qtype: RecordType) -> bool {
    if qtype == RecordType::Any {
        // `QTYPE=ANY` NODATA is valid ONLY for an Empty Non-Terminal, whose
        // NSEC3 Type Bit Maps contain zero non-pseudo RR types (RFC 6840 §6.4).
        !record.has_any_non_pseudo_type()
    } else {
        !record.contains_type(qtype) && !record.contains_type(RecordType::Cname)
    }
}

struct ClosestEncloserProof<'a> {
    closest_encloser: Name,
    next_closer_record: &'a Nsec3Record,
}

/// Verify an RFC 5155 §8.3 closest-encloser proof for `target` inside `zone`
/// using one `(iterations, salt)` NSEC3 group.
fn find_closest_encloser<'a>(
    zone: &Name,
    target: &Name,
    records: &[ParsedNsec3<'a>],
    memo: &mut HashMemo<'_>,
    budget: &mut Nsec3HashBudget,
) -> Result<Option<ClosestEncloserProof<'a>>, BogusReason> {
    if !target.is_strict_subdomain_of(zone) {
        return Ok(None);
    }

    //= references/rfc/rfc5155.txt#section-8.3
    //# In order to verify a closest encloser proof, the validator MUST find
    //# the longest name, X, such that
    //#
    //# o  X is an ancestor of QNAME that is matched by an NSEC3 RR present
    //#    in the response.  This is a candidate for the closest encloser,
    //#    and
    //#
    //# o  The name one label longer than X (but still an ancestor of -- or
    //#    equal to -- QNAME) is covered by an NSEC3 RR present in the
    //#    response.
    let mut sname = target.to_lowercase();
    let mut covering_next_closer: Option<&'a Nsec3Record> = None;

    loop {
        let digest = memo.hash(&sname, budget)?;
        if let Some(matched) = records.iter().find(|entry| entry.matches(&digest)) {
            let Some(nc_record) = covering_next_closer else {
                // RFC 5155 §8.3 step 2: matching NSEC3 while flag is clear -> bogus.
                return Ok(None);
            };
            //= references/rfc/rfc5155.txt#section-8.3
            //# Once the closest encloser has been discovered, the validator MUST
            //# check that the NSEC3 RR that has the closest encloser as the original
            //# owner name is from the proper zone.  The DNAME type bit must not be
            //# set and the NS type bit may only be set if the SOA type bit is set.
            if matched.record.contains_type(RecordType::Dname)
                || is_delegation_bitmap(matched.record)
            {
                return Ok(None);
            }
            return Ok(Some(ClosestEncloserProof {
                closest_encloser: sname,
                next_closer_record: nc_record,
            }));
        }

        if let Some(covering) = records.iter().find(|entry| entry.covers(&digest)) {
            covering_next_closer = Some(covering.record);
        } else {
            covering_next_closer = None;
        }

        if sname == *zone {
            break;
        }
        if let Some(parent) = sname.parent() {
            sname = parent;
        } else {
            break;
        }
    }

    Ok(None)
}

/// Verify an RFC 5155 §8.4 + §9.2 authenticated `NSEC3` `NXDOMAIN` proof for
/// `qname` in `zone`.
pub(crate) fn verify_nsec3_nxdomain(
    zone: &Name,
    qname: &Name,
    nsec3s: &[VerifiedNsec3<'_>],
    ctx: &mut Nsec3VerifyCtx<'_>,
) -> Nsec3ProofOutcome {
    if !qname.is_strict_subdomain_of(zone) {
        return Nsec3ProofOutcome::Failed;
    }

    run_nsec3_proof_groups(zone, nsec3s, ctx, |records, memo, budget| {
        let Some(ce) = find_closest_encloser(zone, qname, records, memo, budget)? else {
            return Ok(GroupProof::NoMatch);
        };

        //= references/rfc/rfc5155.txt#section-8.4
        //# A validator MUST verify that there is a closest encloser proof for
        //# QNAME present in the response and that there is an NSEC3 RR that
        //# covers the wildcard at the closest encloser (i.e., the name formed by
        //# prepending the asterisk label to the closest encloser).
        let wildcard_covered = match ce.closest_encloser.prepend_label(WILDCARD_LABEL) {
            Ok(wildcard) => {
                let wc_hash = memo.hash(&wildcard, budget)?;
                !records.iter().any(|entry| entry.matches(&wc_hash))
                    && records.iter().any(|entry| entry.covers(&wc_hash))
            }
            // If `*.<ce>` exceeds 255 wire octets, no wildcard can exist in DNS.
            Err(_) => true,
        };
        if !wildcard_covered {
            return Ok(GroupProof::NoMatch);
        }

        //= references/rfc/rfc5155.txt#section-9.2
        //# The AD bit, as defined by [RFC4035], MUST NOT be set when returning a
        //# response containing a closest (provable) encloser proof in which the
        //# NSEC3 RR that covers the "next closer" name has the Opt-Out bit set.
        Ok(GroupProof::from_opt_out(ce.next_closer_record.is_opt_out()))
    })
}

/// Verify an RFC 5155 §§8.5, 8.6, 8.7 + RFC 6840 §§4.1–4.3 authenticated
/// `NSEC3` `NOERROR` / `NODATA` proof for `(qname, qtype)` in `zone`.
pub(crate) fn verify_nsec3_nodata(
    zone: &Name,
    qname: &Name,
    qtype: RecordType,
    nsec3s: &[VerifiedNsec3<'_>],
    ctx: &mut Nsec3VerifyCtx<'_>,
) -> Nsec3ProofOutcome {
    if !qname.is_subdomain_of(zone) {
        return Nsec3ProofOutcome::Failed;
    }

    run_nsec3_proof_groups(zone, nsec3s, ctx, |records, memo, budget| {
        let qname_hash = memo.hash(qname, budget)?;

        // 1. Direct match on `qname` (covers ENT empty bitmaps as well,
        //    RFC 5155 §8.5 & §8.6).
        if let Some(matched) = records.iter().find(|entry| entry.matches(&qname_hash)) {
            let is_delegation = *qname != *zone && is_delegation_bitmap(matched.record);
            if (qtype == RecordType::Ds || !is_delegation)
                && nsec3_denies_qtype(matched.record, qtype)
            {
                return Ok(GroupProof::Secure);
            }
            return Ok(GroupProof::NoMatch);
        }

        // 2. Closest encloser proof for Opt-Out DS NODATA (RFC 5155 §8.6) or
        //    Wildcard NODATA (RFC 5155 §8.7).
        let Some(ce) = find_closest_encloser(zone, qname, records, memo, budget)? else {
            return Ok(GroupProof::NoMatch);
        };

        if qtype == RecordType::Ds && ce.next_closer_record.is_opt_out() {
            //= references/rfc/rfc5155.txt#section-8.6
            //# If there is no such NSEC3 RR, then the validator MUST verify that a
            //# closest provable encloser proof for QNAME is present in the response,
            //# and that the NSEC3 RR that covers the "next closer" name has the Opt-
            //# Out bit set.
            return Ok(GroupProof::OptOut);
        }

        if let Ok(wildcard) = ce.closest_encloser.prepend_label(WILDCARD_LABEL) {
            let wc_hash = memo.hash(&wildcard, budget)?;
            //= references/rfc/rfc5155.txt#section-8.7
            //# The validator MUST verify a closest encloser proof for QNAME and MUST
            //# find an NSEC3 RR present in the response that matches the wildcard
            //# name generated by prepending the asterisk label to the closest
            //# encloser.  Furthermore, the bits corresponding to both QTYPE and
            //# CNAME MUST NOT be set in the wildcard matching NSEC3 RR.
            if let Some(wc_match) = records.iter().find(|entry| entry.matches(&wc_hash)) {
                let is_delegation = is_delegation_bitmap(wc_match.record);
                if (qtype == RecordType::Ds || !is_delegation)
                    && nsec3_denies_qtype(wc_match.record, qtype)
                {
                    return Ok(GroupProof::from_opt_out(ce.next_closer_record.is_opt_out()));
                }
            }
        }
        Ok(GroupProof::NoMatch)
    })
}

/// Verify an RFC 5155 §8.8 + §9.2 authenticated `NSEC3` non-existence proof for
/// a wildcard-expanded RRset at `qname` synthesized from `wildcard_source`,
/// returning the proof outcome and the owner names of the proving `NSEC3`
/// records (the covering `next_closer` record and any matching closest-encloser
/// record in the same `(iterations, salt)` group).
pub(crate) fn verify_nsec3_wildcard_expansion<'a>(
    zone: &Name,
    qname: &Name,
    wildcard_source: &Name,
    nsec3s: &[VerifiedNsec3<'a>],
    ctx: &mut Nsec3VerifyCtx<'_>,
) -> (Nsec3ProofOutcome, Vec<&'a Name>) {
    let Some(encloser) = wildcard_source.parent() else {
        return (Nsec3ProofOutcome::Failed, Vec::new());
    };
    if !encloser.is_subdomain_of(zone) {
        return (Nsec3ProofOutcome::Failed, Vec::new());
    }
    let Some(next_closer) = next_closer_name(qname, &encloser) else {
        return (Nsec3ProofOutcome::Failed, Vec::new());
    };

    let mut secure_owners: Vec<&'a Name> = Vec::new();
    let mut opt_out_owners: Vec<&'a Name> = Vec::new();

    let outcome = run_nsec3_proof_groups(zone, nsec3s, ctx, |records, memo, budget| {
        let nc_hash = memo.hash(&next_closer, budget)?;

        //= references/rfc/rfc5155.txt#section-8.8
        //# Validators MUST verify that there is an NSEC3 RR that covers the
        //# "next closer" name to QNAME present in the response.  This proves
        //# that QNAME itself did not exist and that the correct wildcard was
        //# used to generate the response.
        if records.iter().any(|entry| entry.matches(&nc_hash)) {
            return Ok(GroupProof::NoMatch);
        }
        if let Some(covering) = records.iter().find(|entry| entry.covers(&nc_hash)) {
            let mut owners = vec![covering.owner];
            if records.len() > 1 {
                let ce_hash = memo.hash(&encloser, budget)?;
                if let Some(ce_rec) = records.iter().find(|entry| entry.matches(&ce_hash))
                    && *ce_rec.owner != *covering.owner
                {
                    owners.push(ce_rec.owner);
                }
            }
            if covering.record.is_opt_out() {
                if opt_out_owners.is_empty() {
                    opt_out_owners = owners;
                }
                return Ok(GroupProof::OptOut);
            }
            secure_owners = owners;
            return Ok(GroupProof::Secure);
        }
        Ok(GroupProof::NoMatch)
    });

    let owners = match outcome {
        Nsec3ProofOutcome::ProvenSecure => secure_owners,
        Nsec3ProofOutcome::ProvenOptOut => opt_out_owners,
        _ => Vec::new(),
    };
    (outcome, owners)
}

/// Per-`(iterations, salt)` group outcome for parent `DS` delegation proofs.
enum DelegationGroupOutcome {
    /// Direct match on `child_name` with `NS && !SOA && !DS && !CNAME`.
    DefinitiveUnsignedDelegation,
    /// Direct match on `child_name` (`!NS`, `!DS`, `!SOA`, `!CNAME`) or
    /// non-Opt-Out closest-encloser proof establishing no delegation cut.
    DefinitiveInZone,
    /// Direct match on `child_name` with `DS`, `SOA`, or `CNAME` bit set
    /// (contradicts unsigned delegation and in-zone `DS` NODATA proofs).
    Contradiction,
    /// Closest-encloser proof with Opt-Out covering `next_closer` (remembered
    /// while remaining chains are checked for a stronger non-Opt-Out proof).
    OptOutUnsignedDelegation,
    /// Group did not prove either state.
    NoMatch,
}

/// Evaluate authenticated parent-zone `NSEC3` records for a `DS` query at
/// `child_name` under signed `zone` (RFC 5155 §§8.6, 8.9, RFC 6840 §4.4).
pub(crate) fn verify_nsec3_insecure_delegation(
    zone: &Name,
    child_name: &Name,
    nsec3s: &[VerifiedNsec3<'_>],
    ctx: &mut Nsec3VerifyCtx<'_>,
) -> Nsec3DelegationOutcome {
    if !child_name.is_strict_subdomain_of(zone) {
        return Nsec3DelegationOutcome::Failed;
    }

    let mut saw_opt_out = false;
    match scan_nsec3_groups(zone, nsec3s, ctx, |records, memo, budget| {
        Ok(
            match evaluate_nsec3_delegation_group(zone, child_name, records, memo, budget)? {
                DelegationGroupOutcome::DefinitiveUnsignedDelegation => {
                    ControlFlow::Break(Nsec3DelegationOutcome::UnsignedDelegation)
                }
                DelegationGroupOutcome::DefinitiveInZone => {
                    ControlFlow::Break(Nsec3DelegationOutcome::InZone)
                }
                DelegationGroupOutcome::Contradiction => {
                    ControlFlow::Break(Nsec3DelegationOutcome::Failed)
                }
                DelegationGroupOutcome::OptOutUnsignedDelegation => {
                    saw_opt_out = true;
                    ControlFlow::Continue(())
                }
                DelegationGroupOutcome::NoMatch => ControlFlow::Continue(()),
            },
        )
    }) {
        Nsec3GroupScan::Matched(outcome) => outcome,
        Nsec3GroupScan::HashBudgetExceeded => Nsec3DelegationOutcome::HashBudgetExceeded,
        Nsec3GroupScan::Exhausted {
            max_excessive_iterations,
        } => {
            if saw_opt_out {
                Nsec3DelegationOutcome::UnsignedDelegation
            } else if let Some(iterations) = max_excessive_iterations {
                Nsec3DelegationOutcome::ExcessiveIterations {
                    iterations,
                    max: ctx.budget.max_iterations,
                }
            } else {
                Nsec3DelegationOutcome::Failed
            }
        }
    }
}

fn evaluate_nsec3_delegation_group(
    zone: &Name,
    child_name: &Name,
    records: &[ParsedNsec3<'_>],
    memo: &mut HashMemo<'_>,
    budget: &mut Nsec3HashBudget,
) -> Result<DelegationGroupOutcome, BogusReason> {
    let child_hash = memo.hash(child_name, budget)?;

    // 1. Direct match on `child_name`.
    if let Some(matched) = records.iter().find(|entry| entry.matches(&child_hash)) {
        // `DS`, `SOA` (child-apex RR), or `CNAME` (RFC 6840 §4.3) contradicts
        // an unsigned delegation or in-zone DS NODATA proof -> fail closed.
        if matched.record.contains_type(RecordType::Ds)
            || matched.record.contains_type(RecordType::Soa)
            || matched.record.contains_type(RecordType::Cname)
        {
            return Ok(DelegationGroupOutcome::Contradiction);
        }
        //= references/rfc/rfc5155.txt#section-8.9
        //# If there is an NSEC3 RR present in the response that matches the
        //# delegation name, then the validator MUST ensure that the NS bit is
        //# set and that the DS bit is not set in the Type Bit Maps field of the
        //# NSEC3 RR.  The validator MUST also ensure that the NSEC3 RR is from
        //# the correct (i.e., parent) zone.  This is done by ensuring that the
        //# SOA bit is not set in the Type Bit Maps field of this NSEC3 RR.
        if matched.record.contains_type(RecordType::Ns) {
            return Ok(DelegationGroupOutcome::DefinitiveUnsignedDelegation);
        }
        return Ok(DelegationGroupOutcome::DefinitiveInZone);
    }

    // 2. Closest encloser proof: Opt-Out covering `next_closer` proves an
    //    unsigned delegation (RFC 5155 §§8.6, 8.9); non-Opt-Out covering
    //    proves `child_name` does not exist as a delegation under `zone`.
    let Some(ce) = find_closest_encloser(zone, child_name, records, memo, budget)? else {
        return Ok(DelegationGroupOutcome::NoMatch);
    };

    if ce.next_closer_record.is_opt_out() {
        //= references/rfc/rfc5155.txt#section-8.9
        //# If there is no NSEC3 RR present that matches the delegation name,
        //# then the validator MUST verify a closest provable encloser proof for
        //# the delegation name.  The validator MUST verify that the Opt-Out bit
        //# is set in the NSEC3 RR that covers the "next closer" name to the
        //# delegation name.
        return Ok(DelegationGroupOutcome::OptOutUnsignedDelegation);
    }

    // Non-Opt-Out closest encloser proof proves no delegation at `child_name`.
    Ok(DelegationGroupOutcome::DefinitiveInZone)
}
