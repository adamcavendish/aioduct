//! Pure Sans-IO DNSSEC cryptographic validation engine (RFC 4033, RFC 4034,
//! RFC 4035, RFC 4509, RFC 5155, RFC 5702, RFC 6605, RFC 6840, RFC 8080,
//! RFC 8624, RFC 9276).
//!
//! Strictly `#![forbid(unsafe_code)]`, deterministic, zero-I/O, and decoupled
//! from cryptographic backend FFI through [`algorithms::DnssecCrypto`],
//! allowing the entire validation state machine to run under Miri without
//! crypto FFI while verifying real signatures symmetrically via `ring` or
//! `aws-lc-rs` when the `dnssec` feature is enabled on native targets.

#![forbid(unsafe_code)]

mod algorithms;
#[cfg(all(
    feature = "dnssec",
    not(target_arch = "wasm32"),
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
))]
mod crypto;
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness;
mod nsec;
mod nsec3;
mod rrsig;
mod trust_anchor;
mod validator;

#[cfg(test)]
mod tests;

use std::cmp::Ordering;

use crate::dns::DnsWireKind;
use crate::dns::wire::{DnskeyRecord, Name};

#[cfg(all(
    feature = "dnssec",
    not(target_arch = "wasm32"),
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
))]
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use crypto::DefaultDnssecCrypto;
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use trust_anchor::{TrustAnchor, TrustAnchorKind, TrustAnchorStore};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use validator::{
    DnssecAction, DnssecValidatorMachine, ValidatedAnswerKind, ValidatedResponse, ValidationLimits,
    ValidationReport, VerifiedZoneUpdate, ZoneTrust, ZoneTrustSnapshot,
};

/// Wrapper ordering [`Name`] by RFC 4034 §6.1 canonical DNS name order so
/// validator maps and sets iterate deterministically without `HashMap`
/// randomization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CanonicalName(Name);

impl CanonicalName {
    /// Wrap `name` in canonical ASCII-lowercased form.
    pub(crate) fn new(name: &Name) -> Self {
        Self(name.to_lowercase())
    }

    /// Wrap an already-lowercased [`Name`] without cloning or re-lowercasing.
    pub(crate) const fn from_lowercase(name: Name) -> Self {
        Self(name)
    }

    /// Borrow the inner [`Name`].
    pub(crate) const fn as_name(&self) -> &Name {
        &self.0
    }
}

impl Ord for CanonicalName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp_canonical(&other.0)
    }
}

impl PartialOrd for CanonicalName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Top-level RFC 4033 §5 DNSSEC security status produced by validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SecurityStatus {
    /// Cryptographically authenticated back to a configured trust anchor.
    Secure(ValidatedResponse),
    /// Provably unsigned, covered by an Opt-Out NSEC3 span, using only
    /// unsupported algorithms/digests, or outside every configured trust
    /// anchor.
    Insecure(InsecureReason),
    /// Failed cryptographic verification, expired/not-yet-valid signatures,
    /// missing or invalid denial-of-existence proofs, or exceeded validation
    /// budgets.
    Bogus(BogusReason),
}

/// Structured reason a DNSSEC validation completed as `Insecure` rather than
/// `Secure` or `Bogus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum InsecureReason {
    /// No trust anchor in the store covers the queried domain name.
    NoTrustAnchor,
    /// Authenticated parent NSEC/NSEC3 proof established an unsigned delegation
    /// (`NS` present without `SOA` or `DS`, or Opt-Out NSEC3 covering the
    /// delegation).
    UnsignedDelegation,
    /// Every DS record in an authenticated DS RRset (or every trust anchor)
    /// used an unsupported signing algorithm or DS digest type (RFC 4035 §5.2,
    /// RFC 6840 §5.2).
    UnsupportedAlgorithmOrDigest,
    /// Closest-encloser proof used an Opt-Out NSEC3 covering the next closer
    /// name, preventing the `AD` bit from being set (RFC 5155 §9.2).
    Nsec3OptOut,
    /// At least one hop in a CNAME/DNAME chain transitioned into a provably
    /// insecure zone while no hop was bogus.
    InsecureChainTarget,
}

/// Structured reason a DNSSEC validation failed closed as `Bogus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum BogusReason {
    /// Response carried an unexpected DNS RCODE (not `NOERROR`, `NXDOMAIN`, or
    /// a `DNAME`-backed `YXDOMAIN` per RFC 6672 §2.2).
    UnexpectedRcode(u16),
    /// Response was truncated (`TC=1`) and cannot be validated.
    TruncatedMessage,
    /// Query type cannot be validated directly (for example `RRSIG` or pseudo-type).
    UnsignableQueryType(u16),
    /// Query class is a reserved or meta-class (`CLASS0`, `NONE`, `ANY`, etc.,
    /// RFC 6895 §3.2) and cannot be signed.
    UnsignableQueryClass(u16),
    /// Wall-clock validation timestamp preceded the Unix epoch (`1970-01-01T00:00:00Z`).
    ClockBeforeUnixEpoch,
    /// Required `RRSIG` covering an RRset in a signed zone was absent.
    MissingRrsig,
    /// Every matching `RRSIG` had an invalid inception/expiration range, was
    /// not yet valid, or had expired under RFC 1982 serial arithmetic.
    SignatureTimeInvalid,
    /// `RRSIG` `Signer's Name` did not match the authoritative zone apex or
    /// did not enclose the RRset owner name.
    SignerZoneMismatch,
    /// No valid non-revoked zone-signing `DNSKEY` matched the `RRSIG`
    /// algorithm/key tag or verified its cryptographic signature.
    SignatureVerificationFailed,
    /// Canonicalization or signing-data assembly failed for an RRset.
    CanonicalizationFailed(DnsWireKind),
    /// Zone `DNSKEY` RRset was empty, contained no valid zone-signing keys, or
    /// could not be authenticated against the parent `DS` RRset or trust anchor.
    DnskeyAuthenticationFailed,
    /// Parent `DS` query failed to yield either a valid signed `DS` RRset or a
    /// valid authenticated negative/delegation proof.
    InvalidDsProof,
    /// `NXDOMAIN` response lacked a valid authenticated NSEC/NSEC3 proof of
    /// name and wildcard non-existence.
    InvalidNxdomainProof,
    /// `NOERROR` NODATA response lacked a valid authenticated NSEC/NSEC3 proof
    /// (or matching NSEC/NSEC3 carried `QTYPE` or `CNAME`).
    InvalidNodataProof,
    /// Wildcard-expanded RRset lacked a valid authenticated NSEC/NSEC3 proof
    /// that no closer name exists (RFC 4035 §5.3.4, RFC 5155 §8.8).
    InvalidWildcardProof,
    /// Signed NSEC3 RRset exceeded the configured RFC 9276 iteration limit.
    Nsec3IterationsExceeded {
        /// Observed NSEC3 iterations count.
        iterations: u16,
        /// Configured maximum permitted iterations.
        max: u16,
    },
    /// NSEC3 hash computation work budget was exhausted.
    Nsec3HashBudgetExceeded,
    /// Cryptographic signature verification work budget was exhausted
    /// (KeyTrap / CVE-2023-50387 guard).
    SignatureBudgetExceeded,
    /// Answer section contained a contradictory or looping `CNAME` chain, or
    /// exceeded the maximum hop limit.
    InvalidCnameChain,
    /// Answer section contained an invalid `DNAME` or mismatched synthesized
    /// `CNAME` target (RFC 6672 §5.3).
    InvalidDnameSynthesis,
    /// Trust-chain walk exceeded maximum zone depth or sub-query budget.
    ChainBudgetExceeded,
    /// Sub-query response did not match the pending `(name, type)` requested by
    /// the validator state machine.
    UnexpectedSubqueryResponse,
}

impl BogusReason {
    /// Return `true` for global clock/work-budget errors that MUST terminate
    /// validation immediately instead of being masked by fallback probes.
    pub(crate) const fn is_clock_or_budget_fatal(self) -> bool {
        matches!(
            self,
            Self::ClockBeforeUnixEpoch
                | Self::SignatureBudgetExceeded
                | Self::Nsec3HashBudgetExceeded
        )
    }
}

/// Authenticated zone-signing `DNSKEY` set and lifetime bounds for one signed
/// DNS zone apex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedZoneKeys {
    /// Authenticated valid zone-signing DNSKEYs (`protocol == 3`, `ZONE` flag
    /// set, not revoked, supported signing algorithm).
    pub(crate) keys: Vec<DnskeyRecord>,
    /// Effective clamped TTL in seconds (clamped across `DNSKEY` and parent
    /// `DS` per RFC 4035 §5.3.3).
    pub(crate) ttl: u32,
    /// Remaining lifetime in seconds until the earliest governing signature
    /// expiration (`DNSKEY` and parent `DS`).
    pub(crate) sig_remaining_secs: u32,
}
