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
#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

mod algorithms;
#[cfg(all(
    feature = "dnssec",
    not(target_arch = "wasm32"),
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
))]
mod crypto;
mod nsec;
mod nsec3;
mod rrsig;
mod trust_anchor;
mod validator;

#[cfg(test)]
mod tests;

use std::cmp::Ordering;
use std::sync::Arc;

use crate::dns::DnssecValidationKind;
use crate::dns::wire::{DnskeyRecord, Name};

#[cfg(feature = "__fuzz")]
#[allow(unused_imports)]
pub use algorithms::*;
#[cfg(feature = "__fuzz")]
#[allow(unused_imports)]
pub use nsec::*;
#[cfg(feature = "__fuzz")]
#[allow(unused_imports)]
pub use nsec3::*;
#[cfg(feature = "__fuzz")]
#[allow(unused_imports)]
pub use rrsig::*;
#[cfg(feature = "__fuzz")]
#[allow(unused_imports)]
pub use trust_anchor::*;
#[cfg(feature = "__fuzz")]
#[allow(unused_imports)]
pub use validator::*;

#[cfg(any(test, feature = "__fuzz"))]
#[cfg_attr(not(test), allow(unused_imports))]
pub use algorithms::MockDnssecCrypto;
#[cfg_attr(not(test), allow(unused_imports))]
pub use algorithms::{DS_DIGEST_SHA1, DS_DIGEST_SHA256, DS_DIGEST_SHA384, DnssecCrypto};
#[cfg(all(
    feature = "dnssec",
    not(target_arch = "wasm32"),
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
))]
#[cfg_attr(not(test), allow(unused_imports))]
pub use crypto::DefaultDnssecCrypto;
#[cfg_attr(not(test), allow(unused_imports))]
pub use trust_anchor::{TrustAnchor, TrustAnchorKind, TrustAnchorStore, iana_root_anchors};
#[cfg_attr(not(test), allow(unused_imports))]
pub use validator::{
    DnssecAction, DnssecValidatorMachine, ValidatedAnswerKind, ValidatedResponse, ValidationInput,
    ValidationLimits, ValidationReport, ValidationScope, VerifiedZoneUpdate, ZoneTrust,
    ZoneTrustSnapshot,
};

/// Internal alias for [`DnssecValidationKind`] used throughout the DNSSEC
/// validation engine.
pub type BogusReason = DnssecValidationKind;

/// Wrapper ordering [`Name`] by RFC 4034 §6.1 canonical DNS name order so
/// validator maps and sets iterate deterministically without `HashMap`
/// randomization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalName(Name);

impl CanonicalName {
    /// Wrap `name` in canonical ASCII-lowercased form.
    pub fn new(name: &Name) -> Self {
        Self(name.to_lowercase())
    }

    /// Wrap an already-lowercased [`Name`] without cloning or re-lowercasing.
    pub const fn from_lowercase(name: Name) -> Self {
        Self(name)
    }

    /// Borrow the inner [`Name`].
    pub const fn as_name(&self) -> &Name {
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
pub enum SecurityStatus {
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
pub enum InsecureReason {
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

/// Authenticated zone-signing `DNSKEY` set and lifetime bounds for one signed
/// DNS zone apex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedZoneKeys {
    /// Authenticated valid zone-signing DNSKEYs (`protocol == 3`, `ZONE` flag
    /// set, not revoked, supported signing algorithm).
    pub keys: Arc<[DnskeyRecord]>,
    /// Effective clamped TTL in seconds (clamped across `DNSKEY` and parent
    /// `DS` per RFC 4035 §5.3.3).
    pub ttl: u32,
    /// Remaining lifetime in seconds until the earliest governing signature
    /// expiration (`DNSKEY` and parent `DS`).
    pub sig_remaining_secs: u32,
}
