//! DNSSEC trust anchor representation, built-in IANA root trust anchors
//! (KSK-2017 tag `20326` and KSK-2024 tag `38696`), closest-enclosing lookup,
//! and RFC 4034 §5.1.4 / RFC 4509 / RFC 6605 DS digest calculation.

use std::collections::BTreeMap;

use super::CanonicalName;
use super::algorithms::{DNSSEC_ALG_RSASHA256, DS_DIGEST_SHA256};
#[cfg(any(test, feature = "__fuzz"))]
use super::algorithms::{DnssecCrypto, DsDigestAlgorithm};
use crate::dns::wire::{DnsClass, DnskeyRecord, DsRecord, Name};

/// IANA Root Zone KSK-2017 key tag (`20326`, RSASHA256, SHA-256).
pub(crate) const IANA_ROOT_KSK_2017_KEY_TAG: u16 = 20326;

/// IANA Root Zone KSK-2017 SHA-256 DS digest from `data.iana.org/root-anchors/root-anchors.xml`.
const IANA_ROOT_KSK_2017_DIGEST: [u8; 32] = [
    0xE0, 0x6D, 0x44, 0xB8, 0x0B, 0x8F, 0x1D, 0x39, 0xA9, 0x5C, 0x0B, 0x0D, 0x7C, 0x65, 0xD0, 0x84,
    0x58, 0xE8, 0x80, 0x40, 0x9B, 0xBC, 0x68, 0x34, 0x57, 0x10, 0x42, 0x37, 0xC7, 0xF8, 0xEC, 0x8D,
];

/// IANA Root Zone KSK-2024 key tag (`38696`, RSASHA256, SHA-256).
pub(crate) const IANA_ROOT_KSK_2024_KEY_TAG: u16 = 38696;

/// IANA Root Zone KSK-2024 SHA-256 DS digest from `data.iana.org/root-anchors/root-anchors.xml`.
const IANA_ROOT_KSK_2024_DIGEST: [u8; 32] = [
    0x68, 0x3D, 0x2D, 0x0A, 0xCB, 0x8C, 0x9B, 0x71, 0x2A, 0x19, 0x48, 0xB2, 0x7F, 0x74, 0x12, 0x19,
    0x29, 0x8D, 0x0A, 0x45, 0x0D, 0x61, 0x2C, 0x48, 0x3A, 0xF4, 0x44, 0xA4, 0xC0, 0xFB, 0x2B, 0x16,
];

/// Payload of a single configured DNSSEC trust anchor.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum TrustAnchorKind {
    /// Delegation Signer digest matching a zone apex `DNSKEY` (RFC 4034 §5).
    Ds(DsRecord),
    /// Direct zone apex `DNSKEY` trust anchor (RFC 4035 §5.1).
    Dnskey(DnskeyRecord),
}

/// A single DNSSEC trust anchor binding a canonical zone apex name and DNS
/// class (typically `IN`) to a trusted `DS` digest or `DNSKEY`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct TrustAnchor {
    /// Canonical lowercase owner zone apex (for example `"."` for the DNS root).
    pub(crate) zone: Name,
    /// DNS class this trust anchor applies to (defaults to `DnsClass::In`).
    pub(crate) class: DnsClass,
    /// Anchor cryptographic material (`DS` or `DNSKEY`).
    pub(crate) kind: TrustAnchorKind,
}

impl TrustAnchor {
    /// Construct an `IN`-class `DS`-backed trust anchor for `zone`.
    pub(crate) fn from_ds(zone: Name, ds: DsRecord) -> Self {
        Self {
            zone: zone.to_lowercase(),
            class: DnsClass::In,
            kind: TrustAnchorKind::Ds(ds),
        }
    }

    /// Construct an `IN`-class direct `DNSKEY`-backed trust anchor for `zone`.
    pub(crate) fn from_dnskey(zone: Name, dnskey: DnskeyRecord) -> Self {
        Self {
            zone: zone.to_lowercase(),
            class: DnsClass::In,
            kind: TrustAnchorKind::Dnskey(dnskey),
        }
    }
}

/// Return the built-in `IN`-class IANA Root Zone Trust Anchors
/// (KSK-2017 tag `20326` and KSK-2024 tag `38696`).
pub(crate) fn iana_root_anchors() -> Vec<TrustAnchor> {
    let root = Name::root();
    vec![
        TrustAnchor::from_ds(
            root.clone(),
            DsRecord {
                key_tag: IANA_ROOT_KSK_2017_KEY_TAG,
                algorithm: DNSSEC_ALG_RSASHA256,
                digest_type: DS_DIGEST_SHA256,
                digest: IANA_ROOT_KSK_2017_DIGEST.to_vec(),
            },
        ),
        TrustAnchor::from_ds(
            root,
            DsRecord {
                key_tag: IANA_ROOT_KSK_2024_KEY_TAG,
                algorithm: DNSSEC_ALG_RSASHA256,
                digest_type: DS_DIGEST_SHA256,
                digest: IANA_ROOT_KSK_2024_DIGEST.to_vec(),
            },
        ),
    ]
}

/// Collection of DNSSEC trust anchors indexed deterministically by
/// `(class_code, canonical_zone)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TrustAnchorStore {
    by_zone: BTreeMap<(u16, CanonicalName), Vec<TrustAnchor>>,
}

impl TrustAnchorStore {
    /// Construct an empty trust anchor store.
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    /// Construct a store preloaded with the `IN`-class IANA Root Zone Trust
    /// Anchors (KSK-2017 tag `20326` and KSK-2024 tag `38696`).
    pub(crate) fn iana_root() -> Self {
        let mut store = Self::empty();
        for anchor in iana_root_anchors() {
            store.insert(anchor);
        }
        store
    }

    /// Insert a trust anchor into the store (ignoring exact duplicates).
    pub(crate) fn insert(&mut self, anchor: TrustAnchor) {
        let key = (anchor.class.to_u16(), CanonicalName::new(&anchor.zone));
        let entry = self.by_zone.entry(key).or_default();
        if !entry.contains(&anchor) {
            entry.push(anchor);
        }
    }

    /// Look up the closest enclosing trust anchor zone for `(target, class)`
    /// (walking upward from `target` through each ancestor up to `"."`).
    pub(crate) fn closest_enclosing(
        &self,
        target: &Name,
        class: DnsClass,
    ) -> Option<(&Name, &[TrustAnchor])> {
        let class_code = class.to_u16();
        let mut current = target.to_lowercase();
        loop {
            let key = (class_code, CanonicalName::from_lowercase(current));
            if let Some(((_, zone_key), anchors)) = self.by_zone.get_key_value(&key)
                && !anchors.is_empty()
            {
                return Some((zone_key.as_name(), anchors.as_slice()));
            }
            current = key.1.as_name().parent()?;
        }
    }

    /// Return the exact trust anchors configured at `(zone, class)`, if any.
    pub(crate) fn anchors_at(&self, zone: &Name, class: DnsClass) -> Option<&[TrustAnchor]> {
        self.by_zone
            .get(&(class.to_u16(), CanonicalName::new(zone)))
            .map(Vec::as_slice)
    }
}

/// Compute the RFC 4034 §5.1.4 / RFC 4509 §2.1 / RFC 6605 §2 DS digest
/// `H(canonical_owner_wire || DNSKEY_RDATA)` for `dnskey` at `owner`.
///
/// Returns `None` if `digest_type` is not a supported DS digest algorithm
/// (`SHA-1`, `SHA-256`, or `SHA-384`).
#[cfg(any(test, feature = "__fuzz"))]
pub(super) fn compute_ds_digest(
    crypto: &dyn DnssecCrypto,
    owner: &Name,
    dnskey: &DnskeyRecord,
    digest_type: u8,
) -> Option<Vec<u8>> {
    let alg = DsDigestAlgorithm::from_u8(digest_type)?;
    let input = dnskey.ds_digest_input(owner);
    Some(alg.compute(crypto, &input).as_slice().to_vec())
}
