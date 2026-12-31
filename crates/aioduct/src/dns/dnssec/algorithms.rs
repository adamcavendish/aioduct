//! DNSSEC cryptographic algorithm registry, DS digest selection, RFC 3110
//! RSA public key parsing, and backend-neutral [`DnssecCrypto`] trait.

use crate::dns::wire::DsRecord;

/// DNSSEC signing algorithm 8: `RSASHA256` (RFC 5702 §2.1, RFC 8624 §3.1 MUST).
pub(crate) const DNSSEC_ALG_RSASHA256: u8 = 8;

/// DNSSEC signing algorithm 10: `RSASHA512` (RFC 5702 §2.2, RFC 8624 §3.1 MUST).
pub(crate) const DNSSEC_ALG_RSASHA512: u8 = 10;

/// DNSSEC signing algorithm 13: `ECDSAP256SHA256` (RFC 6605 §4, RFC 8624 §3.1 MUST).
pub(crate) const DNSSEC_ALG_ECDSAP256SHA256: u8 = 13;

/// DNSSEC signing algorithm 14: `ECDSAP384SHA384` (RFC 6605 §4, RFC 8624 §3.1 RECOMMENDED).
pub(crate) const DNSSEC_ALG_ECDSAP384SHA384: u8 = 14;

/// DNSSEC signing algorithm 15: `ED25519` (RFC 8080 §5, RFC 8624 §3.1 RECOMMENDED).
pub(crate) const DNSSEC_ALG_ED25519: u8 = 15;

/// DS digest type 1: `SHA-1` (RFC 4034 §5.1.3, RFC 8624 §3.3; ignored when a
/// stronger supported DS digest type is present per RFC 4509 §3).
pub(crate) const DS_DIGEST_SHA1: u8 = 1;

/// DS digest type 2: `SHA-256` (RFC 4509 §2, RFC 8624 §3.3 MUST).
pub(crate) const DS_DIGEST_SHA256: u8 = 2;

/// DS digest type 4: `SHA-384` (RFC 6605 §2, RFC 8624 §3.3 RECOMMENDED).
pub(crate) const DS_DIGEST_SHA384: u8 = 4;

/// Minimum RSA public-key modulus length accepted for DNSSEC verification
/// (`1024` bits; accepts real-world 1024-bit ZSKs while rejecting weak 512-bit
/// factored keys).
pub(crate) const RSA_MIN_MODULUS_BITS: usize = 1024;

/// Maximum RSA public-key modulus and exponent bit length accepted for DNSSEC
/// verification (`4096` bits per RFC 3110 §2 and RFC 5702 §§2.1–2.2).
pub(crate) const RSA_MAX_MODULUS_BITS: usize = 4096;

/// Wildcard label octet slice (`"*"`) shared across NSEC/NSEC3 wildcard proofs.
pub(crate) const WILDCARD_LABEL: &[u8] = b"*";

/// Stack-allocated DS cryptographic digest (20, 32, or 48 octets) avoiding
/// heap allocations during per-key `DS` matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DsDigest {
    /// 20-octet SHA-1 digest.
    Sha1([u8; 20]),
    /// 32-octet SHA-256 digest.
    Sha256([u8; 32]),
    /// 48-octet SHA-384 digest.
    Sha384([u8; 48]),
}

impl DsDigest {
    /// Borrow the raw digest octets.
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Sha1(bytes) => bytes,
            Self::Sha256(bytes) => bytes,
            Self::Sha384(bytes) => bytes,
        }
    }
}

/// Supported Delegation Signer (`DS`) digest algorithms (RFC 4034 §5.1.3,
/// RFC 4509 §2, RFC 6605 §2, RFC 8624 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum DsDigestAlgorithm {
    /// SHA-1 (`1`, 20 octets; ignored when a SHA-2 DS is present per RFC 4509 §3).
    Sha1,
    /// SHA-256 (`2`, 32 octets).
    Sha256,
    /// SHA-384 (`4`, 48 octets).
    Sha384,
}

impl DsDigestAlgorithm {
    /// Parse a wire `DS` `Digest Type` code into a supported digest algorithm.
    pub(crate) const fn from_u8(code: u8) -> Option<Self> {
        //= references/rfc/rfc8624.txt#section-3.3
        //# | 1      | SHA-1           | MUST NOT          | MUST              |
        //# | 2      | SHA-256         | MUST              | MUST              |
        //# | 3      | GOST R 34.11-94 | MUST NOT          | MAY               |
        //# | 4      | SHA-384         | MAY               | RECOMMENDED       |
        match code {
            DS_DIGEST_SHA1 => Some(Self::Sha1),
            DS_DIGEST_SHA256 => Some(Self::Sha256),
            DS_DIGEST_SHA384 => Some(Self::Sha384),
            _ => None,
        }
    }

    /// Return `true` for SHA-2 family DS digests (`SHA-256` and `SHA-384`),
    /// which take precedence over `SHA-1` per RFC 4509 §§3, 6.1.
    pub(crate) const fn is_sha2(self) -> bool {
        matches!(self, Self::Sha256 | Self::Sha384)
    }

    /// Return a dense `0..3` array index for per-key digest memoization.
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Sha1 => 0,
            Self::Sha256 => 1,
            Self::Sha384 => 2,
        }
    }

    /// Compute the stack-allocated RFC 4034 §5.1.4 / RFC 4509 §2.1 /
    /// RFC 6605 §2 DS digest `H(canonical_owner_wire || DNSKEY_RDATA)` from
    /// pre-assembled `input` using `crypto`.
    pub(crate) fn compute(self, crypto: &dyn DnssecCrypto, input: &[u8]) -> DsDigest {
        //= references/rfc/rfc4034.txt#section-5.1.4
        //# digest = digest_algorithm( DNSKEY owner name | DNSKEY RDATA);
        //#
        //#  "|" denotes concatenation
        //#
        //# DNSKEY RDATA = Flags | Protocol | Algorithm | Public Key.
        //
        //= references/rfc/rfc4509.txt#section-2.1
        //# digest = SHA_256(DNSKEY owner name | DNSKEY RDATA)
        //
        //= references/rfc/rfc6605.txt#section-2
        //# The implementation of SHA-
        //# 384 in DNSSEC follows the implementation of SHA-256 as specified in
        //# RFC 4509 except that the underlying algorithm is SHA-384, the digest
        //# value is 48 bytes long, and the digest type code is 4.
        match self {
            Self::Sha1 => DsDigest::Sha1(crypto.sha1(input)),
            Self::Sha256 => DsDigest::Sha256(crypto.sha256(input)),
            Self::Sha384 => DsDigest::Sha384(crypto.sha384(input)),
        }
    }
}

/// Supported DNSSEC signing algorithms (RFC 5702, RFC 6605, RFC 8080,
/// RFC 8624 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SigningAlgorithm {
    /// `RSASHA256` (`8`, RFC 5702 §2.1, RFC 8624 §3.1 MUST).
    RsaSha256,
    /// `RSASHA512` (`10`, RFC 5702 §2.2, RFC 8624 §3.1 MUST).
    RsaSha512,
    /// `ECDSAP256SHA256` (`13`, RFC 6605 §4, RFC 8624 §3.1 MUST).
    EcdsaP256Sha256,
    /// `ECDSAP384SHA384` (`14`, RFC 6605 §4, RFC 8624 §3.1 RECOMMENDED).
    EcdsaP384Sha384,
    /// `ED25519` (`15`, RFC 8080 §5, RFC 8624 §3.1 RECOMMENDED).
    Ed25519,
}

impl SigningAlgorithm {
    /// Parse a wire DNSSEC algorithm number into a supported signing algorithm.
    pub(crate) const fn from_u8(algorithm: u8) -> Option<Self> {
        //= references/rfc/rfc8624.txt#section-3.1
        //# | 1      | RSAMD5             | MUST NOT        | MUST NOT          |
        //# | 3      | DSA                | MUST NOT        | MUST NOT          |
        //
        //= references/rfc/rfc8624.txt#section-3.1
        //# | 6      | DSA-NSEC3-SHA1     | MUST NOT        | MUST NOT          |
        //
        //= references/rfc/rfc8624.txt#section-3.1
        //# | 8      | RSASHA256          | MUST            | MUST              |
        //# | 10     | RSASHA512          | NOT RECOMMENDED | MUST              |
        //
        //= references/rfc/rfc8624.txt#section-3.1
        //# | 13     | ECDSAP256SHA256    | MUST            | MUST              |
        //# | 14     | ECDSAP384SHA384    | MAY             | RECOMMENDED       |
        //# | 15     | ED25519            | RECOMMENDED     | RECOMMENDED       |
        //
        // Intentional security exceptions: SHA-1 signature algorithms (`5` RSASHA1
        // and `7` RSASHA1-NSEC3-SHA1) are treated as unsupported so zones using
        // only SHA-1 signatures degrade to Insecure per RFC 6840 §5.2 rather than
        // trusting SHA-1 RRSIGs, and Ed448 (`16`) is unsupported by both `ring`
        // and `aws-lc-rs`.
        //= references/rfc/rfc8624.txt#section-3.1
        //= type=exception
        //= reason=SHA-1 RRSIG validation (RSASHA1) is intentionally omitted in favor of SHA-2 / Ed25519 algorithms; SHA-1-only zones degrade to Insecure per RFC 6840 section 5.2
        //# | 5      | RSASHA1            | NOT RECOMMENDED | MUST              |
        //
        //= references/rfc/rfc8624.txt#section-3.1
        //= type=exception
        //= reason=SHA-1 RRSIG validation (RSASHA1-NSEC3-SHA1) is intentionally omitted in favor of SHA-2 / Ed25519 algorithms; SHA-1-only zones degrade to Insecure per RFC 6840 section 5.2
        //# | 7      | RSASHA1-NSEC3-SHA1 | NOT RECOMMENDED | MUST              |
        //
        // Ed448 signature verification is not yet exposed by either the `ring` or
        // `aws-lc-rs` backends; Ed448-only zones degrade to `Insecure` per
        // RFC 6840 §5.2.
        //= references/rfc/rfc8624.txt#section-3.1
        //= type=todo
        //# | 16     | ED448              | MAY             | RECOMMENDED       |
        match algorithm {
            DNSSEC_ALG_RSASHA256 => Some(Self::RsaSha256),
            DNSSEC_ALG_RSASHA512 => Some(Self::RsaSha512),
            DNSSEC_ALG_ECDSAP256SHA256 => Some(Self::EcdsaP256Sha256),
            DNSSEC_ALG_ECDSAP384SHA384 => Some(Self::EcdsaP384Sha384),
            DNSSEC_ALG_ED25519 => Some(Self::Ed25519),
            _ => None,
        }
    }
}

/// Return `true` if `algorithm` is a supported DNSSEC signing algorithm
/// (`RSASHA256`, `RSASHA512`, `ECDSAP256SHA256`, `ECDSAP384SHA384`, `ED25519`).
pub(crate) const fn is_supported_signing_algorithm(algorithm: u8) -> bool {
    SigningAlgorithm::from_u8(algorithm).is_some()
}

/// Supported `DS` record paired with its already-validated [`DsDigestAlgorithm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SelectedDs<'a> {
    /// Borrowed `DS` record from the authenticated `DS` RRset or trust anchor store.
    pub(crate) record: &'a DsRecord,
    /// Validated digest algorithm parsed from `record.digest_type`.
    pub(crate) digest_alg: DsDigestAlgorithm,
}

/// Outcome of filtering an authenticated `DS` RRset per RFC 6840 §5.2 and
/// RFC 4509 §3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DsSelection<'a> {
    /// At least one supported `(algorithm, digest_type)` DS record was found
    /// (with SHA-1 DS records excluded whenever SHA-256 or SHA-384 DS records
    /// are present).
    Selected(Vec<SelectedDs<'a>>),
    /// The DS RRset contained no record with both a supported signing algorithm
    /// and a supported digest type; per RFC 4035 §5.2 and RFC 6840 §5.2, the
    /// child zone MUST be treated as `Insecure`.
    NoSupportedAlgorithmOrDigest,
}

/// Filter an authenticated `DS` RRset according to RFC 6840 §5.2 (ignore
/// unsupported signing algorithms and unsupported DS digest algorithms) and
/// RFC 4509 §3 / §6.1 (ignore SHA-1 DS records whenever stronger SHA-256 or
/// SHA-384 DS records are present to prevent digest downgrade attacks).
pub(crate) fn select_preferred_ds_records<'a, I>(ds_rrset: I) -> DsSelection<'a>
where
    I: IntoIterator<Item = &'a DsRecord>,
{
    //= references/rfc/rfc6840.txt#section-5.2
    //# In other words, when determining the security status of a zone, a
    //# validator disregards any authenticated DS records that specify
    //# unknown or unsupported DNSKEY algorithms.  If none are left, the zone
    //# is treated as if it were unsigned.
    //#
    //# This document modifies the above text to additionally disregard
    //# authenticated DS records using unknown or unsupported message digest
    //# algorithms.
    //
    //= references/rfc/rfc4509.txt#section-3
    //# Implementations MUST support the use of the SHA-256 algorithm in DS
    //# RRs.  Validator implementations SHOULD ignore DS RRs containing SHA-1
    //# digests if DS RRs with SHA-256 digests are present in the DS RRset.
    let mut selected: Vec<SelectedDs<'a>> = Vec::new();
    let mut has_sha2 = false;
    for ds in ds_rrset {
        if !is_supported_signing_algorithm(ds.algorithm) {
            continue;
        }
        let Some(digest_alg) = DsDigestAlgorithm::from_u8(ds.digest_type) else {
            continue;
        };
        if digest_alg.is_sha2() {
            if !has_sha2 {
                selected.clear();
                has_sha2 = true;
            }
            selected.push(SelectedDs {
                record: ds,
                digest_alg,
            });
        } else if !has_sha2 {
            selected.push(SelectedDs {
                record: ds,
                digest_alg,
            });
        }
    }

    if selected.is_empty() {
        DsSelection::NoSupportedAlgorithmOrDigest
    } else {
        DsSelection::Selected(selected)
    }
}

/// Compute the exact bit length of a big-endian unsigned integer slice whose
/// leading byte is guaranteed non-zero.
fn big_endian_bit_len(bytes: &[u8]) -> Option<usize> {
    let &first = bytes.first()?;
    if first == 0 {
        return None;
    }
    (bytes.len() - 1)
        .checked_mul(8)?
        .checked_add(8 - first.leading_zeros() as usize)
}

/// Parse an RFC 3110 §2 / RFC 5702 §2 RSA `DNSKEY` public key field into
/// `(modulus_n, exponent_e)` big-endian unsigned byte slices without leading
/// zero octets.
///
/// Enforces:
/// - non-empty exponent and modulus without leading zero octets (RFC 3110 §2),
/// - minimal exponent length encoding (`1..=255` via 1-byte length, `>= 256`
///   via 3-byte `0x00 || u16_be`, rejecting non-minimal extended encodings),
/// - exponent bit length `<= 4096` bits (RFC 3110 §2),
/// - modulus bit length within `RSA_MIN_MODULUS_BITS..=RSA_MAX_MODULUS_BITS`
///   (`1024..=4096` bits; RFC 5702 §2.2 and intentional 1024-bit floor on §2.1).
pub(crate) fn parse_rsa_dnskey_components(public_key: &[u8]) -> Option<(&[u8], &[u8])> {
    let &first = public_key.first()?;
    let (exp_start, exp_len) = if first == 0 {
        let hi = *public_key.get(1)?;
        let lo = *public_key.get(2)?;
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        // RFC 3110 §2: 3-octet length encoding is only valid for exponents > 255 octets.
        if len < 256 {
            return None;
        }
        (3usize, len)
    } else {
        (1usize, usize::from(first))
    };

    let exp_end = exp_start + exp_len;
    let exponent = public_key.get(exp_start..exp_end)?;
    let modulus = &public_key[exp_end..];

    let exp_bits = big_endian_bit_len(exponent)?;
    if exp_bits > RSA_MAX_MODULUS_BITS {
        return None;
    }

    //= references/rfc/rfc5702.txt#section-2.1
    //= type=exception
    //= reason=RSA/SHA-256 keys below 1024 bits (512..1023 bits) are intentionally rejected as cryptographically weak while retaining the RFC 5702 4096-bit upper limit
    //# For interoperability, as in [RFC3110], the key size of RSA/SHA-256
    //# keys MUST NOT be less than 512 bits and MUST NOT be more than 4096
    //# bits.
    //
    //= references/rfc/rfc5702.txt#section-2.2
    //# The key size of RSA/SHA-512 keys MUST NOT be less than 1024 bits and
    //# MUST NOT be more than 4096 bits.
    let mod_bits = big_endian_bit_len(modulus)?;
    if !(RSA_MIN_MODULUS_BITS..=RSA_MAX_MODULUS_BITS).contains(&mod_bits) {
        return None;
    }

    Some((modulus, exponent))
}

/// Outcome of a single cryptographic signature verification attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignatureVerifyOutcome {
    /// Cryptographic signature verified cleanly.
    Valid,
    /// Cryptographic signature did not verify against the key and message.
    Invalid,
    /// Signing algorithm number is not supported by this verifier.
    UnsupportedAlgorithm,
    /// Public key or signature wire encoding was malformed for the algorithm.
    MalformedKeyOrSignature,
}

/// Backend-neutral cryptographic primitives required by the pure Sans-IO
/// DNSSEC validator.
///
/// Production code implements this via `DefaultDnssecCrypto` (backed by
/// `ring` under `rustls-ring` or `aws-lc-rs` under `rustls-aws-lc-rs`), while
/// Miri and fuzz tests inject deterministic pure-Rust implementations.
pub(crate) trait DnssecCrypto: Send + Sync + 'static {
    /// Compute the 20-byte SHA-1 digest of `data` (used for NSEC3 hash
    /// algorithm 1 and legacy DS digest type 1).
    fn sha1(&self, data: &[u8]) -> [u8; 20];

    /// Compute the 32-byte SHA-256 digest of `data` (used for DS digest type 2).
    fn sha256(&self, data: &[u8]) -> [u8; 32];

    /// Compute the 48-byte SHA-384 digest of `data` (used for DS digest type 4).
    fn sha384(&self, data: &[u8]) -> [u8; 48];

    /// Verify a DNSSEC signature over RFC 4034 §3.1.8.1 canonical `signed_data`
    /// using the raw `DNSKEY` `public_key` bytes and `algorithm` number.
    fn verify_signature(
        &self,
        algorithm: u8,
        public_key: &[u8],
        signed_data: &[u8],
        signature: &[u8],
    ) -> SignatureVerifyOutcome;
}

/// Constant-time byte-slice equality for cryptographic digest comparisons.
pub(crate) fn ct_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Pure-Rust FIPS 180-4 SHA-1 for deterministic, Miri-safe, FFI-free unit
/// tests and fuzz harnesses (production DNSSEC uses `ring` or `aws-lc-rs`).
#[cfg(any(test, feature = "__fuzz"))]
pub(super) fn pure_sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, &word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, &word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Deterministic mock [`DnssecCrypto`] shared between Miri unit tests and the
/// libFuzzer harness: real pure-Rust SHA-1 / SHA-256 digests with tagged
/// SHA-256 signatures (optional permissive accept mode for fuzzing).
#[cfg(any(test, feature = "__fuzz"))]
pub(crate) struct MockDnssecCrypto {
    #[cfg(feature = "__fuzz")]
    accept_all_supported: bool,
}

#[cfg(any(test, feature = "__fuzz"))]
impl MockDnssecCrypto {
    pub(crate) const fn strict() -> Self {
        Self {
            #[cfg(feature = "__fuzz")]
            accept_all_supported: false,
        }
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) const fn permissive() -> Self {
        Self {
            accept_all_supported: true,
        }
    }

    fn compute_mock_tag(algorithm: u8, public_key: &[u8], signed_data: &[u8]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(1 + public_key.len() + signed_data.len());
        buf.push(algorithm);
        buf.extend_from_slice(public_key);
        buf.extend_from_slice(signed_data);
        crate::sha256::compute(&buf)
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn sign(algorithm: u8, public_key: &[u8], signed_data: &[u8]) -> Vec<u8> {
        Self::compute_mock_tag(algorithm, public_key, signed_data).to_vec()
    }
}

#[cfg(any(test, feature = "__fuzz"))]
impl DnssecCrypto for MockDnssecCrypto {
    fn sha1(&self, data: &[u8]) -> [u8; 20] {
        pure_sha1(data)
    }

    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        crate::sha256::compute(data)
    }

    fn sha384(&self, data: &[u8]) -> [u8; 48] {
        let first = crate::sha256::compute(data);
        let second = crate::sha256::compute(&first);
        let mut out = [0u8; 48];
        out[..32].copy_from_slice(&first);
        out[32..].copy_from_slice(&second[..16]);
        out
    }

    fn verify_signature(
        &self,
        algorithm: u8,
        public_key: &[u8],
        signed_data: &[u8],
        signature: &[u8],
    ) -> SignatureVerifyOutcome {
        if !is_supported_signing_algorithm(algorithm) {
            return SignatureVerifyOutcome::UnsupportedAlgorithm;
        }
        if public_key.is_empty() || signature.is_empty() {
            return SignatureVerifyOutcome::MalformedKeyOrSignature;
        }
        #[cfg(feature = "__fuzz")]
        if self.accept_all_supported {
            return SignatureVerifyOutcome::Valid;
        }
        let expected = Self::compute_mock_tag(algorithm, public_key, signed_data);
        if ct_eq(&expected, signature) {
            SignatureVerifyOutcome::Valid
        } else {
            SignatureVerifyOutcome::Invalid
        }
    }
}
