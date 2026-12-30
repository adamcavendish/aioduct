//! Production [`DnssecCrypto`] implementation backed symmetrically by `ring`
//! (`rustls-ring`) or `aws-lc-rs` (`rustls-aws-lc-rs`).

#[cfg(feature = "rustls-aws-lc-rs")]
use aws_lc_rs::{digest, signature};
#[cfg(all(feature = "rustls-ring", not(feature = "rustls-aws-lc-rs")))]
use ring::{digest, signature};

use super::algorithms::{
    DnssecCrypto, SignatureVerifyOutcome, SigningAlgorithm, parse_rsa_dnskey_components,
};

/// Exact byte length of an RFC 6605 §4 ECDSA P-256 DNSKEY public key (`x || y`).
const ECDSA_P256_PUBLIC_KEY_LEN: usize = 64;

/// Exact byte length of an RFC 6605 §4 ECDSA P-256 RRSIG signature (`r || s`).
const ECDSA_P256_SIGNATURE_LEN: usize = 64;

/// Exact byte length of an RFC 6605 §4 ECDSA P-384 DNSKEY public key (`x || y`).
const ECDSA_P384_PUBLIC_KEY_LEN: usize = 96;

/// Exact byte length of an RFC 6605 §4 ECDSA P-384 RRSIG signature (`r || s`).
const ECDSA_P384_SIGNATURE_LEN: usize = 96;

/// Exact byte length of an RFC 8080 §3 Ed25519 DNSKEY public key.
const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Exact byte length of an RFC 8080 §4 Ed25519 RRSIG signature.
const ED25519_SIGNATURE_LEN: usize = 64;

/// Production cryptographic provider for DNSSEC validation, delegating to
/// either `ring` (`rustls-ring`) or `aws-lc-rs` (`rustls-aws-lc-rs`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DefaultDnssecCrypto;

impl DefaultDnssecCrypto {
    /// Construct a stateless [`DefaultDnssecCrypto`] handle.
    pub(crate) const fn new() -> Self {
        Self
    }
}

fn verify_rsa(
    params: &'static signature::RsaParameters,
    public_key: &[u8],
    signed_data: &[u8],
    sig: &[u8],
) -> SignatureVerifyOutcome {
    let Some((n, e)) = parse_rsa_dnskey_components(public_key) else {
        return SignatureVerifyOutcome::MalformedKeyOrSignature;
    };
    if sig.is_empty() {
        return SignatureVerifyOutcome::MalformedKeyOrSignature;
    }
    let components = signature::RsaPublicKeyComponents { n, e };
    match components.verify(params, signed_data, sig) {
        Ok(()) => SignatureVerifyOutcome::Valid,
        Err(_) => SignatureVerifyOutcome::Invalid,
    }
}

fn verify_ecdsa_fixed<const KEY_LEN: usize, const POINT_LEN: usize>(
    alg: &'static signature::EcdsaVerificationAlgorithm,
    sig_len: usize,
    public_key: &[u8],
    signed_data: &[u8],
    sig: &[u8],
) -> SignatureVerifyOutcome {
    //= references/rfc/rfc6605.txt#section-4
    //# ECDSA public keys consist of a single value, called "Q" in FIPS
    //# 186-3.  In DNSSEC keys, Q is a simple bit string that represents the
    //# uncompressed form of a curve point, "x | y".
    //
    //= references/rfc/rfc6605.txt#section-4
    //# For P-256, each integer MUST be encoded as 32 octets; for
    //# P-384, each integer MUST be encoded as 48 octets.
    const {
        assert!(POINT_LEN == 1 + KEY_LEN);
    }
    if public_key.len() != KEY_LEN || sig.len() != sig_len {
        return SignatureVerifyOutcome::MalformedKeyOrSignature;
    }
    let mut uncompressed = [0u8; POINT_LEN];
    uncompressed[0] = 0x04;
    uncompressed[1..].copy_from_slice(public_key);
    let verifier = signature::UnparsedPublicKey::new(alg, &uncompressed);
    match verifier.verify(signed_data, sig) {
        Ok(()) => SignatureVerifyOutcome::Valid,
        Err(_) => SignatureVerifyOutcome::Invalid,
    }
}

impl DnssecCrypto for DefaultDnssecCrypto {
    fn sha1(&self, data: &[u8]) -> [u8; 20] {
        let out = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data);
        let mut buf = [0u8; 20];
        buf.copy_from_slice(out.as_ref());
        buf
    }

    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        let out = digest::digest(&digest::SHA256, data);
        let mut buf = [0u8; 32];
        buf.copy_from_slice(out.as_ref());
        buf
    }

    fn sha384(&self, data: &[u8]) -> [u8; 48] {
        let out = digest::digest(&digest::SHA384, data);
        let mut buf = [0u8; 48];
        buf.copy_from_slice(out.as_ref());
        buf
    }

    fn verify_signature(
        &self,
        algorithm: u8,
        public_key: &[u8],
        signed_data: &[u8],
        sig: &[u8],
    ) -> SignatureVerifyOutcome {
        let Some(alg) = SigningAlgorithm::from_u8(algorithm) else {
            return SignatureVerifyOutcome::UnsupportedAlgorithm;
        };
        match alg {
            SigningAlgorithm::RsaSha256 => verify_rsa(
                &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                public_key,
                signed_data,
                sig,
            ),
            SigningAlgorithm::RsaSha512 => verify_rsa(
                &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
                public_key,
                signed_data,
                sig,
            ),
            SigningAlgorithm::EcdsaP256Sha256 => {
                verify_ecdsa_fixed::<ECDSA_P256_PUBLIC_KEY_LEN, { 1 + ECDSA_P256_PUBLIC_KEY_LEN }>(
                    &signature::ECDSA_P256_SHA256_FIXED,
                    ECDSA_P256_SIGNATURE_LEN,
                    public_key,
                    signed_data,
                    sig,
                )
            }
            SigningAlgorithm::EcdsaP384Sha384 => {
                verify_ecdsa_fixed::<ECDSA_P384_PUBLIC_KEY_LEN, { 1 + ECDSA_P384_PUBLIC_KEY_LEN }>(
                    &signature::ECDSA_P384_SHA384_FIXED,
                    ECDSA_P384_SIGNATURE_LEN,
                    public_key,
                    signed_data,
                    sig,
                )
            }
            SigningAlgorithm::Ed25519 => {
                //= references/rfc/rfc8080.txt#section-3
                //# An Ed25519 public key consists of a 32-octet value, which is encoded
                //# into the Public Key field of a DNSKEY resource record as a simple bit
                //# string.
                //
                //= references/rfc/rfc8080.txt#section-4
                //# An Ed25519 signature consists of a 64-octet value, which is encoded
                //# into the Signature field of an RRSIG resource record as a simple bit
                //# string.
                if public_key.len() != ED25519_PUBLIC_KEY_LEN || sig.len() != ED25519_SIGNATURE_LEN
                {
                    return SignatureVerifyOutcome::MalformedKeyOrSignature;
                }
                let verifier = signature::UnparsedPublicKey::new(&signature::ED25519, public_key);
                match verifier.verify(signed_data, sig) {
                    Ok(()) => SignatureVerifyOutcome::Valid,
                    Err(_) => SignatureVerifyOutcome::Invalid,
                }
            }
        }
    }
}
