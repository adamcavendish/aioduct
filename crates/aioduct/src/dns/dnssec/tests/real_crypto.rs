#[cfg(feature = "rustls-aws-lc-rs")]
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{self as backend_sig, KeyPair as _},
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
#[cfg(all(feature = "rustls-ring", not(feature = "rustls-aws-lc-rs")))]
use ring::{
    rand::SystemRandom,
    signature::{self as backend_sig, KeyPair as _},
};

use super::*;
use crate::dns::dnssec::DefaultDnssecCrypto;

fn b64(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    BASE64.decode(clean).expect("valid base64")
}

//= references/rfc/rfc4034.txt#section-5.1.4
//= type=test
//# digest = digest_algorithm( DNSKEY owner name | DNSKEY RDATA);
//#
//#  "|" denotes concatenation
//#
//# DNSKEY RDATA = Flags | Protocol | Algorithm | Public Key.
//
//= references/rfc/rfc4509.txt#section-2.1
//= type=test
//# digest = SHA_256(DNSKEY owner name | DNSKEY RDATA)
#[test]
fn official_rfc4509_section_2_3_sha256_ds_vector() {
    let crypto = DefaultDnssecCrypto::new();
    let owner = name("dskey.example.com.");
    let dnskey = DnskeyRecord {
        flags: 256,
        protocol: 3,
        algorithm: 5,
        public_key: b64("AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/
             2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvx
             egXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9Xzc
             nOf+EPbtG9DMBmADjFDc2w/rljwvFw=="),
    };
    assert_eq!(dnskey.key_tag(), 60485);
    let digest = compute_ds_digest(&crypto, &owner, &dnskey, DS_DIGEST_SHA256).unwrap();
    assert_eq!(
        digest,
        decode_hex("D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A")
    );
    // Exercise production `DefaultDnssecCrypto::sha1` (FIPS 180-4
    // + RFC 4034 §5.4 SHA-1 DS vector for the same key).
    assert_eq!(
        crypto.sha1(b""),
        decode_hex("da39a3ee5e6b4b0d3255bfef95601890afd80709").as_slice()
    );
    assert_eq!(
        crypto.sha1(b"abc"),
        decode_hex("a9993e364706816aba3e25717850c26c9cd0d89d").as_slice()
    );
    assert_eq!(
        compute_ds_digest(&crypto, &owner, &dnskey, DS_DIGEST_SHA1).unwrap(),
        decode_hex("2BB183AF5F22588179A53B0A98631FAD1A292118")
    );
}

#[test]
fn official_rfc5702_section_6_2_rsasha512_1024_verifies_and_512_bit_rejected() {
    let crypto = DefaultDnssecCrypto::new();
    let zone = name("example.net.");
    let owner = name("www.example.net.");
    let now = UnixTime::from_secs(1_700_000_000);

    let dnskey = DnskeyRecord {
        flags: 256,
        protocol: 3,
        algorithm: DNSSEC_ALG_RSASHA512,
        public_key: b64(
            "AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnj
             JQujX/AyhqFDxj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8g
             pMpztNFLpPBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL",
        ),
    };
    assert_eq!(dnskey.key_tag(), 3740);

    let a_rr = in_rr(&owner, 3600, Rdata::A(Ipv4Addr::new(192, 0, 2, 91)));
    let rrsig = in_rr(
        &owner,
        3600,
        Rdata::Rrsig(RrsigRecord {
            type_covered: RecordType::A,
            algorithm: DNSSEC_ALG_RSASHA512,
            labels: 3,
            orig_ttl: 3600,
            expiration: 1_893_456_000,
            inception: 946_684_800,
            key_tag: 3740,
            signer_name: zone.clone(),
            signature: b64(
                "tsb4wnjRUDnB1BUi+t6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDt
                 suJRaeUw1ep94PzEWzr0iGYgZBWm/zpq+9fOuagYJRfDqfReKBzMweOLDiNa8iP5
                 g9vMhpuv6OPlvpXwm9Sa9ZXIbNl1MBGk0fthPgxdDLw=",
            ),
        }),
    );

    let mut budget = RrsigBudget::default();
    let mut ctx = VerifyCtx::new(now, &crypto, &mut budget);
    assert_eq!(
        verify_rrset_signatures(
            RrsetTarget {
                owner: &owner,
                class: DnsClass::In,
                rtype: RecordType::A,
            },
            &[&a_rr],
            slice::from_ref(&rrsig),
            &zone,
            &[dnskey],
            WildcardPolicy::Allow,
            &mut ctx,
        ),
        RrsigVerifyOutcome::Verified(VerifiedRrsetMeta {
            clamped_ttl: 3600,
            sig_remaining_secs: 1_893_456_000 - 1_700_000_000,
            wildcard_source: None,
        })
    );

    let weak_512_pk = b64(
        "AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=",
    );
    assert_eq!(
        crypto.verify_signature(DNSSEC_ALG_RSASHA256, &weak_512_pk, b"test", &[1u8; 64]),
        SignatureVerifyOutcome::MalformedKeyOrSignature
    );
}

#[test]
fn real_2048_bit_rsasha256_vector_verifies_and_rejects_tampering() {
    let crypto = DefaultDnssecCrypto::new();
    let zone = name("example.net.");
    let owner = name("www.example.net.");
    let now = UnixTime::from_secs(1_750_000_000);

    let dnskey = DnskeyRecord {
        flags: DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP,
        protocol: DNSKEY_PROTOCOL_DNSSEC,
        algorithm: DNSSEC_ALG_RSASHA256,
        public_key: b64(
            "AwEAAZh7E+OM5nhnFt0iRQiZmSI21ARVSoRR2AE5m1dL31tmXYnCBhxKKSwcnoQL\
             cqroRCnKxTFMTT2nLbBHyA+JfRnT2pgHxVEPhIBYJ70zmtbYZWWK2EaKRUT9yONq\
             QpzykkYeqoN0/804G+gs6sLpNCK6roJ/ucWIpRWy7fFnmZKtmxUdxKXr9ZzcYjLt\
             lGmz+Fyy5f8lW87LjPaY2VIy+VWfdq3jqn6o+8wt1ZcttwXZBPc+mZYY1TYnE1WS\
             bVoBRepdjC9++XZscBkavbCUlOtUBhRGG+BNxMu4TUpGJfl3hOtjWqjOZ/TkF7bA\
             b/Txjwql1iaRlpiqwmYVdicpffM=",
        ),
    };
    assert_eq!(dnskey.key_tag(), 18791);
    assert_eq!(
        compute_ds_digest(&crypto, &zone, &dnskey, DS_DIGEST_SHA256).unwrap(),
        decode_hex("e30a885e27ccd05613851f7b0c296bddd13d25f4cf7a8a0f0485adfca6c8acd1")
    );

    let a_rr = in_rr(&owner, 3600, Rdata::A(Ipv4Addr::new(192, 0, 2, 8)));
    let rrsig = in_rr(
        &owner,
        3600,
        Rdata::Rrsig(RrsigRecord {
            type_covered: RecordType::A,
            algorithm: DNSSEC_ALG_RSASHA256,
            labels: 3,
            orig_ttl: 3600,
            expiration: 1_800_000_000,
            inception: 1_700_000_000,
            key_tag: 18791,
            signer_name: zone.clone(),
            signature: b64(
                "EljSgCnDzEODEnHSWJlbCwXTabB/DfQJSu6VHO48lwwss/+QFdMNQlfJkTQZWbhB\
                 jGb7jW9HsTIHgPaeiWM0W1c5b1wuB1C9huEEFYU9FPVh0b2fXeKx6T87vIa0hZ8m\
                 BNfIsb4R/q8spcM7JeaJOqpUPAXHES4N/qUQoWuF3XutuIMC7SDUKwuXfYDL2LD7\
                 FD+5uRQB1nlREvISjI0yTmJ4F9uyOQy2uu6LIT3R1TAKuhyPmJqgDn3hq5sxVpsg\
                 efes/QLSG1XZYkxS3wiSs3ouPX4v9GVMMThLQ6OCQNz47LgVxEFqjpw+PP+ZDqmV\
                 mkoBhyarppFDYh5waZ5l7A==",
            ),
        }),
    );

    let target = RrsetTarget {
        owner: &owner,
        class: DnsClass::In,
        rtype: RecordType::A,
    };
    let mut budget = RrsigBudget::default();
    let mut ctx = VerifyCtx::new(now, &crypto, &mut budget);
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            slice::from_ref(&rrsig),
            &zone,
            slice::from_ref(&dnskey),
            WildcardPolicy::Allow,
            &mut ctx,
        ),
        RrsigVerifyOutcome::Verified(VerifiedRrsetMeta {
            clamped_ttl: 3600,
            sig_remaining_secs: 1_800_000_000 - 1_750_000_000,
            wildcard_source: None,
        })
    );

    let tampered_a = Record {
        rdata: Rdata::A(Ipv4Addr::new(192, 0, 2, 9)),
        ..a_rr
    };
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&tampered_a],
            slice::from_ref(&rrsig),
            &zone,
            slice::from_ref(&dnskey),
            WildcardPolicy::Allow,
            &mut ctx,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::SignatureVerificationFailed)
    );
    // Empty RSA signature and unsupported algorithms fail closed on `DefaultDnssecCrypto`.
    assert_eq!(
        crypto.verify_signature(DNSSEC_ALG_RSASHA256, &dnskey.public_key, b"data", &[]),
        SignatureVerifyOutcome::MalformedKeyOrSignature
    );
    for unsupported_alg in [5u8, 7u8, 16u8, 250u8] {
        assert_eq!(
            crypto.verify_signature(unsupported_alg, &[0u8; 32], b"data", &[0u8; 64]),
            SignatureVerifyOutcome::UnsupportedAlgorithm
        );
    }
}

//= references/rfc/rfc6605.txt#section-2
//= type=test
//# The implementation of SHA-
//# 384 in DNSSEC follows the implementation of SHA-256 as specified in
//# RFC 4509 except that the underlying algorithm is SHA-384, the digest
//# value is 48 bytes long, and the digest type code is 4.
//
//= references/rfc/rfc6605.txt#section-4
//= type=test
//# ECDSA public keys consist of a single value, called "Q" in FIPS
//# 186-3.  In DNSSEC keys, Q is a simple bit string that represents the
//# uncompressed form of a curve point, "x | y".
//
//= references/rfc/rfc6605.txt#section-4
//= type=test
//# For P-256, each integer MUST be encoded as 32 octets; for
//# P-384, each integer MUST be encoded as 48 octets.
#[test]
fn official_rfc6605_ecdsa_p256_and_p384_vectors_verify() {
    let crypto = DefaultDnssecCrypto::new();
    let zone = name("example.net.");
    let owner = name("www.example.net.");
    let a_rr = in_rr(&owner, 3600, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)));
    let target = RrsetTarget {
        owner: &owner,
        class: DnsClass::In,
        rtype: RecordType::A,
    };

    let p256_key = DnskeyRecord {
        flags: 257,
        protocol: 3,
        algorithm: DNSSEC_ALG_ECDSAP256SHA256,
        public_key: b64(
            "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
        ),
    };
    assert_eq!(p256_key.key_tag(), 55648);
    assert_eq!(
        compute_ds_digest(&crypto, &zone, &p256_key, DS_DIGEST_SHA256).unwrap(),
        decode_hex("b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17")
    );
    let p256_sig = in_rr(
        &owner,
        3600,
        Rdata::Rrsig(RrsigRecord {
            type_covered: RecordType::A,
            algorithm: DNSSEC_ALG_ECDSAP256SHA256,
            labels: 3,
            orig_ttl: 3600,
            expiration: 1_284_026_679,
            inception: 1_281_607_479,
            key_tag: 55648,
            signer_name: zone.clone(),
            signature: b64(
                "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==",
            ),
        }),
    );
    let mut budget = RrsigBudget::default();
    let mut ctx = VerifyCtx::new(UnixTime::from_secs(1_282_000_000), &crypto, &mut budget);
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            slice::from_ref(&p256_sig),
            &zone,
            slice::from_ref(&p256_key),
            WildcardPolicy::Allow,
            &mut ctx,
        ),
        RrsigVerifyOutcome::Verified(VerifiedRrsetMeta {
            clamped_ttl: 3600,
            sig_remaining_secs: 1_284_026_679 - 1_282_000_000,
            wildcard_source: None,
        })
    );
    // RFC 6605 §4 negative halves for P-256: non-64B key or sig -> `MalformedKeyOrSignature`;
    // tampered sig -> `Invalid`.
    let p256_sig_bytes = match &p256_sig.rdata {
        Rdata::Rrsig(s) => s.signature.as_slice(),
        _ => unreachable!(),
    };
    assert_eq!(
        crypto.verify_signature(
            DNSSEC_ALG_ECDSAP256SHA256,
            &p256_key.public_key[..63],
            b"data",
            p256_sig_bytes,
        ),
        SignatureVerifyOutcome::MalformedKeyOrSignature
    );
    assert_eq!(
        crypto.verify_signature(
            DNSSEC_ALG_ECDSAP256SHA256,
            &p256_key.public_key,
            b"data",
            &p256_sig_bytes[..63],
        ),
        SignatureVerifyOutcome::MalformedKeyOrSignature
    );
    assert_eq!(
        crypto.verify_signature(
            DNSSEC_ALG_ECDSAP256SHA256,
            &p256_key.public_key,
            b"tampered",
            p256_sig_bytes,
        ),
        SignatureVerifyOutcome::Invalid
    );

    let p384_key = DnskeyRecord {
        flags: 257,
        protocol: 3,
        algorithm: DNSSEC_ALG_ECDSAP384SHA384,
        public_key: b64(
            "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40",
        ),
    };
    assert_eq!(p384_key.key_tag(), 10771);
    assert_eq!(
        compute_ds_digest(&crypto, &zone, &p384_key, DS_DIGEST_SHA384).unwrap(),
        decode_hex(
            "72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6"
        )
    );
    let p384_sig = in_rr(
        &owner,
        3600,
        Rdata::Rrsig(RrsigRecord {
            type_covered: RecordType::A,
            algorithm: DNSSEC_ALG_ECDSAP384SHA384,
            labels: 3,
            orig_ttl: 3600,
            expiration: 1_284_027_625,
            inception: 1_281_608_425,
            key_tag: 10771,
            signer_name: zone.clone(),
            signature: b64(
                "/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuzWTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm",
            ),
        }),
    );
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            slice::from_ref(&p384_sig),
            &zone,
            slice::from_ref(&p384_key),
            WildcardPolicy::Allow,
            &mut ctx,
        ),
        RrsigVerifyOutcome::Verified(VerifiedRrsetMeta {
            clamped_ttl: 3600,
            sig_remaining_secs: 1_284_027_625 - 1_282_000_000,
            wildcard_source: None,
        })
    );
    // RFC 6605 §4 negative halves for P-384: non-96B key or sig -> `MalformedKeyOrSignature`;
    // tampered payload -> `Invalid`.
    let p384_sig_bytes = match &p384_sig.rdata {
        Rdata::Rrsig(s) => s.signature.as_slice(),
        _ => unreachable!(),
    };
    assert_eq!(
        crypto.verify_signature(
            DNSSEC_ALG_ECDSAP384SHA384,
            &p384_key.public_key[..95],
            b"data",
            p384_sig_bytes,
        ),
        SignatureVerifyOutcome::MalformedKeyOrSignature
    );
    assert_eq!(
        crypto.verify_signature(
            DNSSEC_ALG_ECDSAP384SHA384,
            &p384_key.public_key,
            b"data",
            &p384_sig_bytes[..95],
        ),
        SignatureVerifyOutcome::MalformedKeyOrSignature
    );
    assert_eq!(
        crypto.verify_signature(
            DNSSEC_ALG_ECDSAP384SHA384,
            &p384_key.public_key,
            b"tampered",
            p384_sig_bytes,
        ),
        SignatureVerifyOutcome::Invalid
    );
}

//= references/rfc/rfc8080.txt#section-3
//= type=test
//# An Ed25519 public key consists of a 32-octet value, which is encoded
//# into the Public Key field of a DNSKEY resource record as a simple bit
//# string.
//
//= references/rfc/rfc8080.txt#section-4
//= type=test
//# An Ed25519 signature consists of a 64-octet value, which is encoded
//# into the Signature field of an RRSIG resource record as a simple bit
//# string.
#[test]
fn official_rfc8080_ed25519_ds_vectors_and_malformed_inputs() {
    let crypto = DefaultDnssecCrypto::new();
    let example = name("example.com.");

    let k1 = DnskeyRecord {
        flags: 257,
        protocol: 3,
        algorithm: DNSSEC_ALG_ED25519,
        public_key: b64("l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4="),
    };
    assert_eq!(k1.key_tag(), 3613);
    assert_eq!(
        compute_ds_digest(&crypto, &example, &k1, DS_DIGEST_SHA256).unwrap(),
        decode_hex("3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b")
    );

    let k2 = DnskeyRecord {
        flags: 257,
        protocol: 3,
        algorithm: DNSSEC_ALG_ED25519,
        public_key: b64("zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs="),
    };
    assert_eq!(k2.key_tag(), 35217);
    assert_eq!(
        compute_ds_digest(&crypto, &example, &k2, DS_DIGEST_SHA256).unwrap(),
        decode_hex("401781b934e392de492ec77ae2e15d70f6575a1c0bc59c5275c04ebe80c6614c")
    );

    // RFC 8080 §§3–4 negative halves: wrong-length Ed25519 keys/sigs ->
    // `MalformedKeyOrSignature`; corrupted signature -> `Invalid`.
    assert_eq!(
        crypto.verify_signature(DNSSEC_ALG_ED25519, &k1.public_key[..31], b"msg", &[0u8; 64]),
        SignatureVerifyOutcome::MalformedKeyOrSignature
    );
    assert_eq!(
        crypto.verify_signature(DNSSEC_ALG_ED25519, &[0u8; 33], b"msg", &[0u8; 64]),
        SignatureVerifyOutcome::MalformedKeyOrSignature
    );
    assert_eq!(
        crypto.verify_signature(DNSSEC_ALG_ED25519, &k1.public_key, b"msg", &[0u8; 63]),
        SignatureVerifyOutcome::MalformedKeyOrSignature
    );
    assert_eq!(
        crypto.verify_signature(DNSSEC_ALG_ED25519, &k1.public_key, b"msg", &[0u8; 65]),
        SignatureVerifyOutcome::MalformedKeyOrSignature
    );
    assert_eq!(
        crypto.verify_signature(DNSSEC_ALG_ED25519, &k1.public_key, b"msg", &[0u8; 64]),
        SignatureVerifyOutcome::Invalid
    );
}

#[test]
fn live_ed25519_root_to_ecdsa_p256_child_validator_chain() {
    let crypto = DefaultDnssecCrypto::new();
    // Live ephemeral cryptographic chain:
    // Root "." (Ed25519) --DS(SHA-384)--> "example." (ECDSA P-256) --RRSIG--> "www.example. A".
    let rng = SystemRandom::new();
    let root_pkcs8 = backend_sig::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let root_kp = backend_sig::Ed25519KeyPair::from_pkcs8(root_pkcs8.as_ref()).unwrap();
    let root_dnskey = DnskeyRecord {
        flags: DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP,
        protocol: DNSKEY_PROTOCOL_DNSSEC,
        algorithm: DNSSEC_ALG_ED25519,
        public_key: root_kp.public_key().as_ref().to_vec(),
    };

    let child_pkcs8 = backend_sig::EcdsaKeyPair::generate_pkcs8(
        &backend_sig::ECDSA_P256_SHA256_FIXED_SIGNING,
        &rng,
    )
    .unwrap();
    let child_kp = backend_sig::EcdsaKeyPair::from_pkcs8(
        &backend_sig::ECDSA_P256_SHA256_FIXED_SIGNING,
        child_pkcs8.as_ref(),
        #[cfg(all(feature = "rustls-ring", not(feature = "rustls-aws-lc-rs")))]
        &rng,
    )
    .unwrap();
    let child_pub_raw = child_kp.public_key().as_ref();
    assert_eq!(child_pub_raw.len(), 65);
    assert_eq!(child_pub_raw[0], 0x04);
    let child_dnskey = DnskeyRecord {
        flags: DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP,
        protocol: DNSKEY_PROTOCOL_DNSSEC,
        algorithm: DNSSEC_ALG_ECDSAP256SHA256,
        public_key: child_pub_raw[1..].to_vec(),
    };

    let now = UnixTime::from_secs(1_750_000_000);
    let inc = 1_749_990_000;
    let exp = 1_750_100_000;
    let root = Name::root();
    let child_zone = name("example.");
    let qname = name("www.example.");

    let sign_ed25519 = |owner: &Name, rrset: &[Record]| -> Record {
        let mut sig = RrsigRecord {
            type_covered: rrset[0].rtype(),
            algorithm: DNSSEC_ALG_ED25519,
            labels: owner.dnssec_label_count() as u8,
            orig_ttl: 3600,
            expiration: exp,
            inception: inc,
            key_tag: root_dnskey.key_tag(),
            signer_name: root.clone(),
            signature: Vec::new(),
        };
        let refs: Vec<&Record> = rrset.iter().collect();
        let data = encode_rrsig_signed_data(owner, DnsClass::In, &sig, &refs).unwrap();
        sig.signature = root_kp.sign(&data).as_ref().to_vec();
        in_rr(owner, 3600, Rdata::Rrsig(sig))
    };

    let sign_p256 = |owner: &Name, rrset: &[Record]| -> Record {
        let mut sig = RrsigRecord {
            type_covered: rrset[0].rtype(),
            algorithm: DNSSEC_ALG_ECDSAP256SHA256,
            labels: owner.dnssec_label_count() as u8,
            orig_ttl: 600,
            expiration: exp,
            inception: inc,
            key_tag: child_dnskey.key_tag(),
            signer_name: child_zone.clone(),
            signature: Vec::new(),
        };
        let refs: Vec<&Record> = rrset.iter().collect();
        let data = encode_rrsig_signed_data(owner, DnsClass::In, &sig, &refs).unwrap();
        sig.signature = child_kp.sign(&rng, &data).unwrap().as_ref().to_vec();
        in_rr(owner, 600, Rdata::Rrsig(sig))
    };

    let mut anchors = TrustAnchorStore::empty();
    anchors.insert(TrustAnchor::from_ds(
        root.clone(),
        DsRecord {
            key_tag: root_dnskey.key_tag(),
            algorithm: root_dnskey.algorithm,
            digest_type: DS_DIGEST_SHA256,
            digest: compute_ds_digest(&crypto, &root, &root_dnskey, DS_DIGEST_SHA256).unwrap(),
        },
    ));

    let root_dnskey_rr = in_rr(&root, 3600, Rdata::Dnskey(root_dnskey.clone()));
    let root_dnskey_msg = make_response(
        &root,
        RecordType::Dnskey,
        Rcode::NoError,
        vec![
            root_dnskey_rr.clone(),
            sign_ed25519(&root, slice::from_ref(&root_dnskey_rr)),
        ],
        Vec::new(),
    );

    let child_ds_rr = in_rr(
        &child_zone,
        3600,
        Rdata::Ds(DsRecord {
            key_tag: child_dnskey.key_tag(),
            algorithm: child_dnskey.algorithm,
            digest_type: DS_DIGEST_SHA384,
            digest: compute_ds_digest(&crypto, &child_zone, &child_dnskey, DS_DIGEST_SHA384)
                .unwrap(),
        }),
    );
    let child_ds_msg = make_response(
        &child_zone,
        RecordType::Ds,
        Rcode::NoError,
        vec![
            child_ds_rr.clone(),
            sign_ed25519(&child_zone, slice::from_ref(&child_ds_rr)),
        ],
        Vec::new(),
    );

    let child_dnskey_rr = in_rr(&child_zone, 600, Rdata::Dnskey(child_dnskey.clone()));
    let child_dnskey_msg = make_response(
        &child_zone,
        RecordType::Dnskey,
        Rcode::NoError,
        vec![
            child_dnskey_rr.clone(),
            sign_p256(&child_zone, slice::from_ref(&child_dnskey_rr)),
        ],
        Vec::new(),
    );

    let a_rr = in_rr(&qname, 600, Rdata::A(Ipv4Addr::new(198, 51, 100, 42)));
    let initial = make_response(
        &qname,
        RecordType::A,
        Rcode::NoError,
        vec![a_rr.clone(), sign_p256(&qname, slice::from_ref(&a_rr))],
        Vec::new(),
    );

    let mut machine = DnssecValidatorMachine::start(
        qname.clone(),
        RecordType::A,
        DnsClass::In,
        initial,
        anchors,
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
    );
    loop {
        match machine.step(now, &crypto) {
            DnssecAction::Finished(report) => {
                assert_secure_positive(&report.status, &qname, 600);
                if let SecurityStatus::Secure(resp) = report.status {
                    assert_eq!(resp.min_sig_remaining_secs, 100_000);
                }
                break;
            }
            DnssecAction::Query { name, rtype } => {
                let reply = match (name.to_fqdn().as_str(), rtype) {
                    (".", RecordType::Dnskey) => &root_dnskey_msg,
                    ("example.", RecordType::Ds) => &child_ds_msg,
                    ("example.", RecordType::Dnskey) => &child_dnskey_msg,
                    other => panic!("unexpected real-crypto subquery: {other:?}"),
                };
                machine.on_response(&name, rtype, reply, now, &crypto);
            }
        }
    }
}
