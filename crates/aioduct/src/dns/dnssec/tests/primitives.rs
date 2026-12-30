use super::*;

// ── Algorithm, RSA key parser, DS selection, & base32hex tests ──────────────

//= references/rfc/rfc8624.txt#section-3.1
//= type=test
//# | 1      | RSAMD5             | MUST NOT        | MUST NOT          |
//# | 3      | DSA                | MUST NOT        | MUST NOT          |
//
//= references/rfc/rfc8624.txt#section-3.1
//= type=test
//# | 6      | DSA-NSEC3-SHA1     | MUST NOT        | MUST NOT          |
//
//= references/rfc/rfc8624.txt#section-3.1
//= type=test
//# | 8      | RSASHA256          | MUST            | MUST              |
//# | 10     | RSASHA512          | NOT RECOMMENDED | MUST              |
//
//= references/rfc/rfc8624.txt#section-3.1
//= type=test
//# | 13     | ECDSAP256SHA256    | MUST            | MUST              |
//# | 14     | ECDSAP384SHA384    | MAY             | RECOMMENDED       |
//# | 15     | ED25519            | RECOMMENDED     | RECOMMENDED       |
//
//= references/rfc/rfc8624.txt#section-3.3
//= type=test
//# | 1      | SHA-1           | MUST NOT          | MUST              |
//# | 2      | SHA-256         | MUST              | MUST              |
//# | 3      | GOST R 34.11-94 | MUST NOT          | MAY               |
//# | 4      | SHA-384         | MAY               | RECOMMENDED       |
#[test]
fn supported_algorithms_and_ds_digests_match_rfc8624_policy() {
    assert!(is_supported_signing_algorithm(DNSSEC_ALG_RSASHA256));
    assert!(is_supported_signing_algorithm(DNSSEC_ALG_RSASHA512));
    assert!(is_supported_signing_algorithm(DNSSEC_ALG_ECDSAP256SHA256));
    assert!(is_supported_signing_algorithm(DNSSEC_ALG_ECDSAP384SHA384));
    assert!(is_supported_signing_algorithm(DNSSEC_ALG_ED25519));
    assert!(!is_supported_signing_algorithm(1)); // RSAMD5
    assert!(!is_supported_signing_algorithm(3)); // DSA
    assert!(!is_supported_signing_algorithm(5)); // RSASHA1
    assert!(!is_supported_signing_algorithm(6)); // DSA-NSEC3-SHA1
    assert!(!is_supported_signing_algorithm(7)); // RSASHA1-NSEC3-SHA1
    assert!(!is_supported_signing_algorithm(16)); // ED448

    assert_eq!(
        DsDigestAlgorithm::from_u8(DS_DIGEST_SHA1),
        Some(DsDigestAlgorithm::Sha1)
    );
    assert_eq!(
        DsDigestAlgorithm::from_u8(DS_DIGEST_SHA256),
        Some(DsDigestAlgorithm::Sha256)
    );
    assert_eq!(
        DsDigestAlgorithm::from_u8(DS_DIGEST_SHA384),
        Some(DsDigestAlgorithm::Sha384)
    );
    assert_eq!(DsDigestAlgorithm::from_u8(0), None);
    assert_eq!(DsDigestAlgorithm::from_u8(3), None);

    // Exercise all portable `SignatureVerifyOutcome` variants on `MockDnssecCrypto`.
    let valid_sig = MockDnssecCrypto::sign(DNSSEC_ALG_ED25519, &[0x11; 32], b"payload");
    assert_eq!(
        MOCK_CRYPTO.verify_signature(DNSSEC_ALG_ED25519, &[0x11; 32], b"payload", &valid_sig),
        SignatureVerifyOutcome::Valid
    );
    assert_eq!(
        MOCK_CRYPTO.verify_signature(DNSSEC_ALG_ED25519, &[0x11; 32], b"tampered", &valid_sig),
        SignatureVerifyOutcome::Invalid
    );
    assert_eq!(
        MOCK_CRYPTO.verify_signature(1, &[0x11; 32], b"payload", &valid_sig),
        SignatureVerifyOutcome::UnsupportedAlgorithm
    );
    assert_eq!(
        MOCK_CRYPTO.verify_signature(DNSSEC_ALG_ED25519, &[], b"payload", &valid_sig),
        SignatureVerifyOutcome::MalformedKeyOrSignature
    );
    assert_eq!(
        MOCK_CRYPTO.verify_signature(DNSSEC_ALG_ED25519, &[0x11; 32], b"payload", &[]),
        SignatureVerifyOutcome::MalformedKeyOrSignature
    );
}

//= references/rfc/rfc4509.txt#section-3
//= type=test
//# Implementations MUST support the use of the SHA-256 algorithm in DS
//# RRs.  Validator implementations SHOULD ignore DS RRs containing SHA-1
//# digests if DS RRs with SHA-256 digests are present in the DS RRset.
//
//= references/rfc/rfc6840.txt#section-5.2
//= type=test
//# In other words, when determining the security status of a zone, a
//# validator disregards any authenticated DS records that specify
//# unknown or unsupported DNSKEY algorithms.  If none are left, the zone
//# is treated as if it were unsigned.
//#
//# This document modifies the above text to additionally disregard
//# authenticated DS records using unknown or unsupported message digest
//# algorithms.
#[test]
fn ds_selection_enforces_rfc6840_5_2_and_rfc4509_downgrade_protection() {
    let sha1_supported = DsRecord {
        key_tag: 1,
        algorithm: DNSSEC_ALG_RSASHA256,
        digest_type: DS_DIGEST_SHA1,
        digest: vec![0x11; 20],
    };
    let sha256_supported = DsRecord {
        key_tag: 1,
        algorithm: DNSSEC_ALG_RSASHA256,
        digest_type: DS_DIGEST_SHA256,
        digest: vec![0x22; 32],
    };
    let sha384_supported = DsRecord {
        key_tag: 2,
        algorithm: DNSSEC_ALG_ECDSAP384SHA384,
        digest_type: DS_DIGEST_SHA384,
        digest: vec![0x33; 48],
    };
    let unsupported_alg = DsRecord {
        key_tag: 3,
        algorithm: 16,
        digest_type: DS_DIGEST_SHA256,
        digest: vec![0x44; 32],
    };
    let unsupported_digest = DsRecord {
        key_tag: 4,
        algorithm: DNSSEC_ALG_ED25519,
        digest_type: 99,
        digest: vec![0x55; 32],
    };

    assert_eq!(
        select_preferred_ds_records([&unsupported_alg, &unsupported_digest]),
        DsSelection::NoSupportedAlgorithmOrDigest
    );
    assert_eq!(
        select_preferred_ds_records([&sha1_supported, &sha256_supported, &sha384_supported]),
        DsSelection::Selected(vec![
            SelectedDs {
                record: &sha256_supported,
                digest_alg: DsDigestAlgorithm::Sha256,
            },
            SelectedDs {
                record: &sha384_supported,
                digest_alg: DsDigestAlgorithm::Sha384,
            },
        ])
    );
    assert_eq!(
        select_preferred_ds_records([&sha1_supported, &unsupported_alg]),
        DsSelection::Selected(vec![SelectedDs {
            record: &sha1_supported,
            digest_alg: DsDigestAlgorithm::Sha1,
        }])
    );
}

//= references/rfc/rfc5702.txt#section-2.2
//= type=test
//# The key size of RSA/SHA-512 keys MUST NOT be less than 1024 bits and
//# MUST NOT be more than 4096 bits.
#[test]
fn rsa_dnskey_component_parser_validates_lengths_and_leading_zeros() {
    let mut key_1024 = vec![3, 0x01, 0x00, 0x01];
    key_1024.push(0x80);
    key_1024.extend_from_slice(&[0xAA; 127]);
    let (n, e) = parse_rsa_dnskey_components(&key_1024).expect("valid 1024-bit RSA key");
    assert_eq!(e, &[0x01, 0x00, 0x01]);
    assert_eq!(n.len(), 128);

    let mut key_4096 = vec![0x00, 0x01, 0x00];
    key_4096.push(0x01);
    key_4096.extend_from_slice(&[0x00; 254]);
    key_4096.push(0x01);
    key_4096.push(0x80);
    key_4096.extend_from_slice(&[0xBB; 511]);
    let (n4, e4) = parse_rsa_dnskey_components(&key_4096).expect("valid 4096-bit RSA key");
    assert_eq!(e4.len(), 256);
    assert_eq!(n4.len(), 512);

    let mut non_minimal_exp = vec![0x00, 0x00, 0x03, 0x01, 0x00, 0x01, 0x80];
    non_minimal_exp.extend_from_slice(&[0xAA; 127]);
    assert_eq!(parse_rsa_dnskey_components(&non_minimal_exp), None);

    let mut huge_exp = vec![0x00, 0x02, 0x01, 0x01];
    huge_exp.extend_from_slice(&[0x00; 512]);
    huge_exp.push(0x80);
    huge_exp.extend_from_slice(&[0xAA; 127]);
    assert_eq!(parse_rsa_dnskey_components(&huge_exp), None);

    let mut key_512 = vec![3, 0x01, 0x00, 0x01, 0x80];
    key_512.extend_from_slice(&[0x11; 63]);
    assert_eq!(parse_rsa_dnskey_components(&key_512), None);

    let mut key_4104 = vec![3, 0x01, 0x00, 0x01, 0x80];
    key_4104.extend_from_slice(&[0x11; 512]);
    assert_eq!(parse_rsa_dnskey_components(&key_4104), None);

    let mut leading_zero_mod = vec![3, 0x01, 0x00, 0x01, 0x00];
    leading_zero_mod.extend_from_slice(&[0xFF; 128]);
    assert_eq!(parse_rsa_dnskey_components(&leading_zero_mod), None);

    let mut leading_zero_exp = vec![3, 0x00, 0x00, 0x03, 0x80];
    leading_zero_exp.extend_from_slice(&[0xFF; 127]);
    assert_eq!(parse_rsa_dnskey_components(&leading_zero_exp), None);

    let mut zero_ext_exp = vec![0x00, 0x00, 0x00, 0x80];
    zero_ext_exp.extend_from_slice(&[0xFF; 127]);
    assert_eq!(parse_rsa_dnskey_components(&zero_ext_exp), None);
}

#[test]
fn base32hex_roundtrips_and_rejects_malformed_inputs() {
    let raw = [
        0x06, 0x52, 0x50, 0xAC, 0x86, 0xEB, 0x62, 0xD2, 0x10, 0xA8, 0x14, 0x82, 0xF1, 0xA7, 0x3D,
        0x5C, 0xFE, 0xAB, 0x34, 0x11,
    ];
    let encoded = encode_base32hex(&raw);
    assert_eq!(encoded.len(), 32);
    assert_eq!(
        decode_base32hex(encoded.as_bytes()).as_deref(),
        Some(&raw[..])
    );
    assert_eq!(
        decode_base32hex(encoded.to_ascii_lowercase().as_bytes()).as_deref(),
        Some(&raw[..])
    );

    assert_eq!(decode_base32hex(b""), None);
    assert_eq!(decode_base32hex(b"W"), None);
    assert_eq!(decode_base32hex(b"0"), None);
    assert_eq!(decode_base32hex(b"01"), None);
    assert_eq!(decode_base32hex(b"00"), Some(vec![0]));
}

//= references/rfc/rfc5155.txt#section-5
//= type=test
//# Define H(x) to be the hash of x using the Hash Algorithm selected by
//# the NSEC3 RR, k to be the number of Iterations, and || to indicate
//# concatenation.  Then define:
//#
//#    IH(salt, x, 0) = H(x || salt), and
//#
//#    IH(salt, x, k) = H(IH(salt, x, k-1) || salt), if k > 0
#[test]
fn nsec3_hash_matches_rfc5155_appendix_b_official_vectors() {
    let salt = decode_hex("aabbccdd");
    let mut budget = Nsec3HashBudget::default();

    let cases = [
        ("example.", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"),
        ("c.example.", "4g6p9u5gvfshp30pqecj98b3maqbn1ck"),
        ("y.w.example.", "ji6neoaepv8b5o6k4ev33abha8ht9fgc"),
        ("z.w.example.", "qlu7gtfaeh0ek0c05ksfhdpbcgglbe03"),
        ("EXAMPLE.", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"),
    ];
    for (owner, expected_b32) in cases {
        let digest = nsec3_hash(&MOCK_CRYPTO, &name(owner), &salt, 12, &mut budget).unwrap();
        assert_eq!(
            encode_base32hex(&digest).to_ascii_lowercase(),
            expected_b32,
            "mismatch for {owner}"
        );
    }
    assert_eq!(budget.used_hash_ops, 5 * 13);

    let zero_iter = nsec3_hash(&MOCK_CRYPTO, &name("example."), &salt, 0, &mut budget).unwrap();
    let mut expected_input = Vec::new();
    name("example.").encode_lowercase_uncompressed(&mut expected_input);
    expected_input.extend_from_slice(&salt);
    assert_eq!(zero_iter, MOCK_CRYPTO.sha1(&expected_input));
}

// ── Trust Anchor store tests ────────────────────────────────────────────────

#[test]
fn iana_root_trust_anchors_and_closest_enclosing_lookup() {
    let mut store = TrustAnchorStore::iana_root();
    let root = Name::root();
    let root_anchors = store
        .anchors_at(&root, DnsClass::In)
        .expect("root anchors present");
    assert_eq!(root_anchors.len(), 2);
    assert!(root_anchors.iter().any(|a| {
        matches!(
            &a.kind,
            TrustAnchorKind::Ds(ds)
                if ds.key_tag == IANA_ROOT_KSK_2017_KEY_TAG
                    && ds.algorithm == DNSSEC_ALG_RSASHA256
                    && ds.digest_type == DS_DIGEST_SHA256
                    && ds.digest
                        == decode_hex(
                            "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"
                        )
        )
    }));
    assert!(root_anchors.iter().any(|a| {
        matches!(
            &a.kind,
            TrustAnchorKind::Ds(ds)
                if ds.key_tag == IANA_ROOT_KSK_2024_KEY_TAG
                    && ds.algorithm == DNSSEC_ALG_RSASHA256
                    && ds.digest_type == DS_DIGEST_SHA256
                    && ds.digest
                        == decode_hex(
                            "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"
                        )
        )
    }));

    assert!(store.anchors_at(&root, DnsClass::Ch).is_none());
    assert!(
        store
            .closest_enclosing(&name("version.bind."), DnsClass::Ch)
            .is_none()
    );

    let corp = name("corp.example.");
    store.insert(TrustAnchor::from_dnskey(
        corp.clone(),
        make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 9),
    ));

    let (found_zone, _) = store
        .closest_enclosing(&name("app.corp.example."), DnsClass::In)
        .expect("matches corp");
    assert_eq!(*found_zone, corp);

    let (found_root, _) = store
        .closest_enclosing(&name("www.other.org."), DnsClass::In)
        .expect("falls back to root");
    assert_eq!(*found_root, root);

    let mut corp_only = TrustAnchorStore::empty();
    corp_only.insert(TrustAnchor::from_dnskey(
        corp,
        make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 9),
    ));
    assert!(
        corp_only
            .closest_enclosing(&name("www.other.org."), DnsClass::In)
            .is_none()
    );
}

// ── RRSIG time checks, TTL clamping, KeyTrap budget, & DNSKEY auth ──────────

//= references/rfc/rfc4035.txt#section-5.3.1
//= type=test
//# o  The validator's notion of the current time MUST be less than or
//#    equal to the time listed in the RRSIG RR's Expiration field.
//#
//# o  The validator's notion of the current time MUST be greater than or
//#    equal to the time listed in the RRSIG RR's Inception field.
#[test]
fn rrsig_time_window_handles_boundaries_wraparound_and_non_transitivity() {
    let make_sig = |inc: u32, exp: u32| RrsigRecord {
        type_covered: RecordType::A,
        algorithm: DNSSEC_ALG_ED25519,
        labels: 2,
        orig_ttl: 300,
        expiration: exp,
        inception: inc,
        key_tag: 1,
        signer_name: name("example."),
        signature: vec![1; 64],
    };

    assert_eq!(
        check_rrsig_time_window(&make_sig(1000, 2000), UnixTime::from_secs(1000)),
        Ok(1000)
    );
    assert_eq!(
        check_rrsig_time_window(&make_sig(1000, 2000), UnixTime::from_secs(2000)),
        Ok(0)
    );
    assert_eq!(
        check_rrsig_time_window(&make_sig(1000, 2000), UnixTime::from_secs(999)),
        Err(BogusReason::SignatureTimeInvalid)
    );
    assert_eq!(
        check_rrsig_time_window(&make_sig(1000, 2000), UnixTime::from_secs(2001)),
        Err(BogusReason::SignatureTimeInvalid)
    );
    assert_eq!(
        check_rrsig_time_window(&make_sig(0, 100), UnixTime::from_secs(-1)),
        Err(BogusReason::ClockBeforeUnixEpoch)
    );

    let wrap_sig = make_sig(u32::MAX - 100, 100);
    assert_eq!(
        check_rrsig_time_window(&wrap_sig, UnixTime::from_secs((u32::MAX as i64) + 51)),
        Ok(50)
    );

    let inverted = make_sig(100, 50);
    assert_eq!(
        check_rrsig_time_window(&inverted, UnixTime::from_secs(0x8000_0050)),
        Err(BogusReason::SignatureTimeInvalid)
    );
}

//= references/rfc/rfc4035.txt#section-5.3.3
//= type=test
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
//
//= references/rfc/rfc6840.txt#section-5.4
//= type=test
//# This document specifies that a resolver SHOULD accept any valid RRSIG
//# as sufficient, and only determine that an RRset is Bogus if all
//# RRSIGs fail validation.
//
//= references/rfc/rfc6840.txt#section-5.12
//= type=test
//# Validating resolvers MUST disregard RRSIGs in a zone that do not
//# (currently) have a corresponding DNSKEY in the zone.  Similarly, a
//# validating resolver MUST disregard RRSIGs with algorithm types that
//# don't exist in the DNSKEY RRset.
#[test]
fn rrsig_verification_enforces_ttl_clamping_disregards_missing_keys_and_algorithms() {
    let zone = name("example.");
    let owner = name("www.example.");
    let now = UnixTime::from_secs(1_700_000_000);
    let good_key = make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 0x11);
    let revoked_key = make_dnskey(
        DNSKEY_FLAG_ZONE | DNSKEY_FLAG_REVOKE,
        DNSSEC_ALG_ED25519,
        0x22,
    );
    let non_zone_key = make_dnskey(0, DNSSEC_ALG_ED25519, 0x33);

    let a_rr = in_rr(&owner, 500, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)));
    let good_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &good_key,
            owner: &owner,
            orig_ttl: 400,
            rrsig_ttl: 350,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_000_120,
        },
        slice::from_ref(&a_rr),
    );
    let unknown_key_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 0x99),
            owner: &owner,
            orig_ttl: 400,
            rrsig_ttl: 350,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_000_500,
        },
        slice::from_ref(&a_rr),
    );
    // Different algorithm absent from `trusted_keys` (RFC 6840 §5.12).
    let absent_alg_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ECDSAP256SHA256, 0x11),
            owner: &owner,
            orig_ttl: 400,
            rrsig_ttl: 350,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_000_500,
        },
        slice::from_ref(&a_rr),
    );
    let mut bad_sig = good_sig.clone();
    if let Rdata::Rrsig(ref mut r) = bad_sig.rdata {
        r.signature[0] ^= 0xFF;
    }

    // Disregards unknown-key & absent-algorithm RRSIGs (consuming 0 checks for
    // them), survives corrupted sig, verifies valid sig, and clamps TTL to 120.
    let mut budget = RrsigBudget::default();
    let mut ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut budget);
    let sigs = [unknown_key_sig, absent_alg_sig, bad_sig, good_sig];
    let target = RrsetTarget {
        owner: &owner,
        class: DnsClass::In,
        rtype: RecordType::A,
    };
    let outcome = verify_rrset_signatures(
        target,
        &[&a_rr],
        &sigs,
        &zone,
        &[revoked_key.clone(), non_zone_key.clone(), good_key.clone()],
        WildcardPolicy::Allow,
        &mut ctx,
    );
    let RrsigVerifyOutcome::Verified(meta) = outcome else {
        panic!("expected Verified, got {outcome:?}");
    };
    assert_eq!(meta.clamped_ttl, 120);
    assert_eq!(meta.sig_remaining_secs, 120);
    assert_eq!(meta.wildcard_source, None);
    // Only `bad_sig` + `good_sig` incurred crypto checks; unknown-key & absent-alg were skipped.
    assert_eq!(budget.total_sig_checks, 2);

    // Exercise each of the remaining 3 RFC 4035 §5.3.3 TTL clamping minima as
    // the binding minimum: RRset TTL, RRSIG TTL, and normal Original TTL.
    let rrset_ttl_binding_rr = in_rr(&owner, 150, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)));
    let rrset_ttl_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &good_key,
            owner: &owner,
            orig_ttl: 400,
            rrsig_ttl: 350,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_000_500,
        },
        slice::from_ref(&rrset_ttl_binding_rr),
    );
    let mut ttl_budget = RrsigBudget::default();
    let mut ttl_ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut ttl_budget);
    assert!(matches!(
        verify_rrset_signatures(
            target,
            &[&rrset_ttl_binding_rr],
            slice::from_ref(&rrset_ttl_sig),
            &zone,
            slice::from_ref(&good_key),
            WildcardPolicy::Allow,
            &mut ttl_ctx,
        ),
        RrsigVerifyOutcome::Verified(m) if m.clamped_ttl == 150 && m.sig_remaining_secs == 500
    ));

    let rrsig_ttl_binding_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &good_key,
            owner: &owner,
            orig_ttl: 400,
            rrsig_ttl: 200,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_000_600,
        },
        slice::from_ref(&a_rr),
    );
    assert!(matches!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            slice::from_ref(&rrsig_ttl_binding_sig),
            &zone,
            slice::from_ref(&good_key),
            WildcardPolicy::Allow,
            &mut ttl_ctx,
        ),
        RrsigVerifyOutcome::Verified(m) if m.clamped_ttl == 200
    ));

    let orig_ttl_binding_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &good_key,
            owner: &owner,
            orig_ttl: 250,
            rrsig_ttl: 350,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_000_600,
        },
        slice::from_ref(&a_rr),
    );
    assert!(matches!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            slice::from_ref(&orig_ttl_binding_sig),
            &zone,
            slice::from_ref(&good_key),
            WildcardPolicy::Allow,
            &mut ttl_ctx,
        ),
        RrsigVerifyOutcome::Verified(m) if m.clamped_ttl == 250
    ));

    // RFC 2181 §8: MSB-set `orig_ttl` clamps effective TTL to `0`.
    let msb_orig_ttl_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &good_key,
            owner: &owner,
            orig_ttl: 0x8000_0001,
            rrsig_ttl: 350,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_000_500,
        },
        slice::from_ref(&a_rr),
    );
    let mut msb_budget = RrsigBudget::default();
    let mut msb_ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut msb_budget);
    assert!(matches!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            slice::from_ref(&msb_orig_ttl_sig),
            &zone,
            slice::from_ref(&good_key),
            WildcardPolicy::Allow,
            &mut msb_ctx,
        ),
        RrsigVerifyOutcome::Verified(m) if m.clamped_ttl == 0
    ));

    // `rrsig.labels > owner.dnssec_label_count()` surfaces `RrsigLabelsExceedOwner`.
    let over_labels_sig = in_rr(
        &owner,
        350,
        Rdata::Rrsig(RrsigRecord {
            type_covered: RecordType::A,
            algorithm: good_key.algorithm,
            labels: 5,
            orig_ttl: 300,
            expiration: 1_700_000_500,
            inception: 1_699_999_000,
            key_tag: good_key.key_tag(),
            signer_name: zone.clone(),
            signature: vec![0xAA; 32],
        }),
    );
    let mut labels_budget = RrsigBudget::default();
    let mut labels_ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut labels_budget);
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            slice::from_ref(&over_labels_sig),
            &zone,
            slice::from_ref(&good_key),
            WildcardPolicy::Allow,
            &mut labels_ctx,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::CanonicalizationFailed(
            DnsWireKind::RrsigLabelsExceedOwner {
                labels: 5,
                owner_labels: 2,
            }
        ))
    );

    // Revoked key and non-zone key alone cannot verify even a valid signature.
    let sig_by_revoked = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &revoked_key,
            owner: &owner,
            orig_ttl: 400,
            rrsig_ttl: 350,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_000_500,
        },
        slice::from_ref(&a_rr),
    );
    let mut budget2 = RrsigBudget::default();
    let mut ctx2 = VerifyCtx::new(now, &MOCK_CRYPTO, &mut budget2);
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            slice::from_ref(&sig_by_revoked),
            &zone,
            &[revoked_key, non_zone_key],
            WildcardPolicy::Allow,
            &mut ctx2,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::SignatureVerificationFailed)
    );
}

#[test]
fn rrsig_verification_enforces_keytrap_budget_and_pre_cap_filtering() {
    let zone = name("example.");
    let owner = name("www.example.");
    let now = UnixTime::from_secs(1_700_000_000);
    let good_key = make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 0x11);
    let a_rr = in_rr(&owner, 500, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)));
    let target = RrsetTarget {
        owner: &owner,
        class: DnsClass::In,
        rtype: RecordType::A,
    };

    // KeyTrap budget: colliding key tags stop at `max_sig_checks_per_rrset`.
    let target_tag = good_key.key_tag();
    let colliding_keys: Vec<DnskeyRecord> = (1u8..=6u8)
        .map(|k| {
            let mut pk = good_key.public_key.clone();
            pk[0] = pk[0].wrapping_add(k);
            pk[2] = pk[2].wrapping_sub(k);
            let candidate = DnskeyRecord {
                flags: DNSKEY_FLAG_ZONE,
                protocol: DNSKEY_PROTOCOL_DNSSEC,
                algorithm: DNSSEC_ALG_ED25519,
                public_key: pk,
            };
            assert_eq!(candidate.key_tag(), target_tag);
            candidate
        })
        .collect();
    let mut bad_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &good_key,
            owner: &owner,
            orig_ttl: 300,
            rrsig_ttl: 300,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_000_500,
        },
        slice::from_ref(&a_rr),
    );
    if let Rdata::Rrsig(ref mut r) = bad_sig.rdata {
        r.signature[0] ^= 0xFF;
    }
    let mut tight_budget = RrsigBudget {
        max_sig_checks_per_rrset: 3,
        ..RrsigBudget::default()
    };
    let mut tight_ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut tight_budget);
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            slice::from_ref(&bad_sig),
            &zone,
            &colliding_keys,
            WildcardPolicy::Allow,
            &mut tight_ctx,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::SignatureBudgetExceeded)
    );

    // Pre-cap filtering & duplicate min-TTL: 16 unknown-key RRSIGs before a
    // valid 17th RRSIG + duplicate with lower TTL (`15`) verify with TTL `15`.
    let mut crowded_sigs = Vec::new();
    for seed in 0x40u8..0x50u8 {
        crowded_sigs.push(sign_rrset_mock(
            MockSignParams {
                zone: &zone,
                key: &make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, seed),
                owner: &owner,
                orig_ttl: 300,
                rrsig_ttl: 300,
                labels: 2,
                inception: 1_699_999_000,
                expiration: 1_700_000_500,
            },
            slice::from_ref(&a_rr),
        ));
    }
    let valid_17th = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &good_key,
            owner: &owner,
            orig_ttl: 300,
            rrsig_ttl: 240,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_000_500,
        },
        slice::from_ref(&a_rr),
    );
    let mut dup_lower_ttl = valid_17th.clone();
    dup_lower_ttl.raw_ttl = 15;
    crowded_sigs.push(valid_17th);
    crowded_sigs.push(dup_lower_ttl);

    let mut crowded_budget = RrsigBudget::default();
    let mut crowded_ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut crowded_budget);
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            &crowded_sigs,
            &zone,
            slice::from_ref(&good_key),
            WildcardPolicy::Allow,
            &mut crowded_ctx,
        ),
        RrsigVerifyOutcome::Verified(VerifiedRrsetMeta {
            clamped_ttl: 15,
            sig_remaining_secs: 500,
            wildcard_source: None,
        })
    );
}

#[test]
fn rrsig_verification_prioritizes_exact_match_and_forbids_wildcard_ds_and_dname() {
    let zone = name("example.");
    let owner = name("www.example.");
    let now = UnixTime::from_secs(1_700_000_000);
    let good_key = make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 0x11);
    let a_rr = in_rr(&owner, 500, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)));
    let target = RrsetTarget {
        owner: &owner,
        class: DnsClass::In,
        rtype: RecordType::A,
    };
    let valid_17th = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &good_key,
            owner: &owner,
            orig_ttl: 300,
            rrsig_ttl: 240,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_000_500,
        },
        slice::from_ref(&a_rr),
    );

    // 16 bogus wildcard RRSIGs matching the valid key_tag prepended before the
    // 17th valid exact-match RRSIG cannot evict the exact-match RRSIG.
    let mut wc_flood: Vec<Record> = (0u8..16u8)
        .map(|i| {
            in_rr(
                &owner,
                300,
                Rdata::Rrsig(RrsigRecord {
                    type_covered: RecordType::A,
                    algorithm: good_key.algorithm,
                    labels: 1, // wildcard `*.example.`
                    orig_ttl: 300,
                    expiration: 1_700_000_500,
                    inception: 1_699_999_000,
                    key_tag: good_key.key_tag(),
                    signer_name: zone.clone(),
                    signature: vec![i.wrapping_add(1); 32],
                }),
            )
        })
        .collect();
    wc_flood.push(valid_17th);
    let mut flood_budget = RrsigBudget::default();
    let mut flood_ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut flood_budget);
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            &wc_flood,
            &zone,
            slice::from_ref(&good_key),
            WildcardPolicy::Allow,
            &mut flood_ctx,
        ),
        RrsigVerifyOutcome::Verified(VerifiedRrsetMeta {
            clamped_ttl: 240,
            sig_remaining_secs: 500,
            wildcard_source: None,
        })
    );
    assert_eq!(flood_budget.total_sig_checks, 1);

    // `WildcardPolicy::Forbid` rejects wildcard `DS` / `DNAME` RRSIGs pre-cap,
    // so prepended bogus wildcard RRSIGs cannot DoS a valid exact-match `DS`.
    let ds_rr = in_rr(
        &owner,
        300,
        Rdata::Ds(DsRecord {
            key_tag: 1,
            algorithm: DNSSEC_ALG_ED25519,
            digest_type: DS_DIGEST_SHA256,
            digest: vec![0x42; 32],
        }),
    );
    let valid_ds_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &good_key,
            owner: &owner,
            orig_ttl: 300,
            rrsig_ttl: 300,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_000_500,
        },
        slice::from_ref(&ds_rr),
    );
    let mut ds_flood: Vec<Record> = (0u8..16u8)
        .map(|i| {
            in_rr(
                &owner,
                300,
                Rdata::Rrsig(RrsigRecord {
                    type_covered: RecordType::Ds,
                    algorithm: good_key.algorithm,
                    labels: 1,
                    orig_ttl: 300,
                    expiration: 1_700_000_500,
                    inception: 1_699_999_000,
                    key_tag: good_key.key_tag(),
                    signer_name: zone.clone(),
                    signature: vec![i.wrapping_add(1); 32],
                }),
            )
        })
        .collect();
    ds_flood.push(valid_ds_sig);
    let mut ds_budget = RrsigBudget::default();
    let mut ds_ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut ds_budget);
    assert_eq!(
        verify_rrset_signatures(
            RrsetTarget {
                owner: &owner,
                class: DnsClass::In,
                rtype: RecordType::Ds,
            },
            &[&ds_rr],
            &ds_flood,
            &zone,
            slice::from_ref(&good_key),
            WildcardPolicy::Forbid,
            &mut ds_ctx,
        ),
        RrsigVerifyOutcome::Verified(VerifiedRrsetMeta {
            clamped_ttl: 300,
            sig_remaining_secs: 500,
            wildcard_source: None,
        })
    );
    assert_eq!(ds_budget.total_sig_checks, 1);

    // Wildcard-synthesized `DNAME` is always rejected (RFC 6672 §8).
    let dname_rr = in_rr(&owner, 300, Rdata::Dname(name("target.net.")));
    let wc_dname_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &good_key,
            owner: &owner,
            orig_ttl: 300,
            rrsig_ttl: 300,
            labels: 1, // wildcard `*.example.`
            inception: 1_699_999_000,
            expiration: 1_700_000_500,
        },
        slice::from_ref(&dname_rr),
    );
    let mut dname_budget = RrsigBudget::default();
    let mut dname_ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut dname_budget);
    assert_eq!(
        verify_rrset_signatures(
            RrsetTarget {
                owner: &owner,
                class: DnsClass::In,
                rtype: RecordType::Dname,
            },
            &[&dname_rr],
            slice::from_ref(&wc_dname_sig),
            &zone,
            slice::from_ref(&good_key),
            WildcardPolicy::Allow,
            &mut dname_ctx,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::SignatureVerificationFailed)
    );
}

//= references/rfc/rfc6840.txt#section-5.11
//= type=test
//# Validators SHOULD accept any single valid path.  They SHOULD NOT
//# insist that all algorithms signaled in the DS RRset work, and they
//# MUST NOT insist that all algorithms signaled in the DNSKEY RRset
//# work.
#[test]
fn dnskey_auth_accepts_any_single_valid_algorithm_and_rejects_downgrade_or_revoked_anchor() {
    let zone = name("example.");
    let now = UnixTime::from_secs(1_700_000_000);
    let ksk = make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 0x55);
    let p256_ksk = make_dnskey(
        DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP,
        DNSSEC_ALG_ECDSAP256SHA256,
        0x66,
    );
    let dnskey_rr = in_rr(&zone, 3600, Rdata::Dnskey(ksk.clone()));
    let rrsig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &ksk,
            owner: &zone,
            orig_ttl: 3600,
            rrsig_ttl: 3600,
            labels: 1,
            inception: 1_699_999_000,
            expiration: 1_700_010_000,
        },
        slice::from_ref(&dnskey_rr),
    );

    let valid_sha1_ds = DsRecord {
        key_tag: ksk.key_tag(),
        algorithm: ksk.algorithm,
        digest_type: DS_DIGEST_SHA1,
        digest: compute_ds_digest(&MOCK_CRYPTO, &zone, &ksk, DS_DIGEST_SHA1).unwrap(),
    };
    let valid_sha256_ds = DsRecord {
        key_tag: ksk.key_tag(),
        algorithm: ksk.algorithm,
        digest_type: DS_DIGEST_SHA256,
        digest: compute_ds_digest(&MOCK_CRYPTO, &zone, &ksk, DS_DIGEST_SHA256).unwrap(),
    };
    let broken_other_alg_ds = DsRecord {
        key_tag: p256_ksk.key_tag(),
        algorithm: p256_ksk.algorithm,
        digest_type: DS_DIGEST_SHA256,
        digest: vec![0xAA; 32],
    };
    let tampered_sha256_ds = DsRecord {
        key_tag: ksk.key_tag(),
        algorithm: ksk.algorithm,
        digest_type: DS_DIGEST_SHA256,
        digest: vec![0xFF; 32],
    };

    // Multi-algorithm DS + multi-algorithm DNSKEY succeeds via the single valid Ed25519 path.
    let mut budget = RrsigBudget::default();
    let mut ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut budget);
    let multi_alg_dnskeys = [
        dnskey_rr.clone(),
        in_rr(&zone, 3600, Rdata::Dnskey(p256_ksk)),
    ];
    let multi_alg_rrsig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &ksk,
            owner: &zone,
            orig_ttl: 3600,
            rrsig_ttl: 3600,
            labels: 1,
            inception: 1_699_999_000,
            expiration: 1_700_010_000,
        },
        &multi_alg_dnskeys,
    );
    let mut multi_alg_answer = multi_alg_dnskeys.to_vec();
    multi_alg_answer.push(multi_alg_rrsig);
    match verify_dnskey_rrset_against_ds(
        &zone,
        DnsClass::In,
        &multi_alg_answer,
        [&broken_other_alg_ds, &valid_sha256_ds],
        &mut ctx,
    ) {
        DnskeyAuthOutcome::Secure(verified) => {
            assert_eq!(verified.keys.len(), 2);
            assert!(verified.keys.contains(&ksk));
            assert_eq!(verified.meta.clamped_ttl, 3600);
        }
        other => panic!("expected Secure multi-alg DNSKEY auth, got {other:?}"),
    }

    // 32 unsupported-algorithm DNSKEYs cannot crowd out the 33rd valid supported DNSKEY.
    let mut crowded_dnskeys: Vec<Record> = (0u8..32u8)
        .map(|seed| {
            in_rr(
                &zone,
                3600,
                Rdata::Dnskey(make_dnskey(DNSKEY_FLAG_ZONE, 5, seed)),
            )
        })
        .collect();
    crowded_dnskeys.push(dnskey_rr.clone());
    let crowded_dnskey_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &ksk,
            owner: &zone,
            orig_ttl: 3600,
            rrsig_ttl: 3600,
            labels: 1,
            inception: 1_699_999_000,
            expiration: 1_700_010_000,
        },
        &crowded_dnskeys,
    );
    let mut crowded_answer = crowded_dnskeys;
    crowded_answer.push(crowded_dnskey_sig);
    match verify_dnskey_rrset_against_ds(
        &zone,
        DnsClass::In,
        &crowded_answer,
        [&valid_sha256_ds],
        &mut ctx,
    ) {
        DnskeyAuthOutcome::Secure(verified) => {
            assert_eq!(verified.keys, vec![ksk.clone()]);
            assert_eq!(verified.meta.clamped_ttl, 3600);
        }
        other => panic!("expected Secure 33rd-key DNSKEY auth, got {other:?}"),
    }

    // RFC 4509 §6.1: matching SHA-1 DS MUST NOT bypass failing SHA-256 DS.
    let single_answer = [dnskey_rr, rrsig];
    assert_eq!(
        verify_dnskey_rrset_against_ds(
            &zone,
            DnsClass::In,
            &single_answer,
            [&valid_sha1_ds, &tampered_sha256_ds],
            &mut ctx,
        ),
        DnskeyAuthOutcome::Bogus(BogusReason::DnskeyAuthenticationFailed)
    );
    match verify_dnskey_rrset_against_ds(
        &zone,
        DnsClass::In,
        &single_answer,
        [&valid_sha1_ds],
        &mut ctx,
    ) {
        DnskeyAuthOutcome::Secure(verified) => {
            assert_eq!(verified.keys, vec![ksk.clone()]);
            assert_eq!(verified.meta.clamped_ttl, 3600);
        }
        other => panic!("expected Secure SHA-1-only DS auth, got {other:?}"),
    }

    // Direct DNSKEY trust anchor works; revoked supported-alg trust anchor fails closed.
    let anchor = TrustAnchor::from_dnskey(zone.clone(), ksk.clone());
    match verify_dnskey_rrset_against_trust_anchors(
        &zone,
        DnsClass::In,
        &single_answer,
        slice::from_ref(&anchor),
        &mut ctx,
    ) {
        DnskeyAuthOutcome::Secure(verified) => {
            assert_eq!(verified.keys, vec![ksk]);
            assert_eq!(verified.meta.clamped_ttl, 3600);
        }
        other => panic!("expected Secure direct DNSKEY anchor auth, got {other:?}"),
    }
    let revoked_anchor = TrustAnchor::from_dnskey(
        zone.clone(),
        make_dnskey(
            DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP | DNSKEY_FLAG_REVOKE,
            DNSSEC_ALG_ED25519,
            0x55,
        ),
    );
    assert_eq!(
        verify_dnskey_rrset_against_trust_anchors(
            &zone,
            DnsClass::In,
            &single_answer,
            slice::from_ref(&revoked_anchor),
            &mut ctx,
        ),
        DnskeyAuthOutcome::Bogus(BogusReason::DnskeyAuthenticationFailed)
    );
}

#[test]
fn rrsig_verification_allows_non_zone_dnskey_below_apex_and_rejects_non_apex_zone_key() {
    let zone = name("example.");
    let host = name("host.example.");
    let now = UnixTime::from_secs(1_700_000_000);
    let zsk = make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 0x11);

    // RFC 4034 §2.1.1 / RFC 4035 §2.1: non-zone DNSKEY (`flags = 0`, e.g. SIG(0))
    // at a non-apex owner name MUST verify cleanly against the enclosing zone's ZSK.
    let non_zone_rr = in_rr(
        &host,
        300,
        Rdata::Dnskey(make_dnskey(0, DNSSEC_ALG_ED25519, 0x44)),
    );
    let non_zone_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &zsk,
            owner: &host,
            orig_ttl: 300,
            rrsig_ttl: 300,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_010_000,
        },
        slice::from_ref(&non_zone_rr),
    );
    let mut budget = RrsigBudget::default();
    let mut ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut budget);
    let target = RrsetTarget {
        owner: &host,
        class: DnsClass::In,
        rtype: RecordType::Dnskey,
    };
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&non_zone_rr],
            slice::from_ref(&non_zone_sig),
            &zone,
            slice::from_ref(&zsk),
            WildcardPolicy::Allow,
            &mut ctx,
        ),
        RrsigVerifyOutcome::Verified(VerifiedRrsetMeta {
            clamped_ttl: 300,
            sig_remaining_secs: 10_000,
            wildcard_source: None,
        })
    );

    // A Zone Key (`flags & ZONE != 0`) at a non-apex owner name MUST still be
    // rejected as `SignerZoneMismatch` (RFC 4034 §2.1.1).
    let non_apex_zone_key_rr = in_rr(
        &host,
        300,
        Rdata::Dnskey(make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 0x55)),
    );
    let non_apex_zone_key_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &zsk,
            owner: &host,
            orig_ttl: 300,
            rrsig_ttl: 300,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_010_000,
        },
        slice::from_ref(&non_apex_zone_key_rr),
    );
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&non_apex_zone_key_rr],
            slice::from_ref(&non_apex_zone_key_sig),
            &zone,
            slice::from_ref(&zsk),
            WildcardPolicy::Allow,
            &mut ctx,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::SignerZoneMismatch)
    );
}

#[test]
fn canonical_name_ordering_mock_sha384_ct_eq_and_malformed_rsa_lengths() {
    let a = CanonicalName::new(&name("A.Example."));
    let b = CanonicalName::new(&name("b.example."));
    assert_eq!(a.partial_cmp(&b), Some(Ordering::Less));
    assert_eq!(b.partial_cmp(&a), Some(Ordering::Greater));
    assert_eq!(
        a.partial_cmp(&CanonicalName::new(&name("a.example."))),
        Some(Ordering::Equal)
    );

    // `MockDnssecCrypto::sha384` and `ct_eq` unequal-length branch.
    let key = make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 0x77);
    let d384 = compute_ds_digest(&MOCK_CRYPTO, &name("example."), &key, DS_DIGEST_SHA384).unwrap();
    assert_eq!(d384.len(), 48);
    assert!(!ct_eq(&d384, &[0u8; 32]));
    assert!(ct_eq(&d384, &d384));

    // RSA component parser malformed inputs: empty, truncated 3-byte len,
    // truncated exponent, and empty modulus.
    assert!(parse_rsa_dnskey_components(&[]).is_none());
    assert!(parse_rsa_dnskey_components(&[0x00, 0x01]).is_none());
    assert!(parse_rsa_dnskey_components(&[5, 1, 2]).is_none());
    assert!(parse_rsa_dnskey_components(&[3, 1, 0, 1]).is_none());
}

#[test]
fn rrsig_verification_rejects_empty_rrset_apex_ds_pre_epoch_and_unsupported_rdata() {
    let zone = name("example.com.");
    let owner = name("www.example.com.");
    let now = UnixTime::from_secs(1_700_000_000);
    let zsk = make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 0x11);
    let a_rr = in_rr(&owner, 300, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)));
    let target = RrsetTarget {
        owner: &owner,
        class: DnsClass::In,
        rtype: RecordType::A,
    };

    // Empty RRset -> `RrsigSignedDataEmptyRrset`.
    let mut budget = RrsigBudget::default();
    let mut ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut budget);
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[],
            &[],
            &zone,
            slice::from_ref(&zsk),
            WildcardPolicy::Allow,
            &mut ctx,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::CanonicalizationFailed(
            DnsWireKind::RrsigSignedDataEmptyRrset
        ))
    );

    // `DS` RRset at apex (`*owner == *expected_zone`) -> `SignerZoneMismatch`.
    let apex_ds = in_rr(
        &zone,
        300,
        Rdata::Ds(DsRecord {
            key_tag: zsk.key_tag(),
            algorithm: zsk.algorithm,
            digest_type: DS_DIGEST_SHA256,
            digest: vec![0xAA; 32],
        }),
    );
    assert_eq!(
        verify_rrset_signatures(
            RrsetTarget {
                owner: &zone,
                class: DnsClass::In,
                rtype: RecordType::Ds,
            },
            &[&apex_ds],
            &[],
            &zone,
            slice::from_ref(&zsk),
            WildcardPolicy::Forbid,
            &mut ctx,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::SignerZoneMismatch)
    );

    // Pre-epoch `UnixTime` -> immediate `ClockBeforeUnixEpoch`.
    let a_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &zsk,
            owner: &owner,
            orig_ttl: 300,
            rrsig_ttl: 300,
            labels: 3,
            inception: 1_699_999_000,
            expiration: 1_700_010_000,
        },
        slice::from_ref(&a_rr),
    );
    let mut pre_ctx = VerifyCtx::new(UnixTime::from_secs(-10), &MOCK_CRYPTO, &mut budget);
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            slice::from_ref(&a_sig),
            &zone,
            slice::from_ref(&zsk),
            WildcardPolicy::Allow,
            &mut pre_ctx,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::ClockBeforeUnixEpoch)
    );

    // Unsupported canonical RDATA (`MX` as `Rdata::Unknown`) -> `CanonicalizationFailed`.
    let mx_unknown = in_rr(
        &owner,
        300,
        Rdata::Unknown {
            rtype: RecordType::Unknown(15),
            data: vec![0, 10, 4, b'm', b'a', b'i', b'l', 0],
        },
    );
    let mx_sig = in_rr(
        &owner,
        300,
        Rdata::Rrsig(RrsigRecord {
            type_covered: RecordType::Unknown(15),
            algorithm: zsk.algorithm,
            labels: 3,
            orig_ttl: 300,
            expiration: 1_700_010_000,
            inception: 1_699_999_000,
            key_tag: zsk.key_tag(),
            signer_name: zone.clone(),
            signature: vec![0xBB; 32],
        }),
    );
    let mut canon_ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut budget);
    assert_eq!(
        verify_rrset_signatures(
            RrsetTarget {
                owner: &owner,
                class: DnsClass::In,
                rtype: RecordType::Unknown(15),
            },
            &[&mx_unknown],
            slice::from_ref(&mx_sig),
            &zone,
            slice::from_ref(&zsk),
            WildcardPolicy::Allow,
            &mut canon_ctx,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::CanonicalizationFailed(
            DnsWireKind::UnsupportedCanonicalRdata { rtype: 15 }
        ))
    );
}

#[test]
fn rrsig_verification_rejects_out_of_zone_wildcards_pre_cap_and_enforces_total_budget() {
    let zone = name("example.com.");
    let owner = name("www.example.com.");
    let now = UnixTime::from_secs(1_700_000_000);
    let zsk = make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 0x11);
    let a_rr = in_rr(&owner, 300, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)));
    let target = RrsetTarget {
        owner: &owner,
        class: DnsClass::In,
        rtype: RecordType::A,
    };

    // Out-of-zone wildcard RRSIG (`labels < expected_zone.label_count()`) rejected
    // pre-cap as `SignerZoneMismatch`, and 16 prepended bogus out-of-zone wildcard
    // RRSIGs cannot evict a valid `labels = 2` wildcard RRSIG.
    let mut oob_sigs: Vec<Record> = (0u8..16u8)
        .map(|i| {
            in_rr(
                &owner,
                300,
                Rdata::Rrsig(RrsigRecord {
                    type_covered: RecordType::A,
                    algorithm: zsk.algorithm,
                    labels: i % 2, // 0 or 1 < 2 (`example.com.`)
                    orig_ttl: 300,
                    expiration: 1_700_010_000,
                    inception: 1_699_999_000,
                    key_tag: zsk.key_tag(),
                    signer_name: zone.clone(),
                    signature: vec![i; 32],
                }),
            )
        })
        .collect();
    let mut oob_budget = RrsigBudget::default();
    let mut oob_ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut oob_budget);
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            &oob_sigs,
            &zone,
            slice::from_ref(&zsk),
            WildcardPolicy::Allow,
            &mut oob_ctx,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::SignerZoneMismatch)
    );
    assert_eq!(oob_budget.total_sig_checks, 0);

    let valid_wc_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &zsk,
            owner: &owner,
            orig_ttl: 300,
            rrsig_ttl: 300,
            labels: 2,
            inception: 1_699_999_000,
            expiration: 1_700_010_000,
        },
        slice::from_ref(&a_rr),
    );
    oob_sigs.push(valid_wc_sig);
    let mut oob_ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut oob_budget);
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            &oob_sigs,
            &zone,
            slice::from_ref(&zsk),
            WildcardPolicy::Allow,
            &mut oob_ctx,
        ),
        RrsigVerifyOutcome::Verified(VerifiedRrsetMeta {
            clamped_ttl: 300,
            sig_remaining_secs: 10_000,
            wildcard_source: Some(name("*.example.com.")),
        })
    );
    assert_eq!(oob_budget.total_sig_checks, 1);

    // `max_total_sig_checks` exhaustion across two RRsets.
    let a_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &zsk,
            owner: &owner,
            orig_ttl: 300,
            rrsig_ttl: 300,
            labels: 3,
            inception: 1_699_999_000,
            expiration: 1_700_010_000,
        },
        slice::from_ref(&a_rr),
    );
    let mut tiny_total = RrsigBudget {
        max_sig_checks_per_rrset: 16,
        max_total_sig_checks: 1,
        ..RrsigBudget::default()
    };
    let mut bad_sig = a_sig.clone();
    if let Rdata::Rrsig(ref mut r) = bad_sig.rdata {
        r.signature[0] ^= 0xFF;
    }
    let mut tiny_ctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut tiny_total);
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            slice::from_ref(&bad_sig),
            &zone,
            slice::from_ref(&zsk),
            WildcardPolicy::Allow,
            &mut tiny_ctx,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::SignatureVerificationFailed)
    );
    assert_eq!(
        verify_rrset_signatures(
            target,
            &[&a_rr],
            slice::from_ref(&a_sig),
            &zone,
            slice::from_ref(&zsk),
            WildcardPolicy::Allow,
            &mut tiny_ctx,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::SignatureBudgetExceeded)
    );
}

#[test]
fn dnskey_auth_handles_empty_answers_unsupported_anchors_ds_cap_and_self_sig_errors() {
    let zone = name("example.com.");
    let now = UnixTime::from_secs(1_700_000_000);
    let zsk = make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 0x11);
    let mut dnskey_budget = RrsigBudget::default();
    let mut dctx = VerifyCtx::new(now, &MOCK_CRYPTO, &mut dnskey_budget);

    let good_ds = DsRecord {
        key_tag: zsk.key_tag(),
        algorithm: zsk.algorithm,
        digest_type: DS_DIGEST_SHA256,
        digest: compute_ds_digest(&MOCK_CRYPTO, &zone, &zsk, DS_DIGEST_SHA256).unwrap(),
    };
    let unsupported_ds = DsRecord {
        key_tag: 1,
        algorithm: 16,
        digest_type: DS_DIGEST_SHA256,
        digest: vec![0x11; 32],
    };
    assert_eq!(
        verify_dnskey_rrset_against_ds(&zone, DnsClass::In, &[], [&unsupported_ds], &mut dctx),
        DnskeyAuthOutcome::Insecure(InsecureReason::UnsupportedAlgorithmOrDigest)
    );
    assert_eq!(
        verify_dnskey_rrset_against_ds(&zone, DnsClass::In, &[], [&good_ds], &mut dctx),
        DnskeyAuthOutcome::Bogus(BogusReason::DnskeyAuthenticationFailed)
    );
    let wrong_zone_anchor = TrustAnchor::from_ds(name("other."), good_ds.clone());
    assert_eq!(
        verify_dnskey_rrset_against_trust_anchors(
            &zone,
            DnsClass::In,
            &[],
            slice::from_ref(&wrong_zone_anchor),
            &mut dctx,
        ),
        DnskeyAuthOutcome::Insecure(InsecureReason::NoTrustAnchor)
    );
    let unsupported_key_anchor =
        TrustAnchor::from_dnskey(zone.clone(), make_dnskey(DNSKEY_FLAG_ZONE, 16, 0x01));
    assert_eq!(
        verify_dnskey_rrset_against_trust_anchors(
            &zone,
            DnsClass::In,
            &[],
            slice::from_ref(&unsupported_key_anchor),
            &mut dctx,
        ),
        DnskeyAuthOutcome::Insecure(InsecureReason::UnsupportedAlgorithmOrDigest)
    );

    let dnskey_rr = in_rr(&zone, 3600, Rdata::Dnskey(zsk.clone()));
    assert_eq!(
        verify_dnskey_rrset_against_ds(
            &zone,
            DnsClass::In,
            slice::from_ref(&dnskey_rr),
            [&good_ds],
            &mut dctx,
        ),
        DnskeyAuthOutcome::Bogus(BogusReason::MissingRrsig)
    );

    let expired_dnskey_sig = sign_rrset_mock(
        MockSignParams {
            zone: &zone,
            key: &zsk,
            owner: &zone,
            orig_ttl: 3600,
            rrsig_ttl: 3600,
            labels: 2,
            inception: 1_699_000_000,
            expiration: 1_699_999_999,
        },
        slice::from_ref(&dnskey_rr),
    );
    let mismatch_same_tag_ds = DsRecord {
        key_tag: zsk.key_tag(),
        algorithm: zsk.algorithm,
        digest_type: DS_DIGEST_SHA256,
        digest: vec![0x99; 32],
    };
    let mut many_ds = vec![mismatch_same_tag_ds, good_ds];
    for i in 0u8..40u8 {
        many_ds.push(DsRecord {
            key_tag: u16::from(i) + 1000,
            algorithm: zsk.algorithm,
            digest_type: DS_DIGEST_SHA256,
            digest: vec![i; 32],
        });
    }
    assert_eq!(
        verify_dnskey_rrset_against_ds(
            &zone,
            DnsClass::In,
            &[dnskey_rr, expired_dnskey_sig],
            &many_ds,
            &mut dctx,
        ),
        DnskeyAuthOutcome::Bogus(BogusReason::SignatureTimeInvalid)
    );
}
