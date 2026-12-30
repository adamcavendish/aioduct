use super::*;

// ── NSEC proof tests (RFC 4035 §5.4 + RFC 6840 §§4.1, 4.3, 4.4) ────────────

#[test]
fn nsec_covers_normal_wraparound_and_single_name_zone() {
    let zone = name("example.");
    assert!(nsec_covers(
        &zone,
        &name("a.example."),
        &name("d.example."),
        &name("b.example.")
    ));
    assert!(!nsec_covers(
        &zone,
        &name("a.example."),
        &name("d.example."),
        &name("a.example.")
    ));
    assert!(!nsec_covers(
        &zone,
        &name("a.example."),
        &name("d.example."),
        &name("d.example.")
    ));
    assert!(nsec_covers(
        &zone,
        &name("z.example."),
        &zone,
        &name("zz.example.")
    ));
    assert!(!nsec_covers(
        &zone,
        &name("z.example."),
        &name("a.example."),
        &name("zz.example.")
    ));
    assert!(nsec_covers(&zone, &zone, &zone, &name("anything.example.")));
    assert!(!nsec_covers(&zone, &zone, &zone, &zone));
}

//= references/rfc/rfc4035.txt#section-5.4
//= type=test
//# Since a validated NSEC RR proves the existence of both itself and its
//# corresponding RRSIG RR, a validator MUST ignore the settings of the
//# NSEC and RRSIG bits in an NSEC RR.
//
//= references/rfc/rfc6840.txt#section-4.3
//= type=test
//# When validating a NOERROR/NODATA response, validators MUST check the
//# CNAME bit in the matching NSEC or NSEC3 RR's type bitmap in addition
//# to the bit for the query type.
#[test]
fn nsec_nodata_enforces_ent_qtype_any_qtype_nsec_cname_and_wildcard_ent() {
    let zone = name("example.");

    // ENT: NODATA ok for concrete types, `QTYPE=ANY`, and `QTYPE=NSEC`; NXDOMAIN fails.
    let ent_nsec = OwnedNsec {
        owner: zone.clone(),
        record: NsecRecord::from_types(name("a.b.example."), &[RecordType::Soa, RecordType::Ns]),
        ttl: 300,
    };
    let ent_slice = [ent_nsec.as_verified()];
    assert_eq!(
        verify_nsec_nodata(&zone, &name("b.example."), RecordType::A, &ent_slice),
        NsecProofOutcome::Proven
    );
    assert_eq!(
        verify_nsec_nodata(&zone, &name("b.example."), RecordType::Any, &ent_slice),
        NsecProofOutcome::Proven
    );
    assert_eq!(
        verify_nsec_nodata(&zone, &name("b.example."), RecordType::Nsec, &ent_slice),
        NsecProofOutcome::Proven
    );
    assert_eq!(
        verify_nsec_nxdomain(&zone, &name("b.example."), &ent_slice),
        NsecProofOutcome::Failed
    );

    // Direct owner NSEC omitting `NSEC` and `RRSIG` bits MUST NOT prove
    // `QTYPE=ANY`, `QTYPE=NSEC`, or `QTYPE=RRSIG` NODATA (RFC 4035 §5.4).
    let existing_owner_nsec = OwnedNsec {
        owner: name("www.example."),
        record: NsecRecord::from_types(name("z.example."), &[RecordType::A]),
        ttl: 300,
    };
    let existing_slice = [existing_owner_nsec.as_verified()];
    for qtype in [RecordType::Any, RecordType::Nsec, RecordType::Rrsig] {
        assert_eq!(
            verify_nsec_nodata(&zone, &name("www.example."), qtype, &existing_slice),
            NsecProofOutcome::Failed
        );
    }

    // Wildcard NSEC omitting `NSEC` and `RRSIG` bits MUST NOT prove
    // `QTYPE=NSEC` or `QTYPE=RRSIG` NODATA either (RFC 4035 §5.4).
    let wc_no_nsec_bit = OwnedNsec {
        owner: name("*.example."),
        record: NsecRecord::from_types(name("z.example."), &[RecordType::A]),
        ttl: 300,
    };
    let wc_slice = [wc_no_nsec_bit.as_verified()];
    for qtype in [RecordType::Nsec, RecordType::Rrsig] {
        assert_eq!(
            verify_nsec_nodata(&zone, &name("foo.example."), qtype, &wc_slice),
            NsecProofOutcome::Failed
        );
    }

    // Wildcard ENT `NOERROR/NODATA` (RFC 4592 §2.2.2) works for `A`, `ANY`, and `NSEC`.
    let wc_ent_nsec = OwnedNsec {
        owner: zone.clone(),
        record: NsecRecord::from_types(
            name("sub.*.example."),
            &[RecordType::Soa, RecordType::Ns, RecordType::Nsec],
        ),
        ttl: 300,
    };
    let wc_ent_cover = OwnedNsec {
        owner: name("sub.*.example."),
        record: NsecRecord::from_types(zone.clone(), &[RecordType::A, RecordType::Nsec]),
        ttl: 300,
    };
    let wc_ent_slice = [wc_ent_nsec.as_verified(), wc_ent_cover.as_verified()];
    for qtype in [RecordType::A, RecordType::Any, RecordType::Nsec] {
        assert_eq!(
            verify_nsec_nodata(&zone, &name("foo.example."), qtype, &wc_ent_slice),
            NsecProofOutcome::Proven
        );
    }

    // CNAME bit set rejects NODATA (RFC 6840 §4.3).
    let cname_nsec = OwnedNsec {
        owner: name("alias.example."),
        record: NsecRecord::from_types(name("z.example."), &[RecordType::Cname, RecordType::Nsec]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_nodata(
            &zone,
            &name("alias.example."),
            RecordType::A,
            &[cname_nsec.as_verified()]
        ),
        NsecProofOutcome::Failed
    );
}

//= references/rfc/rfc6840.txt#section-4.1
//= type=test
//# An "ancestor delegation" NSEC RR (or NSEC3 RR) is one with:
//#
//# o  the NS bit set,
//#
//# o  the Start of Authority (SOA) bit clear, and
//#
//# o  a signer field that is shorter than the owner name of the NSEC RR,
//#    or the original owner name for the NSEC3 RR.
//
//= references/rfc/rfc6840.txt#section-4.1
//= type=test
//# Ancestor delegation NSEC or NSEC3 RRs MUST NOT be used to assume
//# nonexistence of any RRs below that zone cut, which include all RRs at
//# that (original) owner name other than DS RRs, and all RRs below that
//# owner name regardless of type.
//
//= references/rfc/rfc6840.txt#section-4.1
//= type=test
//# An NSEC or NSEC3 RR with the DNAME bit set MUST NOT be used
//# to assume the nonexistence of any subdomain of that NSEC/NSEC3 RR's
//# (original) owner name.
//
//= references/rfc/rfc6840.txt#section-4.4
//= type=test
//# Section 5.2 of [RFC4035] specifies that a validator, when proving a
//# delegation is not secure, needs to check for the absence of the DS
//# and SOA bits in the NSEC (or NSEC3) type bitmap.  The validator also
//# MUST check for the presence of the NS bit in the matching NSEC (or
//# NSEC3) RR (proving that there is, indeed, a delegation), or
//# alternately make sure that the delegation is covered by an NSEC3 RR
//# with the Opt-Out flag set.
#[test]
fn nsec_enforces_ancestor_delegation_dname_insecure_delegation_and_wildcard_expansion() {
    let zone = name("example.");

    // Ancestor delegation (`NS && !SOA`) MUST NOT deny `sub.example. A` or `a.sub.example.`,
    // yet DOES prove `UnsignedDelegation` for `DS` at `sub.example.`.
    let deleg_nsec = OwnedNsec {
        owner: name("sub.example."),
        record: NsecRecord::from_types(name("z.example."), &[RecordType::Ns, RecordType::Nsec]),
        ttl: 300,
    };
    let deleg_slice = [deleg_nsec.as_verified()];
    assert_eq!(
        verify_nsec_nodata(&zone, &name("sub.example."), RecordType::A, &deleg_slice),
        NsecProofOutcome::Failed
    );
    assert_eq!(
        verify_nsec_nxdomain(&zone, &name("a.sub.example."), &deleg_slice),
        NsecProofOutcome::Failed
    );
    assert_eq!(
        verify_nsec_insecure_delegation(&zone, &name("sub.example."), &deleg_slice),
        NsecDelegationOutcome::UnsignedDelegation
    );

    // RFC 6840 §4.4 negative halves: `DS`, `SOA`, or `CNAME` set -> `Failed`;
    // `NS` absent -> `InZone`.
    let signed_deleg_nsec = OwnedNsec {
        owner: name("sub.example."),
        record: NsecRecord::from_types(
            name("z.example."),
            &[RecordType::Ns, RecordType::Ds, RecordType::Nsec],
        ),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_insecure_delegation(
            &zone,
            &name("sub.example."),
            &[signed_deleg_nsec.as_verified()]
        ),
        NsecDelegationOutcome::Failed
    );
    // RFC 4035 §5.2 & RFC 6840 §§4.3–4.4: child-apex `SOA` and stripped `CNAME`
    // both fail closed (`Failed`); non-delegation host (`A`) proves `InZone`.
    let soa_set_nsec = OwnedNsec {
        owner: name("sub.example."),
        record: NsecRecord::from_types(
            name("z.example."),
            &[RecordType::Ns, RecordType::Soa, RecordType::Nsec],
        ),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_insecure_delegation(
            &zone,
            &name("sub.example."),
            &[soa_set_nsec.as_verified()]
        ),
        NsecDelegationOutcome::Failed
    );
    let cname_set_nsec = OwnedNsec {
        owner: name("sub.example."),
        record: NsecRecord::from_types(name("z.example."), &[RecordType::Cname, RecordType::Nsec]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_insecure_delegation(
            &zone,
            &name("sub.example."),
            &[cname_set_nsec.as_verified()]
        ),
        NsecDelegationOutcome::Failed
    );
    let no_ns_nsec = OwnedNsec {
        owner: name("sub.example."),
        record: NsecRecord::from_types(name("z.example."), &[RecordType::A, RecordType::Nsec]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_insecure_delegation(&zone, &name("sub.example."), &[no_ns_nsec.as_verified()]),
        NsecDelegationOutcome::InZone
    );

    // Ancestor DNAME MUST NOT deny subdomains (RFC 6840 §4.1).
    let dname_nsec = OwnedNsec {
        owner: name("old.example."),
        record: NsecRecord::from_types(name("z.example."), &[RecordType::Dname, RecordType::Nsec]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_nxdomain(
            &zone,
            &name("sub.old.example."),
            &[dname_nsec.as_verified()]
        ),
        NsecProofOutcome::Failed
    );

    // Wildcard expansion proof requires `next_closer` non-existent (not ENT).
    let valid_wc_nsec = OwnedNsec {
        owner: name("*.w.example."),
        record: NsecRecord::from_types(name("z.w.example."), &[RecordType::A]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_wildcard_expansion(
            &zone,
            &name("a.b.w.example."),
            &name("*.w.example."),
            &[valid_wc_nsec.as_verified()],
        ),
        NsecProofOutcome::Proven
    );
    let ent_wc_nsec = OwnedNsec {
        owner: name("*.w.example."),
        record: NsecRecord::from_types(name("x.b.w.example."), &[RecordType::A]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_wildcard_expansion(
            &zone,
            &name("a.b.w.example."),
            &name("*.w.example."),
            &[ent_wc_nsec.as_verified()],
        ),
        NsecProofOutcome::Failed
    );
}

// ── NSEC3 proof tests (RFC 5155 §§8–9 + RFC 9276) ──────────────────────────

//= references/rfc/rfc5155.txt#section-8.1
//= type=test
//# A validator MUST ignore NSEC3 RRs with unknown hash types.
//
//= references/rfc/rfc5155.txt#section-8.2
//= type=test
//# A validator MUST ignore NSEC3 RRs with a Flag fields value other than
//# zero or one.
//
//= references/rfc/rfc9276.txt#section-3.2
//= type=test
//# Validating resolvers MAY also return a SERVFAIL response when
//# processing NSEC3 records with iterations larger than 0.
//
//= references/rfc/rfc9276.txt#section-4
//= type=test
//# Thus, validating resolver operators and software implementers SHOULD
//# set the point above which a zone is treated as insecure for certain
//# values of NSEC3 iterations to the same as the point where a
//# validating resolver begins returning SERVFAIL.
#[test]
fn nsec3_ignores_unknown_hash_and_flags_and_enforces_iteration_and_work_budgets() {
    let zone = name("example.");
    let salt = decode_hex("aabb");
    let mut b = Nsec3HashBudget::default();
    let h_zone = nsec3_hash(&MOCK_CRYPTO, &zone, &salt, 2, &mut b).unwrap();

    let bad_hash_alg = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_zone),
        record: make_nsec3_record(2, 0, 2, salt.clone(), h_zone.to_vec(), &[RecordType::Soa]),
        ttl: 300,
    };
    let bad_flags = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_zone),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0x02,
            2,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::Soa],
        ),
        ttl: 300,
    };
    let valid_ring = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_zone),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            2,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::Soa],
        ),
        ttl: 300,
    };

    let mut budget = Nsec3HashBudget::default();
    let mut ctx = Nsec3VerifyCtx::new(&MOCK_CRYPTO, &mut budget);
    assert_eq!(
        verify_nsec3_nxdomain(
            &zone,
            &name("missing.example."),
            &[bad_hash_alg.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::Failed
    );
    assert_eq!(
        verify_nsec3_nxdomain(
            &zone,
            &name("missing.example."),
            &[bad_flags.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::Failed
    );
    // RFC 5155 §§8.1–8.2 positive half: unknown hash algorithm and unknown flags
    // are ignored rather than poisoning an accompanying valid NSEC3 proof.
    assert_eq!(
        verify_nsec3_nxdomain(
            &zone,
            &name("missing.example."),
            &[bad_hash_alg.as_verified(), valid_ring.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::ProvenSecure
    );
    assert_eq!(
        verify_nsec3_nxdomain(
            &zone,
            &name("missing.example."),
            &[bad_flags.as_verified(), valid_ring.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::ProvenSecure
    );

    // RFC 9276 fail-closed iteration cap (`150 > max 100`).
    let excessive = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_zone),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            150,
            salt,
            h_zone.to_vec(),
            &[RecordType::Soa],
        ),
        ttl: 300,
    };
    let mut cap_budget = Nsec3HashBudget {
        max_iterations: 100,
        ..Nsec3HashBudget::default()
    };
    let mut cap_ctx = Nsec3VerifyCtx::new(&MOCK_CRYPTO, &mut cap_budget);
    assert_eq!(
        verify_nsec3_nxdomain(
            &zone,
            &name("missing.example."),
            &[excessive.as_verified()],
            &mut cap_ctx,
        ),
        Nsec3ProofOutcome::ExcessiveIterations {
            iterations: 150,
            max: 100,
        }
    );

    // Exhausting SHA-1 work budget returns `HashBudgetExceeded`.
    let mut tiny_budget = Nsec3HashBudget {
        max_iterations: 10,
        max_hash_ops: 1,
        used_hash_ops: 0,
    };
    let mut tiny_ctx = Nsec3VerifyCtx::new(&MOCK_CRYPTO, &mut tiny_budget);
    assert_eq!(
        verify_nsec3_nxdomain(
            &zone,
            &name("missing.example."),
            &[valid_ring.as_verified()],
            &mut tiny_ctx,
        ),
        Nsec3ProofOutcome::HashBudgetExceeded
    );
}

//= references/rfc/rfc5155.txt#section-8.3
//= type=test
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
//
//= references/rfc/rfc5155.txt#section-8.3
//= type=test
//# Once the closest encloser has been discovered, the validator MUST
//# check that the NSEC3 RR that has the closest encloser as the original
//# owner name is from the proper zone.  The DNAME type bit must not be
//# set and the NS type bit may only be set if the SOA type bit is set.
//
//= references/rfc/rfc5155.txt#section-8.4
//= type=test
//# A validator MUST verify that there is a closest encloser proof for
//# QNAME present in the response and that there is an NSEC3 RR that
//# covers the wildcard at the closest encloser (i.e., the name formed by
//# prepending the asterisk label to the closest encloser).
//
//= references/rfc/rfc5155.txt#section-9.2
//= type=test
//# The AD bit, as defined by [RFC4035], MUST NOT be set when returning a
//# response containing a closest (provable) encloser proof in which the
//# NSEC3 RR that covers the "next closer" name has the Opt-Out bit set.
#[test]
fn nsec3_nxdomain_enforces_closest_encloser_wildcard_coverage_and_opt_out() {
    let zone = name("example.");
    let salt = decode_hex("aabb");
    let mut b = Nsec3HashBudget::default();

    let h_zone = nsec3_hash(&MOCK_CRYPTO, &zone, &salt, 2, &mut b).unwrap();
    let h_qname = nsec3_hash(&MOCK_CRYPTO, &name("missing.example."), &salt, 2, &mut b).unwrap();
    let h_wc = nsec3_hash(&MOCK_CRYPTO, &name("*.example."), &salt, 2, &mut b).unwrap();
    assert_ne!(h_zone, h_qname);
    assert_ne!(h_zone, h_wc);

    let apex_no_optout = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_zone),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            2,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        ),
        ttl: 300,
    };
    let mut budget = Nsec3HashBudget::default();
    let mut ctx = Nsec3VerifyCtx::new(&MOCK_CRYPTO, &mut budget);
    assert_eq!(
        verify_nsec3_nxdomain(
            &zone,
            &name("missing.example."),
            &[apex_no_optout.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::ProvenSecure
    );

    // RFC 5155 §8.4 negative half: closest encloser valid, but wildcard `*.example.`
    // is MATCHED (exists!) rather than covered -> MUST fail NXDOMAIN!
    let wc_present = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_wc),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            2,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::A],
        ),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec3_nxdomain(
            &zone,
            &name("missing.example."),
            &[apex_no_optout.as_verified(), wc_present.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::Failed
    );

    // RFC 5155 §9.2: Opt-Out flag on NSEC3 covering next closer -> `ProvenOptOut`.
    let apex_optout = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_zone),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            NSEC3_FLAG_OPT_OUT,
            2,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        ),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec3_nxdomain(
            &zone,
            &name("missing.example."),
            &[apex_optout.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::ProvenOptOut
    );

    // RFC 5155 §8.3: closest encloser with `NS && !SOA` or `DNAME` MUST be rejected.
    let h_deleg = nsec3_hash(&MOCK_CRYPTO, &name("deleg.example."), &salt, 2, &mut b).unwrap();
    let deleg_ce = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_deleg),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            2,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::Ns],
        ),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec3_nxdomain(
            &zone,
            &name("sub.deleg.example."),
            &[deleg_ce.as_verified(), apex_no_optout.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::Failed
    );

    let h_dname = nsec3_hash(&MOCK_CRYPTO, &name("old.example."), &salt, 2, &mut b).unwrap();
    let dname_ce = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_dname),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            2,
            salt,
            h_zone.to_vec(),
            &[RecordType::Dname],
        ),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec3_nxdomain(
            &zone,
            &name("sub.old.example."),
            &[dname_ce.as_verified(), apex_no_optout.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::Failed
    );
}

//= references/rfc/rfc5155.txt#section-8.6
//= type=test
//# If there is no such NSEC3 RR, then the validator MUST verify that a
//# closest provable encloser proof for QNAME is present in the response,
//# and that the NSEC3 RR that covers the "next closer" name has the Opt-
//# Out bit set.
//
//= references/rfc/rfc5155.txt#section-8.9
//= type=test
//# If there is an NSEC3 RR present in the response that matches the
//# delegation name, then the validator MUST ensure that the NS bit is
//# set and that the DS bit is not set in the Type Bit Maps field of the
//# NSEC3 RR.  The validator MUST also ensure that the NSEC3 RR is from
//# the correct (i.e., parent) zone.  This is done by ensuring that the
//# SOA bit is not set in the Type Bit Maps field of this NSEC3 RR.
//
//= references/rfc/rfc5155.txt#section-8.9
//= type=test
//# If there is no NSEC3 RR present that matches the delegation name,
//# then the validator MUST verify a closest provable encloser proof for
//# the delegation name.  The validator MUST verify that the Opt-Out bit
//# is set in the NSEC3 RR that covers the "next closer" name to the
//# delegation name.
#[test]
fn nsec3_opt_out_ds_and_insecure_delegation_proofs_enforce_precedence() {
    let zone = name("example.");
    let salt = decode_hex("aabb");
    let mut b = Nsec3HashBudget::default();
    let h_zone = nsec3_hash(&MOCK_CRYPTO, &zone, &salt, 2, &mut b).unwrap();
    let mut budget = Nsec3HashBudget::default();
    let mut ctx = Nsec3VerifyCtx::new(&MOCK_CRYPTO, &mut budget);

    let apex_no_optout = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_zone),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            2,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        ),
        ttl: 300,
    };
    let apex_optout = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_zone),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            NSEC3_FLAG_OPT_OUT,
            2,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        ),
        ttl: 300,
    };

    // RFC 5155 §8.6: Opt-Out DS NODATA succeeds (`ProvenOptOut`), non-Opt-Out fails.
    assert_eq!(
        verify_nsec3_nodata(
            &zone,
            &name("unsigned.example."),
            RecordType::Ds,
            &[apex_optout.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::ProvenOptOut
    );
    assert_eq!(
        verify_nsec3_nodata(
            &zone,
            &name("unsigned.example."),
            RecordType::Ds,
            &[apex_no_optout.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::Failed
    );

    // RFC 5155 §8.9 direct & Opt-Out delegation proofs (positive + all negative halves).
    assert_eq!(
        verify_nsec3_insecure_delegation(
            &zone,
            &name("unsigned.example."),
            &[apex_optout.as_verified()],
            &mut ctx,
        ),
        Nsec3DelegationOutcome::UnsignedDelegation
    );
    assert_eq!(
        verify_nsec3_insecure_delegation(
            &zone,
            &name("unsigned.example."),
            &[apex_no_optout.as_verified()],
            &mut ctx,
        ),
        Nsec3DelegationOutcome::InZone
    );

    // RFC 5155 §7.3 / §8.9 multi-chain precedence: an earlier Opt-Out chain
    // MUST NOT short-circuit a stronger non-Opt-Out `InZone` chain or a
    // contradictory `DS`-bearing direct-match chain.
    let salt_b = decode_hex("ccdd");
    let h_zone_b = nsec3_hash(&MOCK_CRYPTO, &zone, &salt_b, 2, &mut b).unwrap();
    let chain_b_inzone = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_zone_b),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            2,
            salt_b.clone(),
            h_zone_b.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        ),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec3_insecure_delegation(
            &zone,
            &name("unsigned.example."),
            &[apex_optout.as_verified(), chain_b_inzone.as_verified()],
            &mut ctx,
        ),
        Nsec3DelegationOutcome::InZone
    );
    let h_unsigned_b =
        nsec3_hash(&MOCK_CRYPTO, &name("unsigned.example."), &salt_b, 2, &mut b).unwrap();
    let chain_b_ds_present = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_unsigned_b),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            2,
            salt_b,
            h_zone_b.to_vec(),
            &[RecordType::Ns, RecordType::Ds],
        ),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec3_insecure_delegation(
            &zone,
            &name("unsigned.example."),
            &[apex_optout.as_verified(), chain_b_ds_present.as_verified()],
            &mut ctx,
        ),
        Nsec3DelegationOutcome::Failed
    );

    let h_deleg = nsec3_hash(&MOCK_CRYPTO, &name("deleg.example."), &salt, 2, &mut b).unwrap();
    let make_deleg = |types: &[RecordType]| OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_deleg),
        record: make_nsec3_record(NSEC3_HASH_SHA1, 0, 2, salt.clone(), h_zone.to_vec(), types),
        ttl: 300,
    };
    for (types, expected) in [
        (
            &[RecordType::Ns][..],
            Nsec3DelegationOutcome::UnsignedDelegation,
        ),
        (
            &[RecordType::Ns, RecordType::Ds][..],
            Nsec3DelegationOutcome::Failed,
        ),
        (
            &[RecordType::Ns, RecordType::Soa][..],
            Nsec3DelegationOutcome::Failed,
        ),
        (&[RecordType::Cname][..], Nsec3DelegationOutcome::Failed),
        (&[RecordType::A][..], Nsec3DelegationOutcome::InZone),
    ] {
        let rec = make_deleg(types);
        assert_eq!(
            verify_nsec3_insecure_delegation(
                &zone,
                &name("deleg.example."),
                &[rec.as_verified()],
                &mut ctx,
            ),
            expected
        );
    }
}

//= references/rfc/rfc5155.txt#section-8.7
//= type=test
//# The validator MUST verify a closest encloser proof for QNAME and MUST
//# find an NSEC3 RR present in the response that matches the wildcard
//# name generated by prepending the asterisk label to the closest
//# encloser.  Furthermore, the bits corresponding to both QTYPE and
//# CNAME MUST NOT be set in the wildcard matching NSEC3 RR.
#[test]
fn nsec3_ent_and_wildcard_nodata_enforce_bitmap_and_qtype_any_rules() {
    let zone = name("example.");
    let salt = decode_hex("aabb");
    let mut b = Nsec3HashBudget::default();
    let h_zone = nsec3_hash(&MOCK_CRYPTO, &zone, &salt, 2, &mut b).unwrap();
    let h_wc = nsec3_hash(&MOCK_CRYPTO, &name("*.example."), &salt, 2, &mut b).unwrap();
    let mut budget = Nsec3HashBudget::default();
    let mut ctx = Nsec3VerifyCtx::new(&MOCK_CRYPTO, &mut budget);

    let apex_no_optout = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_zone),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            2,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        ),
        ttl: 300,
    };

    // ENT NODATA (empty bitmap allows `A` and `ANY`; non-empty bitmap rejects `ANY`).
    let h_ent = nsec3_hash(&MOCK_CRYPTO, &name("ent.example."), &salt, 2, &mut b).unwrap();
    let ent_nsec3 = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_ent),
        record: make_nsec3_record(NSEC3_HASH_SHA1, 0, 2, salt.clone(), h_zone.to_vec(), &[]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec3_nodata(
            &zone,
            &name("ent.example."),
            RecordType::A,
            &[ent_nsec3.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::ProvenSecure
    );
    assert_eq!(
        verify_nsec3_nodata(
            &zone,
            &name("ent.example."),
            RecordType::Any,
            &[ent_nsec3.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::ProvenSecure
    );
    let h_www = nsec3_hash(&MOCK_CRYPTO, &name("www.example."), &salt, 2, &mut b).unwrap();
    let www_nsec3 = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_www),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            2,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::A, RecordType::Rrsig],
        ),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec3_nodata(
            &zone,
            &name("www.example."),
            RecordType::Any,
            &[www_nsec3.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::Failed
    );

    // RFC 5155 §8.7 Wildcard NODATA: `AAAA` passes, `A` (QTYPE set) fails,
    // `CNAME` set fails, and `ANY` fails.
    let wc_a = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_wc),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            2,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::A, RecordType::Rrsig],
        ),
        ttl: 300,
    };
    let wc_cname = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_wc),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            2,
            salt,
            h_zone.to_vec(),
            &[RecordType::Cname, RecordType::Rrsig],
        ),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec3_nodata(
            &zone,
            &name("missing.example."),
            RecordType::Aaaa,
            &[apex_no_optout.as_verified(), wc_a.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::ProvenSecure
    );
    assert_eq!(
        verify_nsec3_nodata(
            &zone,
            &name("missing.example."),
            RecordType::A,
            &[apex_no_optout.as_verified(), wc_a.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::Failed
    );
    assert_eq!(
        verify_nsec3_nodata(
            &zone,
            &name("missing.example."),
            RecordType::Any,
            &[apex_no_optout.as_verified(), wc_a.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::Failed
    );
    assert_eq!(
        verify_nsec3_nodata(
            &zone,
            &name("missing.example."),
            RecordType::Aaaa,
            &[apex_no_optout.as_verified(), wc_cname.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::Failed
    );
}

//= references/rfc/rfc5155.txt#section-8.8
//= type=test
//# Validators MUST verify that there is an NSEC3 RR that covers the
//# "next closer" name to QNAME present in the response.  This proves
//# that QNAME itself did not exist and that the correct wildcard was
//# used to generate the response.
#[test]
fn nsec3_appendix_b4_wildcard_expansion_and_negative_halves() {
    let zone = name("example.");
    let mut b = Nsec3HashBudget::default();
    let salt_b4 = decode_hex("aabbccdd");
    let next_hash_b4 = decode_base32hex(b"r53bq7cc2uvmubfu5ocmm6pers9tk9en").unwrap();
    let wc_nsec3_optout = OwnedNsec3 {
        owner: name("q04jkcevqvmu85r014c7dkba38o0ji5r.example."),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            NSEC3_FLAG_OPT_OUT,
            12,
            salt_b4.clone(),
            next_hash_b4.clone(),
            &[RecordType::A, RecordType::Rrsig],
        ),
        ttl: 3600,
    };
    let wc_nsec3_secure = OwnedNsec3 {
        owner: name("q04jkcevqvmu85r014c7dkba38o0ji5r.example."),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            12,
            salt_b4.clone(),
            next_hash_b4.clone(),
            &[RecordType::A, RecordType::Rrsig],
        ),
        ttl: 3600,
    };
    let mut b4_budget = Nsec3HashBudget::default();
    let mut b4_ctx = Nsec3VerifyCtx::new(&MOCK_CRYPTO, &mut b4_budget);
    assert_eq!(
        verify_nsec3_wildcard_outcome(
            &zone,
            &name("a.z.w.example."),
            &name("*.w.example."),
            &[wc_nsec3_optout.as_verified()],
            &mut b4_ctx,
        ),
        Nsec3ProofOutcome::ProvenOptOut
    );
    assert_eq!(
        verify_nsec3_wildcard_outcome(
            &zone,
            &name("a.z.w.example."),
            &name("*.w.example."),
            &[wc_nsec3_secure.as_verified()],
            &mut b4_ctx,
        ),
        Nsec3ProofOutcome::ProvenSecure
    );
    // Negative half 1: `next_closer` (`z.w.example.`) directly matched -> `Failed`.
    let h_nc_b4 = nsec3_hash(&MOCK_CRYPTO, &name("z.w.example."), &salt_b4, 12, &mut b).unwrap();
    let nc_matched = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_nc_b4),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            12,
            salt_b4.clone(),
            next_hash_b4,
            &[RecordType::A],
        ),
        ttl: 3600,
    };
    assert_eq!(
        verify_nsec3_wildcard_outcome(
            &zone,
            &name("a.z.w.example."),
            &name("*.w.example."),
            &[wc_nsec3_secure.as_verified(), nc_matched.as_verified()],
            &mut b4_ctx,
        ),
        Nsec3ProofOutcome::Failed
    );
    // Negative half 2: `next_closer` uncovered by narrow interval `(00..00, 00..01)` -> `Failed`.
    let mut narrow_next = [0u8; 20];
    narrow_next[19] = 1;
    let nc_uncovered = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &[0u8; 20]),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            12,
            salt_b4,
            narrow_next.to_vec(),
            &[RecordType::A],
        ),
        ttl: 3600,
    };
    assert_eq!(
        verify_nsec3_wildcard_outcome(
            &zone,
            &name("a.z.w.example."),
            &name("*.w.example."),
            &[nc_uncovered.as_verified()],
            &mut b4_ctx,
        ),
        Nsec3ProofOutcome::Failed
    );
}

#[test]
fn nsec_out_of_zone_lca_next_wildcard_nodata_and_delegation_edge_cases() {
    let zone = name("example.");

    // Out-of-zone guards.
    assert!(!nsec_covers(
        &zone,
        &name("a.other."),
        &name("z.example."),
        &name("b.example.")
    ));
    assert_eq!(
        verify_nsec_nxdomain(&zone, &name("www.other."), &[]),
        NsecProofOutcome::Failed
    );
    assert_eq!(
        verify_nsec_nodata(&zone, &name("www.other."), RecordType::A, &[]),
        NsecProofOutcome::Failed
    );
    assert_eq!(next_closer_name(&zone, &zone), None);
    assert_eq!(
        verify_nsec_insecure_delegation(&zone, &zone, &[]),
        NsecDelegationOutcome::Failed
    );

    // `closest_encloser_for_covering_nsec`: `lca_next` deeper than `lca_owner`
    // (`owner = a.example.`, `next = z.sub.example.`, `target = m.sub.example.` -> CE = `sub.example.`).
    let cover_target = OwnedNsec {
        owner: name("a.example."),
        record: NsecRecord::from_types(name("z.sub.example."), &[RecordType::A]),
        ttl: 300,
    };
    let cover_wc = OwnedNsec {
        owner: name("sub.example."),
        record: NsecRecord::from_types(name("a.sub.example."), &[RecordType::A]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_nxdomain(
            &zone,
            &name("m.sub.example."),
            &[cover_target.as_verified(), cover_wc.as_verified()],
        ),
        NsecProofOutcome::Proven
    );

    // Existing direct match or existing wildcard contradicts NXDOMAIN.
    let direct_match = OwnedNsec {
        owner: name("m.sub.example."),
        record: NsecRecord::from_types(name("z.sub.example."), &[RecordType::A]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_nxdomain(
            &zone,
            &name("m.sub.example."),
            &[direct_match.as_verified()]
        ),
        NsecProofOutcome::Failed
    );
    let existing_wc = OwnedNsec {
        owner: name("*.sub.example."),
        record: NsecRecord::from_types(name("a.sub.example."), &[RecordType::A]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_nxdomain(
            &zone,
            &name("m.sub.example."),
            &[cover_target.as_verified(), existing_wc.as_verified()],
        ),
        NsecProofOutcome::Failed
    );

    // Positive non-ENT wildcard NODATA (`*.example.` carries `A`, denies `AAAA`).
    let wc_a = OwnedNsec {
        owner: name("*.example."),
        record: NsecRecord::from_types(name("z.example."), &[RecordType::A, RecordType::Nsec]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_nodata(
            &zone,
            &name("foo.example."),
            RecordType::Aaaa,
            &[wc_a.as_verified()],
        ),
        NsecProofOutcome::Proven
    );

    // Wildcard expansion error guards (root wildcard_source, out-of-zone encloser,
    // non-descendant qname, direct NSEC match on `next_closer`).
    assert_eq!(
        verify_nsec_wildcard_expansion(&zone, &name("a.example."), &Name::root(), &[]),
        NsecProofOutcome::Failed
    );
    assert_eq!(
        verify_nsec_wildcard_expansion(&zone, &name("a.other."), &name("*.other."), &[]),
        NsecProofOutcome::Failed
    );
    assert_eq!(
        verify_nsec_wildcard_expansion(&zone, &name("a.example."), &name("*.sub.example."), &[]),
        NsecProofOutcome::Failed
    );
    let nc_match = OwnedNsec {
        owner: name("b.w.example."),
        record: NsecRecord::from_types(name("z.w.example."), &[RecordType::A]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_wildcard_expansion(
            &zone,
            &name("a.b.w.example."),
            &name("*.w.example."),
            &[nc_match.as_verified()],
        ),
        NsecProofOutcome::Failed
    );

    // `verify_nsec_insecure_delegation`: ENT -> `InZone`, covered non-existent -> `InZone`, empty -> `Failed`.
    let ent = OwnedNsec {
        owner: zone.clone(),
        record: NsecRecord::from_types(name("a.sub.example."), &[RecordType::Soa, RecordType::Ns]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_insecure_delegation(&zone, &name("sub.example."), &[ent.as_verified()]),
        NsecDelegationOutcome::InZone
    );
    let non_existent = OwnedNsec {
        owner: name("a.example."),
        record: NsecRecord::from_types(name("z.example."), &[RecordType::A]),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec_insecure_delegation(
            &zone,
            &name("sub.example."),
            &[non_existent.as_verified()]
        ),
        NsecDelegationOutcome::InZone
    );
    assert_eq!(
        verify_nsec_insecure_delegation(&zone, &name("sub.example."), &[]),
        NsecDelegationOutcome::Failed
    );
}

#[test]
fn nsec3_wraparound_ring_base32hex_malformed_records_and_delegation_budget_errors() {
    // Non-multiple-of-5 base32hex lengths (1..=4 bytes) + invalid alphabet at valid len.
    for len in 1..=4 {
        let raw: Vec<u8> = (0..len).map(|i| 0xA0u8 + i as u8).collect();
        let enc = encode_base32hex(&raw);
        assert_eq!(decode_base32hex(enc.as_bytes()), Some(raw));
    }
    assert_eq!(decode_base32hex(b"WW"), None);

    let zone = name("example.");
    let salt = decode_hex("aabb");
    let mut b = Nsec3HashBudget::default();
    assert_eq!(
        nsec3_hash(&MOCK_CRYPTO, &zone, &salt, 101, &mut b),
        Err(BogusReason::Nsec3IterationsExceeded {
            iterations: 101,
            max: 100,
        })
    );

    let h_zone = nsec3_hash(&MOCK_CRYPTO, &zone, &salt, 0, &mut b).unwrap();
    let h_miss = nsec3_hash(&MOCK_CRYPTO, &name("missing.example."), &salt, 0, &mut b).unwrap();
    let h_wc = nsec3_hash(&MOCK_CRYPTO, &name("*.example."), &salt, 0, &mut b).unwrap();

    // RFC 5155 §7.1 wrap-around hash ring (`owner_hash > next_hash`):
    let (high_hash, low_hash) = if h_miss > h_zone {
        let mut hi = h_miss;
        hi[19] = hi[19].saturating_sub(1);
        if hi == h_miss {
            hi[18] = hi[18].saturating_sub(1);
        }
        (hi, [0x00u8; 20])
    } else {
        ([0xFFu8; 20], h_zone)
    };
    let wrap_node = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &high_hash),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            0,
            salt.clone(),
            low_hash.to_vec(),
            &[RecordType::A],
        ),
        ttl: 300,
    };
    let apex_node = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_zone),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            0,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        ),
        ttl: 300,
    };
    let mut budget = Nsec3HashBudget::default();
    let mut ctx = Nsec3VerifyCtx::new(&MOCK_CRYPTO, &mut budget);
    assert_eq!(
        verify_nsec3_wildcard_outcome(
            &zone,
            &name("missing.example."),
            &name("*.example."),
            &[wrap_node.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::ProvenSecure
    );

    // Malformed NSEC3 filtering in `group_usable_nsec3`: oversized salt (>255),
    // bad next_hash len, root owner, wrong parent zone, bad base32hex owner, wrong owner hash len.
    let malformed = [
        OwnedNsec3 {
            owner: make_nsec3_owner(&zone, &h_zone),
            record: make_nsec3_record(NSEC3_HASH_SHA1, 0, 0, vec![1u8; 256], h_zone.to_vec(), &[]),
            ttl: 60,
        },
        OwnedNsec3 {
            owner: make_nsec3_owner(&zone, &h_zone),
            record: make_nsec3_record(NSEC3_HASH_SHA1, 0, 0, salt.clone(), vec![1u8; 19], &[]),
            ttl: 60,
        },
        OwnedNsec3 {
            owner: Name::root(),
            record: make_nsec3_record(NSEC3_HASH_SHA1, 0, 0, salt.clone(), h_zone.to_vec(), &[]),
            ttl: 60,
        },
        OwnedNsec3 {
            owner: make_nsec3_owner(&name("other."), &h_zone),
            record: make_nsec3_record(NSEC3_HASH_SHA1, 0, 0, salt.clone(), h_zone.to_vec(), &[]),
            ttl: 60,
        },
        OwnedNsec3 {
            owner: name("wwwwwwww.example."),
            record: make_nsec3_record(NSEC3_HASH_SHA1, 0, 0, salt.clone(), h_zone.to_vec(), &[]),
            ttl: 60,
        },
        OwnedNsec3 {
            owner: name("00000000.example."),
            record: make_nsec3_record(NSEC3_HASH_SHA1, 0, 0, salt.clone(), h_zone.to_vec(), &[]),
            ttl: 60,
        },
    ];
    let malformed_refs: Vec<VerifiedNsec3<'_>> =
        malformed.iter().map(|m| m.as_verified()).collect();
    assert_eq!(
        verify_nsec3_nxdomain(&zone, &name("missing.example."), &malformed_refs, &mut ctx),
        Nsec3ProofOutcome::Failed
    );

    // Out-of-zone / non-strict guards across NSEC3 entry points.
    assert_eq!(
        verify_nsec3_nxdomain(&zone, &zone, &[apex_node.as_verified()], &mut ctx),
        Nsec3ProofOutcome::Failed
    );
    assert_eq!(
        verify_nsec3_nodata(&zone, &name("other."), RecordType::A, &[], &mut ctx),
        Nsec3ProofOutcome::Failed
    );
    assert_eq!(
        verify_nsec3_wildcard_outcome(&zone, &name("a.example."), &Name::root(), &[], &mut ctx),
        Nsec3ProofOutcome::Failed
    );
    assert_eq!(
        verify_nsec3_wildcard_outcome(&zone, &name("a.other."), &name("*.other."), &[], &mut ctx),
        Nsec3ProofOutcome::Failed
    );
    assert_eq!(
        verify_nsec3_wildcard_outcome(
            &zone,
            &name("a.example."),
            &name("*.sub.example."),
            &[],
            &mut ctx
        ),
        Nsec3ProofOutcome::Failed
    );
    assert_eq!(
        verify_nsec3_insecure_delegation(&zone, &zone, &[], &mut ctx),
        Nsec3DelegationOutcome::Failed
    );

    // Delegation NSEC3 (`NS && !SOA`) rejects non-DS NODATA; Opt-Out wildcard NODATA -> `ProvenOptOut`.
    let h_deleg = nsec3_hash(&MOCK_CRYPTO, &name("deleg.example."), &salt, 0, &mut b).unwrap();
    let deleg_node = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_deleg),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            0,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::Ns],
        ),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec3_nodata(
            &zone,
            &name("deleg.example."),
            RecordType::A,
            &[deleg_node.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::Failed
    );

    let apex_optout = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_zone),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            NSEC3_FLAG_OPT_OUT,
            0,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        ),
        ttl: 300,
    };
    let wc_a = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_wc),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            0,
            salt.clone(),
            h_zone.to_vec(),
            &[RecordType::A],
        ),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec3_nodata(
            &zone,
            &name("missing.example."),
            RecordType::Aaaa,
            &[apex_optout.as_verified(), wc_a.as_verified()],
            &mut ctx,
        ),
        Nsec3ProofOutcome::ProvenOptOut
    );

    // `verify_nsec3_insecure_delegation` excessive iterations, hash budget, and failed outcomes.
    let excessive = OwnedNsec3 {
        owner: make_nsec3_owner(&zone, &h_zone),
        record: make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            150,
            salt,
            h_zone.to_vec(),
            &[RecordType::Soa],
        ),
        ttl: 300,
    };
    assert_eq!(
        verify_nsec3_insecure_delegation(
            &zone,
            &name("sub.example."),
            &[excessive.as_verified()],
            &mut ctx,
        ),
        Nsec3DelegationOutcome::ExcessiveIterations {
            iterations: 150,
            max: 100,
        }
    );
    let mut tiny_b = Nsec3HashBudget {
        max_iterations: 10,
        max_hash_ops: 0,
        used_hash_ops: 0,
    };
    let mut tiny_ctx = Nsec3VerifyCtx::new(&MOCK_CRYPTO, &mut tiny_b);
    assert_eq!(
        verify_nsec3_insecure_delegation(
            &zone,
            &name("sub.example."),
            &[apex_node.as_verified()],
            &mut tiny_ctx,
        ),
        Nsec3DelegationOutcome::HashBudgetExceeded
    );
    assert_eq!(
        verify_nsec3_insecure_delegation(&zone, &name("sub.example."), &[], &mut ctx),
        Nsec3DelegationOutcome::Failed
    );
}
