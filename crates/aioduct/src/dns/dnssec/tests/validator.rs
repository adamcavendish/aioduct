use super::*;

#[test]
fn validator_walks_full_three_level_chain_and_reuses_learned_zones() {
    let h = MockHierarchy::new();
    let qname = name("www.example.com.");
    let zone = name("example.com.");
    let a_rr = in_rr(&qname, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 10)));
    let sig = h.sign(&zone, &h.ex_zsk, &qname, 300, 3, slice::from_ref(&a_rr));
    let initial = make_response(
        &qname,
        RecordType::A,
        Rcode::NoError,
        vec![a_rr, sig],
        Vec::new(),
    );

    let (report, queries) = run_machine(
        &h,
        qname.clone(),
        RecordType::A,
        initial.clone(),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        queries,
        vec![
            (Name::root(), RecordType::Dnskey),
            (name("com."), RecordType::Ds),
            (name("com."), RecordType::Dnskey),
            (name("example.com."), RecordType::Ds),
            (name("example.com."), RecordType::Dnskey),
        ]
    );
    match report.status {
        SecurityStatus::Secure(resp) => {
            assert_eq!(
                resp.kind,
                ValidatedAnswerKind::Positive {
                    canonical_name: qname.clone()
                }
            );
            assert_eq!(resp.effective_ttl, 300);
            assert!(!resp.wildcard_expanded);
        }
        other => panic!("expected Secure, got {other:?}"),
    }
    assert_eq!(report.learned_zones.len(), 3);
    let _: &[VerifiedZoneUpdate] = &report.learned_zones;

    let mut snapshot = ZoneTrustSnapshot::empty();
    for learned in report.learned_zones {
        snapshot.insert(learned.zone, learned.class, learned.trust);
    }
    let (cached_report, cached_queries) =
        run_machine(&h, qname.clone(), RecordType::A, initial, &snapshot);
    assert!(cached_queries.is_empty());
    assert_secure_positive(&cached_report.status, &qname, 300);
}

#[test]
fn validator_distinguishes_unsigned_delegation_from_rrsig_stripping_and_mitm_garbage_sig() {
    let h = MockHierarchy::new();
    let unsigned_name = name("www.unsigned.com.");
    let unsigned_a = in_rr(
        &unsigned_name,
        300,
        Rdata::A(Ipv4Addr::new(198, 51, 100, 1)),
    );
    let unsigned_msg = make_response(
        &unsigned_name,
        RecordType::A,
        Rcode::NoError,
        vec![unsigned_a.clone()],
        Vec::new(),
    );
    let (report, _) = run_machine(
        &h,
        unsigned_name.clone(),
        RecordType::A,
        unsigned_msg,
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        report.status,
        SecurityStatus::Insecure(InsecureReason::UnsignedDelegation)
    );

    // MITM garbage `RRSIG(signer = com.)` on unsigned domain still discovers UnsignedDelegation.
    let fake_com_sig = in_rr(
        &unsigned_name,
        300,
        Rdata::Rrsig(RrsigRecord {
            type_covered: RecordType::A,
            algorithm: h.com_zsk.algorithm,
            labels: 3,
            orig_ttl: 300,
            expiration: h.expiration,
            inception: h.inception,
            key_tag: h.com_zsk.key_tag(),
            signer_name: name("com."),
            signature: vec![0xDE; 32],
        }),
    );
    let mitm_msg = make_response(
        &unsigned_name,
        RecordType::A,
        Rcode::NoError,
        vec![unsigned_a, fake_com_sig],
        Vec::new(),
    );
    let (mitm_report, _) = run_machine(
        &h,
        unsigned_name.clone(),
        RecordType::A,
        mitm_msg.clone(),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        mitm_report.status,
        SecurityStatus::Insecure(InsecureReason::UnsignedDelegation)
    );

    let mut cached_cut = ZoneTrustSnapshot::empty();
    for learned in mitm_report.learned_zones {
        cached_cut.insert(learned.zone, learned.class, learned.trust);
    }
    let (cached_mitm_report, cached_mitm_queries) =
        run_machine(&h, unsigned_name, RecordType::A, mitm_msg, &cached_cut);
    assert!(cached_mitm_queries.is_empty());
    assert_eq!(
        cached_mitm_report.status,
        SecurityStatus::Insecure(InsecureReason::UnsignedDelegation)
    );

    // Deeper bogus `RRSIG(signer = www.example.com.)` does not trigger wasted leaf DS.
    let qname = name("www.example.com.");
    let ex_zone = name("example.com.");
    let a_rr = in_rr(&qname, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 10)));
    let valid_ex_sig = h.sign(&ex_zone, &h.ex_zsk, &qname, 300, 3, slice::from_ref(&a_rr));
    let bogus_deeper_sig = in_rr(
        &qname,
        300,
        Rdata::Rrsig(RrsigRecord {
            type_covered: RecordType::A,
            algorithm: DNSSEC_ALG_ED25519,
            labels: 3,
            orig_ttl: 300,
            expiration: h.expiration,
            inception: h.inception,
            key_tag: 9999,
            signer_name: qname.clone(),
            signature: vec![0xBA; 32],
        }),
    );
    let (deeper_report, deeper_queries) = run_machine(
        &h,
        qname.clone(),
        RecordType::A,
        make_response(
            &qname,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr, valid_ex_sig, bogus_deeper_sig],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_secure_positive(&deeper_report.status, &qname, 300);
    assert!(
        !deeper_queries
            .iter()
            .any(|(n, t)| *n == qname && *t == RecordType::Ds)
    );

    // Stripped RRSIG inside signed `example.com.` -> `MissingRrsig`.
    let stripped_msg = make_response(
        &qname,
        RecordType::A,
        Rcode::NoError,
        vec![in_rr(&qname, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 99)))],
        Vec::new(),
    );
    let (stripped_report, _) = run_machine(
        &h,
        qname,
        RecordType::A,
        stripped_msg,
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        stripped_report.status,
        SecurityStatus::Bogus(BogusReason::MissingRrsig)
    );
}

#[test]
fn validator_handles_cross_zone_cname_wildcard_referral_and_insecure_target() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let net_zone = name("net.");
    let qname = name("alias.example.com.");
    let target = name("target.net.");

    let cname_rr = in_rr(&qname, 200, Rdata::Cname(target.clone()));
    let cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &qname,
        200,
        3,
        slice::from_ref(&cname_rr),
    );
    let a_rr = in_rr(&target, 120, Rdata::A(Ipv4Addr::new(203, 0, 113, 42)));
    let a_sig = h.sign(
        &net_zone,
        &h.net_zsk,
        &target,
        120,
        2,
        slice::from_ref(&a_rr),
    );

    let (report, _) = run_machine(
        &h,
        qname.clone(),
        RecordType::A,
        make_response(
            &qname,
            RecordType::A,
            Rcode::NoError,
            vec![cname_rr.clone(), cname_sig.clone(), a_rr, a_sig],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        report.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::Positive { canonical_name: target.clone() }
                && r.effective_ttl == 120
    ));

    // Partial CNAME referral (empty Authority) -> `Secure(CnameReferral)`.
    let (ref_report, _) = run_machine(
        &h,
        qname.clone(),
        RecordType::A,
        make_response(
            &qname,
            RecordType::A,
            Rcode::NoError,
            vec![cname_rr, cname_sig],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        ref_report.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::CnameReferral { target: target.clone() }
    ));

    // Partial wildcard CNAME referral with wildcard proof NSEC -> `CnameReferral`, not `NoData`.
    let wc_qname = name("foo.example.com.");
    let wc_cname = in_rr(&wc_qname, 200, Rdata::Cname(target.clone()));
    let wc_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &wc_qname,
        200,
        2,
        slice::from_ref(&wc_cname),
    );
    let wc_nsec = in_rr(
        &name("*.example.com."),
        250,
        Rdata::Nsec(NsecRecord::from_types(
            name("z.example.com."),
            &[RecordType::Cname, RecordType::Nsec, RecordType::Rrsig],
        )),
    );
    let wc_nsec_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &name("*.example.com."),
        250,
        2,
        slice::from_ref(&wc_nsec),
    );
    let (wc_ref_report, _) = run_machine(
        &h,
        wc_qname,
        RecordType::A,
        make_response(
            &name("foo.example.com."),
            RecordType::A,
            Rcode::NoError,
            vec![wc_cname, wc_cname_sig],
            vec![wc_nsec, wc_nsec_sig],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        wc_ref_report.status,
        SecurityStatus::Secure(ref r)
            if r.wildcard_expanded
                && r.kind == ValidatedAnswerKind::CnameReferral { target }
    ));

    // Secure CNAME -> Insecure target => `Insecure(InsecureChainTarget)`.
    let ins_target = name("www.unsigned.com.");
    let cname_to_ins = in_rr(&qname, 200, Rdata::Cname(ins_target.clone()));
    let cname_to_ins_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &qname,
        200,
        3,
        slice::from_ref(&cname_to_ins),
    );
    let ins_a = in_rr(&ins_target, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 9)));
    let (ins_report, _) = run_machine(
        &h,
        qname.clone(),
        RecordType::A,
        make_response(
            &qname,
            RecordType::A,
            Rcode::NoError,
            vec![cname_to_ins, cname_to_ins_sig, ins_a],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        ins_report.status,
        SecurityStatus::Insecure(InsecureReason::InsecureChainTarget)
    );
}

#[test]
fn validator_handles_dname_synthesis_across_a_cname_dname_any_and_yxdomain() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let net_zone = name("net.");
    let dname_q = name("sub.old.example.com.");
    let dname_owner = name("old.example.com.");
    let synth_target = name("sub.net.");

    let dname_rr = in_rr(&dname_owner, 300, Rdata::Dname(net_zone.clone()));
    let dname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &dname_owner,
        300,
        3,
        slice::from_ref(&dname_rr),
    );
    let synth_cname = in_rr(&dname_q, 0, Rdata::Cname(synth_target.clone()));
    let final_a = in_rr(&synth_target, 180, Rdata::A(Ipv4Addr::new(203, 0, 113, 77)));
    let final_a_sig = h.sign(
        &net_zone,
        &h.net_zsk,
        &synth_target,
        180,
        2,
        slice::from_ref(&final_a),
    );

    // `QTYPE=A` via enclosing `DNAME` + unsigned synthesized `CNAME` -> `Secure`.
    let (dname_ok, _) = run_machine(
        &h,
        dname_q.clone(),
        RecordType::A,
        make_response(
            &dname_q,
            RecordType::A,
            Rcode::NoError,
            vec![
                dname_rr.clone(),
                dname_sig.clone(),
                synth_cname.clone(),
                final_a.clone(),
                final_a_sig.clone(),
            ],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_secure_positive(&dname_ok.status, &synth_target, 180);

    // `QTYPE=CNAME` under enclosing `DNAME` -> `Secure(Positive)`.
    let (dname_cname_ok, _) = run_machine(
        &h,
        dname_q.clone(),
        RecordType::Cname,
        make_response(
            &dname_q,
            RecordType::Cname,
            Rcode::NoError,
            vec![dname_rr.clone(), dname_sig.clone(), synth_cname.clone()],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        dname_cname_ok.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::Positive { canonical_name: dname_q.clone() }
    ));

    // `QTYPE=DNAME` under enclosing `DNAME` -> redirects to `sub.net. DNAME`.
    let target_dname_rr = in_rr(&synth_target, 150, Rdata::Dname(name("final.org.")));
    let target_dname_sig = h.sign(
        &net_zone,
        &h.net_zsk,
        &synth_target,
        150,
        2,
        slice::from_ref(&target_dname_rr),
    );
    let (dname_dname_ok, _) = run_machine(
        &h,
        dname_q.clone(),
        RecordType::Dname,
        make_response(
            &dname_q,
            RecordType::Dname,
            Rcode::NoError,
            vec![
                dname_rr.clone(),
                dname_sig.clone(),
                synth_cname.clone(),
                target_dname_rr,
                target_dname_sig,
            ],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        dname_dname_ok.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::Positive { canonical_name: synth_target.clone() }
    ));

    // `QTYPE=ANY` + `DNAME`: partial referral, full signed target, unsigned target, NXDOMAIN.
    let (dname_any_ref, _) = run_machine(
        &h,
        dname_q.clone(),
        RecordType::Any,
        make_response(
            &dname_q,
            RecordType::Any,
            Rcode::NoError,
            vec![dname_rr.clone(), dname_sig.clone(), synth_cname.clone()],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        dname_any_ref.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::CnameReferral { target: synth_target.clone() }
    ));

    let (dname_any_full, _) = run_machine(
        &h,
        dname_q.clone(),
        RecordType::Any,
        make_response(
            &dname_q,
            RecordType::Any,
            Rcode::NoError,
            vec![
                dname_rr.clone(),
                dname_sig.clone(),
                synth_cname.clone(),
                final_a.clone(),
                final_a_sig.clone(),
            ],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        dname_any_full.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::Positive { canonical_name: synth_target.clone() }
    ));

    let (dname_any_unsigned, _) = run_machine_with(
        &h,
        (dname_q.clone(), RecordType::Any, DnsClass::In),
        make_response(
            &dname_q,
            RecordType::Any,
            Rcode::NoError,
            vec![
                dname_rr.clone(),
                dname_sig.clone(),
                synth_cname.clone(),
                final_a.clone(),
            ],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == synth_target && t == RecordType::Ds {
                h.in_zone_ds_response(&net_zone, &h.net_zsk, &synth_target)
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        dname_any_unsigned.status,
        SecurityStatus::Bogus(BogusReason::MissingRrsig)
    );

    let net_nx_nsec = in_rr(
        &net_zone,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            net_zone.clone(),
            &[RecordType::Soa, RecordType::Ns, RecordType::Nsec],
        )),
    );
    let net_nx_sig = h.sign(
        &net_zone,
        &h.net_zsk,
        &net_zone,
        300,
        1,
        slice::from_ref(&net_nx_nsec),
    );
    let (dname_any_nx, _) = run_machine(
        &h,
        dname_q.clone(),
        RecordType::Any,
        make_response(
            &dname_q,
            RecordType::Any,
            Rcode::NxDomain,
            vec![dname_rr.clone(), dname_sig.clone(), synth_cname],
            vec![make_soa(&net_zone), net_nx_nsec, net_nx_sig],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        dname_any_nx.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::NxDomain { final_name: synth_target }
    ));

    // Tampered synthesized CNAME -> `Bogus(InvalidDnameSynthesis)`.
    let tampered_cname = in_rr(&dname_q, 0, Rdata::Cname(name("evil.net.")));
    let (dname_bad, _) = run_machine(
        &h,
        dname_q.clone(),
        RecordType::A,
        make_response(
            &dname_q,
            RecordType::A,
            Rcode::NoError,
            vec![dname_rr, dname_sig, tampered_cname, final_a, final_a_sig],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        dname_bad.status,
        SecurityStatus::Bogus(BogusReason::InvalidDnameSynthesis)
    );
}

#[test]
fn validator_handles_yxdomain_direct_overflow_and_rejects_cname_spoofing() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");

    // RFC 6672 §2.2 `RCODE=YXDOMAIN`: valid direct overflowing DNAME succeeds for
    // `A`, `CNAME`, and `ANY`, while explicit `CNAME` at `QNAME` MUST NOT be chased
    // for `QTYPE=CNAME` or `QTYPE=ANY` to spoof `YxDomain`.
    let long_target = name(&format!(
        "{}.{}.{}.net.",
        "a".repeat(62),
        "b".repeat(62),
        "c".repeat(62)
    ));
    let yx_owner = name("yx.example.com.");
    let yx_qname = name(&format!(
        "{}.{}.yx.example.com.",
        "x".repeat(40),
        "y".repeat(40)
    ));
    let yx_dname = in_rr(&yx_owner, 300, Rdata::Dname(long_target));
    let yx_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &yx_owner,
        300,
        3,
        slice::from_ref(&yx_dname),
    );
    for qtype in [RecordType::A, RecordType::Cname, RecordType::Any] {
        let (yx_rep, _) = run_machine(
            &h,
            yx_qname.clone(),
            qtype,
            make_response(
                &yx_qname,
                qtype,
                Rcode::YxDomain,
                vec![yx_dname.clone(), yx_sig.clone()],
                Vec::new(),
            ),
            &ZoneTrustSnapshot::empty(),
        );
        assert!(matches!(
            yx_rep.status,
            SecurityStatus::Secure(ref r)
                if r.kind == ValidatedAnswerKind::YxDomain { dname_owner: yx_owner.clone() }
        ));
    }

    // Spoofed `RCODE=YXDOMAIN` via explicit `CNAME` at `QNAME` for `QTYPE=CNAME` / `ANY` -> Bogus!
    let alias = name("alias.example.com.");
    let alias_cname = in_rr(&alias, 300, Rdata::Cname(yx_qname.clone()));
    let alias_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &alias,
        300,
        3,
        slice::from_ref(&alias_cname),
    );
    for qtype in [RecordType::Cname, RecordType::Any] {
        let (spoof_rep, _) = run_machine(
            &h,
            alias.clone(),
            qtype,
            make_response(
                &alias,
                qtype,
                Rcode::YxDomain,
                vec![
                    alias_cname.clone(),
                    alias_cname_sig.clone(),
                    yx_dname.clone(),
                    yx_sig.clone(),
                ],
                Vec::new(),
            ),
            &ZoneTrustSnapshot::empty(),
        );
        assert_eq!(
            spoof_rep.status,
            SecurityStatus::Bogus(BogusReason::UnexpectedRcode(Rcode::YxDomain.raw_u16()))
        );
    }

    // RFC 6672 §3.2 Step 3A: hop-0 `DNAME` -> hop-1 explicit `CNAME` -> hop-2
    // overflowing `DNAME` MUST also be rejected for `QTYPE=ANY` (since `ANY`
    // matches `CNAME` at every hop), while succeeding for `QTYPE=A`.
    let hop0_dname_owner = name("hop0.example.com.");
    let hop0_qname = name("sub.hop0.example.com.");
    let hop1_mid = name("sub.mid.example.com.");
    let hop0_dname = in_rr(
        &hop0_dname_owner,
        300,
        Rdata::Dname(name("mid.example.com.")),
    );
    let hop0_dname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &hop0_dname_owner,
        300,
        3,
        slice::from_ref(&hop0_dname),
    );
    let hop1_cname = in_rr(&hop1_mid, 300, Rdata::Cname(yx_qname));
    let hop1_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &hop1_mid,
        300,
        4,
        slice::from_ref(&hop1_cname),
    );
    let hop1_yx_answers = vec![
        hop0_dname,
        hop0_dname_sig,
        hop1_cname,
        hop1_cname_sig,
        yx_dname,
        yx_sig,
    ];
    let (hop1_any_rep, _) = run_machine(
        &h,
        hop0_qname.clone(),
        RecordType::Any,
        make_response(
            &hop0_qname,
            RecordType::Any,
            Rcode::YxDomain,
            hop1_yx_answers.clone(),
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        hop1_any_rep.status,
        SecurityStatus::Bogus(BogusReason::UnexpectedRcode(Rcode::YxDomain.raw_u16()))
    );
    let (hop1_a_rep, _) = run_machine(
        &h,
        hop0_qname.clone(),
        RecordType::A,
        make_response(
            &hop0_qname,
            RecordType::A,
            Rcode::YxDomain,
            hop1_yx_answers,
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        hop1_a_rep.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::YxDomain { dname_owner: yx_owner }
    ));
}

#[test]
fn validator_hardens_child_ds_responses_delegation_depth_and_parent_ds_ttl_clamping() {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");

    // 1. Child `ValidatedZoneKeys` TTL and `sig_remaining_secs` clamped by parent `DS` (`90s`).
    let qname = name("www.example.com.");
    let a_rr = in_rr(&qname, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 10)));
    let a_sig = h.sign(&ex_zone, &h.ex_zsk, &qname, 300, 3, slice::from_ref(&a_rr));
    let short_ds_exp = (h.now.seconds() as u32) + 90;
    let (ttl_report, _) = run_machine_with(
        &h,
        (qname.clone(), RecordType::A, DnsClass::In),
        make_response(
            &qname,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr, a_sig],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |name, rtype| {
            if *name == ex_zone && rtype == RecordType::Ds {
                h.ds_response_with_lifetime(&com, &h.com_zsk, &ex_zone, &h.ex_ksk, 90, short_ds_exp)
            } else {
                h.serve_subquery(name, rtype)
            }
        },
    );
    assert_secure_positive(&ttl_report.status, &qname, 300);
    let learned_ex = ttl_report
        .learned_zones
        .iter()
        .find(|u| u.zone == ex_zone)
        .expect("learned example.com.");
    match &learned_ex.trust {
        ZoneTrust::Secure(keys) => {
            assert_eq!(keys.ttl, 90);
            assert_eq!(keys.sig_remaining_secs, 90);
        }
        other => panic!("expected Secure example.com., got {other:?}"),
    }

    // 2. `max_chain_depth` counts signed delegations (`com.`, `example.com.` = 2), not labels.
    let deep_name = name("a.b.c.d.e.f.example.com.");
    let deep_a = in_rr(&deep_name, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 20)));
    let deep_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &deep_name,
        300,
        8,
        slice::from_ref(&deep_a),
    );
    let deep_msg = make_response(
        &deep_name,
        RecordType::A,
        Rcode::NoError,
        vec![deep_a, deep_sig],
        Vec::new(),
    );
    let (depth_ok, _) = run_machine_with(
        &h,
        (deep_name.clone(), RecordType::A, DnsClass::In),
        deep_msg.clone(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits {
            max_chain_depth: 2,
            ..ValidationLimits::default()
        },
        |n, t| h.serve_subquery(n, t),
    );
    assert_secure_positive(&depth_ok.status, &deep_name, 300);

    let (depth_exceeded, _) = run_machine_with(
        &h,
        (deep_name, RecordType::A, DnsClass::In),
        deep_msg,
        &ZoneTrustSnapshot::empty(),
        ValidationLimits {
            max_chain_depth: 1,
            ..ValidationLimits::default()
        },
        |n, t| h.serve_subquery(n, t),
    );
    assert_eq!(
        depth_exceeded.status,
        SecurityStatus::Bogus(BogusReason::ChainBudgetExceeded)
    );
}

#[test]
fn validator_hardens_child_ds_wildcard_nxdomain_and_dname_redirects() {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");

    // Wildcard `CNAME` in `DS` response without wildcard proof -> `InvalidWildcardProof`;
    // `NXDOMAIN` carrying `DS` -> `InvalidDsProof`.
    let target_com = name("target.com.");
    let query_target = name("www.target.com.");
    let stripped_target_msg = make_response(
        &query_target,
        RecordType::A,
        Rcode::NoError,
        vec![in_rr(
            &query_target,
            300,
            Rdata::A(Ipv4Addr::new(198, 51, 100, 7)),
        )],
        Vec::new(),
    );
    let wc_ds_cname = in_rr(&target_com, 300, Rdata::Cname(name("elsewhere.net.")));
    let wc_ds_cname_sig = h.sign(
        &com,
        &h.com_zsk,
        &target_com,
        300,
        1,
        slice::from_ref(&wc_ds_cname),
    );
    let (no_wc_proof_report, _) = run_machine_with(
        &h,
        (query_target.clone(), RecordType::A, DnsClass::In),
        stripped_target_msg.clone(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == target_com && t == RecordType::Ds {
                make_response(
                    &target_com,
                    RecordType::Ds,
                    Rcode::NoError,
                    vec![wc_ds_cname.clone(), wc_ds_cname_sig.clone()],
                    Vec::new(),
                )
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        no_wc_proof_report.status,
        SecurityStatus::Bogus(BogusReason::InvalidWildcardProof)
    );

    let (nx_ds_report, _) = run_machine_with(
        &h,
        (query_target, RecordType::A, DnsClass::In),
        stripped_target_msg,
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == target_com && t == RecordType::Ds {
                let mut ds_msg = h.ds_response(&com, &h.com_zsk, &target_com, &h.ex_ksk);
                ds_msg.header.rcode = Rcode::NxDomain;
                ds_msg
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        nx_ds_report.status,
        SecurityStatus::Bogus(BogusReason::InvalidDsProof)
    );

    // 4. Enclosing signed `DNAME` in `DS` response marks `InZone` on BOTH
    //    dangling-target `NXDOMAIN` AND overflowing-target `YXDOMAIN` (RFC 6672 §2.4).
    let dname_parent = name("old.example.com.");
    let dname_child = name("sub.old.example.com.");
    let ds_dname_rr = in_rr(&dname_parent, 300, Rdata::Dname(name("net.")));
    let ds_dname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &dname_parent,
        300,
        3,
        slice::from_ref(&ds_dname_rr),
    );
    let ds_synth_cname = in_rr(&dname_child, 0, Rdata::Cname(name("sub.net.")));
    let (dname_nx_ds, _) = run_machine_with(
        &h,
        (dname_child.clone(), RecordType::A, DnsClass::In),
        make_response(
            &dname_child,
            RecordType::A,
            Rcode::NoError,
            vec![in_rr(
                &dname_child,
                300,
                Rdata::A(Ipv4Addr::new(198, 51, 100, 8)),
            )],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == dname_parent && t == RecordType::Ds {
                h.in_zone_ds_response(&ex_zone, &h.ex_zsk, &dname_parent)
            } else if *n == dname_child && t == RecordType::Ds {
                make_response(
                    &dname_child,
                    RecordType::Ds,
                    Rcode::NxDomain,
                    vec![
                        ds_dname_rr.clone(),
                        ds_dname_sig.clone(),
                        ds_synth_cname.clone(),
                    ],
                    Vec::new(),
                )
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        dname_nx_ds.status,
        SecurityStatus::Bogus(BogusReason::MissingRrsig)
    );

    let yx_parent = name("yx.example.com.");
    let yx_short_child = name(&format!("{}.yx.example.com.", "y".repeat(40)));
    let yx_overflow_child = name(&format!("{}.yx.example.com.", "x".repeat(62)));
    let long_target = name(&format!(
        "{}.{}.{}.net.",
        "a".repeat(62),
        "b".repeat(62),
        "c".repeat(62)
    ));
    let yx_ds_dname = in_rr(&yx_parent, 300, Rdata::Dname(long_target));
    let yx_ds_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &yx_parent,
        300,
        3,
        slice::from_ref(&yx_ds_dname),
    );
    // Genuine >255-octet overflow (`63 + 194 = 257`) with `YXDOMAIN` proves
    // `InZone`, so unsigned `A` fails with `MissingRrsig`.
    let (dname_yx_ds, _) = run_machine_with(
        &h,
        (yx_overflow_child.clone(), RecordType::A, DnsClass::In),
        make_response(
            &yx_overflow_child,
            RecordType::A,
            Rcode::NoError,
            vec![in_rr(
                &yx_overflow_child,
                300,
                Rdata::A(Ipv4Addr::new(198, 51, 100, 9)),
            )],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == yx_parent && t == RecordType::Ds {
                h.in_zone_ds_response(&ex_zone, &h.ex_zsk, &yx_parent)
            } else if *n == yx_overflow_child && t == RecordType::Ds {
                make_response(
                    n,
                    RecordType::Ds,
                    Rcode::YxDomain,
                    vec![yx_ds_dname.clone(), yx_ds_sig.clone()],
                    Vec::new(),
                )
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        dname_yx_ds.status,
        SecurityStatus::Bogus(BogusReason::MissingRrsig)
    );

    // Non-overflowing (`41 + 194 = 235 <= 255`) `YXDOMAIN` DS response MUST be
    // rejected as `InvalidDsProof`.
    let (non_overflow_yx_ds, _) = run_machine_with(
        &h,
        (yx_short_child.clone(), RecordType::A, DnsClass::In),
        make_response(
            &yx_short_child,
            RecordType::A,
            Rcode::NoError,
            vec![in_rr(
                &yx_short_child,
                300,
                Rdata::A(Ipv4Addr::new(198, 51, 100, 9)),
            )],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == yx_parent && t == RecordType::Ds {
                h.in_zone_ds_response(&ex_zone, &h.ex_zsk, &yx_parent)
            } else if *n == yx_short_child && t == RecordType::Ds {
                make_response(
                    n,
                    RecordType::Ds,
                    Rcode::YxDomain,
                    vec![yx_ds_dname.clone(), yx_ds_sig.clone()],
                    Vec::new(),
                )
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        non_overflow_yx_ds.status,
        SecurityStatus::Bogus(BogusReason::InvalidDsProof)
    );
}

//= references/rfc/rfc4035.txt#section-5.3.2
//= type=test
//# When reconstructing the original NSEC RRset for the delegation from
//# the parent zone, the NSEC RRs MUST NOT be combined with NSEC RRs from
//# the child zone.  When reconstructing the original NSEC RRset for the
//# apex of the child zone, the NSEC RRs MUST NOT be combined with NSEC
//# RRs from the parent zone.
#[test]
fn validator_separates_parent_and_child_nsec_at_zone_cut_in_authority_and_answer() {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");
    let unsigned_zone = name("unsigned.com.");

    // 1. Authority child-apex half (RFC 4035 §5.3.2): `NOERROR/NODATA` for
    //    `example.com. TXT` requires `child_apex_nsec` (`SOA`) to verify cleanly
    //    even when an unsigned/foreign `parent_cut_nsec` (`!SOA`) shares the same owner!
    let parent_cut_nsec = in_rr(
        &ex_zone,
        250,
        Rdata::Nsec(NsecRecord::from_types(
            com.clone(),
            &[RecordType::Ns, RecordType::Ds, RecordType::Nsec],
        )),
    );
    let parent_cut_sig = h.sign(
        &com,
        &h.com_zsk,
        &ex_zone,
        250,
        2,
        slice::from_ref(&parent_cut_nsec),
    );
    let child_apex_nsec = in_rr(
        &ex_zone,
        250,
        Rdata::Nsec(NsecRecord::from_types(
            name("www.example.com."),
            &[
                RecordType::Soa,
                RecordType::Ns,
                RecordType::Dnskey,
                RecordType::Nsec,
            ],
        )),
    );
    let child_apex_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &ex_zone,
        250,
        2,
        slice::from_ref(&child_apex_nsec),
    );
    let (child_nodata_rep, _) = run_machine(
        &h,
        ex_zone.clone(),
        RecordType::Txt,
        make_response(
            &ex_zone,
            RecordType::Txt,
            Rcode::NoError,
            Vec::new(),
            vec![
                make_soa(&ex_zone),
                parent_cut_nsec.clone(),
                parent_cut_sig.clone(),
                child_apex_nsec.clone(),
                child_apex_sig.clone(),
            ],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        child_nodata_rep.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::NoData { final_name: ex_zone.clone() }
    ));

    // 2. Authority parent-delegation half (RFC 4035 §5.3.2): `DS(unsigned.com.)`
    //    Authority carries BOTH parent delegation NSEC (`NS !SOA !DS`, signed by `com.`)
    //    AND child apex NSEC (`SOA NS`) at `unsigned.com.` -> proves `UnsignedDelegation`!
    let parent_unsigned_nsec = in_rr(
        &unsigned_zone,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            com.clone(),
            &[RecordType::Ns, RecordType::Nsec],
        )),
    );
    let parent_unsigned_sig = h.sign(
        &com,
        &h.com_zsk,
        &unsigned_zone,
        300,
        2,
        slice::from_ref(&parent_unsigned_nsec),
    );
    let child_unsigned_apex_nsec = in_rr(
        &unsigned_zone,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            name("www.unsigned.com."),
            &[RecordType::Soa, RecordType::Ns, RecordType::Nsec],
        )),
    );
    let unsigned_leaf = name("www.unsigned.com.");
    let (parent_deleg_rep, _) = run_machine_with(
        &h,
        (unsigned_leaf.clone(), RecordType::A, DnsClass::In),
        make_response(
            &unsigned_leaf,
            RecordType::A,
            Rcode::NoError,
            vec![in_rr(
                &unsigned_leaf,
                300,
                Rdata::A(Ipv4Addr::new(198, 51, 100, 1)),
            )],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == unsigned_zone && t == RecordType::Ds {
                make_response(
                    &unsigned_zone,
                    RecordType::Ds,
                    Rcode::NoError,
                    Vec::new(),
                    vec![
                        make_soa(&com),
                        parent_unsigned_nsec.clone(),
                        parent_unsigned_sig.clone(),
                        child_unsigned_apex_nsec.clone(),
                    ],
                )
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        parent_deleg_rep.status,
        SecurityStatus::Insecure(InsecureReason::UnsignedDelegation)
    );
}

#[test]
fn validator_separates_parent_and_child_nsec_in_answer_and_allows_cname_coexistence() {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");
    let parent_cut_nsec = in_rr(
        &ex_zone,
        250,
        Rdata::Nsec(NsecRecord::from_types(
            com.clone(),
            &[RecordType::Ns, RecordType::Ds, RecordType::Nsec],
        )),
    );
    let parent_cut_sig = h.sign(
        &com,
        &h.com_zsk,
        &ex_zone,
        250,
        2,
        slice::from_ref(&parent_cut_nsec),
    );
    let child_apex_nsec = in_rr(
        &ex_zone,
        250,
        Rdata::Nsec(NsecRecord::from_types(
            name("www.example.com."),
            &[
                RecordType::Soa,
                RecordType::Ns,
                RecordType::Dnskey,
                RecordType::Nsec,
            ],
        )),
    );
    let child_apex_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &ex_zone,
        250,
        2,
        slice::from_ref(&child_apex_nsec),
    );

    // Positive Answer `QTYPE=NSEC` at zone cut (`example.com.`):
    // (a) Both parent & child NSECs validly signed -> `Secure`.
    let (both_signed_rep, _) = run_machine(
        &h,
        ex_zone.clone(),
        RecordType::Nsec,
        make_response(
            &ex_zone,
            RecordType::Nsec,
            Rcode::NoError,
            vec![
                parent_cut_nsec.clone(),
                parent_cut_sig.clone(),
                child_apex_nsec.clone(),
                child_apex_sig.clone(),
            ],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_secure_positive(&both_signed_rep.status, &ex_zone, 250);
    let mut warm_secure = ZoneTrustSnapshot::empty();
    for learned in both_signed_rep.learned_zones {
        warm_secure.insert(learned.zone, learned.class, learned.trust);
    }

    //    (b) Forged UNSIGNED child apex NSEC paired with valid signed parent NSEC (cold cache) -> `Bogus`!
    let (forged_child_rep, _) = run_machine(
        &h,
        ex_zone.clone(),
        RecordType::Nsec,
        make_response(
            &ex_zone,
            RecordType::Nsec,
            Rcode::NoError,
            vec![
                parent_cut_nsec.clone(),
                parent_cut_sig.clone(),
                child_apex_nsec.clone(),
            ],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        forged_child_rep.status,
        SecurityStatus::Bogus(BogusReason::SignerZoneMismatch)
    );

    //    (c) Forged UNSIGNED parent delegation NSEC paired with valid signed child NSEC (warm cache) -> `Bogus`!
    let (forged_parent_rep, _) = run_machine(
        &h,
        ex_zone.clone(),
        RecordType::Nsec,
        make_response(
            &ex_zone,
            RecordType::Nsec,
            Rcode::NoError,
            vec![parent_cut_nsec.clone(), child_apex_nsec, child_apex_sig],
            Vec::new(),
        ),
        &warm_secure,
    );
    assert_eq!(
        forged_parent_rep.status,
        SecurityStatus::Bogus(BogusReason::SignerZoneMismatch)
    );

    //    (d) Parent-only delegation NSEC (`RRSIG signer=com.`) is deterministically `Secure`
    //        across cold cache, warm `Secure` child cache, and warm `Insecure` child cache!
    let parent_only_msg = make_response(
        &ex_zone,
        RecordType::Nsec,
        Rcode::NoError,
        vec![parent_cut_nsec, parent_cut_sig],
        Vec::new(),
    );
    let mut warm_insecure = warm_secure.clone();
    warm_insecure.insert(
        ex_zone.clone(),
        DnsClass::In,
        ZoneTrust::Insecure {
            reason: InsecureReason::UnsignedDelegation,
            ttl: 300,
        },
    );
    for snap in [&ZoneTrustSnapshot::empty(), &warm_secure, &warm_insecure] {
        let (det_rep, _) = run_machine(
            &h,
            ex_zone.clone(),
            RecordType::Nsec,
            parent_only_msg.clone(),
            snap,
        );
        assert_secure_positive(&det_rep.status, &ex_zone, 250);
    }

    // 4. Positive `QTYPE=NSEC` coexisting with `CNAME` at same owner (RFC 4035 §2.5) -> `Secure`.
    let alias = name("alias.example.com.");
    let alias_nsec = in_rr(
        &alias,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            name("www.example.com."),
            &[RecordType::Cname, RecordType::Nsec, RecordType::Rrsig],
        )),
    );
    let alias_nsec_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &alias,
        300,
        3,
        slice::from_ref(&alias_nsec),
    );
    let alias_cname = in_rr(&alias, 300, Rdata::Cname(name("target.net.")));
    let (coexist_rep, _) = run_machine(
        &h,
        alias.clone(),
        RecordType::Nsec,
        make_response(
            &alias,
            RecordType::Nsec,
            Rcode::NoError,
            vec![alias_cname, alias_nsec, alias_nsec_sig],
            Vec::new(),
        ),
        &warm_secure,
    );
    assert_secure_positive(&coexist_rep.status, &alias, 300);
}

#[test]
fn validator_enforces_wildcard_answer_non_existence_proof() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let qname = name("foo.example.com.");
    let a_rr = in_rr(&qname, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 55)));
    let wc_sig = h.sign(&ex_zone, &h.ex_zsk, &qname, 300, 2, slice::from_ref(&a_rr));

    // Missing Authority wildcard proof -> `Bogus(InvalidWildcardProof)`.
    let (bad_wc, _) = run_machine(
        &h,
        qname.clone(),
        RecordType::A,
        make_response(
            &qname,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr.clone(), wc_sig.clone()],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        bad_wc.status,
        SecurityStatus::Bogus(BogusReason::InvalidWildcardProof)
    );

    // Valid Authority wildcard proof -> `Secure` with `wildcard_expanded = true`.
    let wc_nsec = in_rr(
        &name("*.example.com."),
        250,
        Rdata::Nsec(NsecRecord::from_types(
            name("z.example.com."),
            &[RecordType::A, RecordType::Nsec, RecordType::Rrsig],
        )),
    );
    let wc_nsec_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &name("*.example.com."),
        250,
        2,
        slice::from_ref(&wc_nsec),
    );
    let (ok_wc, _) = run_machine(
        &h,
        qname.clone(),
        RecordType::A,
        make_response(
            &qname,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr, wc_sig],
            vec![wc_nsec, wc_nsec_sig],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        ok_wc.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::Positive { canonical_name: qname }
                && r.wildcard_expanded
                && r.effective_ttl == 250
    ));
}

//= references/rfc/rfc6840.txt#section-4.2
//= type=test
//# When validating a response to QTYPE=*, all received RRsets that match
//# QNAME and QCLASS MUST be validated.  If any of those RRsets fail
//# validation, the answer is considered Bogus.  If there are no RRsets
//# matching QNAME and QCLASS, that fact MUST be validated according to
//# the rules in Section 5.4 of [RFC4035] (as clarified in this
//# document).
#[test]
fn validator_handles_qtype_any_positive_chased_cname_wildcard_cname_and_negative_proofs() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let qname = name("www.example.com.");

    // 1. Positive `QTYPE=ANY` (`A` + `TXT`): both signed -> `Secure`; one unsigned -> `Bogus`.
    let a_rr = in_rr(&qname, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 1)));
    let a_sig = h.sign(&ex_zone, &h.ex_zsk, &qname, 300, 3, slice::from_ref(&a_rr));
    let txt_rr = in_rr(
        &qname,
        200,
        Rdata::Unknown {
            rtype: RecordType::Txt,
            data: vec![2, b'o', b'k'],
        },
    );
    let txt_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &qname,
        200,
        3,
        slice::from_ref(&txt_rr),
    );
    let (ok_rep, _) = run_machine(
        &h,
        qname.clone(),
        RecordType::Any,
        make_response(
            &qname,
            RecordType::Any,
            Rcode::NoError,
            vec![a_rr.clone(), a_sig.clone(), txt_rr.clone(), txt_sig],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_secure_positive(&ok_rep.status, &qname, 200);

    let (bad_rep, _) = run_machine(
        &h,
        qname.clone(),
        RecordType::Any,
        make_response(
            &qname,
            RecordType::Any,
            Rcode::NoError,
            vec![a_rr, a_sig, txt_rr],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        bad_rep.status,
        SecurityStatus::Bogus(BogusReason::MissingRrsig)
    );

    // Empty-Answer `QTYPE=ANY` negative proofs (RFC 6840 §4.2):
    // (a) ENT `NOERROR/NODATA` -> `Secure(NoData)`.
    let ent_name = name("b.example.com.");
    let ent_nsec = in_rr(
        &ex_zone,
        220,
        Rdata::Nsec(NsecRecord::from_types(
            name("a.b.example.com."),
            &[RecordType::Soa, RecordType::Ns, RecordType::Nsec],
        )),
    );
    let ent_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &ex_zone,
        220,
        2,
        slice::from_ref(&ent_nsec),
    );
    let (any_ent_nodata, _) = run_machine(
        &h,
        ent_name.clone(),
        RecordType::Any,
        make_response(
            &ent_name,
            RecordType::Any,
            Rcode::NoError,
            Vec::new(),
            vec![make_soa(&ex_zone), ent_nsec, ent_sig],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        any_ent_nodata.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::NoData { final_name: ent_name }
    ));

    // (b) Non-ENT direct owner NSEC on `QTYPE=ANY` `NOERROR/NODATA` -> `Bogus(InvalidNodataProof)`.
    let www_nsec = in_rr(
        &qname,
        220,
        Rdata::Nsec(NsecRecord::from_types(
            ex_zone.clone(),
            &[RecordType::A, RecordType::Nsec, RecordType::Rrsig],
        )),
    );
    let www_nsec_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &qname,
        220,
        3,
        slice::from_ref(&www_nsec),
    );
    let (any_bad_nodata, _) = run_machine(
        &h,
        qname.clone(),
        RecordType::Any,
        make_response(
            &qname,
            RecordType::Any,
            Rcode::NoError,
            Vec::new(),
            vec![make_soa(&ex_zone), www_nsec, www_nsec_sig],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        any_bad_nodata.status,
        SecurityStatus::Bogus(BogusReason::InvalidNodataProof)
    );

    // (c) Empty-Answer `QTYPE=ANY` `NXDOMAIN` -> `Secure(NxDomain)`.
    let missing_target = name("missing.example.com.");
    let nx_nsec = in_rr(
        &ex_zone,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            ex_zone.clone(),
            &[RecordType::Soa, RecordType::Ns, RecordType::Nsec],
        )),
    );
    let nx_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &ex_zone,
        300,
        2,
        slice::from_ref(&nx_nsec),
    );
    let (any_nx, _) = run_machine(
        &h,
        missing_target.clone(),
        RecordType::Any,
        make_response(
            &missing_target,
            RecordType::Any,
            Rcode::NxDomain,
            Vec::new(),
            vec![make_soa(&ex_zone), nx_nsec, nx_sig],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        any_nx.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::NxDomain { final_name: missing_target }
    ));
}

#[test]
fn validator_handles_qtype_any_chased_and_wildcard_cname() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");

    // Chased `CNAME` at `QNAME` under `QTYPE=ANY`:
    // (a) unsigned target `A` smuggled alongside signed `CNAME` -> `Bogus(MissingRrsig)`.
    let alias = name("alias.example.com.");
    let target = name("www.example.com.");
    let cname_rr = in_rr(&alias, 300, Rdata::Cname(target.clone()));
    let cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &alias,
        300,
        3,
        slice::from_ref(&cname_rr),
    );
    let forged_target_a = in_rr(&target, 300, Rdata::A(Ipv4Addr::new(6, 6, 6, 6)));
    let (smuggled_rep, _) = run_machine(
        &h,
        alias.clone(),
        RecordType::Any,
        make_response(
            &alias,
            RecordType::Any,
            Rcode::NoError,
            vec![cname_rr, cname_sig, forged_target_a],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        smuggled_rep.status,
        SecurityStatus::Bogus(BogusReason::MissingRrsig)
    );

    // (b) `CNAME` at `QNAME` -> `NXDOMAIN` with signed NSEC -> `Secure(NxDomain)`.
    let missing_target = name("missing.example.com.");
    let cname_to_missing = in_rr(&alias, 300, Rdata::Cname(missing_target.clone()));
    let cname_to_missing_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &alias,
        300,
        3,
        slice::from_ref(&cname_to_missing),
    );
    let nx_nsec = in_rr(
        &ex_zone,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            ex_zone.clone(),
            &[RecordType::Soa, RecordType::Ns, RecordType::Nsec],
        )),
    );
    let nx_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &ex_zone,
        300,
        2,
        slice::from_ref(&nx_nsec),
    );
    let (cname_nx_rep, _) = run_machine(
        &h,
        alias.clone(),
        RecordType::Any,
        make_response(
            &alias,
            RecordType::Any,
            Rcode::NxDomain,
            vec![cname_to_missing, cname_to_missing_sig],
            vec![make_soa(&ex_zone), nx_nsec, nx_sig],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        cname_nx_rep.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::NxDomain { final_name: missing_target }
    ));

    // (c) Wildcard `CNAME` at `QNAME` under `QTYPE=ANY` with wildcard proof NSEC
    //     (no SOA, no target records) -> stays at `QNAME` (`Secure(Positive)`).
    let wc_q = name("foo.example.com.");
    let wc_cname = in_rr(&wc_q, 300, Rdata::Cname(name("bar.example.com.")));
    let wc_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &wc_q,
        300,
        2,
        slice::from_ref(&wc_cname),
    );
    let wc_nsec = in_rr(
        &name("*.example.com."),
        250,
        Rdata::Nsec(NsecRecord::from_types(
            name("z.example.com."),
            &[RecordType::Cname, RecordType::Nsec, RecordType::Rrsig],
        )),
    );
    let wc_nsec_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &name("*.example.com."),
        250,
        2,
        slice::from_ref(&wc_nsec),
    );
    let (wc_any_rep, _) = run_machine(
        &h,
        wc_q.clone(),
        RecordType::Any,
        make_response(
            &wc_q,
            RecordType::Any,
            Rcode::NoError,
            vec![wc_cname, wc_cname_sig],
            vec![wc_nsec, wc_nsec_sig],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        wc_any_rep.status,
        SecurityStatus::Secure(ref r)
            if r.wildcard_expanded
                && r.kind == ValidatedAnswerKind::Positive { canonical_name: wc_q }
    ));
}

#[test]
fn validator_end_to_end_nsec_nxdomain_and_nodata() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let www = name("www.example.com.");
    let missing = name("missing.example.com.");

    // 1. `Secure(NxDomain)` with `effective_ttl` and `min_sig_remaining_secs`.
    let nx_nsec = in_rr(
        &ex_zone,
        180,
        Rdata::Nsec(NsecRecord::from_types(
            ex_zone.clone(),
            &[RecordType::Soa, RecordType::Ns, RecordType::Nsec],
        )),
    );
    let nx_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &ex_zone,
        180,
        2,
        slice::from_ref(&nx_nsec),
    );
    let (nx_rep, _) = run_machine(
        &h,
        missing.clone(),
        RecordType::A,
        make_response(
            &missing,
            RecordType::A,
            Rcode::NxDomain,
            Vec::new(),
            vec![make_soa(&ex_zone), nx_nsec, nx_sig],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    match nx_rep.status {
        SecurityStatus::Secure(resp) => {
            assert_eq!(
                resp.kind,
                ValidatedAnswerKind::NxDomain {
                    final_name: missing
                }
            );
            assert_eq!(resp.effective_ttl, 180);
            assert_eq!(
                resp.min_sig_remaining_secs,
                h.expiration - (h.now.seconds() as u32)
            );
        }
        other => panic!("expected Secure(NxDomain), got {other:?}"),
    }

    // 2. `Secure(NoData)` and missing-Authority `Bogus(InvalidNodataProof)`.
    let nodata_nsec = in_rr(
        &www,
        240,
        Rdata::Nsec(NsecRecord::from_types(
            ex_zone.clone(),
            &[RecordType::A, RecordType::Nsec, RecordType::Rrsig],
        )),
    );
    let nodata_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &www,
        240,
        3,
        slice::from_ref(&nodata_nsec),
    );
    let (nodata_rep, _) = run_machine(
        &h,
        www.clone(),
        RecordType::Aaaa,
        make_response(
            &www,
            RecordType::Aaaa,
            Rcode::NoError,
            Vec::new(),
            vec![make_soa(&ex_zone), nodata_nsec, nodata_sig],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        nodata_rep.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::NoData { final_name: www.clone() }
                && r.effective_ttl == 240
    ));

    let (bad_nodata_rep, _) = run_machine(
        &h,
        www.clone(),
        RecordType::Aaaa,
        make_response(
            &www,
            RecordType::Aaaa,
            Rcode::NoError,
            Vec::new(),
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        bad_nodata_rep.status,
        SecurityStatus::Bogus(BogusReason::InvalidNodataProof)
    );
}

#[test]
fn validator_end_to_end_opt_out_unsupported_ds_and_direct_ds() {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");

    // `Insecure(Nsec3OptOut)` + Opt-Out wildcard CNAME DS clamping learned TTL to `45s`.
    let salt = decode_hex("aabb");
    let mut b = Nsec3HashBudget::default();
    let h_ex = nsec3_hash(&MOCK_CRYPTO, &ex_zone, &salt, 1, &mut b).unwrap();
    let optout_owner = make_nsec3_owner(&ex_zone, &h_ex);
    let optout_nsec3 = in_rr(
        &optout_owner,
        45,
        Rdata::Nsec3(make_nsec3_record(
            NSEC3_HASH_SHA1,
            NSEC3_FLAG_OPT_OUT,
            1,
            salt,
            h_ex.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        )),
    );
    let optout_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &optout_owner,
        45,
        3,
        slice::from_ref(&optout_nsec3),
    );
    let (optout_rep, _) = run_machine(
        &h,
        name("optout.example.com."),
        RecordType::A,
        make_response(
            &name("optout.example.com."),
            RecordType::A,
            Rcode::NxDomain,
            Vec::new(),
            vec![make_soa(&ex_zone), optout_nsec3.clone(), optout_sig.clone()],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        optout_rep.status,
        SecurityStatus::Insecure(InsecureReason::Nsec3OptOut)
    );

    let sub_ex = name("sub.example.com.");
    let leaf_sub_ex = name("leaf.sub.example.com.");
    let wc_ds_cname = in_rr(&sub_ex, 3600, Rdata::Cname(name("other.net.")));
    let wc_ds_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &sub_ex,
        3600,
        2,
        slice::from_ref(&wc_ds_cname),
    );
    let (optout_ds_rep, _) = run_machine_with(
        &h,
        (leaf_sub_ex.clone(), RecordType::A, DnsClass::In),
        make_response(
            &leaf_sub_ex,
            RecordType::A,
            Rcode::NoError,
            vec![in_rr(
                &leaf_sub_ex,
                60,
                Rdata::A(Ipv4Addr::new(198, 51, 100, 5)),
            )],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == sub_ex && t == RecordType::Ds {
                make_response(
                    &sub_ex,
                    RecordType::Ds,
                    Rcode::NoError,
                    vec![wc_ds_cname.clone(), wc_ds_cname_sig.clone()],
                    vec![optout_nsec3.clone(), optout_sig.clone()],
                )
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        optout_ds_rep.status,
        SecurityStatus::Insecure(InsecureReason::UnsignedDelegation)
    );
    assert!(optout_ds_rep.learned_zones.iter().any(|u| {
        u.zone == sub_ex
            && u.class == DnsClass::In
            && u.trust
                == ZoneTrust::Insecure {
                    reason: InsecureReason::UnsignedDelegation,
                    ttl: 45,
                }
    }));

    // 4. `Insecure(UnsupportedAlgorithmOrDigest)` when DS only signals Ed448 (alg 16).
    let alg16_zone = name("alg16.com.");
    let alg16_ds = in_rr(
        &alg16_zone,
        500,
        Rdata::Ds(DsRecord {
            key_tag: 42,
            algorithm: 16,
            digest_type: DS_DIGEST_SHA256,
            digest: vec![0x12; 32],
        }),
    );
    let alg16_ds_sig = h.sign(
        &com,
        &h.com_zsk,
        &alg16_zone,
        500,
        2,
        slice::from_ref(&alg16_ds),
    );
    let alg16_host = name("www.alg16.com.");
    let (alg16_rep, _) = run_machine_with(
        &h,
        (alg16_host.clone(), RecordType::A, DnsClass::In),
        make_response(
            &alg16_host,
            RecordType::A,
            Rcode::NoError,
            vec![in_rr(
                &alg16_host,
                60,
                Rdata::A(Ipv4Addr::new(198, 51, 100, 6)),
            )],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == alg16_zone && t == RecordType::Ds {
                make_response(
                    &alg16_zone,
                    RecordType::Ds,
                    Rcode::NoError,
                    vec![alg16_ds.clone(), alg16_ds_sig.clone()],
                    Vec::new(),
                )
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        alg16_rep.status,
        SecurityStatus::Insecure(InsecureReason::UnsupportedAlgorithmOrDigest)
    );

    // 5. Direct `QTYPE=DS` validates against parent zone (`com.`).
    let (ds_rep, _) = run_machine(
        &h,
        ex_zone.clone(),
        RecordType::Ds,
        h.ds_response(&com, &h.com_zsk, &ex_zone, &h.ex_ksk),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        ds_rep.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::Positive { canonical_name: ex_zone }
    ));
}

#[test]
fn validator_reevaluates_denial_inception_on_clock_advance() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");

    // Advancing wall clock across `step()` re-evaluates Authority NSEC
    // inception instead of reusing a stale `last_optimistic_failure`.
    let future_inc = (h.now.seconds() as u32) + 5;
    let missing = name("foo.example.com.");
    let future_nx_nsec = in_rr(
        &ex_zone,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            ex_zone.clone(),
            &[RecordType::Soa, RecordType::Ns, RecordType::Nsec],
        )),
    );
    let future_nx_sig = sign_rrset_mock(
        MockSignParams {
            zone: &ex_zone,
            key: &h.ex_zsk,
            owner: &ex_zone,
            orig_ttl: 300,
            rrsig_ttl: 300,
            labels: 2,
            inception: future_inc,
            expiration: h.expiration,
        },
        slice::from_ref(&future_nx_nsec),
    );
    let mut clock_machine = DnssecValidatorMachine::start(
        missing.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &missing,
            RecordType::A,
            Rcode::NxDomain,
            Vec::new(),
            vec![make_soa(&ex_zone), future_nx_nsec, future_nx_sig],
        ),
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
    );
    let mut current_now = h.now;
    let clock_report = loop {
        match clock_machine.step(current_now, &MOCK_CRYPTO) {
            DnssecAction::Finished(report) => break report,
            DnssecAction::Query { name: qn, rtype } => {
                if qn == missing && rtype == RecordType::Ds {
                    current_now = UnixTime::from_secs(i64::from(future_inc));
                }
                let reply = h.serve_subquery(&qn, rtype);
                clock_machine.on_response(&qn, rtype, &reply, current_now, &MOCK_CRYPTO);
            }
        }
    };
    assert!(matches!(
        clock_report.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::NxDomain { final_name: missing }
                && r.effective_ttl == 300
                && !r.wildcard_expanded
    ));
}

#[test]
fn validator_isolates_query_classes_and_rejects_invalid_headers_and_chains() {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");
    let www = name("www.example.com.");
    let empty_msg = make_response(&www, RecordType::A, Rcode::NoError, Vec::new(), Vec::new());

    let (any_class_rep, _) = run_machine_with(
        &h,
        (www.clone(), RecordType::A, DnsClass::Any),
        empty_msg.clone(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| h.serve_subquery(n, t),
    );
    assert_eq!(
        any_class_rep.status,
        SecurityStatus::Bogus(BogusReason::UnsignableQueryClass(DnsClass::Any.to_u16()))
    );

    let mut in_only_snapshot = ZoneTrustSnapshot::empty();
    in_only_snapshot.insert(
        Name::root(),
        DnsClass::In,
        ZoneTrust::Insecure {
            reason: InsecureReason::UnsignedDelegation,
            ttl: 60,
        },
    );
    let (ch_rep, _) = run_machine_with(
        &h,
        (www.clone(), RecordType::Txt, DnsClass::Ch),
        make_response(
            &www,
            RecordType::Txt,
            Rcode::NoError,
            Vec::new(),
            Vec::new(),
        ),
        &in_only_snapshot,
        ValidationLimits::default(),
        |n, t| h.serve_subquery(n, t),
    );
    assert_eq!(
        ch_rep.status,
        SecurityStatus::Insecure(InsecureReason::NoTrustAnchor)
    );

    let (sf_rep, _) = run_machine(
        &h,
        www.clone(),
        RecordType::A,
        make_response(&www, RecordType::A, Rcode::ServFail, Vec::new(), Vec::new()),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        sf_rep.status,
        SecurityStatus::Bogus(BogusReason::UnexpectedRcode(Rcode::ServFail.raw_u16()))
    );

    let (rrsig_q_rep, _) = run_machine(
        &h,
        www.clone(),
        RecordType::Rrsig,
        make_response(
            &www,
            RecordType::Rrsig,
            Rcode::NoError,
            Vec::new(),
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        rrsig_q_rep.status,
        SecurityStatus::Bogus(BogusReason::UnsignableQueryType(RecordType::Rrsig.to_u16()))
    );

    let mut tc_msg = empty_msg;
    tc_msg.header.tc = true;
    let (tc_rep, _) = run_machine(
        &h,
        www.clone(),
        RecordType::A,
        tc_msg,
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        tc_rep.status,
        SecurityStatus::Bogus(BogusReason::TruncatedMessage)
    );

    let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 1)));
    let a_sig = h.sign(&ex_zone, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr));
    let (contra_rep, _) = run_machine(
        &h,
        www.clone(),
        RecordType::A,
        make_response(
            &www,
            RecordType::A,
            Rcode::NxDomain,
            vec![a_rr.clone(), a_sig],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        contra_rep.status,
        SecurityStatus::Bogus(BogusReason::InvalidNxdomainProof)
    );

    let loop_cname = in_rr(&www, 60, Rdata::Cname(www.clone()));
    let (loop_rep, _) = run_machine(
        &h,
        www.clone(),
        RecordType::A,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![loop_cname],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        loop_rep.status,
        SecurityStatus::Bogus(BogusReason::InvalidCnameChain)
    );

    let wrong_signer_sig = h.sign(&com, &h.com_zsk, &www, 60, 3, slice::from_ref(&a_rr));
    let mut mismatch_budget = RrsigBudget::default();
    let mut mismatch_ctx = VerifyCtx::new(h.now, &MOCK_CRYPTO, &mut mismatch_budget);
    assert_eq!(
        verify_rrset_signatures(
            RrsetTarget {
                owner: &www,
                class: DnsClass::In,
                rtype: RecordType::A,
            },
            &[&a_rr],
            slice::from_ref(&wrong_signer_sig),
            &ex_zone,
            slice::from_ref(&h.ex_zsk),
            WildcardPolicy::Allow,
            &mut mismatch_ctx,
        ),
        RrsigVerifyOutcome::Bogus(BogusReason::SignerZoneMismatch)
    );
}

#[test]
fn validator_enforces_subquery_protocol_and_budget_guards() {
    let h = MockHierarchy::new();
    let www = name("www.example.com.");
    let empty_msg = make_response(&www, RecordType::A, Rcode::NoError, Vec::new(), Vec::new());

    let (tight_sub_rep, _) = run_machine_with(
        &h,
        (www.clone(), RecordType::A, DnsClass::In),
        empty_msg.clone(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits {
            max_subqueries: 1,
            ..ValidationLimits::default()
        },
        |n, t| h.serve_subquery(n, t),
    );
    assert_eq!(
        tight_sub_rep.status,
        SecurityStatus::Bogus(BogusReason::ChainBudgetExceeded)
    );

    let mut unexp_machine = DnssecValidatorMachine::start(
        www.clone(),
        RecordType::A,
        DnsClass::In,
        empty_msg.clone(),
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
    );
    assert_eq!(
        unexp_machine.step(h.now, &MOCK_CRYPTO),
        DnssecAction::Query {
            name: Name::root(),
            rtype: RecordType::Dnskey,
        }
    );
    unexp_machine.on_response(
        &name("wrong.example."),
        RecordType::Ds,
        &make_response(
            &name("wrong.example."),
            RecordType::Ds,
            Rcode::NoError,
            Vec::new(),
            Vec::new(),
        ),
        h.now,
        &MOCK_CRYPTO,
    );
    assert!(matches!(
        unexp_machine.step(h.now, &MOCK_CRYPTO),
        DnssecAction::Finished(ref r)
            if r.status == SecurityStatus::Bogus(BogusReason::UnexpectedSubqueryResponse)
    ));

    let mut fail_machine = DnssecValidatorMachine::start(
        www,
        RecordType::A,
        DnsClass::In,
        empty_msg,
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
    );
    assert_eq!(
        fail_machine.step(h.now, &MOCK_CRYPTO),
        DnssecAction::Query {
            name: Name::root(),
            rtype: RecordType::Dnskey,
        }
    );
    fail_machine.on_subquery_failed();
    assert!(matches!(
        fail_machine.step(h.now, &MOCK_CRYPTO),
        DnssecAction::Finished(ref r)
            if r.status == SecurityStatus::Bogus(BogusReason::DnskeyAuthenticationFailed)
    ));
}

#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
#[test]
fn fuzz_harness_replays_all_committed_dnssec_seeds() {
    let seeds_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/seeds/fuzz_dnssec_validator");
    let mut entries: Vec<_> = std::fs::read_dir(&seeds_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file())
        .collect();
    entries.sort();
    assert!(entries.len() >= 3, "expected committed DNSSEC fuzz seeds");

    for path in &entries {
        let bytes = std::fs::read(path).unwrap();
        crate::dns::dnssec::fuzz_harness::check_dnssec_helpers(&bytes).unwrap_or_else(|err| {
            panic!(
                "seed `{}` failed check_dnssec_helpers: {err}",
                path.display()
            );
        });
        crate::dns::dnssec::fuzz_harness::check_dnssec_validator_wire(&bytes).unwrap_or_else(
            |err| {
                panic!(
                    "seed `{}` failed check_dnssec_validator_wire: {err}",
                    path.display()
                );
            },
        );
    }
}
