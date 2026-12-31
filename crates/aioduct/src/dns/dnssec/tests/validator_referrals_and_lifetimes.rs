use std::sync::Arc;

use super::*;

#[test]
fn validator_rejects_resilient_malformed_unknown_answer_and_ds_records() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let www = name("www.example.com.");

    // Resilient-decoded malformed `Rdata::Unknown { rtype: Nsec }` with zero
    // RRSIGs and empty trust anchors MUST fail closed (`OpaqueKnownRdata`).
    let malformed_nsec = in_rr(
        &www,
        300,
        Rdata::Unknown {
            rtype: RecordType::Nsec,
            data: vec![0x00],
        },
    );
    for qtype in [RecordType::Nsec, RecordType::Any] {
        let mut machine = DnssecValidatorMachine::start(
            www.clone(),
            qtype,
            DnsClass::In,
            make_response(
                &www,
                qtype,
                Rcode::NoError,
                vec![malformed_nsec.clone()],
                Vec::new(),
            ),
            TrustAnchorStore::empty(),
            &ZoneTrustSnapshot::empty(),
            ValidationLimits::default(),
        );
        let DnssecAction::Finished(report) = machine.step(h.now, &MOCK_CRYPTO) else {
            panic!("expected immediate Bogus termination");
        };
        assert_eq!(
            report.status,
            SecurityStatus::Bogus(BogusReason::CanonicalizationFailed(
                DnsWireKind::OpaqueKnownRdata {
                    rtype: RecordType::Nsec.to_u16()
                }
            ))
        );
    }

    // Valid signed NSEC + injected malformed `Rdata::Unknown { rtype: Nsec }` at same owner.
    let valid_nsec = in_rr(
        &www,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            name("z.example.com."),
            &[RecordType::A, RecordType::Nsec],
        )),
    );
    let valid_nsec_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &www,
        300,
        3,
        slice::from_ref(&valid_nsec),
    );
    let (mixed_nsec_rep, _) = run_machine(
        &h,
        www.clone(),
        RecordType::Nsec,
        make_response(
            &www,
            RecordType::Nsec,
            Rcode::NoError,
            vec![valid_nsec, valid_nsec_sig, malformed_nsec],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        mixed_nsec_rep.status,
        SecurityStatus::Bogus(BogusReason::CanonicalizationFailed(
            DnsWireKind::OpaqueKnownRdata {
                rtype: RecordType::Nsec.to_u16()
            }
        ))
    );

    // Resilient-decoded `Rdata::Unknown { rtype: Cname | Dname }` in Answer fails closed.
    let malformed_cname = in_rr(
        &www,
        300,
        Rdata::Unknown {
            rtype: RecordType::Cname,
            data: vec![0xFF],
        },
    );
    let (bad_cname_rep, _) = run_machine(
        &h,
        www.clone(),
        RecordType::A,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![malformed_cname],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        bad_cname_rep.status,
        SecurityStatus::Bogus(BogusReason::CanonicalizationFailed(
            DnsWireKind::OpaqueKnownRdata {
                rtype: RecordType::Cname.to_u16()
            }
        ))
    );

    let malformed_dname = in_rr(
        &ex_zone,
        300,
        Rdata::Unknown {
            rtype: RecordType::Dname,
            data: vec![0xFF],
        },
    );
    let (bad_dname_rep, _) = run_machine(
        &h,
        www.clone(),
        RecordType::A,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![malformed_dname],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        bad_dname_rep.status,
        SecurityStatus::Bogus(BogusReason::CanonicalizationFailed(
            DnsWireKind::OpaqueKnownRdata {
                rtype: RecordType::Dname.to_u16()
            }
        ))
    );

    // Resilient-decoded `Rdata::Unknown { rtype: Ds }` injected alongside valid DS fails closed.
    let com = name("com.");
    let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 1)));
    let a_sig = h.sign(&ex_zone, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr));
    let (bad_ds_rep, _) = run_machine_with(
        &h,
        (www, RecordType::A, DnsClass::In),
        make_response(
            &name("www.example.com."),
            RecordType::A,
            Rcode::NoError,
            vec![a_rr, a_sig],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == ex_zone && t == RecordType::Ds {
                let mut msg = h.ds_response(&com, &h.com_zsk, &ex_zone, &h.ex_ksk);
                msg.answers.push(in_rr(
                    &ex_zone,
                    300,
                    Rdata::Unknown {
                        rtype: RecordType::Ds,
                        data: vec![0x00],
                    },
                ));
                msg
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        bad_ds_rep.status,
        SecurityStatus::Bogus(BogusReason::CanonicalizationFailed(
            DnsWireKind::OpaqueKnownRdata {
                rtype: RecordType::Ds.to_u16()
            }
        ))
    );
}

#[test]
fn validator_rejects_resilient_malformed_authority_nsec_and_unsigned_sibling_covering_nsec() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let missing = name("missing.example.com.");

    // Resilient-decoded `Rdata::Unknown { rtype: Nsec | Nsec3 }` in Authority
    // alongside a valid signed denial RRset MUST fail closed (`OpaqueKnownRdata`).
    let valid_nx = in_rr(
        &ex_zone,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            ex_zone.clone(),
            &[RecordType::Soa, RecordType::Ns, RecordType::Nsec],
        )),
    );
    let valid_nx_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &ex_zone,
        300,
        2,
        slice::from_ref(&valid_nx),
    );
    for malformed_type in [RecordType::Nsec, RecordType::Nsec3] {
        let malformed = in_rr(
            &ex_zone,
            300,
            Rdata::Unknown {
                rtype: malformed_type,
                data: vec![0x00],
            },
        );
        let (rep, _) = run_machine(
            &h,
            missing.clone(),
            RecordType::A,
            make_response(
                &missing,
                RecordType::A,
                Rcode::NxDomain,
                Vec::new(),
                vec![
                    make_soa(&ex_zone),
                    valid_nx.clone(),
                    valid_nx_sig.clone(),
                    malformed,
                ],
            ),
            &ZoneTrustSnapshot::empty(),
        );
        assert_eq!(
            rep.status,
            SecurityStatus::Bogus(BogusReason::CanonicalizationFailed(
                DnsWireKind::OpaqueKnownRdata {
                    rtype: malformed_type.to_u16()
                }
            ))
        );
    }

    // SOA-less `CNAME` reply carrying an unsigned covering sibling `NSEC`
    // (`a.example.com. NSEC z.example.com.`) MUST fail closed as `InvalidNodataProof`
    // rather than bypassing `VerifyNegative` as `CnameReferral`.
    let alias = name("alias.example.com.");
    let target = name("target.example.com.");
    let cname_rr = in_rr(&alias, 300, Rdata::Cname(target.clone()));
    let cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &alias,
        300,
        3,
        slice::from_ref(&cname_rr),
    );
    let unsigned_sibling_nsec = in_rr(
        &name("a.example.com."),
        300,
        Rdata::Nsec(NsecRecord::from_types(
            name("z.example.com."),
            &[RecordType::A, RecordType::Nsec],
        )),
    );
    let (sibling_rep, _) = run_machine(
        &h,
        alias.clone(),
        RecordType::A,
        make_response(
            &alias,
            RecordType::A,
            Rcode::NoError,
            vec![cname_rr.clone(), cname_sig.clone()],
            vec![unsigned_sibling_nsec],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        sibling_rep.status,
        SecurityStatus::Bogus(BogusReason::InvalidNodataProof)
    );

    // SOA-less `CNAME` reply carrying a resilient-decoded malformed Authority
    // `NSEC` without `RRSIG` MUST also invoke `VerifyNegative` and fail closed.
    let (malformed_ref_rep, _) = run_machine(
        &h,
        alias.clone(),
        RecordType::A,
        make_response(
            &alias,
            RecordType::A,
            Rcode::NoError,
            vec![cname_rr, cname_sig],
            vec![in_rr(
                &target,
                300,
                Rdata::Unknown {
                    rtype: RecordType::Nsec,
                    data: vec![0x00],
                },
            )],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        malformed_ref_rep.status,
        SecurityStatus::Bogus(BogusReason::CanonicalizationFailed(
            DnsWireKind::OpaqueKnownRdata {
                rtype: RecordType::Nsec.to_u16()
            }
        ))
    );
}

#[test]
fn validator_yxdomain_rejects_qtype_cname_non_overflowing_dname_hop_and_honors_edns_rcode() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");

    // RFC 6672 §3.1 / RFC 1034 §4.3.2 Step 3A: `QTYPE=CNAME` with hop-0
    // non-overflowing `DNAME` -> hop-1 overflowing `DNAME` MUST be rejected as
    // `UnexpectedRcode(6)`, while `QTYPE=A` and `QTYPE=ANY` succeed.
    let long_target = name(&format!(
        "{}.{}.{}.net.",
        "a".repeat(62),
        "b".repeat(62),
        "c".repeat(62)
    ));
    let hop0_owner = name("hop0.example.com.");
    let hop1_owner = name("yx.example.com.");
    let qname = name(&format!(
        "{}.{}.hop0.example.com.",
        "x".repeat(40),
        "y".repeat(40)
    ));
    let hop0_dname = in_rr(&hop0_owner, 300, Rdata::Dname(hop1_owner.clone()));
    let hop0_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &hop0_owner,
        300,
        3,
        slice::from_ref(&hop0_dname),
    );
    let hop1_dname = in_rr(&hop1_owner, 300, Rdata::Dname(long_target));
    let hop1_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &hop1_owner,
        300,
        3,
        slice::from_ref(&hop1_dname),
    );
    let answers = vec![hop0_dname, hop0_sig, hop1_dname, hop1_sig];

    let (cname_yx, _) = run_machine(
        &h,
        qname.clone(),
        RecordType::Cname,
        make_response(
            &qname,
            RecordType::Cname,
            Rcode::YxDomain,
            answers.clone(),
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        cname_yx.status,
        SecurityStatus::Bogus(BogusReason::UnexpectedRcode(Rcode::YxDomain.raw_u16()))
    );

    for qtype in [RecordType::A, RecordType::Any] {
        let (ok_yx, _) = run_machine(
            &h,
            qname.clone(),
            qtype,
            make_response(&qname, qtype, Rcode::YxDomain, answers.clone(), Vec::new()),
            &ZoneTrustSnapshot::empty(),
        );
        assert!(matches!(
            ok_yx.status,
            SecurityStatus::Secure(ref r)
                if r.kind == ValidatedAnswerKind::YxDomain { dname_owner: hop1_owner.clone() }
                    && r.effective_ttl == 300
        ));
    }

    // EDNS0 `extended_rcode` on structurally constructed message (`BADVERS = 16`).
    let mut badvers_msg = make_response(
        &name("www.example.com."),
        RecordType::A,
        Rcode::NoError,
        Vec::new(),
        Vec::new(),
    );
    badvers_msg.edns = Some(OptRecord {
        udp_payload_size: 1232,
        extended_rcode: 1,
        version: 0,
        dnssec_ok: true,
        z: 0,
        options: Vec::new(),
    });
    let (badvers_rep, _) = run_machine(
        &h,
        name("www.example.com."),
        RecordType::A,
        badvers_msg,
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        badvers_rep.status,
        SecurityStatus::Bogus(BogusReason::UnexpectedRcode(16))
    );
}

#[test]
fn validator_negative_referral_rejects_unauthenticated_ns_and_garbage_wildcard_and_accepts_soa_less_nodata()
 {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let alias = name("alias.example.com.");
    let target = name("target.example.com.");

    let exact_cname = in_rr(&alias, 300, Rdata::Cname(target.clone()));
    let exact_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &alias,
        300,
        3,
        slice::from_ref(&exact_cname),
    );
    let bogus_nodata_nsec = in_rr(
        &target,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            name("z.example.com."),
            &[RecordType::A, RecordType::Nsec],
        )),
    );
    let bogus_nodata_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &target,
        300,
        3,
        slice::from_ref(&bogus_nodata_nsec),
    );

    // Unsigned `. NS` injected into SOA-less bogus NODATA MUST NOT suppress
    // negative-proof verification.
    let injected_root_ns = in_rr(&Name::root(), 300, Rdata::Ns(name("a.root-servers.net.")));
    let (ns_attack_rep, _) = run_machine(
        &h,
        alias.clone(),
        RecordType::A,
        make_response(
            &alias,
            RecordType::A,
            Rcode::NoError,
            vec![exact_cname.clone(), exact_cname_sig.clone()],
            vec![
                injected_root_ns,
                bogus_nodata_nsec.clone(),
                bogus_nodata_sig.clone(),
            ],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        ns_attack_rep.status,
        SecurityStatus::Bogus(BogusReason::InvalidNodataProof)
    );

    // Garbage wildcard RRSIG (`labels=0, signer="."`) injected alongside valid
    // exact `RRSIG(CNAME)` MUST NOT suppress negative-proof verification.
    let garbage_wc_sig = in_rr(
        &alias,
        300,
        Rdata::Rrsig(RrsigRecord {
            type_covered: RecordType::Cname,
            algorithm: DNSSEC_ALG_ED25519,
            labels: 0,
            orig_ttl: 300,
            expiration: h.expiration,
            inception: h.inception,
            key_tag: 1,
            signer_name: Name::root(),
            signature: vec![0xDE; 32],
        }),
    );
    let (wc_sig_attack_rep, _) = run_machine(
        &h,
        alias,
        RecordType::A,
        make_response(
            &name("alias.example.com."),
            RecordType::A,
            Rcode::NoError,
            vec![exact_cname, exact_cname_sig, garbage_wc_sig],
            vec![bogus_nodata_nsec, bogus_nodata_sig],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        wc_sig_attack_rep.status,
        SecurityStatus::Bogus(BogusReason::InvalidNodataProof)
    );

    // Genuine wildcard `CNAME` + SOA-less Authority carrying both the wildcard
    // proof NSEC and a valid direct NODATA NSEC for `target` -> `Secure(NoData)`.
    let wc_owner = name("foo.example.com.");
    let wc_cname = in_rr(&wc_owner, 300, Rdata::Cname(target.clone()));
    let wc_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &wc_owner,
        300,
        2,
        slice::from_ref(&wc_cname),
    );
    let wc_proof_nsec = in_rr(
        &name("*.example.com."),
        300,
        Rdata::Nsec(NsecRecord::from_types(
            target.clone(),
            &[RecordType::Cname, RecordType::Nsec],
        )),
    );
    let wc_proof_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &name("*.example.com."),
        300,
        2,
        slice::from_ref(&wc_proof_nsec),
    );
    let target_nodata_nsec = in_rr(
        &target,
        240,
        Rdata::Nsec(NsecRecord::from_types(
            name("z.example.com."),
            &[RecordType::Txt, RecordType::Nsec],
        )),
    );
    let target_nodata_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &target,
        240,
        3,
        slice::from_ref(&target_nodata_nsec),
    );
    let (wc_nodata_rep, _) = run_machine(
        &h,
        wc_owner.clone(),
        RecordType::A,
        make_response(
            &wc_owner,
            RecordType::A,
            Rcode::NoError,
            vec![wc_cname, wc_cname_sig],
            vec![
                wc_proof_nsec,
                wc_proof_sig,
                target_nodata_nsec,
                target_nodata_sig,
            ],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        wc_nodata_rep.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::NoData { final_name: target }
                && r.wildcard_expanded
                && r.effective_ttl == 240
    ));
}

#[test]
fn validator_wildcard_cname_does_not_excuse_unconsumed_bogus_authority_denials() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let net_zone = name("net.");
    let wc_owner = name("foo.example.com.");
    let wc_proof_nsec = in_rr(
        &name("*.example.com."),
        300,
        Rdata::Nsec(NsecRecord::from_types(
            name("target.example.com."),
            &[RecordType::Cname, RecordType::Nsec],
        )),
    );
    let wc_proof_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &name("*.example.com."),
        300,
        2,
        slice::from_ref(&wc_proof_nsec),
    );

    // 1. Cross-zone wildcard `CNAME` + bogus `net.` NSEC (carries `A` bit) MUST
    //    fail closed as `Bogus(InvalidNodataProof)`.
    let net_target = name("target.net.");
    let cross_cname = in_rr(&wc_owner, 300, Rdata::Cname(net_target.clone()));
    let cross_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &wc_owner,
        300,
        2,
        slice::from_ref(&cross_cname),
    );
    let bogus_net_nsec = in_rr(
        &net_target,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            name("z.net."),
            &[RecordType::A, RecordType::Nsec],
        )),
    );
    let bogus_net_sig = h.sign(
        &net_zone,
        &h.net_zsk,
        &net_target,
        300,
        2,
        slice::from_ref(&bogus_net_nsec),
    );
    let (cross_attack, _) = run_machine(
        &h,
        wc_owner.clone(),
        RecordType::A,
        make_response(
            &wc_owner,
            RecordType::A,
            Rcode::NoError,
            vec![cross_cname.clone(), cross_cname_sig.clone()],
            vec![
                wc_proof_nsec.clone(),
                wc_proof_sig.clone(),
                bogus_net_nsec,
                bogus_net_sig,
            ],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        cross_attack.status,
        SecurityStatus::Bogus(BogusReason::InvalidNodataProof)
    );

    // 2. Legitimate wildcard `CNAME` referral carrying ONLY the consumed
    //    wildcard proof NSEC succeeds as `Secure(CnameReferral)` without
    //    issuing sub-queries for `net.`.
    let (clean_wc_ref, queries) = run_machine(
        &h,
        wc_owner.clone(),
        RecordType::A,
        make_response(
            &wc_owner,
            RecordType::A,
            Rcode::NoError,
            vec![cross_cname, cross_cname_sig],
            vec![wc_proof_nsec.clone(), wc_proof_sig.clone()],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        clean_wc_ref.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::CnameReferral { target: net_target }
                && r.wildcard_expanded
                && r.effective_ttl == 300
    ));
    assert!(!queries.iter().any(|(n, _)| *n == net_zone));

    // 3. Same-zone wildcard `CNAME` + contradictory `target.example.com. NSEC (A)`
    //    MUST fail closed as `Bogus(InvalidNodataProof)`.
    let same_target = name("target.example.com.");
    let same_cname = in_rr(&wc_owner, 300, Rdata::Cname(same_target.clone()));
    let same_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &wc_owner,
        300,
        2,
        slice::from_ref(&same_cname),
    );
    let contra_ex_nsec = in_rr(
        &same_target,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            name("z.example.com."),
            &[RecordType::A, RecordType::Nsec],
        )),
    );
    let contra_ex_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &same_target,
        300,
        3,
        slice::from_ref(&contra_ex_nsec),
    );
    let (same_attack, _) = run_machine(
        &h,
        wc_owner.clone(),
        RecordType::A,
        make_response(
            &wc_owner,
            RecordType::A,
            Rcode::NoError,
            vec![same_cname, same_cname_sig],
            vec![wc_proof_nsec, wc_proof_sig, contra_ex_nsec, contra_ex_sig],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        same_attack.status,
        SecurityStatus::Bogus(BogusReason::InvalidNodataProof)
    );
}

#[test]
fn validator_replayed_ds_cannot_bypass_child_denial_and_referrals_match_across_cache_states() {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");
    let net_zone = name("net.");
    let alias = name("alias.example.com.");

    // 1. Replayed parent `DS` (`net. DS` signed by root) MUST NOT excuse a
    //    bogus `target.net. NSEC` on either cold or warm cache.
    let net_target = name("target.net.");
    let cname_net = in_rr(&alias, 300, Rdata::Cname(net_target.clone()));
    let cname_net_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &alias,
        300,
        3,
        slice::from_ref(&cname_net),
    );
    let net_ds_msg = h.ds_response(&Name::root(), &h.root_zsk, &net_zone, &h.net_ksk);
    let net_ns = in_rr(&net_zone, 300, Rdata::Ns(name("ns1.net.")));
    let bogus_net_nsec = in_rr(
        &net_target,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            name("z.net."),
            &[RecordType::A, RecordType::Nsec],
        )),
    );
    let bogus_net_sig = h.sign(
        &net_zone,
        &h.net_zsk,
        &net_target,
        300,
        2,
        slice::from_ref(&bogus_net_nsec),
    );
    let mut replay_auth = vec![net_ns];
    replay_auth.extend(net_ds_msg.answers);
    replay_auth.push(bogus_net_nsec);
    replay_auth.push(bogus_net_sig);
    let (replay_cold, _) = run_machine(
        &h,
        alias.clone(),
        RecordType::A,
        make_response(
            &alias,
            RecordType::A,
            Rcode::NoError,
            vec![cname_net, cname_net_sig],
            replay_auth,
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        replay_cold.status,
        SecurityStatus::Bogus(BogusReason::InvalidNodataProof)
    );

    // 2. Authenticated unsigned delegation referral (`unsigned.com. NS` +
    //    `com.`-signed delegation `NSEC`) returns identical `Secure(CnameReferral)`
    //    on BOTH cold cache and warm cache (`unsigned.com.` cached `Insecure`).
    let unsigned_target = name("leaf.unsigned.com.");
    let unsigned_zone = name("unsigned.com.");
    let ref_cname = in_rr(&alias, 300, Rdata::Cname(unsigned_target.clone()));
    let ref_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &alias,
        300,
        3,
        slice::from_ref(&ref_cname),
    );
    let deleg_ns = in_rr(&unsigned_zone, 300, Rdata::Ns(name("ns1.unsigned.com.")));
    let deleg_nsec = in_rr(
        &unsigned_zone,
        300,
        Rdata::Nsec(NsecRecord::from_types(
            name("z.com."),
            &[RecordType::Ns, RecordType::Nsec],
        )),
    );
    let deleg_nsec_sig = h.sign(
        &com,
        &h.com_zsk,
        &unsigned_zone,
        300,
        2,
        slice::from_ref(&deleg_nsec),
    );
    let unsigned_ref_msg = make_response(
        &alias,
        RecordType::A,
        Rcode::NoError,
        vec![ref_cname, ref_cname_sig],
        vec![deleg_ns, deleg_nsec, deleg_nsec_sig],
    );
    let (cold_ref, _) = run_machine(
        &h,
        alias.clone(),
        RecordType::A,
        unsigned_ref_msg.clone(),
        &ZoneTrustSnapshot::empty(),
    );
    let mut warm_snap = ZoneTrustSnapshot::empty();
    for learned in &cold_ref.learned_zones {
        warm_snap.insert(learned.zone.clone(), learned.class, learned.trust.clone());
    }
    warm_snap.insert(
        unsigned_zone,
        DnsClass::In,
        ZoneTrust::Insecure {
            reason: InsecureReason::UnsignedDelegation,
            ttl: 600,
        },
    );
    let (warm_ref, warm_queries) =
        run_machine(&h, alias, RecordType::A, unsigned_ref_msg, &warm_snap);
    assert!(warm_queries.is_empty());
    for status in [&cold_ref.status, &warm_ref.status] {
        assert!(matches!(
            status,
            SecurityStatus::Secure(r)
                if r.kind == ValidatedAnswerKind::CnameReferral { target: unsigned_target.clone() }
                    && r.effective_ttl == 300
        ));
    }
}

#[test]
fn validator_trust_anchor_overrides_stale_cached_insecure_zone() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let www = name("www.example.com.");
    let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 7)));
    let a_sig = h.sign(&ex_zone, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr));

    // Cached `Insecure(UnsignedDelegation)` at an anchored island zone MUST be
    // ignored in favor of the configured trust anchor (RFC 4035 §5.2).
    let mut island_anchors = TrustAnchorStore::empty();
    island_anchors.insert(TrustAnchor::from_ds(
        ex_zone.clone(),
        DsRecord {
            key_tag: h.ex_ksk.key_tag(),
            algorithm: h.ex_ksk.algorithm,
            digest_type: DS_DIGEST_SHA256,
            digest: compute_ds_digest(&MOCK_CRYPTO, &ex_zone, &h.ex_ksk, DS_DIGEST_SHA256).unwrap(),
        },
    ));
    let mut stale_snapshot = ZoneTrustSnapshot::empty();
    stale_snapshot.insert(
        ex_zone,
        DnsClass::In,
        ZoneTrust::Insecure {
            reason: InsecureReason::UnsignedDelegation,
            ttl: 3600,
        },
    );
    let mut island_machine = DnssecValidatorMachine::start(
        www.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr, a_sig],
            Vec::new(),
        ),
        island_anchors,
        &stale_snapshot,
        ValidationLimits::default(),
    );
    let island_report = loop {
        match island_machine.step(h.now, &MOCK_CRYPTO) {
            DnssecAction::Finished(r) => break r,
            DnssecAction::Query { name: qn, rtype } => {
                let reply = h.serve_subquery(&qn, rtype);
                island_machine.on_response(&qn, rtype, &reply, h.now, &MOCK_CRYPTO);
            }
        }
    };
    assert_secure_positive(&island_report.status, &www, 300);
}

#[test]
fn validator_clock_advance_expires_or_decrements_parent_dnskey_and_child_ds_lifetimes() {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");
    let www = name("www.example.com.");
    let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 7)));
    let a_sig = h.sign(&ex_zone, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr));

    let short_root_exp = (h.now.seconds() as u32) + 50;
    let short_root_dnskeys = [
        in_rr(&Name::root(), 60, Rdata::Dnskey(h.root_ksk.clone())),
        in_rr(&Name::root(), 60, Rdata::Dnskey(h.root_zsk.clone())),
    ];
    let short_root_sig = sign_rrset_mock(
        MockSignParams {
            zone: &Name::root(),
            key: &h.root_ksk,
            owner: &Name::root(),
            orig_ttl: 60,
            rrsig_ttl: 60,
            labels: 0,
            inception: h.inception,
            expiration: short_root_exp,
        },
        &short_root_dnskeys,
    );
    let short_root_msg = make_response(
        &Name::root(),
        RecordType::Dnskey,
        Rcode::NoError,
        vec![
            short_root_dnskeys[0].clone(),
            short_root_dnskeys[1].clone(),
            short_root_sig,
        ],
        Vec::new(),
    );

    // 1. Expired parent DNSKEY (`now + 60 > short_root_exp`) -> `SignatureTimeInvalid`.
    let mut exp_machine = DnssecValidatorMachine::start(
        www.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr.clone(), a_sig.clone()],
            Vec::new(),
        ),
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
    );
    let mut cur_now = h.now;
    let exp_report = loop {
        match exp_machine.step(cur_now, &MOCK_CRYPTO) {
            DnssecAction::Finished(r) => break r,
            DnssecAction::Query { name: qn, rtype } => {
                if qn.is_root() && rtype == RecordType::Dnskey {
                    exp_machine.on_response(&qn, rtype, &short_root_msg, cur_now, &MOCK_CRYPTO);
                    cur_now = UnixTime::from_secs(h.now.seconds() + 60);
                } else {
                    let reply = h.serve_subquery(&qn, rtype);
                    exp_machine.on_response(&qn, rtype, &reply, cur_now, &MOCK_CRYPTO);
                }
            }
        }
    };
    assert_eq!(
        exp_report.status,
        SecurityStatus::Bogus(BogusReason::SignatureTimeInvalid)
    );
    // Root expired before completion at `now + 60`, so `learned_zones` MUST NOT
    // export it as cacheable.
    assert!(exp_report.learned_zones.is_empty());

    // 2. Non-expired clock advance (`+20s` out of `50s`) decrements `com.` learned bounds to `30s`.
    let mut dec_machine = DnssecValidatorMachine::start(
        www.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr.clone(), a_sig.clone()],
            Vec::new(),
        ),
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
    );
    let mut cur_now = h.now;
    let dec_report = loop {
        match dec_machine.step(cur_now, &MOCK_CRYPTO) {
            DnssecAction::Finished(r) => break r,
            DnssecAction::Query { name: qn, rtype } => {
                if qn.is_root() && rtype == RecordType::Dnskey {
                    dec_machine.on_response(&qn, rtype, &short_root_msg, cur_now, &MOCK_CRYPTO);
                    cur_now = UnixTime::from_secs(h.now.seconds() + 20);
                } else {
                    let reply = h.serve_subquery(&qn, rtype);
                    dec_machine.on_response(&qn, rtype, &reply, cur_now, &MOCK_CRYPTO);
                }
            }
        }
    };
    assert_secure_positive(&dec_report.status, &www, 300);
    // Both `.` (learned at `t`) and `com.` (learned at `t + 20`) MUST carry
    // `30s` remaining lifetime at completion time `t + 20`.
    for expected_zone in [Name::root(), com.clone()] {
        let update = dec_report
            .learned_zones
            .iter()
            .find(|u| u.zone == expected_zone)
            .expect("expected zone learned");
        let ZoneTrust::Secure(ref keys) = update.trust else {
            panic!("expected Secure keys for {expected_zone:?}");
        };
        assert_eq!(keys.ttl, 30);
        assert_eq!(keys.sig_remaining_secs, 30);
    }

    // 3. Clock advancing between `ChildDs` and `ChildDnskey` past parent `DS`
    //    expiration MUST fail closed (`SignatureTimeInvalid`) instead of
    //    re-minting fresh child keys; a partial advance (`+20s`) MUST decrement
    //    child learned bounds by `20s`.
    let short_ds_exp = (h.now.seconds() as u32) + 50;
    let short_com_ds = h.ds_response_with_lifetime(
        &Name::root(),
        &h.root_zsk,
        &com,
        &h.com_ksk,
        50,
        short_ds_exp,
    );
    for (advance_secs, expect_expired) in [(60, true), (20, false)] {
        let mut ds_delay_machine = DnssecValidatorMachine::start(
            www.clone(),
            RecordType::A,
            DnsClass::In,
            make_response(
                &www,
                RecordType::A,
                Rcode::NoError,
                vec![a_rr.clone(), a_sig.clone()],
                Vec::new(),
            ),
            h.root_anchors(),
            &ZoneTrustSnapshot::empty(),
            ValidationLimits::default(),
        );
        let mut now_t = h.now;
        let rep = loop {
            match ds_delay_machine.step(now_t, &MOCK_CRYPTO) {
                DnssecAction::Finished(r) => break r,
                DnssecAction::Query { name: qn, rtype } => {
                    if qn == com && rtype == RecordType::Ds {
                        ds_delay_machine.on_response(
                            &qn,
                            rtype,
                            &short_com_ds,
                            now_t,
                            &MOCK_CRYPTO,
                        );
                        now_t = UnixTime::from_secs(h.now.seconds() + advance_secs);
                    } else {
                        let reply = h.serve_subquery(&qn, rtype);
                        ds_delay_machine.on_response(&qn, rtype, &reply, now_t, &MOCK_CRYPTO);
                    }
                }
            }
        };
        if expect_expired {
            assert_eq!(
                rep.status,
                SecurityStatus::Bogus(BogusReason::SignatureTimeInvalid)
            );
        } else {
            assert_secure_positive(&rep.status, &www, 300);
            let learned_com = rep
                .learned_zones
                .iter()
                .find(|u| u.zone == com)
                .expect("com. learned");
            let ZoneTrust::Secure(ref keys) = learned_com.trust else {
                panic!("expected Secure com. keys");
            };
            assert_eq!(keys.ttl, 30);
            assert_eq!(keys.sig_remaining_secs, 30);
        }
    }
}

#[test]
fn validator_enforces_ancestor_expiration_backward_clock_jump_and_multi_step_min_bounds() {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");
    let net_zone = name("net.");
    let www = name("www.example.com.");
    let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 8)));
    let a_sig = h.sign(&ex_zone, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr));

    // 1. Cached `Secure` ancestor expiring mid-session fails closed even when
    //    the leaf zone's own cached keys remain unexpired.
    let mut anc_snap = ZoneTrustSnapshot::empty();
    anc_snap.insert(
        Name::root(),
        DnsClass::In,
        ZoneTrust::Secure(ValidatedZoneKeys {
            keys: Arc::from([h.root_ksk.clone(), h.root_zsk.clone()]),
            ttl: 10,
            sig_remaining_secs: 10,
        }),
    );
    anc_snap.insert(
        com.clone(),
        DnsClass::In,
        ZoneTrust::Secure(ValidatedZoneKeys {
            keys: Arc::from([h.com_ksk.clone(), h.com_zsk.clone()]),
            ttl: 300,
            sig_remaining_secs: 300,
        }),
    );
    let mut anc_machine = DnssecValidatorMachine::start(
        www.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr.clone(), a_sig.clone()],
            Vec::new(),
        ),
        h.root_anchors(),
        &anc_snap,
        ValidationLimits::default(),
    );
    // Step 1 starts at `h.now` and asks for `example.com. DS`.
    let DnssecAction::Query {
        name: ds_q,
        rtype: ds_t,
    } = anc_machine.step(h.now, &MOCK_CRYPTO)
    else {
        panic!("expected example.com. DS query");
    };
    assert_eq!((&ds_q, ds_t), (&ex_zone, RecordType::Ds));
    let reply = h.serve_subquery(&ds_q, ds_t);
    anc_machine.on_response(&ds_q, ds_t, &reply, h.now, &MOCK_CRYPTO);
    let DnssecAction::Query {
        name: dk_q,
        rtype: dk_t,
    } = anc_machine.step(h.now, &MOCK_CRYPTO)
    else {
        panic!("expected example.com. DNSKEY query");
    };
    let dk_reply = h.serve_subquery(&dk_q, dk_t);
    // Deliver `example.com. DNSKEY` at `h.now + 20s` (past root's 10s expiry).
    let later = UnixTime::from_secs(h.now.seconds() + 20);
    anc_machine.on_response(&dk_q, dk_t, &dk_reply, later, &MOCK_CRYPTO);
    let DnssecAction::Finished(anc_rep) = anc_machine.step(later, &MOCK_CRYPTO) else {
        panic!("expected Bogus termination after ancestor expiration");
    };
    assert_eq!(
        anc_rep.status,
        SecurityStatus::Bogus(BogusReason::SignatureTimeInvalid)
    );
    // `example.com.` MUST NOT be exported into `learned_zones` because `.` had
    // already expired when `example.com. DNSKEY` arrived at `now + 20`.
    assert!(anc_rep.learned_zones.is_empty());

    // 2. Backward wall-clock jump before a zone's verification timestamp fails
    //    closed (`SignatureTimeInvalid`) so inception cannot be bypassed.
    let mut back_machine = DnssecValidatorMachine::start(
        www.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr, a_sig],
            Vec::new(),
        ),
        h.root_anchors(),
        &anc_snap,
        ValidationLimits::default(),
    );
    let DnssecAction::Query {
        name: q1,
        rtype: t1,
    } = back_machine.step(h.now, &MOCK_CRYPTO)
    else {
        panic!("expected DS query");
    };
    let backward = UnixTime::from_secs(h.now.seconds() - 10);
    back_machine.on_response(&q1, t1, &h.serve_subquery(&q1, t1), backward, &MOCK_CRYPTO);
    let DnssecAction::Finished(back_rep) = back_machine.step(backward, &MOCK_CRYPTO) else {
        panic!("expected Bogus termination on backward clock jump");
    };
    assert_eq!(
        back_rep.status,
        SecurityStatus::Bogus(BogusReason::SignatureTimeInvalid)
    );

    // 3. Multi-step `min_bounds` decrements and expires across clock advances
    //    between Step 1 (`example.com. CNAME`, expires at `+30s`) and Step 2 (`net. A`).
    let alias = name("alias.example.com.");
    let target = name("target.net.");
    let cname_rr = in_rr(&alias, 30, Rdata::Cname(target.clone()));
    let cname_sig = sign_rrset_mock(
        MockSignParams {
            zone: &ex_zone,
            key: &h.ex_zsk,
            owner: &alias,
            orig_ttl: 30,
            rrsig_ttl: 30,
            labels: 3,
            inception: h.inception,
            expiration: (h.now.seconds() as u32) + 30,
        },
        slice::from_ref(&cname_rr),
    );
    let target_a = in_rr(&target, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 12)));
    let target_sig = h.sign(
        &net_zone,
        &h.net_zsk,
        &target,
        300,
        2,
        slice::from_ref(&target_a),
    );
    let multi_msg = make_response(
        &alias,
        RecordType::A,
        Rcode::NoError,
        vec![cname_rr, cname_sig, target_a, target_sig],
        Vec::new(),
    );

    for (advance_secs, expect_expired) in [(40, true), (10, false)] {
        let mut multi_machine = DnssecValidatorMachine::start(
            alias.clone(),
            RecordType::A,
            DnsClass::In,
            multi_msg.clone(),
            h.root_anchors(),
            &ZoneTrustSnapshot::empty(),
            ValidationLimits::default(),
        );
        let mut now_t = h.now;
        let rep = loop {
            match multi_machine.step(now_t, &MOCK_CRYPTO) {
                DnssecAction::Finished(r) => break r,
                DnssecAction::Query { name: qn, rtype } => {
                    if qn == net_zone && rtype == RecordType::Ds {
                        now_t = UnixTime::from_secs(h.now.seconds() + advance_secs);
                    }
                    let reply = h.serve_subquery(&qn, rtype);
                    multi_machine.on_response(&qn, rtype, &reply, now_t, &MOCK_CRYPTO);
                }
            }
        };
        if expect_expired {
            assert_eq!(
                rep.status,
                SecurityStatus::Bogus(BogusReason::SignatureTimeInvalid)
            );
        } else {
            assert_secure_positive(&rep.status, &target, 20);
            if let SecurityStatus::Secure(resp) = rep.status {
                assert_eq!(resp.min_sig_remaining_secs, 20);
            }
        }
    }
}

#[test]
fn validator_child_ds_accepts_multi_hop_cname_and_dname_yxdomain_redirects() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let long_target = name(&format!(
        "{}.{}.{}.net.",
        "a".repeat(62),
        "b".repeat(62),
        "c".repeat(62)
    ));
    let other_dname_owner = name("yx.other.net.");
    let other_overflow_dname = in_rr(&other_dname_owner, 300, Rdata::Dname(long_target));

    // Case A: `parent_zone = example.com.` has signed `alias.example.com. CNAME`
    // pointing into `other.net.` whose `DNAME` overflows -> `RCODE=YXDOMAIN`
    // proves `alias.example.com.` is `InZone` (unsigned `A` -> `MissingRrsig`).
    let alias = name("alias.example.com.");
    let long_other = name(&format!("{}.yx.other.net.", "x".repeat(62)));
    let alias_cname = in_rr(&alias, 300, Rdata::Cname(long_other));
    let alias_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &alias,
        300,
        3,
        slice::from_ref(&alias_cname),
    );
    let (cname_yx_rep, _) = run_machine_with(
        &h,
        (alias.clone(), RecordType::A, DnsClass::In),
        make_response(
            &alias,
            RecordType::A,
            Rcode::NoError,
            vec![in_rr(&alias, 60, Rdata::A(Ipv4Addr::new(198, 51, 100, 15)))],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == alias && t == RecordType::Ds {
                make_response(
                    n,
                    t,
                    Rcode::YxDomain,
                    vec![
                        alias_cname.clone(),
                        alias_cname_sig.clone(),
                        other_overflow_dname.clone(),
                    ],
                    Vec::new(),
                )
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        cname_yx_rep.status,
        SecurityStatus::Bogus(BogusReason::MissingRrsig)
    );

    // Case B: `parent_zone = example.com.` has signed non-overflowing `DNAME`
    // redirecting `leaf.sub.example.com.` -> `leaf.yx.other.net.` where
    // `yx.other.net. DNAME` overflows -> proves `InZone`.
    let sub_ex = name("sub.example.com.");
    let leaf_sub = name(&format!("{}.sub.example.com.", "x".repeat(62)));
    let sub_dname = in_rr(&sub_ex, 300, Rdata::Dname(other_dname_owner));
    let sub_dname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &sub_ex,
        300,
        3,
        slice::from_ref(&sub_dname),
    );
    let (dname_yx_rep, _) = run_machine_with(
        &h,
        (leaf_sub.clone(), RecordType::A, DnsClass::In),
        make_response(
            &leaf_sub,
            RecordType::A,
            Rcode::NoError,
            vec![in_rr(
                &leaf_sub,
                60,
                Rdata::A(Ipv4Addr::new(198, 51, 100, 16)),
            )],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == sub_ex && t == RecordType::Ds {
                h.in_zone_ds_response(&ex_zone, &h.ex_zsk, &sub_ex)
            } else if *n == leaf_sub && t == RecordType::Ds {
                make_response(
                    n,
                    t,
                    Rcode::YxDomain,
                    vec![
                        sub_dname.clone(),
                        sub_dname_sig.clone(),
                        other_overflow_dname.clone(),
                    ],
                    Vec::new(),
                )
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        dname_yx_rep.status,
        SecurityStatus::Bogus(BogusReason::MissingRrsig)
    );
}

#[test]
fn validator_nsec3_child_ds_and_authority_denial_end_to_end() {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");
    let unsigned_sub = name("n3unsigned.com.");
    let leaf_unsigned = name("www.n3unsigned.com.");
    let salt = decode_hex("1122");
    let mut b = Nsec3HashBudget::default();
    let h_com = nsec3_hash(&MOCK_CRYPTO, &com, &salt, 1, &mut b).unwrap();
    let h_ex = nsec3_hash(&MOCK_CRYPTO, &ex_zone, &salt, 1, &mut b).unwrap();

    // 1. End-to-end NSEC3 `ChildDs` Opt-Out `UnsignedDelegation`.
    let optout_nsec3 = in_rr(
        &make_nsec3_owner(&com, &h_com),
        120,
        Rdata::Nsec3(make_nsec3_record(
            NSEC3_HASH_SHA1,
            NSEC3_FLAG_OPT_OUT,
            1,
            salt.clone(),
            h_com.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        )),
    );
    let optout_sig = h.sign(
        &com,
        &h.com_zsk,
        &optout_nsec3.name,
        120,
        2,
        slice::from_ref(&optout_nsec3),
    );
    let (n3_unsigned_rep, _) = run_machine_with(
        &h,
        (leaf_unsigned.clone(), RecordType::A, DnsClass::In),
        make_response(
            &leaf_unsigned,
            RecordType::A,
            Rcode::NoError,
            vec![in_rr(
                &leaf_unsigned,
                60,
                Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
            )],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == unsigned_sub && t == RecordType::Ds {
                make_response(
                    n,
                    t,
                    Rcode::NoError,
                    Vec::new(),
                    vec![make_soa(&com), optout_nsec3.clone(), optout_sig.clone()],
                )
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        n3_unsigned_rep.status,
        SecurityStatus::Insecure(InsecureReason::UnsignedDelegation)
    );

    // 2. End-to-end NSEC3 `ChildDs` non-Opt-Out `InZone`, `ExcessiveIterations`, and `HashBudgetExceeded`.
    let inzone_nsec3 = in_rr(
        &make_nsec3_owner(&ex_zone, &h_ex),
        120,
        Rdata::Nsec3(make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            1,
            salt.clone(),
            h_ex.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        )),
    );
    let inzone_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &inzone_nsec3.name,
        120,
        3,
        slice::from_ref(&inzone_nsec3),
    );
    let leaf_ex = name("inzone.example.com.");
    let (n3_inzone_rep, _) = run_machine_with(
        &h,
        (leaf_ex.clone(), RecordType::A, DnsClass::In),
        make_response(
            &leaf_ex,
            RecordType::A,
            Rcode::NoError,
            vec![in_rr(&leaf_ex, 60, Rdata::A(Ipv4Addr::new(192, 0, 2, 2)))],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == leaf_ex && t == RecordType::Ds {
                make_response(
                    n,
                    t,
                    Rcode::NoError,
                    Vec::new(),
                    vec![make_soa(&ex_zone), inzone_nsec3.clone(), inzone_sig.clone()],
                )
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        n3_inzone_rep.status,
        SecurityStatus::Bogus(BogusReason::MissingRrsig)
    );

    let high_iter_nsec3 = in_rr(
        &make_nsec3_owner(&ex_zone, &h_ex),
        120,
        Rdata::Nsec3(make_nsec3_record(
            NSEC3_HASH_SHA1,
            0,
            150,
            salt,
            h_ex.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        )),
    );
    let high_iter_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &high_iter_nsec3.name,
        120,
        3,
        slice::from_ref(&high_iter_nsec3),
    );
    let (n3_ds_iter_rep, _) = run_machine_with(
        &h,
        (leaf_ex.clone(), RecordType::A, DnsClass::In),
        make_response(
            &leaf_ex,
            RecordType::A,
            Rcode::NoError,
            vec![in_rr(&leaf_ex, 60, Rdata::A(Ipv4Addr::new(192, 0, 2, 2)))],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if *n == leaf_ex && t == RecordType::Ds {
                make_response(
                    n,
                    t,
                    Rcode::NoError,
                    Vec::new(),
                    vec![high_iter_nsec3.clone(), high_iter_sig.clone()],
                )
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        n3_ds_iter_rep.status,
        SecurityStatus::Bogus(BogusReason::Nsec3IterationsExceeded {
            iterations: 150,
            max: 100,
        })
    );

    let (n3_ds_budget_rep, _) = run_machine_with(
        &h,
        (leaf_ex.clone(), RecordType::A, DnsClass::In),
        make_response(
            &leaf_ex,
            RecordType::A,
            Rcode::NoError,
            vec![in_rr(&leaf_ex, 60, Rdata::A(Ipv4Addr::new(192, 0, 2, 2)))],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits {
            nsec3: Nsec3HashBudget {
                max_iterations: 10,
                max_hash_ops: 0,
                used_hash_ops: 0,
            },
            ..ValidationLimits::default()
        },
        |n, t| {
            if *n == leaf_ex && t == RecordType::Ds {
                make_response(
                    n,
                    t,
                    Rcode::NoError,
                    Vec::new(),
                    vec![inzone_nsec3.clone(), inzone_sig.clone()],
                )
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        n3_ds_budget_rep.status,
        SecurityStatus::Bogus(BogusReason::Nsec3HashBudgetExceeded)
    );

    // 3. End-to-end NSEC3 `NXDOMAIN`: `ProvenSecure`, `ExcessiveIterations`, and `HashBudgetExceeded`.
    let missing = name("missing.example.com.");
    let (n3_nx_ok, _) = run_machine(
        &h,
        missing.clone(),
        RecordType::A,
        make_response(
            &missing,
            RecordType::A,
            Rcode::NxDomain,
            Vec::new(),
            vec![make_soa(&ex_zone), inzone_nsec3.clone(), inzone_sig.clone()],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert!(matches!(
        n3_nx_ok.status,
        SecurityStatus::Secure(ref r)
            if r.kind == ValidatedAnswerKind::NxDomain { final_name: missing.clone() }
                && r.effective_ttl == 120
    ));

    let (n3_nx_iter, _) = run_machine(
        &h,
        missing.clone(),
        RecordType::A,
        make_response(
            &missing,
            RecordType::A,
            Rcode::NxDomain,
            Vec::new(),
            vec![make_soa(&ex_zone), high_iter_nsec3, high_iter_sig],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        n3_nx_iter.status,
        SecurityStatus::Bogus(BogusReason::Nsec3IterationsExceeded {
            iterations: 150,
            max: 100,
        })
    );

    let (n3_nx_budget, _) = run_machine_with(
        &h,
        (missing.clone(), RecordType::A, DnsClass::In),
        make_response(
            &missing,
            RecordType::A,
            Rcode::NxDomain,
            Vec::new(),
            vec![make_soa(&ex_zone), inzone_nsec3, inzone_sig],
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits {
            nsec3: Nsec3HashBudget {
                max_iterations: 10,
                max_hash_ops: 0,
                used_hash_ops: 0,
            },
            ..ValidationLimits::default()
        },
        |n, t| h.serve_subquery(n, t),
    );
    assert_eq!(
        n3_nx_budget.status,
        SecurityStatus::Bogus(BogusReason::Nsec3HashBudgetExceeded)
    );
}

#[test]
fn validator_state_machine_subquery_error_transitions() {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");
    let www = name("www.example.com.");
    let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 9)));
    let a_sig = h.sign(&ex_zone, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr));

    // Pre-epoch `step()` + idempotence of late `on_response`/`on_subquery_failed`.
    let mut m_pre = DnssecValidatorMachine::start(
        www.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr.clone(), a_sig.clone()],
            Vec::new(),
        ),
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
    );
    assert!(matches!(
        m_pre.step(UnixTime::from_secs(-1), &MOCK_CRYPTO),
        DnssecAction::Finished(ref r)
            if r.status == SecurityStatus::Bogus(BogusReason::ClockBeforeUnixEpoch)
    ));
    m_pre.on_response(
        &Name::root(),
        RecordType::Dnskey,
        &h.serve_subquery(&Name::root(), RecordType::Dnskey),
        h.now,
        &MOCK_CRYPTO,
    );
    m_pre.on_subquery_failed();
    assert!(matches!(
        m_pre.step(h.now, &MOCK_CRYPTO),
        DnssecAction::Finished(ref r)
            if r.status == SecurityStatus::Bogus(BogusReason::ClockBeforeUnixEpoch)
    ));

    // Unsolicited `on_subquery_failed` before first `step()`.
    let mut m_unsol = DnssecValidatorMachine::start(
        www.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr.clone(), a_sig.clone()],
            Vec::new(),
        ),
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
    );
    m_unsol.on_subquery_failed();
    assert!(matches!(
        m_unsol.step(h.now, &MOCK_CRYPTO),
        DnssecAction::Finished(ref r)
            if r.status == SecurityStatus::Bogus(BogusReason::UnexpectedSubqueryResponse)
    ));

    // Pending `step()` re-emits same query; `TC=1` sub-query fails with `TruncatedMessage`.
    let mut m_tc = DnssecValidatorMachine::start(
        www.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr.clone(), a_sig.clone()],
            Vec::new(),
        ),
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
    );
    let q1 = m_tc.step(h.now, &MOCK_CRYPTO);
    let q2 = m_tc.step(h.now, &MOCK_CRYPTO);
    assert_eq!(
        q1,
        DnssecAction::Query {
            name: Name::root(),
            rtype: RecordType::Dnskey,
        }
    );
    assert_eq!(q1, q2);
    let mut tc_reply = h.serve_subquery(&Name::root(), RecordType::Dnskey);
    tc_reply.header.tc = true;
    m_tc.on_response(
        &Name::root(),
        RecordType::Dnskey,
        &tc_reply,
        h.now,
        &MOCK_CRYPTO,
    );
    assert!(matches!(
        m_tc.step(h.now, &MOCK_CRYPTO),
        DnssecAction::Finished(ref r)
            if r.status == SecurityStatus::Bogus(BogusReason::TruncatedMessage)
    ));

    // `on_subquery_failed()` on `ChildDs` -> `InvalidDsProof`.
    let mut m_ds_fail = DnssecValidatorMachine::start(
        www.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr.clone(), a_sig.clone()],
            Vec::new(),
        ),
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
    );
    assert_eq!(
        m_ds_fail.step(h.now, &MOCK_CRYPTO),
        DnssecAction::Query {
            name: Name::root(),
            rtype: RecordType::Dnskey,
        }
    );
    m_ds_fail.on_response(
        &Name::root(),
        RecordType::Dnskey,
        &h.serve_subquery(&Name::root(), RecordType::Dnskey),
        h.now,
        &MOCK_CRYPTO,
    );
    assert_eq!(
        m_ds_fail.step(h.now, &MOCK_CRYPTO),
        DnssecAction::Query {
            name: com.clone(),
            rtype: RecordType::Ds,
        }
    );
    m_ds_fail.on_subquery_failed();
    assert!(matches!(
        m_ds_fail.step(h.now, &MOCK_CRYPTO),
        DnssecAction::Finished(ref r) if r.status == SecurityStatus::Bogus(BogusReason::InvalidDsProof)
    ));

    // Non-`NOERROR` replies to `AnchorDnskey`, `ChildDs`, and `ChildDnskey`,
    // plus `YXDOMAIN` DS without enclosing `DNAME`.
    for (target_name, target_type, rcode, expected) in [
        (
            Name::root(),
            RecordType::Dnskey,
            Rcode::ServFail,
            BogusReason::DnskeyAuthenticationFailed,
        ),
        (
            com.clone(),
            RecordType::Ds,
            Rcode::ServFail,
            BogusReason::InvalidDsProof,
        ),
        (
            com.clone(),
            RecordType::Ds,
            Rcode::YxDomain,
            BogusReason::InvalidDsProof,
        ),
        (
            com,
            RecordType::Dnskey,
            Rcode::ServFail,
            BogusReason::DnskeyAuthenticationFailed,
        ),
    ] {
        let (rep, _) = run_machine_with(
            &h,
            (www.clone(), RecordType::A, DnsClass::In),
            make_response(
                &www,
                RecordType::A,
                Rcode::NoError,
                vec![a_rr.clone(), a_sig.clone()],
                Vec::new(),
            ),
            &ZoneTrustSnapshot::empty(),
            ValidationLimits::default(),
            |n, t| {
                if *n == target_name && t == target_type {
                    make_response(n, t, rcode, Vec::new(), Vec::new())
                } else {
                    h.serve_subquery(n, t)
                }
            },
        );
        assert_eq!(rep.status, SecurityStatus::Bogus(expected));
    }
}

#[test]
fn validator_planner_rejects_contradictory_cname_dname_and_stuffed_any_records() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let www = name("www.example.com.");
    let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 9)));

    let c1 = in_rr(&www, 300, Rdata::Cname(name("t1.example.com.")));
    let c2 = in_rr(&www, 300, Rdata::Cname(name("t2.example.com.")));
    let (coexist_rep, _) = run_machine(
        &h,
        www.clone(),
        RecordType::A,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr, c1.clone()],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        coexist_rep.status,
        SecurityStatus::Bogus(BogusReason::InvalidCnameChain)
    );
    let (multi_cname_rep, _) = run_machine(
        &h,
        www.clone(),
        RecordType::A,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![c1, c2],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        multi_cname_rep.status,
        SecurityStatus::Bogus(BogusReason::InvalidCnameChain)
    );

    let d1 = in_rr(&ex_zone, 300, Rdata::Dname(name("t1.net.")));
    let d2 = in_rr(&ex_zone, 300, Rdata::Dname(name("t2.net.")));
    for rcode in [Rcode::NoError, Rcode::YxDomain] {
        let (rep, _) = run_machine(
            &h,
            www.clone(),
            RecordType::A,
            make_response(
                &www,
                RecordType::A,
                rcode,
                vec![d1.clone(), d2.clone()],
                Vec::new(),
            ),
            &ZoneTrustSnapshot::empty(),
        );
        assert_eq!(
            rep.status,
            SecurityStatus::Bogus(BogusReason::InvalidDnameSynthesis)
        );
    }

    // `QTYPE=ANY` with enclosing `DNAME` plus an extra unsigned `TXT` stuffed at `QNAME`
    // MUST validate the stuffed `TXT` RRset too -> `Bogus(MissingRrsig)`.
    let dname_owner = name("alias-d.example.com.");
    let dname_q = name("sub.alias-d.example.com.");
    let synth_target = name("sub.target.example.com.");
    let dname_rr = in_rr(&dname_owner, 300, Rdata::Dname(name("target.example.com.")));
    let dname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &dname_owner,
        300,
        3,
        slice::from_ref(&dname_rr),
    );
    let stuffed_txt = in_rr(
        &dname_q,
        300,
        Rdata::Unknown {
            rtype: RecordType::Txt,
            data: vec![1, b'x'],
        },
    );
    let target_a = in_rr(
        &synth_target,
        300,
        Rdata::A(Ipv4Addr::new(198, 51, 100, 10)),
    );
    let target_a_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &synth_target,
        300,
        4,
        slice::from_ref(&target_a),
    );
    let (stuffed_any_rep, _) = run_machine_with(
        &h,
        (dname_q.clone(), RecordType::Any, DnsClass::In),
        make_response(
            &dname_q,
            RecordType::Any,
            Rcode::NoError,
            vec![dname_rr, dname_sig, stuffed_txt, target_a, target_a_sig],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if (*n == dname_owner || *n == dname_q) && t == RecordType::Ds {
                h.in_zone_ds_response(&ex_zone, &h.ex_zsk, n)
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        stuffed_any_rep.status,
        SecurityStatus::Bogus(BogusReason::MissingRrsig)
    );
}

#[test]
fn validator_opt_out_wildcard_cname_referral_consumes_denials_and_tracks_expiration() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let net_zone = name("net.");
    let wc_owner = name("foo.example.com.");
    let net_target = name("target.net.");

    let salt = decode_hex("aabb");
    let mut b = Nsec3HashBudget::default();
    let h_ex = nsec3_hash(&MOCK_CRYPTO, &ex_zone, &salt, 1, &mut b).unwrap();
    let optout_owner = make_nsec3_owner(&ex_zone, &h_ex);
    let optout_nsec3 = in_rr(
        &optout_owner,
        120,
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
        120,
        3,
        slice::from_ref(&optout_nsec3),
    );

    // 1. Valid RFC 5155 §7.2.6 Opt-Out wildcard `CNAME` referral with no other
    //    Authority denials returns `Insecure(Nsec3OptOut)` (not `Bogus`).
    let wc_cname = in_rr(&wc_owner, 300, Rdata::Cname(net_target.clone()));
    let wc_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &wc_owner,
        300,
        2,
        slice::from_ref(&wc_cname),
    );
    let (optout_ref_rep, queries) = run_machine(
        &h,
        wc_owner.clone(),
        RecordType::A,
        make_response(
            &wc_owner,
            RecordType::A,
            Rcode::NoError,
            vec![wc_cname.clone(), wc_cname_sig],
            vec![optout_nsec3.clone(), optout_sig.clone()],
        ),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        optout_ref_rep.status,
        SecurityStatus::Insecure(InsecureReason::Nsec3OptOut)
    );
    assert!(!queries.iter().any(|(n, _)| *n == net_zone));

    // 2. If Step 1's Opt-Out wildcard `RRSIG(CNAME)` expires while resolving
    //    Step 2 (`target.net. A`), validation fails closed (`SignatureTimeInvalid`).
    let short_wc_sig = sign_rrset_mock(
        MockSignParams {
            zone: &ex_zone,
            key: &h.ex_zsk,
            owner: &wc_owner,
            orig_ttl: 30,
            rrsig_ttl: 30,
            labels: 2,
            inception: h.inception,
            expiration: (h.now.seconds() as u32) + 30,
        },
        slice::from_ref(&wc_cname),
    );
    let target_a = in_rr(&net_target, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 30)));
    let target_a_sig = h.sign(
        &net_zone,
        &h.net_zsk,
        &net_target,
        300,
        2,
        slice::from_ref(&target_a),
    );
    let mut machine = DnssecValidatorMachine::start(
        wc_owner.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &wc_owner,
            RecordType::A,
            Rcode::NoError,
            vec![wc_cname, short_wc_sig, target_a, target_a_sig],
            vec![optout_nsec3, optout_sig],
        ),
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
    );
    let mut now_t = h.now;
    let exp_rep = loop {
        match machine.step(now_t, &MOCK_CRYPTO) {
            DnssecAction::Finished(r) => break r,
            DnssecAction::Query { name: qn, rtype } => {
                if qn == net_zone && rtype == RecordType::Ds {
                    now_t = UnixTime::from_secs(h.now.seconds() + 45);
                }
                let reply = h.serve_subquery(&qn, rtype);
                machine.on_response(&qn, rtype, &reply, now_t, &MOCK_CRYPTO);
            }
        }
    };
    assert_eq!(
        exp_rep.status,
        SecurityStatus::Bogus(BogusReason::SignatureTimeInvalid)
    );
}

#[test]
fn validator_clamps_child_zone_to_ancestor_chain_and_reprobes_expired_cached_insecure() {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");
    let net_zone = name("net.");
    let www = name("www.example.com.");
    let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 31)));
    let a_sig = h.sign(&ex_zone, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr));

    // 1. Root has `10s` remaining in snapshot while `com.` has `300s`. When
    //    `example.com. DNSKEY` arrives at `now + 5s`, `example.com.` MUST be
    //    clamped to the active ancestor chain's `5s` remaining lifetime.
    let mut short_root_snap = ZoneTrustSnapshot::empty();
    short_root_snap.insert(
        Name::root(),
        DnsClass::In,
        ZoneTrust::Secure(ValidatedZoneKeys {
            keys: Arc::from([h.root_ksk.clone(), h.root_zsk.clone()]),
            ttl: 10,
            sig_remaining_secs: 10,
        }),
    );
    short_root_snap.insert(
        com.clone(),
        DnsClass::In,
        ZoneTrust::Secure(ValidatedZoneKeys {
            keys: Arc::from([h.com_ksk.clone(), h.com_zsk.clone()]),
            ttl: 300,
            sig_remaining_secs: 300,
        }),
    );
    let mut clamp_machine = DnssecValidatorMachine::start(
        www.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr, a_sig],
            Vec::new(),
        ),
        h.root_anchors(),
        &short_root_snap,
        ValidationLimits::default(),
    );
    let mut now_t = h.now;
    let clamp_rep = loop {
        match clamp_machine.step(now_t, &MOCK_CRYPTO) {
            DnssecAction::Finished(r) => break r,
            DnssecAction::Query { name: qn, rtype } => {
                if qn == ex_zone && rtype == RecordType::Dnskey {
                    now_t = UnixTime::from_secs(h.now.seconds() + 5);
                }
                let reply = h.serve_subquery(&qn, rtype);
                clamp_machine.on_response(&qn, rtype, &reply, now_t, &MOCK_CRYPTO);
            }
        }
    };
    assert_secure_positive(&clamp_rep.status, &www, 300);
    let ex_update = clamp_rep
        .learned_zones
        .iter()
        .find(|u| u.zone == ex_zone)
        .expect("example.com. learned");
    let ZoneTrust::Secure(ref ex_keys) = ex_update.trust else {
        panic!("expected Secure example.com. keys");
    };
    assert_eq!(ex_keys.ttl, 5);
    assert_eq!(ex_keys.sig_remaining_secs, 5);

    // 2. Cached `ZoneTrust::Insecure { UnsignedDelegation, ttl: 5 }` expires
    //    when clock advances to `now + 30s` between Step 1 and Step 2, causing
    //    the validator to re-probe `DS(unsigned.com.)` fresh at `now + 30s`.
    let alias = name("alias.net.");
    let unsigned_zone = name("unsigned.com.");
    let unsigned_target = name("www.unsigned.com.");
    let alias_cname = in_rr(&alias, 300, Rdata::Cname(unsigned_target.clone()));
    let alias_cname_sig = h.sign(
        &net_zone,
        &h.net_zsk,
        &alias,
        300,
        2,
        slice::from_ref(&alias_cname),
    );
    let unsigned_a = in_rr(
        &unsigned_target,
        60,
        Rdata::A(Ipv4Addr::new(198, 51, 100, 32)),
    );
    let mut insecure_snap = ZoneTrustSnapshot::empty();
    insecure_snap.insert(
        unsigned_zone.clone(),
        DnsClass::In,
        ZoneTrust::Insecure {
            reason: InsecureReason::UnsignedDelegation,
            ttl: 5,
        },
    );
    let mut reprobe_machine = DnssecValidatorMachine::start(
        alias.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &alias,
            RecordType::A,
            Rcode::NoError,
            vec![alias_cname, alias_cname_sig, unsigned_a],
            Vec::new(),
        ),
        h.root_anchors(),
        &insecure_snap,
        ValidationLimits::default(),
    );
    let mut now_t = h.now;
    let mut probed_unsigned_ds = false;
    let reprobe_rep = loop {
        match reprobe_machine.step(now_t, &MOCK_CRYPTO) {
            DnssecAction::Finished(r) => break r,
            DnssecAction::Query { name: qn, rtype } => {
                if qn == com && rtype == RecordType::Ds {
                    now_t = UnixTime::from_secs(h.now.seconds() + 30);
                }
                if qn == unsigned_zone && rtype == RecordType::Ds {
                    probed_unsigned_ds = true;
                }
                let reply = h.serve_subquery(&qn, rtype);
                reprobe_machine.on_response(&qn, rtype, &reply, now_t, &MOCK_CRYPTO);
            }
        }
    };
    assert!(
        probed_unsigned_ds,
        "expired cached Insecure zone must be re-probed via DS"
    );
    assert_eq!(
        reprobe_rep.status,
        SecurityStatus::Insecure(InsecureReason::InsecureChainTarget)
    );
}

#[test]
fn validator_yxdomain_qtype_any_validates_stuffed_rrsets_and_referral_clamps_bounds() {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");

    // 1. `QTYPE=ANY` with `RCODE=YXDOMAIN` and an unsigned stuffed `TXT` at
    //    `QNAME` alongside a valid signed overflowing `DNAME` MUST fail closed
    //    (`Bogus(MissingRrsig)` per RFC 6840 §4.2 & RFC 6672 §2.4).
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
    let stuffed_txt = in_rr(
        &yx_qname,
        300,
        Rdata::Unknown {
            rtype: RecordType::Txt,
            data: vec![3, b'b', b'a', b'd'],
        },
    );
    let (stuffed_yx_rep, _) = run_machine_with(
        &h,
        (yx_qname.clone(), RecordType::Any, DnsClass::In),
        make_response(
            &yx_qname,
            RecordType::Any,
            Rcode::YxDomain,
            vec![yx_dname, yx_sig, stuffed_txt],
            Vec::new(),
        ),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
        |n, t| {
            if n.is_strict_subdomain_of(&ex_zone) && t == RecordType::Ds {
                h.in_zone_ds_response(&ex_zone, &h.ex_zsk, n)
            } else {
                h.serve_subquery(n, t)
            }
        },
    );
    assert_eq!(
        stuffed_yx_rep.status,
        SecurityStatus::Bogus(BogusReason::MissingRrsig)
    );

    // 2. Authenticated unsigned delegation referral with a short-lived (`10s`)
    //    parent delegation `NSEC` clamps `ValidatedResponse` bounds on BOTH
    //    cold and warm caches.
    let alias = name("alias.example.com.");
    let unsigned_zone = name("unsigned.com.");
    let unsigned_target = name("leaf.unsigned.com.");
    let ref_cname = in_rr(&alias, 300, Rdata::Cname(unsigned_target.clone()));
    let ref_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &alias,
        300,
        3,
        slice::from_ref(&ref_cname),
    );
    let deleg_ns = in_rr(&unsigned_zone, 300, Rdata::Ns(name("ns1.unsigned.com.")));
    let short_deleg_nsec = in_rr(
        &unsigned_zone,
        10,
        Rdata::Nsec(NsecRecord::from_types(
            name("z.com."),
            &[RecordType::Ns, RecordType::Nsec],
        )),
    );
    let short_deleg_sig = sign_rrset_mock(
        MockSignParams {
            zone: &com,
            key: &h.com_zsk,
            owner: &unsigned_zone,
            orig_ttl: 10,
            rrsig_ttl: 10,
            labels: 2,
            inception: h.inception,
            expiration: (h.now.seconds() as u32) + 10,
        },
        slice::from_ref(&short_deleg_nsec),
    );
    let ref_msg = make_response(
        &alias,
        RecordType::A,
        Rcode::NoError,
        vec![ref_cname, ref_cname_sig],
        vec![deleg_ns, short_deleg_nsec, short_deleg_sig],
    );
    let (cold_rep, _) = run_machine(
        &h,
        alias.clone(),
        RecordType::A,
        ref_msg.clone(),
        &ZoneTrustSnapshot::empty(),
    );
    let mut warm_snap = ZoneTrustSnapshot::empty();
    for learned in &cold_rep.learned_zones {
        warm_snap.insert(learned.zone.clone(), learned.class, learned.trust.clone());
    }
    warm_snap.insert(
        unsigned_zone,
        DnsClass::In,
        ZoneTrust::Insecure {
            reason: InsecureReason::UnsignedDelegation,
            ttl: 600,
        },
    );
    let (warm_rep, warm_queries) = run_machine(&h, alias, RecordType::A, ref_msg, &warm_snap);
    assert!(warm_queries.is_empty());
    for status in [&cold_rep.status, &warm_rep.status] {
        assert!(matches!(
            status,
            SecurityStatus::Secure(r)
                if r.kind == ValidatedAnswerKind::CnameReferral { target: unsigned_target.clone() }
                    && r.effective_ttl == 10
                    && r.min_sig_remaining_secs == 10
        ));
    }
}

#[test]
fn validator_opt_out_wildcard_tracks_nsec3_sig_expiration_across_steps() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let net_zone = name("net.");
    let wc_owner = name("foo.example.com.");
    let net_target = name("target.net.");

    let salt = decode_hex("ccdd");
    let mut b = Nsec3HashBudget::default();
    let h_ex = nsec3_hash(&MOCK_CRYPTO, &ex_zone, &salt, 1, &mut b).unwrap();
    let optout_owner = make_nsec3_owner(&ex_zone, &h_ex);
    let optout_nsec3 = in_rr(
        &optout_owner,
        300,
        Rdata::Nsec3(make_nsec3_record(
            NSEC3_HASH_SHA1,
            NSEC3_FLAG_OPT_OUT,
            1,
            salt,
            h_ex.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        )),
    );
    // Long-lived wildcard `RRSIG(CNAME)` (300s) paired with a short-lived
    // Opt-Out proving `RRSIG(NSEC3)` expiring at `now + 30s`.
    let short_optout_sig = sign_rrset_mock(
        MockSignParams {
            zone: &ex_zone,
            key: &h.ex_zsk,
            owner: &optout_owner,
            orig_ttl: 300,
            rrsig_ttl: 300,
            labels: 3,
            inception: h.inception,
            expiration: (h.now.seconds() as u32) + 30,
        },
        slice::from_ref(&optout_nsec3),
    );
    let wc_cname = in_rr(&wc_owner, 300, Rdata::Cname(net_target.clone()));
    let wc_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &wc_owner,
        300,
        2,
        slice::from_ref(&wc_cname),
    );
    let target_a = in_rr(&net_target, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 40)));
    let target_a_sig = h.sign(
        &net_zone,
        &h.net_zsk,
        &net_target,
        300,
        2,
        slice::from_ref(&target_a),
    );
    let msg = make_response(
        &wc_owner,
        RecordType::A,
        Rcode::NoError,
        vec![wc_cname, wc_cname_sig, target_a, target_a_sig],
        vec![optout_nsec3, short_optout_sig],
    );

    for (advance_secs, expect_expired) in [(45, true), (15, false)] {
        let mut machine = DnssecValidatorMachine::start(
            wc_owner.clone(),
            RecordType::A,
            DnsClass::In,
            msg.clone(),
            h.root_anchors(),
            &ZoneTrustSnapshot::empty(),
            ValidationLimits::default(),
        );
        let mut now_t = h.now;
        let report = loop {
            match machine.step(now_t, &MOCK_CRYPTO) {
                DnssecAction::Finished(r) => break r,
                DnssecAction::Query { name: qn, rtype } => {
                    if qn == net_zone && rtype == RecordType::Ds {
                        now_t = UnixTime::from_secs(h.now.seconds() + advance_secs);
                    }
                    let reply = h.serve_subquery(&qn, rtype);
                    machine.on_response(&qn, rtype, &reply, now_t, &MOCK_CRYPTO);
                }
            }
        };
        if expect_expired {
            assert_eq!(
                report.status,
                SecurityStatus::Bogus(BogusReason::SignatureTimeInvalid)
            );
        } else {
            assert_eq!(
                report.status,
                SecurityStatus::Insecure(InsecureReason::Nsec3OptOut)
            );
        }
    }
}

#[test]
fn validator_unsigned_delegation_referral_rejects_excessive_nsec3_iterations_on_cold_and_warm_caches()
 {
    let h = MockHierarchy::new();
    let com = name("com.");
    let ex_zone = name("example.com.");
    let unsigned_zone = name("unsigned.com.");
    let unsigned_target = name("leaf.unsigned.com.");
    let alias = name("alias.example.com.");

    let ref_cname = in_rr(&alias, 300, Rdata::Cname(unsigned_target));
    let ref_cname_sig = h.sign(
        &ex_zone,
        &h.ex_zsk,
        &alias,
        300,
        3,
        slice::from_ref(&ref_cname),
    );
    let deleg_ns = in_rr(&unsigned_zone, 300, Rdata::Ns(name("ns1.unsigned.com.")));
    let salt = decode_hex("eeff");
    let mut b = Nsec3HashBudget::default();
    let h_com = nsec3_hash(&MOCK_CRYPTO, &com, &salt, 1, &mut b).unwrap();
    let high_iter_owner = make_nsec3_owner(&com, &h_com);
    let high_iter_nsec3 = in_rr(
        &high_iter_owner,
        120,
        Rdata::Nsec3(make_nsec3_record(
            NSEC3_HASH_SHA1,
            NSEC3_FLAG_OPT_OUT,
            500,
            salt,
            h_com.to_vec(),
            &[RecordType::Soa, RecordType::Ns],
        )),
    );
    let high_iter_sig = h.sign(
        &com,
        &h.com_zsk,
        &high_iter_owner,
        120,
        2,
        slice::from_ref(&high_iter_nsec3),
    );
    let msg = make_response(
        &alias,
        RecordType::A,
        Rcode::NoError,
        vec![ref_cname, ref_cname_sig],
        vec![deleg_ns, high_iter_nsec3, high_iter_sig],
    );

    let (cold_rep, _) = run_machine(
        &h,
        alias.clone(),
        RecordType::A,
        msg.clone(),
        &ZoneTrustSnapshot::empty(),
    );
    assert_eq!(
        cold_rep.status,
        SecurityStatus::Bogus(BogusReason::Nsec3IterationsExceeded {
            iterations: 500,
            max: 100,
        })
    );

    let mut warm_snap = ZoneTrustSnapshot::empty();
    for learned in &cold_rep.learned_zones {
        warm_snap.insert(learned.zone.clone(), learned.class, learned.trust.clone());
    }
    warm_snap.insert(
        unsigned_zone,
        DnsClass::In,
        ZoneTrust::Insecure {
            reason: InsecureReason::UnsignedDelegation,
            ttl: 600,
        },
    );
    let (warm_rep, warm_queries) = run_machine(&h, alias, RecordType::A, msg, &warm_snap);
    assert!(warm_queries.is_empty());
    assert_eq!(
        warm_rep.status,
        SecurityStatus::Bogus(BogusReason::Nsec3IterationsExceeded {
            iterations: 500,
            max: 100,
        })
    );
}

#[test]
fn validator_step_after_finished_returns_immutable_cached_report() {
    let h = MockHierarchy::new();
    let ex_zone = name("example.com.");
    let www = name("www.example.com.");
    let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 41)));
    let a_sig = h.sign(&ex_zone, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr));

    // 1. After completing as `Secure`, subsequent `step()` calls with a much
    //    later timestamp or a pre-epoch timestamp MUST return the exact cached
    //    `ValidationReport` without skewing `learned_zones` or overwriting status.
    let mut machine = DnssecValidatorMachine::start(
        www.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr.clone(), a_sig.clone()],
            Vec::new(),
        ),
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
    );
    let initial_report = loop {
        match machine.step(h.now, &MOCK_CRYPTO) {
            DnssecAction::Finished(r) => break r,
            DnssecAction::Query { name: qn, rtype } => {
                let reply = h.serve_subquery(&qn, rtype);
                machine.on_response(&qn, rtype, &reply, h.now, &MOCK_CRYPTO);
            }
        }
    };
    assert_secure_positive(&initial_report.status, &www, 300);
    assert!(!initial_report.learned_zones.is_empty());

    assert_eq!(
        machine.step(UnixTime::from_secs(h.now.seconds() + 10_000), &MOCK_CRYPTO),
        DnssecAction::Finished(initial_report.clone())
    );
    assert_eq!(
        machine.step(UnixTime::from_secs(-1), &MOCK_CRYPTO),
        DnssecAction::Finished(initial_report)
    );

    // 2. When `terminal` was entered via `on_subquery_failed()`, the first
    //    `step()` caches the terminal report and later pre-epoch `step()` calls
    //    return it verbatim.
    let mut failed_machine = DnssecValidatorMachine::start(
        www.clone(),
        RecordType::A,
        DnsClass::In,
        make_response(
            &www,
            RecordType::A,
            Rcode::NoError,
            vec![a_rr, a_sig],
            Vec::new(),
        ),
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        ValidationLimits::default(),
    );
    let DnssecAction::Query { .. } = failed_machine.step(h.now, &MOCK_CRYPTO) else {
        panic!("expected root DNSKEY query");
    };
    failed_machine.on_subquery_failed();
    let DnssecAction::Finished(failed_report) = failed_machine.step(h.now, &MOCK_CRYPTO) else {
        panic!("expected terminal Bogus report");
    };
    assert_eq!(
        failed_report.status,
        SecurityStatus::Bogus(BogusReason::DnskeyAuthenticationFailed)
    );
    assert_eq!(
        failed_machine.step(UnixTime::from_secs(-1), &MOCK_CRYPTO),
        DnssecAction::Finished(failed_report)
    );
}
