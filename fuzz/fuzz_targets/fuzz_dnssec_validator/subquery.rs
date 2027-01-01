use std::net::Ipv4Addr;
use std::slice;

use aioduct::__fuzz::dns_machine::time::UnixTime;
use aioduct::__fuzz::dns_machine::wire::{
    DnsClass, DsRecord, NSEC3_FLAG_OPT_OUT, NSEC3_HASH_SHA1, Name, NsecRecord, Rcode, Rdata,
    RecordType,
};
use aioduct::__fuzz::dnssec::{
    BogusReason, DS_DIGEST_SHA1, DS_DIGEST_SHA256, DnssecAction, DnssecValidatorMachine,
    InsecureReason, Nsec3HashBudget, SecurityStatus, ValidationLimits, ZoneTrustSnapshot,
    compute_ds_digest, nsec3_hash,
};

use crate::common::*;
use crate::structured::FuzzHierarchy;

pub(crate) fn run_structured_subquery_scenario(
    scenario: u8,
    flags: u8,
    extra: u8,
) -> Result<(), String> {
    let h = FuzzHierarchy::new(1_700_000_000);
    let root = Name::root();
    let com = Name::from_ascii("com.").unwrap_or_else(|_| Name::root());
    let ex = Name::from_ascii("example.com.").unwrap_or_else(|_| Name::root());
    let www = Name::from_ascii("www.example.com.").unwrap_or_else(|_| Name::root());
    let net = Name::from_ascii("net.").unwrap_or_else(|_| Name::root());
    let target = Name::from_ascii("target.net.").unwrap_or_else(|_| Name::root());
    let mid = Name::from_ascii("mid.example.com.").unwrap_or_else(|_| Name::root());
    let leaf = Name::from_ascii("sub.mid.example.com.").unwrap_or_else(|_| Name::root());
    let alt = Name::from_ascii("alt.com.").unwrap_or_else(|_| Name::root());
    let long_target = Name::from_ascii(&format!(
        "{}.{}.{}.net.",
        "a".repeat(62),
        "b".repeat(62),
        "c".repeat(62)
    ))
    .unwrap_or_else(|_| net.clone());
    let long_prefix_name = |base: &Name| {
        Name::from_ascii(&format!(
            "{}.{}.{}",
            "x".repeat(45),
            "y".repeat(45),
            base.to_fqdn()
        ))
        .unwrap_or_else(|_| base.clone())
    };
    let overflow_zone =
        Name::from_ascii(&format!("{}.com.", "x".repeat(63))).unwrap_or_else(|_| com.clone());
    let overflow_zone_fqdn = overflow_zone.to_fqdn();
    let overflow_q =
        Name::from_ascii(&format!("www.{overflow_zone_fqdn}")).unwrap_or_else(|_| www.clone());
    let (qname, qtype, initial) = if scenario == 15 {
        // Sign with `ex_zsk` (not `com_zsk`) so the validator skips the
        // optimistic `com.` fast path and actually issues `ChildDs` for
        // `overflow_zone`.
        let ov_a = in_rr(&overflow_q, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 15)));
        let ov_sig = h.sign(
            &ex,
            &h.ex_zsk,
            &overflow_q,
            300,
            overflow_q.dnssec_label_count() as u8,
            slice::from_ref(&ov_a),
        );
        (
            overflow_q.clone(),
            RecordType::A,
            make_response(
                &overflow_q,
                RecordType::A,
                DnsClass::In,
                Rcode::NoError,
                vec![ov_a, ov_sig],
                Vec::new(),
            ),
        )
    } else if scenario == 16 {
        // Sign with `ex_zsk` (not `com_zsk`) so `ChildDs` for `example.com.`
        // always executes `answer_chain_reaches_yxdomain_overflow`.
        let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 16)));
        let a_sig = h.sign(&ex, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr));
        (
            www.clone(),
            RecordType::A,
            make_response(
                &www,
                RecordType::A,
                DnsClass::In,
                Rcode::NoError,
                vec![a_rr, a_sig],
                Vec::new(),
            ),
        )
    } else if scenario == 18 {
        // Sign with `mid` (not `ex_zsk`) so the validator skips the optimistic
        // `example.com.` fast path and always issues `ChildDs` for
        // `mid.example.com.`.
        let leaf_a = in_rr(&leaf, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 20)));
        let leaf_sig = h.sign(&mid, &h.ex_zsk, &leaf, 300, 4, slice::from_ref(&leaf_a));
        (
            leaf.clone(),
            RecordType::A,
            make_response(
                &leaf,
                RecordType::A,
                DnsClass::In,
                Rcode::NoError,
                vec![leaf_a, leaf_sig],
                Vec::new(),
            ),
        )
    } else {
        let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 10)));
        let a_sig = h.sign(&ex, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr));
        (
            www.clone(),
            RecordType::A,
            make_response(
                &www,
                RecordType::A,
                DnsClass::In,
                Rcode::NoError,
                vec![a_rr, a_sig],
                Vec::new(),
            ),
        )
    };

    let mut limits = ValidationLimits::default();
    limits.nsec3.max_iterations = 4;
    limits.nsec3.max_hash_ops = 128;
    if scenario == 20 {
        if (flags & 0x01) != 0 {
            limits.max_chain_depth = 1;
        } else {
            limits.max_subqueries = 2;
        }
    }

    let mut machine = DnssecValidatorMachine::start(
        qname,
        qtype,
        DnsClass::In,
        initial,
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        limits,
    );

    let mut now = h.now;
    let mut finished = None;
    let mode = extra % 4;
    let mut ds_queries_seen = 0usize;

    for _ in 0..40 {
        match machine.step(now, &h.crypto) {
            DnssecAction::Finished(report) => {
                finished = Some(report);
                break;
            }
            DnssecAction::Query { name, rtype } => {
                let mut next_now = now;
                let reply = match (scenario, name.to_fqdn().as_str(), rtype) {
                    // 12: Non-NOERROR AnchorDnskey or ChildDnskey RCODE.
                    (12, ".", RecordType::Dnskey) if (flags & 0x01) == 0 => make_response(
                        &root,
                        RecordType::Dnskey,
                        DnsClass::In,
                        if (flags & 0x02) != 0 {
                            Rcode::ServFail
                        } else {
                            Rcode::NxDomain
                        },
                        Vec::new(),
                        Vec::new(),
                    ),
                    (12, "com.", RecordType::Dnskey) if (flags & 0x01) != 0 => make_response(
                        &com,
                        RecordType::Dnskey,
                        DnsClass::In,
                        if (flags & 0x02) != 0 {
                            Rcode::ServFail
                        } else {
                            Rcode::NxDomain
                        },
                        Vec::new(),
                        Vec::new(),
                    ),
                    // 13: Positive ChildDs edge cases.
                    (13, "com.", RecordType::Ds) => match mode {
                        0 => {
                            let ds = DsRecord {
                                key_tag: h.com_ksk.key_tag(),
                                algorithm: h.com_ksk.algorithm,
                                digest_type: DS_DIGEST_SHA256,
                                digest: compute_ds_digest(
                                    &h.crypto,
                                    &com,
                                    &h.com_ksk,
                                    DS_DIGEST_SHA256,
                                )
                                .unwrap_or_default(),
                            };
                            let rr = in_rr(&com, 1800, Rdata::Ds(ds));
                            make_response(
                                &com,
                                RecordType::Ds,
                                DnsClass::In,
                                Rcode::NxDomain,
                                vec![rr],
                                Vec::new(),
                            )
                        }
                        1 => {
                            // Only unsupported DS algorithm -> Insecure(UnsupportedAlgorithmOrDigest).
                            let ds = DsRecord {
                                key_tag: 1,
                                algorithm: 5, // RSA/SHA-1 unsupported
                                digest_type: DS_DIGEST_SHA1,
                                digest: vec![0xAA; 20],
                            };
                            let rr = in_rr(&com, 1800, Rdata::Ds(ds));
                            let sig =
                                h.sign(&root, &h.root_zsk, &com, 1800, 1, slice::from_ref(&rr));
                            make_response(
                                &com,
                                RecordType::Ds,
                                DnsClass::In,
                                Rcode::NoError,
                                vec![rr, sig],
                                Vec::new(),
                            )
                        }
                        2 => {
                            // Time-invalid RRSIG on DS -> SignatureTimeInvalid preserved.
                            let ds = DsRecord {
                                key_tag: h.com_ksk.key_tag(),
                                algorithm: h.com_ksk.algorithm,
                                digest_type: DS_DIGEST_SHA256,
                                digest: vec![0x11; 32],
                            };
                            let rr = in_rr(&com, 1800, Rdata::Ds(ds));
                            let sig = sign_rrset(
                                SignParams {
                                    zone: &root,
                                    key: &h.root_zsk,
                                    owner: &com,
                                    orig_ttl: 1800,
                                    rrsig_ttl: 1800,
                                    labels: 1,
                                    inception: 100,
                                    expiration: 200,
                                },
                                slice::from_ref(&rr),
                            )
                            .unwrap_or_else(|| in_rr(&com, 1800, Rdata::A(Ipv4Addr::UNSPECIFIED)));
                            make_response(
                                &com,
                                RecordType::Ds,
                                DnsClass::In,
                                Rcode::NoError,
                                vec![rr, sig],
                                Vec::new(),
                            )
                        }
                        _ => {
                            // Bad signature on DS -> collapsed to InvalidDsProof.
                            let ds = DsRecord {
                                key_tag: h.com_ksk.key_tag(),
                                algorithm: h.com_ksk.algorithm,
                                digest_type: DS_DIGEST_SHA256,
                                digest: vec![0x22; 32],
                            };
                            let rr = in_rr(&com, 1800, Rdata::Ds(ds));
                            let mut sig =
                                h.sign(&root, &h.root_zsk, &com, 1800, 1, slice::from_ref(&rr));
                            if let Rdata::Rrsig(ref mut r) = sig.rdata
                                && let Some(b) = r.signature.first_mut()
                            {
                                *b ^= 0xFF;
                            }
                            make_response(
                                &com,
                                RecordType::Ds,
                                DnsClass::In,
                                Rcode::NoError,
                                vec![rr, sig],
                                Vec::new(),
                            )
                        }
                    },
                    // 14: ChildDs signed DNAME redirect (NOERROR valid / bad synth / bad sig).
                    (14, "example.com.", RecordType::Ds) => {
                        let dname = in_rr(&com, 300, Rdata::Dname(net.clone()));
                        let mut dname_sig =
                            h.sign(&com, &h.com_zsk, &com, 300, 1, slice::from_ref(&dname));
                        if mode == 2
                            && let Rdata::Rrsig(ref mut r) = dname_sig.rdata
                            && let Some(b) = r.signature.first_mut()
                        {
                            *b ^= 0x55;
                        }
                        let synth_dest = if mode == 1 {
                            alt.clone()
                        } else {
                            Name::from_ascii("example.net.").unwrap_or_else(|_| net.clone())
                        };
                        let synth = in_rr(&ex, 0, Rdata::Cname(synth_dest));
                        make_response(
                            &ex,
                            RecordType::Ds,
                            DnsClass::In,
                            Rcode::NoError,
                            vec![dname, dname_sig, synth],
                            Vec::new(),
                        )
                    }
                    // 15: ChildDs signed DNAME with RCODE=YXDOMAIN direct overflow.
                    (15, qn, RecordType::Ds) if qn == overflow_zone_fqdn.as_str() => {
                        let dname = in_rr(&com, 300, Rdata::Dname(long_target.clone()));
                        let dname_sig =
                            h.sign(&com, &h.com_zsk, &com, 300, 1, slice::from_ref(&dname));
                        let mut ans = vec![dname, dname_sig];
                        if mode == 1 {
                            // Extra CNAME invalidates direct_overflow check.
                            ans.push(in_rr(&overflow_zone, 0, Rdata::Cname(alt.clone())));
                        }
                        make_response(
                            &overflow_zone,
                            RecordType::Ds,
                            DnsClass::In,
                            Rcode::YxDomain,
                            ans,
                            Vec::new(),
                        )
                    }
                    // 16: Multi-hop RCODE=YXDOMAIN chain in ChildDs.
                    (16, "example.com.", RecordType::Ds) => {
                        let hop_mid = long_prefix_name(&alt);
                        match mode {
                            0 => {
                                // DNAME -> valid synth CNAME -> downstream overflowing DNAME.
                                let d1 = in_rr(&com, 300, Rdata::Dname(hop_mid.clone()));
                                let d1s =
                                    h.sign(&com, &h.com_zsk, &com, 300, 1, slice::from_ref(&d1));
                                let synth_target = ex
                                    .synthesize_dname_target(&com, &hop_mid)
                                    .ok()
                                    .flatten()
                                    .unwrap_or_else(|| hop_mid.clone());
                                let synth = in_rr(&ex, 0, Rdata::Cname(synth_target));
                                let d2 = in_rr(&alt, 300, Rdata::Dname(long_target.clone()));
                                make_response(
                                    &ex,
                                    RecordType::Ds,
                                    DnsClass::In,
                                    Rcode::YxDomain,
                                    vec![d1, d1s, synth, d2],
                                    Vec::new(),
                                )
                            }
                            1 => {
                                // CNAME -> CNAME -> overflowing DNAME.
                                let c1 = in_rr(&ex, 300, Rdata::Cname(mid.clone()));
                                let c1s =
                                    h.sign(&com, &h.com_zsk, &ex, 300, 2, slice::from_ref(&c1));
                                let c2 = in_rr(&mid, 300, Rdata::Cname(hop_mid.clone()));
                                let d2 = in_rr(&alt, 300, Rdata::Dname(long_target.clone()));
                                make_response(
                                    &ex,
                                    RecordType::Ds,
                                    DnsClass::In,
                                    Rcode::YxDomain,
                                    vec![c1, c1s, c2, d2],
                                    Vec::new(),
                                )
                            }
                            2 => {
                                // Spurious YXDOMAIN: CNAME -> non-overflowing target.
                                let c1 = in_rr(&ex, 300, Rdata::Cname(target.clone()));
                                let c1s =
                                    h.sign(&com, &h.com_zsk, &ex, 300, 2, slice::from_ref(&c1));
                                make_response(
                                    &ex,
                                    RecordType::Ds,
                                    DnsClass::In,
                                    Rcode::YxDomain,
                                    vec![c1, c1s],
                                    Vec::new(),
                                )
                            }
                            _ => {
                                // Conflicting CNAMEs under YXDOMAIN -> InvalidDsProof.
                                let c1 = in_rr(&ex, 300, Rdata::Cname(target.clone()));
                                let c2 = in_rr(&ex, 300, Rdata::Cname(alt.clone()));
                                make_response(
                                    &ex,
                                    RecordType::Ds,
                                    DnsClass::In,
                                    Rcode::YxDomain,
                                    vec![c1, c2],
                                    Vec::new(),
                                )
                            }
                        }
                    }
                    (16, "www.example.com.", RecordType::Ds) => {
                        h.in_zone_ds_nsec(&com, &h.com_zsk, &www)
                    }
                    // 17: ChildDs signed CNAME redirect (NOERROR / NXDOMAIN / bad sig).
                    (17, "example.com.", RecordType::Ds) => {
                        let c1 = in_rr(&ex, 300, Rdata::Cname(target.clone()));
                        let mut c1s = h.sign(&com, &h.com_zsk, &ex, 300, 2, slice::from_ref(&c1));
                        if mode == 2
                            && let Rdata::Rrsig(ref mut r) = c1s.rdata
                            && let Some(b) = r.signature.first_mut()
                        {
                            *b ^= 0x33;
                        }
                        let rc = if mode == 1 {
                            Rcode::NxDomain
                        } else {
                            Rcode::NoError
                        };
                        make_response(
                            &ex,
                            RecordType::Ds,
                            DnsClass::In,
                            rc,
                            vec![c1, c1s],
                            Vec::new(),
                        )
                    }
                    // 18: ChildDs wildcard-expanded signed CNAME (NSEC / Opt-Out NSEC3 / missing proof).
                    (18, "mid.example.com.", RecordType::Ds) => {
                        let c1 = in_rr(&mid, 300, Rdata::Cname(target.clone()));
                        let c1s = h.sign(&ex, &h.ex_zsk, &mid, 300, 2, slice::from_ref(&c1));
                        let auth = match mode {
                            0 => {
                                // Valid NSEC covering `mid.example.com.` (apex -> apex wraps full zone).
                                let nsec = in_rr(
                                    &ex,
                                    300,
                                    Rdata::Nsec(NsecRecord::from_types(
                                        ex.clone(),
                                        &[RecordType::Soa, RecordType::Ns],
                                    )),
                                );
                                let ns =
                                    h.sign(&ex, &h.ex_zsk, &ex, 300, 2, slice::from_ref(&nsec));
                                vec![nsec, ns]
                            }
                            1 => {
                                // Opt-Out NSEC3 covering next closer -> LearnedInsecure(UnsignedDelegation).
                                let mut hb = Nsec3HashBudget {
                                    max_iterations: 4,
                                    max_hash_ops: 64,
                                    used_hash_ops: 0,
                                };
                                let ex_h =
                                    nsec3_hash(&h.crypto, &ex, b"", 0, &mut hb).unwrap_or([0; 20]);
                                let owner =
                                    make_nsec3_owner(&ex, &ex_h).unwrap_or_else(|| ex.clone());
                                let nsec3 = in_rr(
                                    &owner,
                                    300,
                                    Rdata::Nsec3(make_nsec3_record(
                                        NSEC3_HASH_SHA1,
                                        NSEC3_FLAG_OPT_OUT,
                                        0,
                                        Vec::new(),
                                        ex_h.to_vec(),
                                        &[RecordType::Soa, RecordType::Ns, RecordType::Dnskey],
                                    )),
                                );
                                let ns = h.sign(
                                    &ex,
                                    &h.ex_zsk,
                                    &owner,
                                    300,
                                    owner.dnssec_label_count() as u8,
                                    slice::from_ref(&nsec3),
                                );
                                vec![nsec3, ns]
                            }
                            _ => Vec::new(), // Missing wildcard proof -> Bogus.
                        };
                        make_response(
                            &mid,
                            RecordType::Ds,
                            DnsClass::In,
                            Rcode::NoError,
                            vec![c1, c1s],
                            auth,
                        )
                    }
                    // 19: ChildDs unexpected RCODE and denial failure paths.
                    (19, "example.com.", RecordType::Ds) => match mode {
                        0 => make_response(
                            &ex,
                            RecordType::Ds,
                            DnsClass::In,
                            Rcode::ServFail,
                            Vec::new(),
                            Vec::new(),
                        ),
                        1 => make_response(
                            &ex,
                            RecordType::Ds,
                            DnsClass::In,
                            Rcode::NoError,
                            Vec::new(),
                            Vec::new(),
                        ),
                        2 => {
                            let nsec = in_rr(
                                &ex,
                                300,
                                Rdata::Nsec(NsecRecord::from_types(
                                    com.clone(),
                                    &[RecordType::Ns, RecordType::Nsec],
                                )),
                            );
                            let mut sig =
                                h.sign(&com, &h.com_zsk, &ex, 300, 2, slice::from_ref(&nsec));
                            if let Rdata::Rrsig(ref mut r) = sig.rdata
                                && let Some(b) = r.signature.first_mut()
                            {
                                *b ^= 0x77;
                            }
                            make_response(
                                &ex,
                                RecordType::Ds,
                                DnsClass::In,
                                Rcode::NoError,
                                Vec::new(),
                                vec![make_soa(&com), nsec, sig],
                            )
                        }
                        _ => {
                            let nsec3 = in_rr(
                                &ex,
                                300,
                                Rdata::Nsec3(make_nsec3_record(
                                    NSEC3_HASH_SHA1,
                                    NSEC3_FLAG_OPT_OUT,
                                    99, // exceeds max_iterations=4
                                    Vec::new(),
                                    vec![0x01; 20],
                                    &[RecordType::Ns],
                                )),
                            );
                            let sig =
                                h.sign(&com, &h.com_zsk, &ex, 300, 2, slice::from_ref(&nsec3));
                            make_response(
                                &ex,
                                RecordType::Ds,
                                DnsClass::In,
                                Rcode::NoError,
                                Vec::new(),
                                vec![make_soa(&com), nsec3, sig],
                            )
                        }
                    },
                    // 21: Clock step backward / ancestor expiration during ChildDs / ChildDnskey.
                    (21, "com.", RecordType::Ds) => {
                        if (flags & 0x01) == 0 {
                            next_now = if (flags & 0x02) != 0 {
                                UnixTime::from_secs(now.seconds().saturating_sub(50))
                            } else {
                                UnixTime::from_secs(now.seconds().saturating_add(200_000))
                            };
                        }
                        h.serve_subquery(&name, rtype, false, false, 0)
                    }
                    (21, "com.", RecordType::Dnskey) => {
                        if (flags & 0x01) != 0 {
                            next_now = if (flags & 0x02) != 0 {
                                UnixTime::from_secs(now.seconds().saturating_sub(50))
                            } else {
                                UnixTime::from_secs(now.seconds().saturating_add(200_000))
                            };
                        }
                        h.serve_subquery(&name, rtype, false, false, 0)
                    }
                    _ => h.serve_subquery(&name, rtype, false, false, 0),
                };
                if rtype == RecordType::Ds {
                    ds_queries_seen += 1;
                }
                now = next_now;
                machine.on_response(&name, rtype, &reply, now, &h.crypto);
            }
        }
    }

    let Some(report) = finished else {
        return Err(format!(
            "subquery scenario {scenario} (flags={flags:#x} mode={mode}) failed to terminate"
        ));
    };
    let _ = ds_queries_seen;
    match scenario {
        12 if !matches!(
            report.status,
            SecurityStatus::Bogus(BogusReason::DnskeyAuthenticationFailed)
        ) =>
        {
            Err(format!(
                "scenario 12 expected DnskeyAuthenticationFailed, got {:?}",
                report.status
            ))
        }
        13 if mode == 0
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 13 mode=0 expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        13 if mode == 1
            && !matches!(
                report.status,
                SecurityStatus::Insecure(InsecureReason::UnsupportedAlgorithmOrDigest)
            ) =>
        {
            Err(format!(
                "scenario 13 mode=1 expected UnsupportedAlgorithmOrDigest, got {:?}",
                report.status
            ))
        }
        13 if mode == 2
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::SignatureTimeInvalid)
            ) =>
        {
            Err(format!(
                "scenario 13 mode=2 expected SignatureTimeInvalid, got {:?}",
                report.status
            ))
        }
        13 if mode == 3
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 13 mode=3 expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        14 if (mode == 1 || mode == 2)
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 14 mode={mode} expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        15 if mode == 1
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 15 mode=1 expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        15 if mode != 1
            && (ds_queries_seen < 2
                || matches!(
                    report.status,
                    SecurityStatus::Bogus(BogusReason::InvalidDsProof)
                )) =>
        {
            Err(format!(
                "scenario 15 mode={mode} expected ChildDs InZone (ds_queries={ds_queries_seen}), got {:?}",
                report.status
            ))
        }
        16 if mode <= 1
            && (ds_queries_seen < 2
                || matches!(
                    report.status,
                    SecurityStatus::Bogus(BogusReason::InvalidDsProof)
                )) =>
        {
            Err(format!(
                "scenario 16 mode={mode} expected ChildDs InZone (ds_queries={ds_queries_seen}), got {:?}",
                report.status
            ))
        }
        16 if mode >= 2
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 16 mode={mode} expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        17 if mode == 2
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 17 mode=2 expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        18 if mode == 0
            && (ds_queries_seen < 3
                || matches!(
                    report.status,
                    SecurityStatus::Bogus(BogusReason::InvalidDsProof)
                )) =>
        {
            Err(format!(
                "scenario 18 mode=0 expected ChildDs InZone (ds_queries={ds_queries_seen}), got {:?}",
                report.status
            ))
        }
        18 if mode == 1
            && !matches!(
                report.status,
                SecurityStatus::Insecure(InsecureReason::UnsignedDelegation)
            ) =>
        {
            Err(format!(
                "scenario 18 mode=1 expected UnsignedDelegation, got {:?}",
                report.status
            ))
        }
        18 if mode >= 2 && !matches!(report.status, SecurityStatus::Bogus(_)) => Err(format!(
            "scenario 18 mode={mode} expected Bogus, got {:?}",
            report.status
        )),
        19 if mode <= 1
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 19 mode={mode} expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        19 if !matches!(report.status, SecurityStatus::Bogus(_)) => Err(format!(
            "scenario 19 mode={mode} expected Bogus, got {:?}",
            report.status
        )),
        20 if !matches!(
            report.status,
            SecurityStatus::Bogus(BogusReason::ChainBudgetExceeded)
        ) =>
        {
            Err(format!(
                "scenario 20 expected ChainBudgetExceeded, got {:?}",
                report.status
            ))
        }
        21 if !matches!(report.status, SecurityStatus::Bogus(_)) => Err(format!(
            "scenario 21 expected Bogus on clock jump, got {:?}",
            report.status
        )),
        _ => Ok(()),
    }
}
