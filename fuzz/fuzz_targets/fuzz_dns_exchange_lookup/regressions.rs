use std::net::{Ipv4Addr, SocketAddr};

use aioduct::__fuzz::dns_machine::wire::{
    DnsClass, Header, Message, Name, Opcode, Question, Rcode, Rdata, Record, RecordType, WireMode,
    encode_message,
};

use crate::common::is_negative_msg;
use crate::exchange::check_structured_exchange;
use crate::mdns::{
    FuzzMdnsScenario, StructuredMdnsInput, check_mdns_primitives, check_structured_mdns,
};
use crate::raw::check_raw_exchange_and_lookup;
use crate::service_binding::{
    FuzzServiceBindingScenario, StructuredServiceBindingInput, check_structured_service_binding,
    has_unescaped_top_label,
};
use crate::types::*;

pub(crate) fn run_all_regressions() {
    structured_exchange_doh_accepts_case_variant_qname_when_use_0x20_enabled();
    structured_exchange_tracks_encrypted_fallback_negative_upgrade();
    is_negative_msg_treats_strict_ancestor_dname_as_positive();
    structured_and_raw_service_binding_fuzz_scenarios_pass_oracles();
    mdns_fuzz_harness_covers_all_scenarios_and_primitives();
    service_binding_deep_scenarios_cover_all_variants();
}

pub(crate) fn structured_exchange_doh_accepts_case_variant_qname_when_use_0x20_enabled() {
    let input = StructuredExchangeInput {
        rng_seed: 0x00D0_4020,
        qname: "www.example.com.".to_owned(),
        qtype: 1, // A
        servers: vec![FuzzServerSpec {
            addr: SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)),
            protocol: FuzzServerProtocol::DoH,
            trust_negative_responses: true,
            initial_health: FuzzServerHealth::Fresh,
        }],
        attempts: 1,
        timeout_ms: 500,
        rotate: false,
        edns0: true,
        use_vc: false,
        trust_ad: false,
        use_0x20: true,
        dnssec_ok: false,
        edns_udp_payload_size: 1232,
        overall_deadline_ms: Some(2000),
        steps: vec![FuzzExchangeStep {
            advance_ms: 10,
            kind: FuzzExchangeStepKind::CraftedResponse {
                rcode: FuzzRcode::NoError,
                tc: false,
                ad: false,
                with_edns: true,
                answer: FuzzExchangeAnswer::MatchingA(Ipv4Addr::new(93, 184, 216, 34)),
                with_enclosing_soa: false,
                txid_xor: 0,
                flip_0x20_case: true,
                tamper_qname: false,
                tamper_qtype: false,
                tamper_qclass: false,
                qr_false: false,
                tamper_opcode: false,
                forged_ip: false,
                forged_port: false,
                wrong_transport: false,
                compress: false,
            },
        }],
    };

    check_structured_exchange(input)
        .expect("DoH structured exchange should accept case-variant QNAME when use_0x20=true");
}

pub(crate) fn structured_exchange_tracks_encrypted_fallback_negative_upgrade() {
    let crafted_nxdomain = |advance_ms: u64, tc: bool, txid_xor: u16| FuzzExchangeStep {
        advance_ms,
        kind: FuzzExchangeStepKind::CraftedResponse {
            rcode: FuzzRcode::NxDomain,
            tc,
            ad: false,
            with_edns: true,
            answer: FuzzExchangeAnswer::Empty,
            with_enclosing_soa: false,
            txid_xor,
            flip_0x20_case: false,
            tamper_qname: false,
            tamper_qtype: false,
            tamper_qclass: false,
            qr_false: false,
            tamper_opcode: false,
            forged_ip: false,
            forged_port: false,
            wrong_transport: false,
            compress: false,
        },
    };
    let server =
        |last_octet: u8, port: u16, protocol: FuzzServerProtocol, trust_negative| FuzzServerSpec {
            addr: SocketAddr::from((Ipv4Addr::new(192, 0, 2, last_octet), port)),
            protocol,
            trust_negative_responses: trust_negative,
            initial_health: FuzzServerHealth::Fresh,
        };
    let base_input = |servers: Vec<FuzzServerSpec>,
                      overall_deadline_ms: Option<u64>,
                      steps: Vec<FuzzExchangeStep>| StructuredExchangeInput {
        rng_seed: 0x00FA_11BA,
        qname: "www.example.com.".to_owned(),
        qtype: 1, // A
        servers,
        attempts: 1,
        timeout_ms: 500,
        rotate: false,
        edns0: true,
        use_vc: false,
        trust_ad: false,
        use_0x20: true,
        dnssec_ok: false,
        edns_udp_payload_size: 1232,
        overall_deadline_ms,
        steps,
    };

    // Case A: UDP untrusted negative upgraded to DoH untrusted negative,
    // then server 2 times out.
    let case_a = base_input(
        vec![
            server(50, 53, FuzzServerProtocol::Udp, false),
            server(51, 443, FuzzServerProtocol::DoH, false),
            server(52, 53, FuzzServerProtocol::Udp, true),
        ],
        Some(3_000),
        vec![
            crafted_nxdomain(10, false, 0),
            crafted_nxdomain(10, false, 0),
            FuzzExchangeStep {
                advance_ms: 10,
                kind: FuzzExchangeStepKind::Timeout,
            },
        ],
    );
    assert_eq!(check_structured_exchange(case_a), Ok(()));

    // Case B1: UDP untrusted negative upgraded to DoT untrusted negative,
    // then server 2 (DoT) triggers stream wire mismatch.
    let case_b1 = base_input(
        vec![
            server(50, 53, FuzzServerProtocol::Udp, false),
            server(51, 853, FuzzServerProtocol::DoT, false),
            server(52, 853, FuzzServerProtocol::DoT, true),
        ],
        Some(3_000),
        vec![
            crafted_nxdomain(10, false, 0),
            crafted_nxdomain(10, false, 0),
            crafted_nxdomain(10, false, 1),
        ],
    );
    assert_eq!(check_structured_exchange(case_b1), Ok(()));

    // Case B2: UDP untrusted negative upgraded to DoT untrusted negative,
    // then server 2 (DoT) returns TC=1 over stream.
    let case_b2 = base_input(
        vec![
            server(50, 53, FuzzServerProtocol::Udp, false),
            server(51, 853, FuzzServerProtocol::DoT, false),
            server(52, 853, FuzzServerProtocol::DoT, true),
        ],
        Some(3_000),
        vec![
            crafted_nxdomain(10, false, 0),
            crafted_nxdomain(10, false, 0),
            crafted_nxdomain(10, true, 0),
        ],
    );
    assert_eq!(check_structured_exchange(case_b2), Ok(()));

    // Case C: Encrypted-first untrusted negative must not downgrade to a
    // subsequent plaintext untrusted negative.
    let case_c = base_input(
        vec![
            server(50, 443, FuzzServerProtocol::DoH, false),
            server(51, 53, FuzzServerProtocol::Udp, false),
            server(52, 53, FuzzServerProtocol::Udp, true),
        ],
        Some(3_000),
        vec![
            crafted_nxdomain(10, false, 0),
            crafted_nxdomain(10, false, 0),
            FuzzExchangeStep {
                advance_ms: 10,
                kind: FuzzExchangeStepKind::Timeout,
            },
        ],
    );
    assert_eq!(check_structured_exchange(case_c), Ok(()));

    // Case D: RawResponse delivered after overall deadline expires must not
    // corrupt fallback tracking.
    let mut hdr = Header::new_query(0);
    hdr.qr = true;
    hdr.rd = true;
    hdr.opcode = Opcode::Query;
    hdr.rcode = Rcode::NxDomain;
    let doh_nx_wire = encode_message(
        &Message {
            header: hdr,
            questions: vec![Question {
                qname: Name::from_ascii("www.example.com.").unwrap(),
                qtype: RecordType::A,
                qclass: DnsClass::In,
                unicast_response: false,
            }],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        },
        WireMode::Unicast,
    )
    .unwrap();
    let case_d = base_input(
        vec![
            server(50, 53, FuzzServerProtocol::Udp, false),
            server(51, 443, FuzzServerProtocol::DoH, false),
        ],
        Some(100),
        vec![
            crafted_nxdomain(10, false, 0),
            FuzzExchangeStep {
                advance_ms: 200,
                kind: FuzzExchangeStepKind::RawResponse {
                    packet: doh_nx_wire,
                    tcp_framed: false,
                    forged_ip: false,
                    wrong_transport: false,
                },
            },
        ],
    );
    assert_eq!(check_structured_exchange(case_d), Ok(()));
}

pub(crate) fn is_negative_msg_treats_strict_ancestor_dname_as_positive() {
    let qname = Name::from_ascii("www.example.test.").unwrap();
    let make_msg = |owner: &str| {
        let mut hdr = Header::new_query(1);
        hdr.qr = true;
        hdr.rd = true;
        hdr.rcode = Rcode::NoError;
        Message {
            header: hdr,
            questions: vec![Question {
                qname: qname.clone(),
                qtype: RecordType::A,
                qclass: DnsClass::In,
                unicast_response: false,
            }],
            answers: vec![Record::new(
                Name::from_ascii(owner).unwrap(),
                DnsClass::In,
                60,
                Rdata::Dname(Name::from_ascii("target.test.").unwrap()),
            )],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        }
    };

    assert!(
        !is_negative_msg(
            &make_msg("example.test."),
            &qname,
            RecordType::A,
            DnsClass::In,
        ),
        "RFC 6672 strict-ancestor DNAME must be treated as positive"
    );
    assert!(
        is_negative_msg(
            &make_msg("www.example.test."),
            &qname,
            RecordType::A,
            DnsClass::In,
        ),
        "DNAME at the exact qname must remain negative for qtype=A"
    );
    assert!(
        is_negative_msg(
            &make_msg("other.test."),
            &qname,
            RecordType::A,
            DnsClass::In,
        ),
        "unrelated DNAME must remain negative"
    );
}

pub(crate) fn structured_and_raw_service_binding_fuzz_scenarios_pass_oracles() {
    for cache_max_entries in [1, 2, 16] {
        for (use_https, port, hops, add, loop_back, scenario) in [
            (
                true,
                443,
                0,
                false,
                false,
                FuzzServiceBindingScenario::AliasChain,
            ),
            (
                true,
                8443,
                1,
                true,
                false,
                FuzzServiceBindingScenario::AliasChain,
            ),
            (
                false,
                53,
                8,
                false,
                false,
                FuzzServiceBindingScenario::AliasChain,
            ),
            (
                true,
                443,
                9,
                false,
                false,
                FuzzServiceBindingScenario::AliasChain,
            ),
            (
                true,
                443,
                2,
                true,
                false,
                FuzzServiceBindingScenario::AliasChain,
            ),
            (
                true,
                443,
                2,
                false,
                true,
                FuzzServiceBindingScenario::AliasChain,
            ),
            (
                true,
                443,
                3,
                false,
                false,
                FuzzServiceBindingScenario::MixedCnameAndAlias,
            ),
            (
                true,
                443,
                1,
                false,
                true,
                FuzzServiceBindingScenario::MixedCnameAndAlias,
            ),
            (
                true,
                443,
                2,
                false,
                true,
                FuzzServiceBindingScenario::MixedCnameAndAlias,
            ),
            (
                true,
                443,
                0,
                false,
                false,
                FuzzServiceBindingScenario::MixedAliasAndService,
            ),
            (
                true,
                443,
                0,
                false,
                false,
                FuzzServiceBindingScenario::AliasDotUnavailable,
            ),
            (
                true,
                443,
                0,
                true,
                false,
                FuzzServiceBindingScenario::NegativeCache,
            ),
            (
                true,
                443,
                0,
                false,
                false,
                FuzzServiceBindingScenario::NegativeCache,
            ),
            (
                true,
                443,
                0,
                true,
                false,
                FuzzServiceBindingScenario::MalformedAdditionalFallback,
            ),
            (
                true,
                443,
                0,
                true,
                false,
                FuzzServiceBindingScenario::SplitDnsRoute,
            ),
            (
                true,
                443,
                0,
                false,
                false,
                FuzzServiceBindingScenario::MalformedAnswerRejection,
            ),
        ] {
            check_structured_service_binding(StructuredServiceBindingInput {
                seed: 0x9460_0002,
                use_https,
                port,
                alias_hops: hops,
                include_additionals: add,
                loop_back,
                trust_ad: add,
                no_aaaa: false,
                cache_max_entries,
                stale_grace_secs: 30,
                scenario,
            })
            .unwrap_or_else(|err| {
                panic!(
                    "cache_max_entries={cache_max_entries} scenario={scenario:?} use_https={use_https} hops={hops} add={add} loop_back={loop_back} failed: {err}"
                )
            });
        }
    }
    assert!(has_unescaped_top_label("foo.onion.", "onion"));
    assert!(!has_unescaped_top_label("foo\\.onion.", "onion"));
    assert!(has_unescaped_top_label("foo\\\\.onion.", "onion"));
    assert!(!has_unescaped_top_label("foo\\.localhost.", "localhost"));
    check_raw_exchange_and_lookup(b"@svcb-alias\n\x00\x01\x02\x03")
        .expect("raw service-binding fuzz harness should succeed");
}

pub(crate) fn mdns_fuzz_harness_covers_all_scenarios_and_primitives() {
    check_mdns_primitives(
        b"PRINTER.LOCAL.\x00\x05\xfe\x80\x00\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
    )
    .expect("mdns primitives fuzz check should succeed");
    for raw_scenario in 0u8..=8 {
        let scenario = FuzzMdnsScenario::from_u8(raw_scenario);
        check_structured_mdns(StructuredMdnsInput {
            seed: 0x6762_0000 + u64::from(raw_scenario),
            scenario,
            host_variant: raw_scenario,
            ttl_secs: if raw_scenario % 2 == 0 { 120 } else { 0 },
            cache_flush: raw_scenario % 2 == 0,
            flip_case: true,
            scope_id: if raw_scenario % 3 == 0 { 0 } else { 22 },
            nsec_in_authority: raw_scenario % 2 == 1,
            include_nsec_bit: raw_scenario == 2,
            include_cname_bit: raw_scenario == 3,
            trust_ad: true,
            no_aaaa: false,
            use_endpoints: raw_scenario % 2 == 1,
            advance_secs: if raw_scenario % 2 == 0 { 5 } else { 11 },
        })
        .unwrap_or_else(|err| panic!("structured mDNS scenario {scenario:?} failed: {err}"));
    }
}

pub(crate) fn service_binding_deep_scenarios_cover_all_variants() {
    for raw in 8u8..=15 {
        let scenario = FuzzServiceBindingScenario::from_u8(raw);
        for (use_https, include_additionals, loop_back, trust_ad, no_aaaa, cache_max_entries) in [
            (true, true, false, true, false, 16),
            (false, false, true, false, true, 0),
            (true, false, false, false, false, 8),
        ] {
            for alias_hops in 0u8..=5 {
                check_structured_service_binding(StructuredServiceBindingInput {
                    seed: 0x9460_1000 + u64::from(raw) * 16 + u64::from(alias_hops),
                    use_https,
                    port: if use_https { 443 } else { 53 },
                    alias_hops,
                    include_additionals,
                    loop_back,
                    trust_ad,
                    no_aaaa,
                    cache_max_entries,
                    stale_grace_secs: 30,
                    scenario,
                })
                .unwrap_or_else(|err| {
                    panic!(
                        "deep service_binding scenario={scenario:?} hops={alias_hops} https={use_https} add={include_additionals} loop={loop_back} cache={cache_max_entries} failed: {err}"
                    )
                });
            }
        }
    }
}
