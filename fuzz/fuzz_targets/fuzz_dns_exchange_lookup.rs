#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use aioduct::__fuzz::dns_machine::{
    FuzzAddressFamily, FuzzDomainRouteSpec, FuzzEndpointSelection, FuzzExchangeAnswer,
    FuzzExchangeStep, FuzzExchangeStepKind, FuzzLookupOrder, FuzzLookupReply, FuzzMdnsScenario,
    FuzzPreCacheSpec, FuzzRcode, FuzzServerHealth, FuzzServerProtocol, FuzzServerSpec,
    FuzzServiceBindingScenario, StructuredExchangeInput, StructuredLookupInput,
    StructuredMdnsInput, StructuredServiceBindingInput, check_mdns_primitives,
    check_raw_exchange_and_lookup, check_structured_exchange, check_structured_lookup,
    check_structured_mdns, check_structured_service_binding,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 8192;
const LABEL_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-";

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    let raw_res = check_raw_exchange_and_lookup(data);
    assert!(
        raw_res.is_ok(),
        "raw DNS exchange/lookup invariant failed: {raw_res:?}"
    );

    let mdns_prim_res = check_mdns_primitives(data);
    assert!(
        mdns_prim_res.is_ok(),
        "mDNS primitives invariant failed: {mdns_prim_res:?}"
    );

    if let Some((scenario, tail)) = split_scenario_prefix(data) {
        run_named_scenario(scenario, tail);
    }

    fuzz_structured_exchange(data);
    fuzz_structured_lookup(data);
    fuzz_structured_service_binding(data);
    fuzz_structured_mdns(data);
});

fn split_scenario_prefix(data: &[u8]) -> Option<(&str, &[u8])> {
    if !data.starts_with(b"@") {
        return None;
    }
    let end = data.iter().position(|&b| b == b'\n').unwrap_or(data.len());
    let tag = std::str::from_utf8(&data[1..end]).ok()?.trim();
    let tail = if end < data.len() {
        &data[end + 1..]
    } else {
        &[]
    };
    Some((tag, tail))
}

fn run_named_scenario(tag: &str, tail: &[u8]) {
    let mut u = Unstructured::new(tail);
    let seed: u64 = u.arbitrary().unwrap_or(0x42);

    match tag {
        "basic" => {
            let ex = StructuredExchangeInput {
                rng_seed: seed,
                qname: "www.example.test.".to_owned(),
                qtype: 1,
                servers: vec![udp_server([192, 0, 2, 53], true, FuzzServerHealth::Fresh)],
                attempts: 2,
                timeout_ms: 500,
                rotate: false,
                edns0: true,
                use_vc: false,
                trust_ad: true,
                use_0x20: true,
                dnssec_ok: false,
                edns_udp_payload_size: 1232,
                overall_deadline_ms: Some(3_000),
                steps: vec![FuzzExchangeStep {
                    advance_ms: 15,
                    kind: FuzzExchangeStepKind::CraftedResponse {
                        rcode: FuzzRcode::NoError,
                        tc: false,
                        ad: true,
                        with_edns: true,
                        answer: FuzzExchangeAnswer::MatchingA(Ipv4Addr::new(192, 0, 2, 10)),
                        with_enclosing_soa: false,
                        txid_xor: 0,
                        flip_0x20_case: false,
                        tamper_qname: false,
                        tamper_qtype: false,
                        tamper_qclass: false,
                        qr_false: false,
                        tamper_opcode: false,
                        forged_ip: false,
                        forged_port: false,
                        wrong_transport: false,
                        compress: true,
                    },
                }],
            };
            assert_eq!(check_structured_exchange(ex), Ok(()));

            let lu = base_lookup_input(
                seed,
                "app.example.test",
                false,
                vec![
                    FuzzLookupReply::DirectAddress {
                        ips_v4: vec![Ipv4Addr::new(192, 0, 2, 10)],
                        ips_v6: vec![Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 10)],
                        ttl: 120,
                        ad: true,
                    },
                    FuzzLookupReply::DirectAddress {
                        ips_v4: vec![Ipv4Addr::new(192, 0, 2, 11)],
                        ips_v6: vec![Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 11)],
                        ttl: 120,
                        ad: true,
                    },
                ],
            );
            assert_eq!(check_structured_lookup(lu), Ok(()));
        }
        "tc-fallback" => {
            let ex = StructuredExchangeInput {
                rng_seed: seed,
                qname: "big.example.test.".to_owned(),
                qtype: 1,
                servers: vec![
                    udp_server([192, 0, 2, 53], true, FuzzServerHealth::Fresh),
                    udp_server([198, 51, 100, 53], true, FuzzServerHealth::Fresh),
                ],
                attempts: 2,
                timeout_ms: 500,
                rotate: false,
                edns0: true,
                use_vc: false,
                trust_ad: false,
                use_0x20: true,
                dnssec_ok: false,
                edns_udp_payload_size: 1232,
                overall_deadline_ms: Some(3_000),
                steps: vec![
                    FuzzExchangeStep {
                        advance_ms: 10,
                        kind: FuzzExchangeStepKind::CraftedResponse {
                            rcode: FuzzRcode::NoError,
                            tc: true,
                            ad: false,
                            with_edns: true,
                            answer: FuzzExchangeAnswer::Empty,
                            with_enclosing_soa: false,
                            txid_xor: 0,
                            flip_0x20_case: false,
                            tamper_qname: false,
                            tamper_qtype: false,
                            tamper_qclass: false,
                            qr_false: false,
                            tamper_opcode: false,
                            forged_ip: false,
                            forged_port: false,
                            wrong_transport: false,
                            compress: true,
                        },
                    },
                    FuzzExchangeStep {
                        advance_ms: 15,
                        kind: FuzzExchangeStepKind::CraftedResponse {
                            rcode: FuzzRcode::NoError,
                            tc: false,
                            ad: false,
                            with_edns: true,
                            answer: FuzzExchangeAnswer::MatchingA(Ipv4Addr::new(192, 0, 2, 20)),
                            with_enclosing_soa: false,
                            txid_xor: 0,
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
                    },
                ],
            };
            assert_eq!(check_structured_exchange(ex), Ok(()));

            let lu = base_lookup_input(
                seed,
                "big.example.test",
                false,
                vec![
                    FuzzLookupReply::TruncatedUdp {
                        ips_v4: vec![Ipv4Addr::new(192, 0, 2, 20)],
                        ips_v6: vec![Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 20)],
                        ttl: 60,
                    },
                    FuzzLookupReply::TruncatedUdp {
                        ips_v4: vec![Ipv4Addr::new(192, 0, 2, 20)],
                        ips_v6: vec![Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 20)],
                        ttl: 60,
                    },
                    FuzzLookupReply::DirectAddress {
                        ips_v4: vec![Ipv4Addr::new(192, 0, 2, 20)],
                        ips_v6: vec![Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 20)],
                        ttl: 60,
                        ad: false,
                    },
                ],
            );
            assert_eq!(check_structured_lookup(lu), Ok(()));
        }
        "edns-downgrade" => {
            let ex = StructuredExchangeInput {
                rng_seed: seed,
                qname: "legacy.example.test.".to_owned(),
                qtype: 1,
                servers: vec![udp_server([192, 0, 2, 53], true, FuzzServerHealth::Fresh)],
                attempts: 2,
                timeout_ms: 500,
                rotate: false,
                edns0: true,
                use_vc: false,
                trust_ad: false,
                use_0x20: true,
                dnssec_ok: false,
                edns_udp_payload_size: 1232,
                overall_deadline_ms: Some(3_000),
                steps: vec![
                    FuzzExchangeStep {
                        advance_ms: 10,
                        kind: FuzzExchangeStepKind::CraftedResponse {
                            rcode: FuzzRcode::FormErr,
                            tc: false,
                            ad: false,
                            with_edns: false,
                            answer: FuzzExchangeAnswer::Empty,
                            with_enclosing_soa: false,
                            txid_xor: 0,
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
                    },
                    FuzzExchangeStep {
                        advance_ms: 10,
                        kind: FuzzExchangeStepKind::CraftedResponse {
                            rcode: FuzzRcode::NoError,
                            tc: false,
                            ad: false,
                            with_edns: false,
                            answer: FuzzExchangeAnswer::MatchingA(Ipv4Addr::new(192, 0, 2, 30)),
                            with_enclosing_soa: false,
                            txid_xor: 0,
                            flip_0x20_case: false,
                            tamper_qname: false,
                            tamper_qtype: false,
                            tamper_qclass: false,
                            qr_false: false,
                            tamper_opcode: false,
                            forged_ip: false,
                            forged_port: false,
                            wrong_transport: false,
                            compress: true,
                        },
                    },
                ],
            };
            assert_eq!(check_structured_exchange(ex), Ok(()));

            let lu = base_lookup_input(
                seed,
                "legacy.example.test",
                false,
                vec![
                    FuzzLookupReply::EdnsFormErr {
                        ips_v4: vec![Ipv4Addr::new(192, 0, 2, 30)],
                        ips_v6: vec![Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 30)],
                        ttl: 60,
                    },
                    FuzzLookupReply::EdnsFormErr {
                        ips_v4: vec![Ipv4Addr::new(192, 0, 2, 30)],
                        ips_v6: vec![Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 30)],
                        ttl: 60,
                    },
                    FuzzLookupReply::DirectAddress {
                        ips_v4: vec![Ipv4Addr::new(192, 0, 2, 30)],
                        ips_v6: vec![Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 30)],
                        ttl: 60,
                        ad: false,
                    },
                ],
            );
            assert_eq!(check_structured_lookup(lu), Ok(()));
        }
        "spoof-reject" => {
            let ex = StructuredExchangeInput {
                rng_seed: seed,
                qname: "bank.example.test.".to_owned(),
                qtype: 1,
                servers: vec![udp_server([192, 0, 2, 53], true, FuzzServerHealth::Fresh)],
                attempts: 1,
                timeout_ms: 500,
                rotate: false,
                edns0: true,
                use_vc: false,
                trust_ad: false,
                use_0x20: true,
                dnssec_ok: false,
                edns_udp_payload_size: 1232,
                overall_deadline_ms: Some(2_000),
                steps: vec![
                    FuzzExchangeStep {
                        advance_ms: 5,
                        kind: FuzzExchangeStepKind::CraftedResponse {
                            rcode: FuzzRcode::NoError,
                            tc: false,
                            ad: false,
                            with_edns: false,
                            answer: FuzzExchangeAnswer::MatchingA(Ipv4Addr::new(203, 0, 113, 1)),
                            with_enclosing_soa: false,
                            txid_xor: 0x0001,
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
                    },
                    FuzzExchangeStep {
                        advance_ms: 5,
                        kind: FuzzExchangeStepKind::CraftedResponse {
                            rcode: FuzzRcode::NoError,
                            tc: false,
                            ad: false,
                            with_edns: false,
                            answer: FuzzExchangeAnswer::MatchingA(Ipv4Addr::new(203, 0, 113, 2)),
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
                    },
                    FuzzExchangeStep {
                        advance_ms: 5,
                        kind: FuzzExchangeStepKind::CraftedResponse {
                            rcode: FuzzRcode::NoError,
                            tc: false,
                            ad: false,
                            with_edns: false,
                            answer: FuzzExchangeAnswer::MatchingA(Ipv4Addr::new(203, 0, 113, 3)),
                            with_enclosing_soa: false,
                            txid_xor: 0,
                            flip_0x20_case: false,
                            tamper_qname: false,
                            tamper_qtype: false,
                            tamper_qclass: false,
                            qr_false: false,
                            tamper_opcode: false,
                            forged_ip: true,
                            forged_port: true,
                            wrong_transport: false,
                            compress: false,
                        },
                    },
                    FuzzExchangeStep {
                        advance_ms: 5,
                        kind: FuzzExchangeStepKind::CraftedResponse {
                            rcode: FuzzRcode::NoError,
                            tc: false,
                            ad: false,
                            with_edns: false,
                            answer: FuzzExchangeAnswer::MatchingA(Ipv4Addr::new(192, 0, 2, 40)),
                            with_enclosing_soa: false,
                            txid_xor: 0,
                            flip_0x20_case: false,
                            tamper_qname: false,
                            tamper_qtype: false,
                            tamper_qclass: false,
                            qr_false: false,
                            tamper_opcode: false,
                            forged_ip: false,
                            forged_port: false,
                            wrong_transport: false,
                            compress: true,
                        },
                    },
                ],
            };
            assert_eq!(check_structured_exchange(ex), Ok(()));
        }
        "cname-loop" => {
            let lu_chain = base_lookup_input(
                seed,
                "alias.example.test",
                true,
                vec![
                    FuzzLookupReply::InPacketCnameChain {
                        hops: 8,
                        terminal_kind: 0,
                        ttl: 60,
                        loop_back: false,
                        to_onion: false,
                        to_localhost: false,
                        to_route: false,
                    },
                    FuzzLookupReply::InPacketCnameChain {
                        hops: 9,
                        terminal_kind: 0,
                        ttl: 60,
                        loop_back: false,
                        to_onion: false,
                        to_localhost: false,
                        to_route: false,
                    },
                ],
            );
            assert_eq!(check_structured_lookup(lu_chain), Ok(()));

            let lu_loop = base_lookup_input(
                seed ^ 7,
                "loop.example.test",
                false,
                vec![
                    FuzzLookupReply::InPacketCnameChain {
                        hops: 3,
                        terminal_kind: 3,
                        ttl: 60,
                        loop_back: true,
                        to_onion: false,
                        to_localhost: false,
                        to_route: false,
                    },
                    FuzzLookupReply::SplitCnameHop {
                        hop_id: 1,
                        loop_back: true,
                        to_onion: false,
                        to_localhost: false,
                        to_route: false,
                        ttl: 60,
                    },
                ],
            );
            assert_eq!(check_structured_lookup(lu_loop), Ok(()));
        }
        "neg-stale" => {
            let mut lu = base_lookup_input(
                seed,
                "stale.example.test",
                false,
                vec![
                    FuzzLookupReply::ServerError { rcode_idx: 0 },
                    FuzzLookupReply::Negative {
                        nxdomain: true,
                        soa_mode: 0,
                        soa_ttl: 300,
                        soa_min: 120,
                        ad: false,
                    },
                ],
            );
            lu.cache_stale_grace_secs = 300;
            lu.pre_cache_advance_secs = 60;
            lu.pre_cache = vec![
                FuzzPreCacheSpec {
                    owner: "stale.example.test.".to_owned(),
                    rtype_kind: 0,
                    route_domain: None,
                    negative: false,
                    neg_nxdomain: false,
                    soa_enclosing: true,
                    soa_in_class: true,
                    ttl_secs: 30,
                    soa_minimum: 30,
                    trust_negative: true,
                    ipv4: Ipv4Addr::new(192, 0, 2, 99),
                    ipv6: Ipv6Addr::LOCALHOST,
                    cname_target: "c.example.test.".to_owned(),
                },
                FuzzPreCacheSpec {
                    owner: "stale.example.test.".to_owned(),
                    rtype_kind: 1,
                    route_domain: None,
                    negative: true,
                    neg_nxdomain: false,
                    soa_enclosing: true,
                    soa_in_class: true,
                    ttl_secs: 300,
                    soa_minimum: 120,
                    trust_negative: true,
                    ipv4: Ipv4Addr::LOCALHOST,
                    ipv6: Ipv6Addr::LOCALHOST,
                    cname_target: "c.example.test.".to_owned(),
                },
            ];
            assert_eq!(check_structured_lookup(lu), Ok(()));
        }
        "special-split" => {
            let mut lu = base_lookup_input(seed, "secret.onion", true, Vec::new());
            assert_eq!(check_structured_lookup(lu.clone()), Ok(()));

            lu.host = "sub.localhost".to_owned();
            lu.hosts_text = "127.0.0.2 sub.localhost\n".to_owned();
            assert_eq!(check_structured_lookup(lu.clone()), Ok(()));

            lu.host = "svc".to_owned();
            lu.ndots = 2;
            lu.search = vec!["corp.internal".to_owned(), "example.test".to_owned()];
            lu.domain_routes = vec![FuzzDomainRouteSpec {
                domain: "corp.internal".to_owned(),
                servers: vec![udp_server(
                    [198, 51, 100, 10],
                    true,
                    FuzzServerHealth::Fresh,
                )],
                search_order: Some(1),
                timeout_ms: Some(300),
            }];
            lu.replies = vec![
                FuzzLookupReply::Negative {
                    nxdomain: false,
                    soa_mode: 0,
                    soa_ttl: 60,
                    soa_min: 60,
                    ad: false,
                },
                FuzzLookupReply::DirectAddress {
                    ips_v4: vec![Ipv4Addr::new(198, 51, 100, 42)],
                    ips_v6: vec![],
                    ttl: 60,
                    ad: false,
                },
            ];
            assert_eq!(check_structured_lookup(lu), Ok(()));
        }
        "svcb-alias" => {
            for (use_https, port, hops, add, loop_back, scenario) in [
                (true, 443, 0, false, false, FuzzServiceBindingScenario::AliasChain),
                (true, 8443, 1, true, false, FuzzServiceBindingScenario::AliasChain),
                (false, 53, 8, false, false, FuzzServiceBindingScenario::AliasChain),
                (true, 443, 9, false, false, FuzzServiceBindingScenario::AliasChain),
                (true, 443, 2, false, true, FuzzServiceBindingScenario::AliasChain),
                (true, 443, 3, false, false, FuzzServiceBindingScenario::MixedCnameAndAlias),
                (true, 443, 0, false, false, FuzzServiceBindingScenario::MixedAliasAndService),
                (true, 443, 0, false, false, FuzzServiceBindingScenario::AliasDotUnavailable),
                (true, 443, 0, true, false, FuzzServiceBindingScenario::NegativeCache),
                (true, 443, 0, false, false, FuzzServiceBindingScenario::NegativeCache),
                (true, 443, 0, true, false, FuzzServiceBindingScenario::MalformedAdditionalFallback),
                (true, 443, 0, true, false, FuzzServiceBindingScenario::SplitDnsRoute),
                (true, 443, 0, false, false, FuzzServiceBindingScenario::MalformedAnswerRejection),
            ] {
                assert_eq!(
                    check_structured_service_binding(StructuredServiceBindingInput {
                        seed,
                        use_https,
                        port,
                        alias_hops: hops,
                        include_additionals: add,
                        loop_back,
                        trust_ad: add,
                        no_aaaa: false,
                        cache_max_entries: 16,
                        stale_grace_secs: 30,
                        scenario,
                    }),
                    Ok(())
                );
            }
        }
        "svcb-deep" => {
            for raw in 8u8..=15 {
                let scenario = FuzzServiceBindingScenario::from_u8(raw);
                for (use_https, include_additionals, loop_back, alias_hops) in [
                    (true, true, false, 0u8),
                    (false, false, true, 1u8),
                    (true, false, false, 2u8),
                    (true, true, true, 3u8),
                    (false, true, false, 4u8),
                    (true, false, true, 5u8),
                ] {
                    assert_eq!(
                        check_structured_service_binding(StructuredServiceBindingInput {
                            seed: seed ^ u64::from(raw) ^ u64::from(alias_hops),
                            use_https,
                            port: if use_https { 443 } else { 53 },
                            alias_hops,
                            include_additionals,
                            loop_back,
                            trust_ad: include_additionals,
                            no_aaaa: !use_https,
                            cache_max_entries: if loop_back { 0 } else { 16 },
                            stale_grace_secs: 30,
                            scenario,
                        }),
                        Ok(())
                    );
                }
            }
        }
        "mdns-domains" | "mdns-subnets" | "mdns-nsec" => {
            assert_eq!(check_mdns_primitives(tail), Ok(()));
            let res = check_structured_mdns(StructuredMdnsInput {
                seed,
                scenario: FuzzMdnsScenario::NsecNegativeAndCache,
                host_variant: u.arbitrary().unwrap_or(0),
                ttl_secs: u.int_in_range(0..=300).unwrap_or(120),
                cache_flush: u.arbitrary().unwrap_or(true),
                flip_case: true,
                scope_id: u.int_in_range(0..=32).unwrap_or(22),
                nsec_in_authority: tag == "mdns-nsec" && u.arbitrary().unwrap_or(true),
                include_nsec_bit: tag == "mdns-nsec" && u.arbitrary().unwrap_or(false),
                include_cname_bit: tag == "mdns-nsec" && u.arbitrary().unwrap_or(false),
                trust_ad: true,
                no_aaaa: false,
                use_endpoints: false,
                advance_secs: u.int_in_range(0..=15).unwrap_or(11),
            });
            assert_eq!(res, Ok(()));
        }
        "mdns-exchange" => {
            assert_eq!(
                check_structured_mdns(StructuredMdnsInput {
                    seed,
                    scenario: FuzzMdnsScenario::ExchangeFilters,
                    host_variant: 0,
                    ttl_secs: 120,
                    cache_flush: false,
                    flip_case: false,
                    scope_id: 22,
                    nsec_in_authority: false,
                    include_nsec_bit: false,
                    include_cname_bit: false,
                    trust_ad: true,
                    no_aaaa: false,
                    use_endpoints: false,
                    advance_secs: 0,
                }),
                Ok(())
            );
            assert_eq!(
                check_structured_mdns(StructuredMdnsInput {
                    seed: seed ^ 1,
                    scenario: FuzzMdnsScenario::TimeoutAndNoPoison,
                    host_variant: 0,
                    ttl_secs: 10,
                    cache_flush: false,
                    flip_case: false,
                    scope_id: 0,
                    nsec_in_authority: false,
                    include_nsec_bit: false,
                    include_cname_bit: false,
                    trust_ad: false,
                    no_aaaa: false,
                    use_endpoints: false,
                    advance_secs: 0,
                }),
                Ok(())
            );
        }
        "mdns-exchange-flush" => {
            for (scope_id, cache_flush) in [(0, true), (22, true), (0, false)] {
                assert_eq!(
                    check_structured_mdns(StructuredMdnsInput {
                        seed,
                        scenario: FuzzMdnsScenario::ExchangeCaseFlushAndTtl,
                        host_variant: 1,
                        ttl_secs: 3600,
                        cache_flush,
                        flip_case: true,
                        scope_id,
                        nsec_in_authority: false,
                        include_nsec_bit: false,
                        include_cname_bit: false,
                        trust_ad: true,
                        no_aaaa: false,
                        use_endpoints: false,
                        advance_secs: 0,
                    }),
                    Ok(())
                );
            }
        }
        "mdns-lookup-dual" => {
            for host_variant in 0..=3 {
                assert_eq!(
                    check_structured_mdns(StructuredMdnsInput {
                        seed: seed ^ u64::from(host_variant),
                        scenario: FuzzMdnsScenario::LookupDualStackScope,
                        host_variant,
                        ttl_secs: 120,
                        cache_flush: true,
                        flip_case: true,
                        scope_id: if host_variant % 2 == 0 { 22 } else { 0 },
                        nsec_in_authority: false,
                        include_nsec_bit: false,
                        include_cname_bit: false,
                        trust_ad: true,
                        no_aaaa: false,
                        use_endpoints: host_variant % 2 == 1,
                        advance_secs: 0,
                    }),
                    Ok(())
                );
            }
        }
        "mdns-policy-precedence" => {
            for host_variant in 0..=2 {
                assert_eq!(
                    check_structured_mdns(StructuredMdnsInput {
                        seed: seed ^ u64::from(host_variant),
                        scenario: FuzzMdnsScenario::PolicyPrecedenceAndSearch,
                        host_variant,
                        ttl_secs: 60,
                        cache_flush: false,
                        flip_case: false,
                        scope_id: 22,
                        nsec_in_authority: false,
                        include_nsec_bit: false,
                        include_cname_bit: false,
                        trust_ad: false,
                        no_aaaa: false,
                        use_endpoints: host_variant == 1,
                        advance_secs: 0,
                    }),
                    Ok(())
                );
            }
        }
        "mdns-cname-cross" => {
            for host_variant in 0..=2 {
                assert_eq!(
                    check_structured_mdns(StructuredMdnsInput {
                        seed: seed ^ u64::from(host_variant),
                        scenario: FuzzMdnsScenario::CnameCrossScope,
                        host_variant,
                        ttl_secs: 60,
                        cache_flush: false,
                        flip_case: false,
                        scope_id: 22,
                        nsec_in_authority: false,
                        include_nsec_bit: false,
                        include_cname_bit: false,
                        trust_ad: true,
                        no_aaaa: false,
                        use_endpoints: false,
                        advance_secs: 0,
                    }),
                    Ok(())
                );
            }
        }
        "mdns-goodbye-cache" => {
            assert_eq!(
                check_structured_mdns(StructuredMdnsInput {
                    seed,
                    scenario: FuzzMdnsScenario::GoodbyeTtlZero,
                    host_variant: 0,
                    ttl_secs: 0,
                    cache_flush: true,
                    flip_case: false,
                    scope_id: 22,
                    nsec_in_authority: false,
                    include_nsec_bit: false,
                    include_cname_bit: false,
                    trust_ad: false,
                    no_aaaa: false,
                    use_endpoints: false,
                    advance_secs: 0,
                }),
                Ok(())
            );
        }
        "mdns-svcb" => {
            for (host_variant, include_nsec_bit) in [(0, false), (1, false), (0, true)] {
                assert_eq!(
                    check_structured_mdns(StructuredMdnsInput {
                        seed: seed ^ u64::from(host_variant),
                        scenario: FuzzMdnsScenario::ServiceBindingMdns,
                        host_variant,
                        ttl_secs: 10,
                        cache_flush: false,
                        flip_case: false,
                        scope_id: 22,
                        nsec_in_authority: false,
                        include_nsec_bit,
                        include_cname_bit: false,
                        trust_ad: true,
                        no_aaaa: false,
                        use_endpoints: false,
                        advance_secs: 0,
                    }),
                    Ok(())
                );
            }
        }
        "encrypted-fallback-upgrade" => {
            let crafted_nx = |txid_xor: u16| FuzzExchangeStep {
                advance_ms: 10,
                kind: FuzzExchangeStepKind::CraftedResponse {
                    rcode: FuzzRcode::NxDomain,
                    tc: false,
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
            let timeout_step = FuzzExchangeStep {
                advance_ms: 10,
                kind: FuzzExchangeStepKind::Timeout,
            };
            let server =
                |last_octet: u8, port: u16, protocol: FuzzServerProtocol, trust_negative| {
                    FuzzServerSpec {
                        addr: SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(192, 0, 2, last_octet)),
                            port,
                        ),
                        protocol,
                        trust_negative_responses: trust_negative,
                        initial_health: FuzzServerHealth::Fresh,
                    }
                };
            let mk_input = |servers: Vec<FuzzServerSpec>, steps: Vec<FuzzExchangeStep>| {
                StructuredExchangeInput {
                    rng_seed: seed,
                    qname: "www.example.test.".to_owned(),
                    qtype: 1,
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
                    overall_deadline_ms: Some(3_000),
                    steps,
                }
            };
            assert_eq!(
                check_structured_exchange(mk_input(
                    vec![
                        server(50, 53, FuzzServerProtocol::Udp, false),
                        server(51, 443, FuzzServerProtocol::DoH, false),
                        server(52, 53, FuzzServerProtocol::Udp, true),
                    ],
                    vec![crafted_nx(0), crafted_nx(0), timeout_step.clone()],
                )),
                Ok(())
            );
            assert_eq!(
                check_structured_exchange(mk_input(
                    vec![
                        server(50, 53, FuzzServerProtocol::Udp, false),
                        server(51, 853, FuzzServerProtocol::DoT, false),
                        server(52, 853, FuzzServerProtocol::DoT, true),
                    ],
                    vec![crafted_nx(0), crafted_nx(0), crafted_nx(1)],
                )),
                Ok(())
            );
            assert_eq!(
                check_structured_exchange(mk_input(
                    vec![
                        server(50, 443, FuzzServerProtocol::DoH, false),
                        server(51, 53, FuzzServerProtocol::Udp, false),
                        server(52, 53, FuzzServerProtocol::Udp, true),
                    ],
                    vec![crafted_nx(0), crafted_nx(0), timeout_step],
                )),
                Ok(())
            );
        }
        _ => {}
    }
}

fn udp_server(octets: [u8; 4], trust_negative: bool, health: FuzzServerHealth) -> FuzzServerSpec {
    FuzzServerSpec {
        addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 53),
        protocol: FuzzServerProtocol::Udp,
        trust_negative_responses: trust_negative,
        initial_health: health,
    }
}

fn base_lookup_input(
    seed: u64,
    host: &str,
    is_endpoints: bool,
    replies: Vec<FuzzLookupReply>,
) -> StructuredLookupInput {
    StructuredLookupInput {
        rng_seed: seed,
        is_endpoints,
        host: host.to_owned(),
        port: 443,
        address_family: FuzzAddressFamily::Any,
        selection: FuzzEndpointSelection::Initial,
        overall_deadline_ms: Some(3_000),
        servers: vec![udp_server([192, 0, 2, 53], true, FuzzServerHealth::Fresh)],
        search: Vec::new(),
        domain_routes: Vec::new(),
        ndots: 1,
        timeout_ms: 300,
        attempts: 1,
        rotate: false,
        edns0: true,
        use_vc: false,
        trust_ad: false,
        no_aaaa: false,
        use_0x20: true,
        lookup_order: FuzzLookupOrder::FilesThenDns,
        hosts_text: String::new(),
        cache_max_entries: 16,
        cache_min_positive_ttl_secs: 0,
        cache_max_positive_ttl_secs: 600,
        cache_max_negative_ttl_secs: 300,
        cache_stale_grace_secs: 0,
        pre_cache: Vec::new(),
        pre_cache_advance_secs: 0,
        replies,
        pick_order_bits: 0,
        inject_stale_id: true,
        second_lookup_advance_secs: 10,
        bump_generation_on_second: false,
    }
}

fn fuzz_structured_exchange(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(input) = build_exchange_input(&mut u) else {
        return;
    };
    let res = check_structured_exchange(input);
    assert!(
        res.is_ok(),
        "structured ExchangeMachine invariant failed: {res:?}"
    );
}

fn fuzz_structured_lookup(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(input) = build_lookup_input(&mut u) else {
        return;
    };
    let res = check_structured_lookup(input);
    assert!(
        res.is_ok(),
        "structured LookupMachine invariant failed: {res:?}"
    );
}

fn fuzz_structured_service_binding(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(seed) = u.arbitrary::<u64>() else {
        return;
    };
    let Ok(use_https) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(port) = u.arbitrary::<u16>() else {
        return;
    };
    let Ok(hops) = u.int_in_range(0u8..=12) else {
        return;
    };
    let Ok(include_additionals) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(loop_back) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(trust_ad) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(no_aaaa) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(cache_max_entries) = u.int_in_range(0usize..=32) else {
        return;
    };
    let Ok(stale_grace_secs) = u.int_in_range(0u64..=60) else {
        return;
    };
    let Ok(raw_scenario) = u.int_in_range(0u8..=15) else {
        return;
    };
    let res = check_structured_service_binding(StructuredServiceBindingInput {
        seed,
        use_https,
        port,
        alias_hops: hops,
        include_additionals,
        loop_back,
        trust_ad,
        no_aaaa,
        cache_max_entries,
        stale_grace_secs,
        scenario: FuzzServiceBindingScenario::from_u8(raw_scenario),
    });
    assert!(
        res.is_ok(),
        "structured ServiceBinding LookupMachine invariant failed: {res:?}"
    );
}

fn fuzz_structured_mdns(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(seed) = u.arbitrary::<u64>() else {
        return;
    };
    let Ok(raw_scenario) = u.int_in_range(0u8..=8) else {
        return;
    };
    let res = check_structured_mdns(StructuredMdnsInput {
        seed,
        scenario: FuzzMdnsScenario::from_u8(raw_scenario),
        host_variant: u.arbitrary().unwrap_or(0),
        ttl_secs: match u.int_in_range(0u8..=3).unwrap_or(0) {
            0 => 0,
            1 => 10,
            2 => 120,
            _ => u.arbitrary().unwrap_or(30),
        },
        cache_flush: u.arbitrary().unwrap_or(false),
        flip_case: u.arbitrary().unwrap_or(false),
        scope_id: match u.int_in_range(0u8..=2).unwrap_or(0) {
            0 => 0,
            1 => 22,
            _ => u.arbitrary().unwrap_or(5),
        },
        nsec_in_authority: u.arbitrary().unwrap_or(false),
        include_nsec_bit: u.arbitrary().unwrap_or(false),
        include_cname_bit: u.arbitrary().unwrap_or(false),
        trust_ad: u.arbitrary().unwrap_or(false),
        no_aaaa: u.arbitrary().unwrap_or(false),
        use_endpoints: u.arbitrary().unwrap_or(false),
        advance_secs: u.int_in_range(0u64..=30).unwrap_or(5),
    });
    assert!(res.is_ok(), "structured mDNS invariant failed: {res:?}");
}

fn build_exchange_input(u: &mut Unstructured<'_>) -> arbitrary::Result<StructuredExchangeInput> {
    let server_count = u.int_in_range(0usize..=3)?;
    let mut servers = Vec::with_capacity(server_count);
    for idx in 0..server_count {
        servers.push(gen_server_spec(u, idx as u8)?);
    }

    let step_count = u.int_in_range(0usize..=10)?;
    let mut steps = Vec::with_capacity(step_count);
    for _ in 0..step_count {
        steps.push(gen_exchange_step(u)?);
    }

    let qtype_choice = u.int_in_range(0u8..=5)?;
    let qtype = match qtype_choice {
        0 => 1,  // A
        1 => 28, // AAAA
        2 => 5,  // CNAME
        3 => 16, // TXT
        4 => 65, // HTTPS
        _ => u.arbitrary()?,
    };

    let overall_deadline_ms = if u.arbitrary()? {
        Some(u.int_in_range(0u64..=4_000)?)
    } else {
        None
    };

    Ok(StructuredExchangeInput {
        rng_seed: u.arbitrary()?,
        qname: gen_domain(u, 1..=3)?,
        qtype,
        servers,
        attempts: u.int_in_range(0u8..=4)?,
        timeout_ms: u.int_in_range(10u64..=1_500)?,
        rotate: u.arbitrary()?,
        edns0: u.arbitrary()?,
        use_vc: u.arbitrary()?,
        trust_ad: u.arbitrary()?,
        use_0x20: u.arbitrary()?,
        dnssec_ok: u.arbitrary()?,
        edns_udp_payload_size: u.arbitrary()?,
        overall_deadline_ms,
        steps,
    })
}

fn build_lookup_input(u: &mut Unstructured<'_>) -> arbitrary::Result<StructuredLookupInput> {
    let host_kind = u.int_in_range(0u8..=10)?;
    let host = match host_kind {
        0 => gen_domain(u, 2..=3)?,
        1 => gen_label(u, 1..=8)?,
        2 => format!("{}.", gen_domain(u, 2..=3)?),
        3 => "localhost".to_owned(),
        4 => format!("{}.localhost.", gen_label(u, 1..=6)?),
        5 => format!("{}.onion", gen_label(u, 1..=6)?),
        6 => "onion.".to_owned(),
        7 => Ipv4Addr::from(u.arbitrary::<[u8; 4]>()?).to_string(),
        8 => format!("[{}]", Ipv6Addr::from(u.arbitrary::<[u16; 8]>()?)),
        9 => format!("{}.example.test", "a".repeat(64)),
        _ => "..bad..host..".to_owned(),
    };

    let server_count = u.int_in_range(0usize..=3)?;
    let mut servers = Vec::with_capacity(server_count);
    for idx in 0..server_count {
        servers.push(gen_server_spec(u, idx as u8)?);
    }

    let search_count = u.int_in_range(0usize..=3)?;
    let mut search = Vec::with_capacity(search_count);
    for _ in 0..search_count {
        let s_kind = u.int_in_range(0u8..=4)?;
        let dom = match s_kind {
            0 => "corp.internal".to_owned(),
            1 => "example.test".to_owned(),
            2 => "onion".to_owned(),
            3 => "localhost".to_owned(),
            _ => gen_domain(u, 1..=2)?,
        };
        search.push(dom);
    }

    let route_count = u.int_in_range(0usize..=2)?;
    let mut domain_routes = Vec::with_capacity(route_count);
    for idx in 0..route_count {
        let domain = if idx == 0 {
            "corp.internal".to_owned()
        } else {
            "sub.corp.internal".to_owned()
        };
        let r_srv_count = u.int_in_range(0usize..=2)?;
        let mut r_servers = Vec::with_capacity(r_srv_count);
        for s_idx in 0..r_srv_count {
            r_servers.push(gen_server_spec(u, 10 + (idx * 2 + s_idx) as u8)?);
        }
        domain_routes.push(FuzzDomainRouteSpec {
            domain,
            servers: r_servers,
            search_order: if u.arbitrary()? {
                Some(u.int_in_range(0u32..=10)?)
            } else {
                None
            },
            timeout_ms: if u.arbitrary()? {
                Some(u.int_in_range(20u64..=1_000)?)
            } else {
                None
            },
        });
    }

    let pre_count = u.int_in_range(0usize..=4)?;
    let mut pre_cache = Vec::with_capacity(pre_count);
    for _ in 0..pre_count {
        let owner_choice = u.int_in_range(0u8..=3)?;
        let owner = match owner_choice {
            0 => host.clone(),
            1 => format!("{host}.corp.internal."),
            2 => "cname-hop-1.cname.test.".to_owned(),
            _ => gen_domain(u, 2..=3)?,
        };
        let ttl_choice = u.int_in_range(0u8..=4)?;
        let ttl_secs = match ttl_choice {
            0 => 0,
            1 => 15,
            2 => 120,
            3 => 0x8000_003c, // MSB-set RFC 2181 §8 -> 0
            _ => u.arbitrary()?,
        };
        pre_cache.push(FuzzPreCacheSpec {
            owner,
            rtype_kind: u.arbitrary()?,
            route_domain: if u.arbitrary()? {
                Some("corp.internal".to_owned())
            } else {
                None
            },
            negative: u.arbitrary()?,
            neg_nxdomain: u.arbitrary()?,
            soa_enclosing: u.arbitrary()?,
            soa_in_class: u.arbitrary()?,
            ttl_secs,
            soa_minimum: u.int_in_range(0u32..=600)?,
            trust_negative: u.arbitrary()?,
            ipv4: Ipv4Addr::from(u.arbitrary::<[u8; 4]>()?),
            ipv6: Ipv6Addr::from(u.arbitrary::<[u16; 8]>()?),
            cname_target: if u.arbitrary()? {
                "cname-hop-1.cname.test.".to_owned()
            } else {
                host.clone()
            },
        });
    }

    let reply_count = u.int_in_range(0usize..=12)?;
    let mut replies = Vec::with_capacity(reply_count);
    for _ in 0..reply_count {
        replies.push(gen_lookup_reply(u)?);
    }

    let hosts_text = if u.arbitrary()? {
        format!(
            "192.0.2.5 {}\n2001:db8::5 {}\n127.0.0.2 sub.localhost\n",
            host,
            gen_domain(u, 2..=2)?
        )
    } else {
        String::new()
    };

    let address_family = match u.int_in_range(0u8..=4)? {
        0 => FuzzAddressFamily::Any,
        1 => FuzzAddressFamily::Ipv4Only,
        2 => FuzzAddressFamily::Ipv6Only,
        3 => FuzzAddressFamily::PreferIpv4,
        _ => FuzzAddressFamily::PreferIpv6,
    };

    let selection = match u.int_in_range(0u8..=4)? {
        0 => FuzzEndpointSelection::Initial,
        1 => FuzzEndpointSelection::Refresh {
            same_view: true,
            fqdn: if u.arbitrary()? {
                Some(format!("{}.", gen_domain(u, 2..=3)?))
            } else {
                None
            },
            families: u.arbitrary()?,
        },
        2 => FuzzEndpointSelection::Refresh {
            same_view: false,
            fqdn: Some("other.example.test.".to_owned()),
            families: u.arbitrary()?,
        },
        3 => FuzzEndpointSelection::Pinned {
            same_view: true,
            fqdn: if u.arbitrary()? {
                Some(format!("{}.", gen_domain(u, 2..=3)?))
            } else {
                None
            },
            families: u.arbitrary()?,
        },
        _ => FuzzEndpointSelection::Pinned {
            same_view: false,
            fqdn: Some("other.example.test.".to_owned()),
            families: u.arbitrary()?,
        },
    };

    let lookup_order = match u.int_in_range(0u8..=5)? {
        0 => FuzzLookupOrder::FilesThenDns,
        1 => FuzzLookupOrder::DnsThenFiles,
        2 => FuzzLookupOrder::FilesOnly,
        3 => FuzzLookupOrder::DnsOnly,
        4 => FuzzLookupOrder::Empty,
        _ => FuzzLookupOrder::DuplicatedFilesDns,
    };

    let overall_deadline_ms = if u.arbitrary()? {
        Some(u.int_in_range(0u64..=4_000)?)
    } else {
        None
    };

    Ok(StructuredLookupInput {
        rng_seed: u.arbitrary()?,
        is_endpoints: u.arbitrary()?,
        host,
        port: u.arbitrary()?,
        address_family,
        selection,
        overall_deadline_ms,
        servers,
        search,
        domain_routes,
        ndots: u.int_in_range(0u8..=4)?,
        timeout_ms: u.int_in_range(20u64..=1_000)?,
        attempts: u.int_in_range(1u8..=3)?,
        rotate: u.arbitrary()?,
        edns0: u.arbitrary()?,
        use_vc: u.arbitrary()?,
        trust_ad: u.arbitrary()?,
        no_aaaa: u.arbitrary()?,
        use_0x20: u.arbitrary()?,
        lookup_order,
        hosts_text,
        cache_max_entries: u.int_in_range(0usize..=12)?,
        cache_min_positive_ttl_secs: u.int_in_range(0u64..=10)?,
        cache_max_positive_ttl_secs: u.int_in_range(1u64..=600)?,
        cache_max_negative_ttl_secs: u.int_in_range(0u64..=300)?,
        cache_stale_grace_secs: u.int_in_range(0u64..=300)?,
        pre_cache,
        pre_cache_advance_secs: u.int_in_range(0u64..=400)?,
        replies,
        pick_order_bits: u.arbitrary()?,
        inject_stale_id: u.arbitrary()?,
        second_lookup_advance_secs: u.int_in_range(0u64..=400)?,
        bump_generation_on_second: u.arbitrary()?,
    })
}

fn gen_server_spec(u: &mut Unstructured<'_>, idx: u8) -> arbitrary::Result<FuzzServerSpec> {
    let protocol = match u.int_in_range(0u8..=5)? {
        0 => FuzzServerProtocol::Udp,
        1 => FuzzServerProtocol::Tcp,
        2 => FuzzServerProtocol::DoT,
        3 => FuzzServerProtocol::DoH,
        4 => FuzzServerProtocol::DoQ,
        _ => FuzzServerProtocol::DoH3,
    };
    let initial_health = match u.int_in_range(0u8..=4)? {
        0 => FuzzServerHealth::Fresh,
        1 => FuzzServerHealth::FastMeasured,
        2 => FuzzServerHealth::SlowMeasured,
        3 => FuzzServerHealth::BackedOff,
        _ => FuzzServerHealth::Edns0Disabled,
    };
    let addr = if u.arbitrary()? {
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50u8.wrapping_add(idx))),
            53,
        )
    } else {
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0x0db8,
                0,
                0,
                0,
                0,
                0,
                50 + u16::from(idx),
            )),
            53,
        )
    };
    Ok(FuzzServerSpec {
        addr,
        protocol,
        trust_negative_responses: u.arbitrary()?,
        initial_health,
    })
}

fn gen_exchange_step(u: &mut Unstructured<'_>) -> arbitrary::Result<FuzzExchangeStep> {
    let advance_ms = u.int_in_range(0u64..=800)?;
    let kind = match u.int_in_range(0u8..=4)? {
        0 | 1 => {
            let rcode = match u.int_in_range(0u8..=7)? {
                0 => FuzzRcode::NoError,
                1 => FuzzRcode::NxDomain,
                2 => FuzzRcode::FormErr,
                3 => FuzzRcode::ServFail,
                4 => FuzzRcode::NotImp,
                5 => FuzzRcode::Refused,
                6 => FuzzRcode::BadVers,
                _ => FuzzRcode::Custom(u.int_in_range(0u16..=15)?),
            };
            let answer = match u.int_in_range(0u8..=4)? {
                0 => FuzzExchangeAnswer::Empty,
                1 => FuzzExchangeAnswer::MatchingA(Ipv4Addr::from(u.arbitrary::<[u8; 4]>()?)),
                2 => FuzzExchangeAnswer::MatchingAaaa(Ipv6Addr::from(u.arbitrary::<[u16; 8]>()?)),
                3 => FuzzExchangeAnswer::Cname(gen_domain(u, 2..=3)?),
                _ => FuzzExchangeAnswer::UnrelatedTxt,
            };
            let txid_xor = if u.arbitrary()? { u.arbitrary()? } else { 0 };
            FuzzExchangeStepKind::CraftedResponse {
                rcode,
                tc: u.arbitrary()?,
                ad: u.arbitrary()?,
                with_edns: u.arbitrary()?,
                answer,
                with_enclosing_soa: u.arbitrary()?,
                txid_xor,
                flip_0x20_case: u.arbitrary()?,
                tamper_qname: u.arbitrary()?,
                tamper_qtype: u.arbitrary()?,
                tamper_qclass: u.arbitrary()?,
                qr_false: u.arbitrary()?,
                tamper_opcode: u.arbitrary()?,
                forged_ip: u.arbitrary()?,
                forged_port: u.arbitrary()?,
                wrong_transport: u.arbitrary()?,
                compress: u.arbitrary()?,
            }
        }
        2 => {
            let len = u.int_in_range(0usize..=48)?;
            let mut packet = vec![0u8; len];
            u.fill_buffer(&mut packet)?;
            FuzzExchangeStepKind::RawResponse {
                packet,
                tcp_framed: u.arbitrary()?,
                forged_ip: u.arbitrary()?,
                wrong_transport: u.arbitrary()?,
            }
        }
        3 => FuzzExchangeStepKind::Timeout,
        _ => FuzzExchangeStepKind::TransportError {
            kind: u.arbitrary()?,
            stale_addr: u.arbitrary()?,
            wrong_transport: u.arbitrary()?,
        },
    };
    Ok(FuzzExchangeStep { advance_ms, kind })
}

fn gen_lookup_reply(u: &mut Unstructured<'_>) -> arbitrary::Result<FuzzLookupReply> {
    let ttl_choice = u.int_in_range(0u8..=3)?;
    let ttl = match ttl_choice {
        0 => 0,
        1 => 30,
        2 => 0x8000_0020,
        _ => u.int_in_range(1u32..=600)?,
    };

    match u.int_in_range(0u8..=12)? {
        0 => Ok(FuzzLookupReply::DirectAddress {
            ips_v4: vec![Ipv4Addr::from(u.arbitrary::<[u8; 4]>()?)],
            ips_v6: vec![Ipv6Addr::from(u.arbitrary::<[u16; 8]>()?)],
            ttl,
            ad: u.arbitrary()?,
        }),
        1 => Ok(FuzzLookupReply::InPacketCnameChain {
            hops: u.int_in_range(1u8..=10)?,
            terminal_kind: u.arbitrary()?,
            ttl,
            loop_back: u.arbitrary()?,
            to_onion: u.arbitrary()?,
            to_localhost: u.arbitrary()?,
            to_route: u.arbitrary()?,
        }),
        2 => Ok(FuzzLookupReply::SplitCnameHop {
            hop_id: u.arbitrary()?,
            loop_back: u.arbitrary()?,
            to_onion: u.arbitrary()?,
            to_localhost: u.arbitrary()?,
            to_route: u.arbitrary()?,
            ttl,
        }),
        3 => Ok(FuzzLookupReply::ConflictingCname {
            with_address: u.arbitrary()?,
            with_second_cname: u.arbitrary()?,
            with_txt: u.arbitrary()?,
            with_rrsig: u.arbitrary()?,
            ttl,
        }),
        4 => Ok(FuzzLookupReply::Negative {
            nxdomain: u.arbitrary()?,
            soa_mode: u.arbitrary()?,
            soa_ttl: ttl,
            soa_min: u.int_in_range(0u32..=300)?,
            ad: u.arbitrary()?,
        }),
        5 => Ok(FuzzLookupReply::TruncatedUdp {
            ips_v4: vec![Ipv4Addr::from(u.arbitrary::<[u8; 4]>()?)],
            ips_v6: vec![Ipv6Addr::from(u.arbitrary::<[u16; 8]>()?)],
            ttl,
        }),
        6 => Ok(FuzzLookupReply::EdnsFormErr {
            ips_v4: vec![Ipv4Addr::from(u.arbitrary::<[u8; 4]>()?)],
            ips_v6: vec![Ipv6Addr::from(u.arbitrary::<[u16; 8]>()?)],
            ttl,
        }),
        7 => Ok(FuzzLookupReply::ServerError {
            rcode_idx: u.arbitrary()?,
        }),
        8 => Ok(FuzzLookupReply::SpoofedThenTimeout {
            tamper_kind: u.arbitrary()?,
        }),
        9 => Ok(FuzzLookupReply::Timeout),
        10 => Ok(FuzzLookupReply::TransportError {
            kind: u.arbitrary()?,
        }),
        11 => {
            let len = u.int_in_range(0usize..=48)?;
            let mut packet = vec![0u8; len];
            u.fill_buffer(&mut packet)?;
            Ok(FuzzLookupReply::RawBytes { packet })
        }
        _ => Ok(FuzzLookupReply::TriggerOverallDeadline),
    }
}

fn gen_domain(
    u: &mut Unstructured<'_>,
    label_count: std::ops::RangeInclusive<usize>,
) -> arbitrary::Result<String> {
    let count = u.int_in_range(label_count)?;
    let mut labels = Vec::with_capacity(count);
    for _ in 0..count {
        labels.push(gen_label(u, 1..=8)?);
    }
    Ok(labels.join("."))
}

fn gen_label(
    u: &mut Unstructured<'_>,
    len_range: std::ops::RangeInclusive<usize>,
) -> arbitrary::Result<String> {
    let len = u.int_in_range(len_range)?;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = u.int_in_range(0..=LABEL_ALPHABET.len() - 1)?;
        out.push(char::from(LABEL_ALPHABET[idx]));
    }
    Ok(out)
}
