#![no_main]
#![forbid(unsafe_code)]

mod common;
mod exchange;
mod generators;
mod lookup;
mod mdns;
mod mdns_lookup;
mod raw;
mod regressions;
mod service_binding;
mod service_binding_deep;
mod types;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

use crate::exchange::{check_structured_exchange, fuzz_structured_exchange};
use crate::generators::{base_lookup_input, udp_server};
use crate::lookup::{check_structured_lookup, fuzz_structured_lookup};
use crate::mdns::{
    FuzzMdnsScenario, StructuredMdnsInput, check_mdns_primitives, check_structured_mdns,
    fuzz_structured_mdns,
};
use crate::raw::check_raw_exchange_and_lookup;
use crate::regressions::run_all_regressions;
use crate::service_binding::{
    FuzzServiceBindingScenario, StructuredServiceBindingInput, check_structured_service_binding,
    fuzz_structured_service_binding,
};
use crate::types::*;

const MAX_INPUT_LEN: usize = 8192;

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
        "regressions" => {
            run_all_regressions();
        }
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
            let server = |last_octet: u8,
                          port: u16,
                          protocol: FuzzServerProtocol,
                          trust_negative| {
                FuzzServerSpec {
                    addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last_octet)), port),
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
