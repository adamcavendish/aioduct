use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aioduct::__fuzz::dns_machine::cache::{CacheKey, DnsCache, DnsCacheConfig};
use aioduct::__fuzz::dns_machine::endpoint_types::EndpointView;
use aioduct::__fuzz::dns_machine::exchange::{QueryTransportKind, SeededDnsRng};
use aioduct::__fuzz::dns_machine::fuzz_shim::{
    DnsConfigFields, make_domain_route, name_server_addr,
};
use aioduct::__fuzz::dns_machine::hosts::HostsTable;
use aioduct::__fuzz::dns_machine::lookup::{
    LookupAction, LookupEvent, LookupMachine, LookupMachineConfig, LookupMode, LookupResult,
    LookupServiceBindingAnswer, LookupTime, MAX_SVCB_CHAIN_HOPS,
};
use aioduct::__fuzz::dns_machine::servers::ServerTracker;
use aioduct::__fuzz::dns_machine::service_binding::{ServiceBindingScheme, ServiceEndpoint};
use aioduct::__fuzz::dns_machine::time::MonoTime;
use aioduct::__fuzz::dns_machine::wire::{
    DnsClass, Header, Message, Name, Opcode, Rcode, Rdata, Record, RecordType, SvcParam,
    SvcParamKey, SvcbRecord, WireMode, decode_message, encode_message,
};
use aioduct::__fuzz::dns_machine::{
    AioductError, CurrentSystemConfig, DnsConfig, LookupOptions, NameServer, SystemConfigSnapshot,
};
use arbitrary::Unstructured;

use crate::common::*;
use crate::service_binding_deep::run_service_binding_deep_scenario;
use crate::types::*;

pub(crate) fn fuzz_structured_service_binding(data: &[u8]) {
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

/// Structured scenario selector for [`check_structured_service_binding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FuzzServiceBindingScenario {
    /// Pure AliasMode chain ending in ServiceMode (with optional Additional glue).
    AliasChain,
    /// Interleaved CNAME + AliasMode chain (including pure CNAME loop check).
    MixedCnameAndAlias,
    /// Mixed AliasMode + ServiceMode RRset (AliasMode precedence per RFC 9460 §2.4.1).
    MixedAliasAndService,
    /// AliasMode with `TargetName = "."` (RFC 9460 §2.5.1 `service_unavailable`).
    AliasDotUnavailable,
    /// Authoritative negative caching (`NXDOMAIN` / `NODATA` with SOA).
    NegativeCache,
    /// Malformed Additional-section SVCB ignored in favor of Answer-section follow-up.
    MalformedAdditionalFallback,
    /// Split-DNS `DomainRoute` boundary crossing (`corp.internal.` -> global).
    SplitDnsRoute,
    /// Malformed Answer-section SVCB whole-RRset rejection (RFC 9460 §2.2).
    MalformedAnswerRejection,
    /// Immediate `plan_service_binding` short-circuits (IP literals, `.onion.`,
    /// `.localhost.`, `lookup_order`, `/etc/hosts`, invalid scheme, search-list
    /// skipping `.onion.` suffix and multi-candidate `NXDOMAIN`).
    LocalShortCircuits,
    /// Answer `DNAME` synthesis, multiple AliasMode picks, equal-priority
    /// tie-shuffling, all `SvcParam` variants, and `.onion.` ServiceMode filtering.
    DnameAndMultiAliasParams,
    /// AliasMode to `.onion.` / `.localhost.`, CNAME to `.`, conflicting
    /// CNAME+SVCB, malformed SVCB with non-`NOERROR`, `SERVFAIL`, and split
    /// CNAME referrals without SOA.
    SpecialTargetsAndErrors,
    /// Multi-hop staged Additional-section chains, warm pass 2 cached
    /// Additional chains, and staged Additional rejection fallbacks.
    StagedAdditionalChainAndWarmCache,
    /// Additional CNAME glue chains, link-local IPv6 filtering, Answer-rank
    /// family conflicts, ephemeral TTL=0/budget exhaustion, >32 targets, and
    /// Answer CNAME `alias_bridge` glue bindings.
    AdditionalGlueCnameAndConflicts,
    /// Untrusted negatives, trusted negatives without SOA, AliasMode target
    /// `NXDOMAIN` clearing prior ephemeral glue, and bypassing untrusted cache.
    UntrustedAndNoSoaNegatives,
    /// RFC 8767 serve-stale fallbacks across ServiceMode, AliasMode, CNAME,
    /// `.localhost.`, fresh target negative, mid-chain failure, and timeout.
    ServeStaleFallback,
    /// Warm Additional CNAME lookup, cross-origin Additional rejection,
    /// `.onion.` / `.localhost.` / root / loop Additional CNAME rejection, and
    /// stale Additional eviction.
    AdditionalCnameLoopAndCrossOrigin,
}

impl FuzzServiceBindingScenario {
    /// Map a raw byte to a [`FuzzServiceBindingScenario`].
    pub const fn from_u8(raw: u8) -> Self {
        match raw % 16 {
            0 => Self::AliasChain,
            1 => Self::MixedCnameAndAlias,
            2 => Self::MixedAliasAndService,
            3 => Self::AliasDotUnavailable,
            4 => Self::NegativeCache,
            5 => Self::MalformedAdditionalFallback,
            6 => Self::SplitDnsRoute,
            7 => Self::MalformedAnswerRejection,
            8 => Self::LocalShortCircuits,
            9 => Self::DnameAndMultiAliasParams,
            10 => Self::SpecialTargetsAndErrors,
            11 => Self::StagedAdditionalChainAndWarmCache,
            12 => Self::AdditionalGlueCnameAndConflicts,
            13 => Self::UntrustedAndNoSoaNegatives,
            14 => Self::ServeStaleFallback,
            _ => Self::AdditionalCnameLoopAndCrossOrigin,
        }
    }
}

/// Structure-aware input for [`check_structured_service_binding`].
#[derive(Clone, Debug)]
pub(crate) struct StructuredServiceBindingInput {
    pub seed: u64,
    pub use_https: bool,
    pub port: u16,
    pub alias_hops: u8,
    pub include_additionals: bool,
    pub loop_back: bool,
    pub trust_ad: bool,
    pub no_aaaa: bool,
    pub cache_max_entries: usize,
    pub stale_grace_secs: u64,
    pub scenario: FuzzServiceBindingScenario,
}

/// Structure-aware fuzz harness for RFC 9460 SVCB / HTTPS service-binding
/// resolution (AliasMode chains, CNAME+AliasMode mixing, mixed Alias+Service
/// RRsets, AliasMode `.`, negative caching, malformed Additional/Answer SVCB,
/// split-DNS route crossing, Additional-section glue, and RFC 2181 isolation).
pub(crate) fn check_structured_service_binding(
    input: StructuredServiceBindingInput,
) -> Result<(), String> {
    if matches!(
        input.scenario,
        FuzzServiceBindingScenario::LocalShortCircuits
            | FuzzServiceBindingScenario::DnameAndMultiAliasParams
            | FuzzServiceBindingScenario::SpecialTargetsAndErrors
            | FuzzServiceBindingScenario::StagedAdditionalChainAndWarmCache
            | FuzzServiceBindingScenario::AdditionalGlueCnameAndConflicts
            | FuzzServiceBindingScenario::UntrustedAndNoSoaNegatives
            | FuzzServiceBindingScenario::ServeStaleFallback
            | FuzzServiceBindingScenario::AdditionalCnameLoopAndCrossOrigin
    ) {
        return run_service_binding_deep_scenario(&input);
    }

    let StructuredServiceBindingInput {
        seed,
        use_https,
        port,
        alias_hops,
        include_additionals,
        loop_back,
        trust_ad,
        no_aaaa,
        cache_max_entries,
        stale_grace_secs,
        scenario,
    } = input;
    let base_now = MonoTime::ZERO;
    let global_server = NameServer::udp(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
        53,
    ))
    .map_err(|err| format!("server build failed: {err}"))?;
    let route_server = NameServer::udp(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
        53,
    ))
    .map_err(|err| format!("route server build failed: {err}"))?;

    let domain_routes = if scenario == FuzzServiceBindingScenario::SplitDnsRoute {
        vec![make_domain_route(
            "corp.internal".to_owned(),
            vec![route_server],
            None,
            None,
        )]
    } else {
        Vec::new()
    };

    let dns_config = DnsConfigFields {
        name_servers: vec![global_server],
        domain_routes,
        options: LookupOptions {
            attempts: 1,
            timeout: Duration::from_millis(500),
            trust_ad,
            no_aaaa,
            ..Default::default()
        },
        ..Default::default()
    }
    .build();
    let current = CurrentSystemConfig {
        snapshot: Arc::new(SystemConfigSnapshot {
            config: dns_config,
            hosts: HostsTable::default(),
        }),
        view: EndpointView::new(),
        generation: 1,
    };

    let host = if scenario == FuzzServiceBindingScenario::SplitDnsRoute {
        "svc.corp.internal."
    } else {
        "svc.example.test."
    };
    let make_mode = || LookupMode::ServiceBinding {
        host: host.to_owned(),
        port: Some(port),
        scheme: if use_https {
            ServiceBindingScheme::Https
        } else {
            ServiceBindingScheme::Svcb {
                scheme: "dns".to_owned(),
                default_port: Some(53),
            }
        },
    };
    let sb_deadline = Some(base_now.saturating_add(Duration::from_secs(5)));

    let max_entries = cache_max_entries.clamp(1, 64);
    let mut cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(max_entries)
            .with_stale_grace(Duration::from_secs(stale_grace_secs.min(60))),
    );
    let mut tracker = ServerTracker::new();
    let mut rng = SeededDnsRng::new(seed);
    let expected_qtype = if use_https {
        RecordType::Https
    } else {
        RecordType::Svcb
    };
    let make_rdata = |rec: SvcbRecord| {
        if use_https {
            Rdata::Https(rec)
        } else {
            Rdata::Svcb(rec)
        }
    };

    let hops = usize::from(alias_hops.min((MAX_SVCB_CHAIN_HOPS + 3) as u8));

    // Run 2 passes against the same cache to verify cold resolution and warm
    // cache hit / RFC 2181 isolation invariants.
    for pass in 0..2 {
        let mut machine = LookupMachine::new(
            make_mode(),
            sb_deadline,
            current.clone(),
            LookupMachineConfig::default(),
        );
        machine.start(
            &mut cache,
            &mut tracker,
            &mut rng,
            LookupTime::same(base_now),
            FUZZ_WALL_TIME,
        );

        let mut step = 0usize;
        let mut query_count = 0usize;

        loop {
            step += 1;
            if step > MAX_LOOKUP_STEPS {
                return Err("structured service-binding exceeded step bound".to_owned());
            }
            let mut active = None;
            let mut finished = None;
            while let Some(action) = machine.poll_action() {
                match action {
                    LookupAction::SendQuery {
                        id,
                        server,
                        transport,
                        packet,
                        ..
                    } => {
                        active = Some((id, name_server_addr(&server), transport.kind(), packet));
                    }
                    LookupAction::Finish(LookupResult::ServiceBinding(res)) => {
                        finished = Some(res);
                    }
                    LookupAction::CancelExchange { .. } => {}
                    other => {
                        return Err(format!("unexpected service-binding action: {other:?}"));
                    }
                }
            }
            if let Some(res) = finished {
                if !machine.is_complete() {
                    return Err(
                        "structured service-binding emitted Finish before is_complete()".to_owned(),
                    );
                }
                // Pure CNAME self-loop before any AliasMode hop MUST fail
                // closed with a CNAME loop error rather than empty fallback.
                if scenario == FuzzServiceBindingScenario::MixedCnameAndAlias
                    && hops == 1
                    && loop_back
                {
                    if res.is_ok() {
                        return Err(format!(
                            "expected pure CNAME loop error on {scenario:?} hops=1 loop_back=true, got {res:?}"
                        ));
                    }
                    break;
                }
                let ans = res.map_err(|err| format!("unexpected service-binding error: {err}"))?;
                verify_service_binding_answer(&ans, trust_ad, no_aaaa)?;
                if cache.len() > max_entries {
                    return Err(format!(
                        "structured service-binding exceeded cache capacity: {} > {max_entries}",
                        cache.len()
                    ));
                }

                match scenario {
                    FuzzServiceBindingScenario::AliasChain
                    | FuzzServiceBindingScenario::MixedCnameAndAlias => {
                        if hops > MAX_SVCB_CHAIN_HOPS || (loop_back && hops > 0) {
                            if !ans.is_empty() {
                                return Err(format!(
                                    "expected empty fallback on chain limit/loop (scenario={scenario:?}), got {ans:?}"
                                ));
                            }
                        } else {
                            if ans.endpoints.is_empty() {
                                return Err(format!(
                                    "expected ServiceMode endpoints for scenario={scenario:?} hops={hops}, got {ans:?}"
                                ));
                            }
                            if scenario == FuzzServiceBindingScenario::AliasChain && hops > 0 {
                                let expected_alias = format!("hop-{hops}.example.test.");
                                if ans.alias_target.as_deref() != Some(expected_alias.as_str()) {
                                    return Err(format!(
                                        "expected alias_target={expected_alias:?}, got {:?}",
                                        ans.alias_target
                                    ));
                                }
                                if include_additionals {
                                    let expected_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
                                    if ans.additional_addresses_for(&expected_alias)
                                        != [expected_ip]
                                    {
                                        return Err(format!(
                                            "expected Additional address {expected_ip} for {expected_alias}, got {:?}",
                                            ans.additional_addresses
                                        ));
                                    }
                                    let alias_name = Name::from_ascii(&expected_alias)
                                        .map_err(|err| format!("alias name parse failed: {err}"))?;
                                    if cache
                                        .lookup(
                                            &CacheKey::global(alias_name, RecordType::A),
                                            base_now,
                                        )
                                        .is_some()
                                    {
                                        return Err(
                                            "RFC 2181 violation: Additional-rank A record leaked into Answer-rank cache.lookup"
                                                .to_owned(),
                                        );
                                    }
                                }
                            } else if scenario == FuzzServiceBindingScenario::AliasChain
                                && hops == 0
                                && ans.alias_target.is_some()
                            {
                                return Err(format!(
                                    "expected alias_target=None when hops=0, got {:?}",
                                    ans.alias_target
                                ));
                            }
                        }
                    }
                    FuzzServiceBindingScenario::MixedAliasAndService => {
                        // Mixed AliasMode + ServiceMode: per RFC 9460 §2.4.1,
                        // recipient MUST ignore ServiceMode records and follow
                        // the AliasMode target (`alias-target.example.test.`).
                        if ans.endpoints.len() != 1
                            || ans.alias_target.as_deref() != Some("alias-target.example.test.")
                            || ans.endpoints.first().and_then(|ep| ep.port) != Some(443)
                        {
                            return Err(format!(
                                "mixed Alias+Service violated RFC 9460 §2.4.1: {ans:?}"
                            ));
                        }
                    }
                    FuzzServiceBindingScenario::AliasDotUnavailable => {
                        // AliasMode "." -> RFC 9460 §2.5.1 advisory service_unavailable.
                        if !ans.service_unavailable
                            || !ans.endpoints.is_empty()
                            || ans.alias_target.is_some()
                            || !ans.additional_addresses.is_empty()
                        {
                            return Err(format!(
                                "expected service_unavailable answer for AliasMode '.', got {ans:?}"
                            ));
                        }
                    }
                    FuzzServiceBindingScenario::NegativeCache => {
                        // Negative NXDOMAIN/NODATA -> empty (warm cache hit on pass 2).
                        if !ans.is_empty() {
                            return Err(format!(
                                "expected empty answer for scenario={scenario:?}, got {ans:?}"
                            ));
                        }
                        if pass == 1 && query_count != 0 {
                            return Err(format!(
                                "expected warm negative cache hit on pass 2, sent {query_count} queries"
                            ));
                        }
                    }
                    FuzzServiceBindingScenario::MalformedAdditionalFallback => {
                        // Malformed Additional SVCB ignored -> falls back to Answer query -> valid ServiceMode.
                        if ans.endpoints.len() != 1
                            || ans.alias_target.as_deref() != Some("fallback-target.example.test.")
                        {
                            return Err(format!("malformed Additional fallback failed: {ans:?}"));
                        }
                    }
                    FuzzServiceBindingScenario::SplitDnsRoute => {
                        // Split-DNS crossing `corp.internal.` -> `global-target.example.test.`.
                        if ans.endpoints.len() != 1
                            || ans.alias_target.as_deref() != Some("global-target.example.test.")
                            || ans.endpoints.first().and_then(|ep| ep.port) != Some(443)
                            || (pass == 0 && query_count != 2)
                        {
                            return Err(format!(
                                "split-DNS crossing failed (pass={pass}, queries={query_count}): {ans:?}"
                            ));
                        }
                    }
                    FuzzServiceBindingScenario::MalformedAnswerRejection => {
                        // Malformed Answer SVCB -> empty.
                        if !ans.is_empty() {
                            return Err(format!(
                                "expected empty answer for scenario={scenario:?}, got {ans:?}"
                            ));
                        }
                    }
                    _ => {}
                }
                break;
            }
            let Some((id, from, transport, packet)) = active else {
                return Err("structured service-binding stalled".to_owned());
            };
            let qmsg = decode_message(&packet, WireMode::Unicast)
                .map_err(|err| format!("invalid outbound query: {err}"))?;
            let q = qmsg
                .questions
                .first()
                .ok_or_else(|| "outbound service-binding query missing question".to_owned())?;
            if q.qtype != expected_qtype {
                return Err(format!(
                    "QTYPE drifted during service-binding resolution: expected {expected_qtype:?}, got {:?}",
                    q.qtype
                ));
            }

            let mut rcode = Rcode::NoError;
            let mut answers = Vec::new();
            let mut authorities = Vec::new();
            let mut additionals = Vec::new();
            let mut raw_wire_override: Option<Vec<u8>> = None;

            match scenario {
                FuzzServiceBindingScenario::AliasChain => {
                    let cur_hop = parse_indexed_hop_qname(&q.qname, "hop-").unwrap_or(0);
                    if cur_hop < hops {
                        let next_target = if loop_back && cur_hop + 1 == hops {
                            q.qname.clone()
                        } else {
                            Name::from_ascii(&format!("hop-{}.example.test.", cur_hop + 1))
                                .map_err(|err| format!("hop name failed: {err}"))?
                        };
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            60,
                            make_rdata(SvcbRecord::alias(next_target.clone())),
                        ));
                        if include_additionals && cur_hop + 1 == hops && !loop_back {
                            additionals.push(Record::new(
                                next_target.clone(),
                                DnsClass::In,
                                60,
                                make_rdata(SvcbRecord {
                                    priority: 1,
                                    target_name: Name::root(),
                                    params: vec![SvcParam::Port(8443)],
                                }),
                            ));
                            additionals.push(Record::new(
                                next_target,
                                DnsClass::In,
                                60,
                                Rdata::A(Ipv4Addr::new(192, 0, 2, 10)),
                            ));
                        }
                    } else {
                        let target_b = Name::from_ascii("b.example.test.")
                            .map_err(|err| format!("target name failed: {err}"))?;
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            60,
                            make_rdata(SvcbRecord {
                                priority: 2,
                                target_name: target_b,
                                params: Vec::new(),
                            }),
                        ));
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            60,
                            make_rdata(SvcbRecord {
                                priority: 1,
                                target_name: Name::root(),
                                params: vec![SvcParam::Alpn(vec![b"h3".to_vec()])],
                            }),
                        ));
                        if include_additionals && hops > 0 {
                            additionals.push(Record::new(
                                q.qname.clone(),
                                DnsClass::In,
                                60,
                                Rdata::A(Ipv4Addr::new(192, 0, 2, 10)),
                            ));
                        }
                    }
                }
                FuzzServiceBindingScenario::MixedCnameAndAlias => {
                    // Alternating CNAME and AliasMode hops sharing MAX_SVCB_CHAIN_HOPS.
                    let cur_hop = parse_indexed_hop_qname(&q.qname, "mix-").unwrap_or(0);
                    if cur_hop < hops {
                        let next_target = if loop_back && cur_hop + 1 == hops {
                            q.qname.clone()
                        } else {
                            Name::from_ascii(&format!("mix-{}.example.test.", cur_hop + 1))
                                .map_err(|err| format!("mix hop name failed: {err}"))?
                        };
                        let rdata = if cur_hop % 2 == 0 {
                            Rdata::Cname(next_target)
                        } else {
                            make_rdata(SvcbRecord::alias(next_target))
                        };
                        answers.push(Record::new(q.qname.clone(), DnsClass::In, 60, rdata));
                    } else {
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            60,
                            make_rdata(SvcbRecord {
                                priority: 1,
                                target_name: Name::root(),
                                params: vec![SvcParam::Alpn(vec![b"h2".to_vec()])],
                            }),
                        ));
                    }
                }
                FuzzServiceBindingScenario::MixedAliasAndService => {
                    // Mixed AliasMode + ServiceMode in one RRset: per RFC 9460 §2.4.1
                    // recipient MUST ignore ServiceMode and follow AliasMode.
                    let alias_target = Name::from_ascii("alias-target.example.test.")
                        .map_err(|err| format!("name failed: {err}"))?;
                    if q.qname.to_lowercase() != alias_target {
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            60,
                            make_rdata(SvcbRecord::alias(alias_target)),
                        ));
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            60,
                            make_rdata(SvcbRecord {
                                priority: 1,
                                target_name: Name::root(),
                                params: vec![SvcParam::Port(9999)],
                            }),
                        ));
                    } else {
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            60,
                            make_rdata(SvcbRecord {
                                priority: 1,
                                target_name: Name::root(),
                                params: vec![SvcParam::Port(443)],
                            }),
                        ));
                    }
                }
                FuzzServiceBindingScenario::AliasDotUnavailable => {
                    // AliasMode "." -> no service available.
                    answers.push(Record::new(
                        q.qname.clone(),
                        DnsClass::In,
                        60,
                        make_rdata(SvcbRecord::alias(Name::root())),
                    ));
                }
                FuzzServiceBindingScenario::NegativeCache => {
                    // Negative NXDOMAIN/NODATA with enclosing SOA.
                    rcode = if include_additionals {
                        Rcode::NxDomain
                    } else {
                        Rcode::NoError
                    };
                    let zone = enclosing_zone_for(&q.qname)?;
                    authorities.push(make_soa_record(zone, DnsClass::In, 60, 60)?);
                }
                FuzzServiceBindingScenario::MalformedAdditionalFallback => {
                    let target = Name::from_ascii("fallback-target.example.test.")
                        .map_err(|err| format!("target name failed: {err}"))?;
                    if q.qname.to_lowercase() != target {
                        // Answer AliasMode + malformed Additional SVCB (truncated 1-byte RDATA).
                        let mut hdr = Header::new_query(qmsg.header.id);
                        hdr.qr = true;
                        hdr.rd = true;
                        hdr.opcode = Opcode::Query;
                        hdr.ra = true;
                        hdr.rcode = Rcode::NoError;
                        let base = Message {
                            header: hdr,
                            questions: qmsg.questions.clone(),
                            answers: vec![Record::new(
                                q.qname.clone(),
                                DnsClass::In,
                                60,
                                make_rdata(SvcbRecord::alias(target.clone())),
                            )],
                            authorities: Vec::new(),
                            additionals: vec![Record::new(
                                target,
                                DnsClass::In,
                                60,
                                Rdata::Unknown {
                                    rtype: expected_qtype,
                                    data: vec![0x00],
                                },
                            )],
                            edns: None,
                        };
                        raw_wire_override = Some(
                            encode_message(&base, WireMode::Unicast)
                                .map_err(|err| format!("encode malformed add failed: {err}"))?,
                        );
                    } else {
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            60,
                            make_rdata(SvcbRecord {
                                priority: 1,
                                target_name: Name::root(),
                                params: vec![SvcParam::Port(8443)],
                            }),
                        ));
                    }
                }
                FuzzServiceBindingScenario::SplitDnsRoute => {
                    let global_target = Name::from_ascii("global-target.example.test.")
                        .map_err(|err| format!("global target name failed: {err}"))?;
                    if q.qname.to_lowercase() != global_target {
                        if from != SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)), 53)
                        {
                            return Err(format!(
                                "split-DNS initial query went to wrong server {from}"
                            ));
                        }
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            60,
                            make_rdata(SvcbRecord::alias(global_target.clone())),
                        ));
                        if include_additionals {
                            // Cross-route Additional MUST be ignored and queried authoritatively on global server.
                            additionals.push(Record::new(
                                global_target,
                                DnsClass::In,
                                60,
                                make_rdata(SvcbRecord {
                                    priority: 1,
                                    target_name: Name::root(),
                                    params: vec![SvcParam::Port(9999)],
                                }),
                            ));
                        }
                    } else {
                        if from != SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)), 53) {
                            return Err(format!(
                                "split-DNS global target query went to wrong server {from}"
                            ));
                        }
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            60,
                            make_rdata(SvcbRecord {
                                priority: 1,
                                target_name: Name::root(),
                                params: vec![SvcParam::Port(443)],
                            }),
                        ));
                    }
                }
                FuzzServiceBindingScenario::MalformedAnswerRejection => {
                    // Malformed Answer SVCB RRset -> RFC 9460 §2.2
                    // rejects entire RRset cleanly.
                    let mut hdr = Header::new_query(qmsg.header.id);
                    hdr.qr = true;
                    hdr.rd = true;
                    hdr.opcode = Opcode::Query;
                    hdr.ra = true;
                    hdr.rcode = Rcode::NoError;
                    let base = Message {
                        header: hdr,
                        questions: qmsg.questions.clone(),
                        answers: vec![Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            60,
                            Rdata::Unknown {
                                rtype: expected_qtype,
                                data: vec![0x00, 0x01],
                            },
                        )],
                        authorities: Vec::new(),
                        additionals: Vec::new(),
                        edns: None,
                    };
                    raw_wire_override = Some(
                        encode_message(&base, WireMode::Unicast)
                            .map_err(|err| format!("encode malformed ans failed: {err}"))?,
                    );
                }
                _ => {}
            }
            query_count += 1;

            let wire = if let Some(raw) = raw_wire_override {
                raw
            } else {
                let mut hdr = Header::new_query(qmsg.header.id);
                hdr.qr = true;
                hdr.rd = true;
                hdr.opcode = Opcode::Query;
                hdr.ra = true;
                hdr.rcode = rcode;
                let reply = Message {
                    header: hdr,
                    questions: qmsg.questions.clone(),
                    answers,
                    authorities,
                    additionals,
                    edns: None,
                };
                encode_message(&reply, WireMode::Unicast)
                    .map_err(|err| format!("encode reply failed: {err}"))?
            };
            machine.handle_event(
                LookupEvent::ExchangeResponse {
                    id,
                    from,
                    transport,
                    packet: &wire,
                    now: LookupTime::same(base_now),
                },
                &mut cache,
                &mut tracker,
                &mut rng,
                FUZZ_WALL_TIME,
            );
        }
    }

    Ok(())
}

pub(crate) fn sb_name(s: &str) -> Result<Name, String> {
    Name::from_ascii(s).map_err(|err| format!("name `{s}` parse failed: {err}"))
}

pub(crate) fn sb_server(octets: [u8; 4]) -> Result<NameServer, String> {
    NameServer::udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 53))
        .map_err(|err| format!("server build failed: {err}"))
}

pub(crate) fn sb_snapshot(
    dns_config: DnsConfig,
    hosts: HostsTable,
    generation: u64,
) -> CurrentSystemConfig {
    CurrentSystemConfig {
        snapshot: Arc::new(SystemConfigSnapshot {
            config: dns_config,
            hosts,
        }),
        view: EndpointView::new(),
        generation,
    }
}

pub(crate) fn sb_rdata(use_https: bool, rec: SvcbRecord) -> Rdata {
    if use_https {
        Rdata::Https(rec)
    } else {
        Rdata::Svcb(rec)
    }
}

pub(crate) fn sb_encode_reply(
    qmsg: &Message,
    rcode: Rcode,
    ad: bool,
    answers: Vec<Record>,
    authorities: Vec<Record>,
    additionals: Vec<Record>,
) -> Result<Vec<u8>, String> {
    let mut hdr = Header::new_query(qmsg.header.id);
    hdr.qr = true;
    hdr.rd = true;
    hdr.opcode = Opcode::Query;
    hdr.ra = true;
    hdr.ad = ad;
    hdr.rcode = rcode;
    encode_message(
        &Message {
            header: hdr,
            questions: qmsg.questions.clone(),
            answers,
            authorities,
            additionals,
            edns: None,
        },
        WireMode::Unicast,
    )
    .map_err(|err| format!("encode reply failed: {err}"))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn drive_sb_lookup<F>(
    mode: LookupMode,
    deadline: Option<MonoTime>,
    current: &CurrentSystemConfig,
    cache: &mut DnsCache,
    tracker: &mut ServerTracker,
    rng: &mut SeededDnsRng,
    now: MonoTime,
    expected_qtype: RecordType,
    mut respond: F,
) -> Result<(Result<LookupServiceBindingAnswer, AioductError>, usize), String>
where
    F: FnMut(
        &Message,
        SocketAddr,
        QueryTransportKind,
        usize,
    ) -> Result<Option<(Rcode, bool, Vec<Record>, Vec<Record>, Vec<Record>)>, String>,
{
    let mut machine = LookupMachine::new(
        mode,
        deadline,
        current.clone(),
        LookupMachineConfig::default(),
    );
    machine.start(cache, tracker, rng, LookupTime::same(now), FUZZ_WALL_TIME);
    for queries in 0..MAX_LOOKUP_STEPS {
        let mut active = None;
        let mut finished = None;
        while let Some(action) = machine.poll_action() {
            match action {
                LookupAction::SendQuery {
                    id,
                    server,
                    transport,
                    packet,
                    ..
                } => active = Some((id, name_server_addr(&server), transport.kind(), packet)),
                LookupAction::Finish(LookupResult::ServiceBinding(res)) => finished = Some(res),
                LookupAction::CancelExchange { .. } => {}
                other => return Err(format!("unexpected service-binding action: {other:?}")),
            }
        }
        if let Some(res) = finished {
            if !machine.is_complete() {
                return Err("service-binding emitted Finish before is_complete()".to_owned());
            }
            return Ok((res, queries));
        }
        let Some((id, from, transport, packet)) = active else {
            return Err("service-binding stalled".to_owned());
        };
        let qmsg = decode_message(&packet, WireMode::Unicast)
            .map_err(|err| format!("invalid outbound query: {err}"))?;
        let q = qmsg
            .questions
            .first()
            .ok_or_else(|| "outbound query missing question".to_owned())?;
        if q.qtype != expected_qtype {
            return Err(format!(
                "service-binding QTYPE drifted: expected {expected_qtype:?}, got {:?}",
                q.qtype
            ));
        }
        let reply_spec = respond(&qmsg, from, transport, queries)?;
        match reply_spec {
            Some((rcode, ad, ans, auth, add)) => {
                let wire = sb_encode_reply(&qmsg, rcode, ad, ans, auth, add)?;
                machine.handle_event(
                    LookupEvent::ExchangeResponse {
                        id,
                        from,
                        transport,
                        packet: &wire,
                        now: LookupTime::same(now),
                    },
                    cache,
                    tracker,
                    rng,
                    FUZZ_WALL_TIME,
                );
            }
            None => {
                machine.handle_event(
                    LookupEvent::ExchangeTimeout {
                        id,
                        now: LookupTime::same(now.saturating_add(Duration::from_secs(1))),
                    },
                    cache,
                    tracker,
                    rng,
                    FUZZ_WALL_TIME,
                );
            }
        }
    }
    Err("service-binding exceeded MAX_LOOKUP_STEPS".to_owned())
}

pub(crate) fn sb_all_params_record(target: Name, priority: u16) -> SvcbRecord {
    SvcbRecord {
        priority,
        target_name: target,
        params: vec![
            SvcParam::Mandatory(vec![SvcParamKey::ALPN, SvcParamKey::PORT]),
            SvcParam::Alpn(vec![b"h3".to_vec(), b"h2".to_vec()]),
            SvcParam::NoDefaultAlpn,
            SvcParam::Port(8443),
            SvcParam::Ipv4Hint(vec![Ipv4Addr::new(192, 0, 2, 77)]),
            SvcParam::Ech(vec![0x00, 0x05, 0xFE, 0x0D, 0x00, 0x01, 0xAA]),
            SvcParam::Ipv6Hint(vec![Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 77)]),
            SvcParam::DohPath("/dns-query{?dns}".to_owned()),
            SvcParam::Unknown {
                key: SvcParamKey::from_u16(65_280).unwrap_or(SvcParamKey::ALPN),
                value: vec![1, 2, 3],
            },
        ],
    }
}

pub(crate) fn parse_indexed_hop_qname(qname: &Name, prefix: &str) -> Option<usize> {
    let first = qname.labels().next()?;
    let (head, tail) = first.split_at_checked(prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix.as_bytes()) {
        return None;
    }
    std::str::from_utf8(tail).ok()?.parse::<usize>().ok()
}

pub(crate) fn has_unescaped_top_label(fqdn: &str, top_label: &str) -> bool {
    let Some(without_dot) = fqdn.strip_suffix('.') else {
        return false;
    };
    let Some(prefix) = without_dot.strip_suffix(top_label) else {
        return false;
    };
    if prefix.is_empty() {
        return true;
    }
    let Some(before_dot) = prefix.strip_suffix('.') else {
        return false;
    };
    let backslashes = before_dot
        .as_bytes()
        .iter()
        .rev()
        .take_while(|&&b| b == b'\\')
        .count();
    backslashes % 2 == 0
}

pub(crate) fn verify_service_binding_answer(
    ans: &LookupServiceBindingAnswer,
    trust_ad: bool,
    no_aaaa: bool,
) -> Result<(), String> {
    if !trust_ad && ans.authenticated_data {
        return Err("authenticated_data must be false when trust_ad is disabled".to_owned());
    }
    if ans.service_unavailable
        && (!ans.endpoints.is_empty()
            || ans.alias_target.is_some()
            || !ans.additional_addresses.is_empty())
    {
        return Err(format!(
            "service_unavailable answer must have empty endpoints/alias/additionals: {ans:?}"
        ));
    }
    if let Some(alias) = &ans.alias_target
        && (alias == "."
            || !alias.ends_with('.')
            || alias != &alias.to_ascii_lowercase()
            || has_unescaped_top_label(alias, "onion"))
    {
        return Err(format!("invalid alias_target invariant: {alias:?}"));
    }
    for ep in &ans.endpoints {
        if ep.priority == 0 {
            return Err(format!(
                "ServiceMode endpoint carried AliasMode priority 0: {ep:?}"
            ));
        }
        if ep.target == "."
            || !ep.target.ends_with('.')
            || ep.target != ep.target.to_ascii_lowercase()
            || has_unescaped_top_label(&ep.target, "onion")
        {
            return Err(format!(
                "ServiceMode endpoint target must be a lowercase non-root non-.onion FQDN: {:?}",
                ep.target
            ));
        }
        if ep.no_default_alpn && ep.alpn.is_empty() {
            return Err(format!(
                "self-inconsistent endpoint: no_default_alpn without alpn: {ep:?}"
            ));
        }
        for win in ep.mandatory.windows(2) {
            if let [a, b] = win
                && a >= b
            {
                return Err(format!("mandatory keys not strictly ascending: {ep:?}"));
            }
        }
        for &key in &ep.mandatory {
            if key == ServiceEndpoint::KEY_MANDATORY || key == 65_535 || !ep.has_param(key) {
                return Err(format!("invalid mandatory key {key} on endpoint: {ep:?}"));
            }
        }
        for win in ep.unknown_params.windows(2) {
            if let [(a, _), (b, _)] = win
                && a >= b
            {
                return Err(format!("unknown_params not strictly ascending: {ep:?}"));
            }
        }
        for &(key, _) in &ep.unknown_params {
            if !(8..=65_534).contains(&key) {
                return Err(format!("unknown_param key {key} out of range: {ep:?}"));
            }
        }
    }
    for win in ans.endpoints.windows(2) {
        if let [prev, next] = win
            && prev.priority > next.priority
        {
            return Err("ServiceMode endpoints not sorted by ascending priority".to_owned());
        }
    }
    for (target, ips) in &ans.additional_addresses {
        if target == "."
            || !target.ends_with('.')
            || *target != target.to_ascii_lowercase()
            || has_unescaped_top_label(target, "onion")
            || has_unescaped_top_label(target, "localhost")
        {
            return Err(format!("invalid additional_addresses key: {target:?}"));
        }
        let referenced = ans.endpoints.iter().any(|ep| ep.target == *target)
            || ans.alias_target.as_deref() == Some(target.as_str());
        if !referenced {
            return Err(format!(
                "unreferenced target {target:?} in additional_addresses"
            ));
        }
        if ips.is_empty() {
            return Err(format!("empty IP list in additional_addresses[{target:?}]"));
        }
        for (i, ip) in ips.iter().enumerate() {
            if no_aaaa && ip.is_ipv6() {
                return Err(format!("IPv6 address {ip} leaked under no_aaaa=true"));
            }
            if ips.get(..i).is_some_and(|prefix| prefix.contains(ip)) {
                return Err(format!(
                    "duplicate IP {ip} in additional_addresses[{target:?}]"
                ));
            }
        }
    }
    Ok(())
}
