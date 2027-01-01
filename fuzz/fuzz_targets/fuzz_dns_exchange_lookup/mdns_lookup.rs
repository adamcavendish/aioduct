use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aioduct::__fuzz::dns_machine::cache::{CacheKey, CacheScope, DnsCache, DnsCacheConfig};
use aioduct::__fuzz::dns_machine::endpoint_types::{EndpointSelection, EndpointView};
use aioduct::__fuzz::dns_machine::exchange::{QueryTransport, QueryTransportKind, SeededDnsRng};
use aioduct::__fuzz::dns_machine::fuzz_shim::{DnsConfigFields, name_server_addr};
use aioduct::__fuzz::dns_machine::hosts::HostsTable;
use aioduct::__fuzz::dns_machine::lookup::{
    ExchangeId, LookupAction, LookupEvent, LookupMachine, LookupMachineConfig, LookupMode,
    LookupResult, LookupServiceBindingAnswer, LookupTime, RouteProbeId,
};
use aioduct::__fuzz::dns_machine::mdns::{is_ipv6_link_local, is_mdns_name};
use aioduct::__fuzz::dns_machine::servers::ServerTracker;
use aioduct::__fuzz::dns_machine::service_binding::ServiceBindingScheme;
use aioduct::__fuzz::dns_machine::time::MonoTime;
use aioduct::__fuzz::dns_machine::wire::{
    DnsClass, Header, Message, Name, NsecRecord, Opcode, Rcode, Rdata, Record, RecordType,
    SvcParam, SvcbRecord, WireMode, decode_message, encode_message_compressed,
};
use aioduct::__fuzz::dns_machine::{
    AddressFamily, CurrentSystemConfig, DomainRoute, LookupOptions, MdnsPolicy, NameServer,
    SourceAddressInfo, SystemConfigSnapshot,
};

use crate::mdns::*;
use crate::types::*;

pub(crate) fn run_structured_mdns_lookup_scenario(
    input: StructuredMdnsInput,
    unicast_server: &NameServer,
    valid_peer_v4: SocketAddr,
    valid_peer_v6: SocketAddr,
) -> Result<(), String> {
    let base_now = MonoTime::ZERO;
    let (host, mdns_policy, search, domain_routes, mode_svcb) = match input.scenario {
        FuzzMdnsScenario::LookupDualStackScope => {
            let h = match input.host_variant % 4 {
                0 => "printer.local.",
                1 => "PRINTER.LOCAL",
                2 => "10.1.254.169.in-addr.arpa.",
                _ => "1.0.0.0.b.e.f.ip6.arpa.",
            };
            (h, MdnsPolicy::Rfc6762, Vec::new(), Vec::new(), false)
        }
        FuzzMdnsScenario::PolicyPrecedenceAndSearch => match input.host_variant % 3 {
            0 => (
                "printer.local.",
                MdnsPolicy::Disabled,
                Vec::new(),
                Vec::new(),
                false,
            ),
            1 => (
                "api.svc.cluster.local.",
                MdnsPolicy::Rfc6762,
                Vec::new(),
                vec![
                    DomainRoute::new("svc.cluster.local.", vec![unicast_server.clone()])
                        .map_err(|e| format!("static route failed: {e}"))?,
                ],
                false,
            ),
            _ => (
                "two.labels",
                MdnsPolicy::Rfc6762,
                vec!["local".to_owned(), "example.test".to_owned()],
                Vec::new(),
                false,
            ),
        },
        FuzzMdnsScenario::CnameCrossScope => {
            let h = match input.host_variant % 3 {
                0 => "alias.local.",
                1 => "alias-u.local.",
                _ => "front.example.test.",
            };
            (h, MdnsPolicy::Rfc6762, Vec::new(), Vec::new(), false)
        }
        FuzzMdnsScenario::GoodbyeTtlZero => (
            "bye.local.",
            MdnsPolicy::Rfc6762,
            Vec::new(),
            Vec::new(),
            false,
        ),
        FuzzMdnsScenario::ServiceBindingMdns => (
            "svc.local.",
            MdnsPolicy::Rfc6762,
            Vec::new(),
            Vec::new(),
            true,
        ),
        _ => return Ok(()),
    };

    let dns_config = DnsConfigFields {
        name_servers: vec![unicast_server.clone()],
        search,
        domain_routes,
        options: LookupOptions {
            attempts: 1,
            timeout: Duration::from_secs(1),
            trust_ad: input.trust_ad,
            no_aaaa: input.no_aaaa,
            ndots: 5,
            ..Default::default()
        },
        mdns_policy,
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

    let mut cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(16)
            .with_min_positive_ttl(Duration::from_secs(5))
            .with_max_positive_ttl(Duration::from_secs(600))
            .with_max_negative_ttl(Duration::from_secs(300)),
    );
    let mut tracker = ServerTracker::new();
    let mut rng = SeededDnsRng::new(input.seed);
    let mode = if mode_svcb {
        LookupMode::ServiceBinding {
            host: host.to_owned(),
            port: Some(443),
            scheme: ServiceBindingScheme::Https,
        }
    } else if input.use_endpoints {
        LookupMode::Endpoints {
            host: host.to_owned(),
            port: 443,
            address_family: AddressFamily::Any,
            selection: EndpointSelection::Initial,
        }
    } else {
        LookupMode::Resolve {
            host: host.to_owned(),
            port: 443,
            address_family: AddressFamily::Any,
        }
    };
    let mut machine = LookupMachine::new(
        mode,
        Some(base_now.saturating_add(Duration::from_secs(3))),
        current,
        LookupMachineConfig::default(),
    );
    machine.start(
        &mut cache,
        &mut tracker,
        &mut rng,
        LookupTime::same(base_now),
        FUZZ_WALL_TIME,
    );

    let mut now = base_now;
    let mut in_flight: BTreeMap<ExchangeId, (SocketAddr, QueryTransportKind, Vec<u8>, MonoTime)> =
        BTreeMap::new();
    let mut in_flight_probes: BTreeMap<RouteProbeId, Vec<SocketAddr>> = BTreeMap::new();
    let mut finish_count = 0usize;
    let mut steps = 0usize;
    let mut seen_mdns = false;

    let mut final_result: Option<LookupResult> = None;

    loop {
        steps += 1;
        if steps > MAX_LOOKUP_STEPS {
            return Err("structured mDNS LookupMachine exceeded step bound".to_owned());
        }
        while let Some(action) = machine.poll_action() {
            match action {
                LookupAction::SendQuery {
                    id,
                    server,
                    transport,
                    packet,
                    deadline,
                } => {
                    let wire_mode = if transport == QueryTransport::Mdns {
                        WireMode::Multicast
                    } else {
                        WireMode::Unicast
                    };
                    let q = decode_message(&packet, wire_mode)
                        .map_err(|e| format!("invalid LookupMachine query: {e}"))?;
                    let qname = &q.questions[0].qname;
                    if transport == QueryTransport::Mdns {
                        seen_mdns = true;
                        if mdns_policy == MdnsPolicy::Disabled {
                            return Err("MdnsPolicy::Disabled emitted mDNS query".to_owned());
                        }
                        if qname.to_lowercase().to_fqdn() == "api.svc.cluster.local." {
                            return Err("split-DNS DomainRoute was hijacked by mDNS".to_owned());
                        }
                        if qname.to_lowercase().to_fqdn() == "two.labels.local." {
                            return Err("RFC 6762 §21 violated: appended .local. to 2-label name"
                                .to_owned());
                        }
                        if q.header.rd || q.header.ad || q.header.cd || q.edns.is_some() {
                            return Err(
                                "LookupMachine mDNS query violated RFC 6762 flags".to_owned()
                            );
                        }
                    } else if mdns_policy == MdnsPolicy::Rfc6762
                        && is_mdns_name(qname)
                        && qname.to_lowercase().to_fqdn() != "api.svc.cluster.local."
                    {
                        return Err(format!(
                            "mDNS-routed name {} leaked to unicast {transport:?}",
                            qname.to_fqdn()
                        ));
                    }
                    in_flight.insert(
                        id,
                        (
                            name_server_addr(&server),
                            transport.kind(),
                            packet,
                            deadline,
                        ),
                    );
                }
                LookupAction::CancelExchange { id } => {
                    in_flight.remove(&id);
                }
                LookupAction::ProbeRoutes { id, destinations } => {
                    in_flight_probes.insert(id, destinations);
                }
                LookupAction::CancelRouteProbe { id } => {
                    in_flight_probes.remove(&id);
                }
                LookupAction::EmitAnswer(_) => {}
                LookupAction::Finish(res) => {
                    if !in_flight.is_empty() || !in_flight_probes.is_empty() {
                        return Err("mDNS LookupMachine emitted Finish with active work".to_owned());
                    }
                    finish_count += 1;
                    final_result = Some(res);
                }
            }
        }
        if machine.is_complete() {
            if finish_count != 1 {
                return Err(format!("expected finish_count=1, got {finish_count}"));
            }
            break;
        }
        if let Some((&probe_id, destinations)) = in_flight_probes.iter().next() {
            let sources: Vec<Option<SourceAddressInfo>> = destinations
                .iter()
                .map(|dst| Some(SourceAddressInfo::from_ip(dst.ip())))
                .collect();
            in_flight_probes.remove(&probe_id);
            machine.handle_event(
                LookupEvent::RouteProbed {
                    id: probe_id,
                    sources: &sources,
                    now: LookupTime::same(now),
                },
                &mut cache,
                &mut tracker,
                &mut rng,
                FUZZ_WALL_TIME,
            );
        } else if let Some((&id, &(addr, kind, ref q_pkt, q_deadline))) = in_flight.iter().next() {
            let q_pkt = q_pkt.clone();
            in_flight.remove(&id);
            let wire_mode = if kind == QueryTransportKind::Mdns {
                WireMode::Multicast
            } else {
                WireMode::Unicast
            };
            let req = decode_message(&q_pkt, wire_mode)
                .map_err(|e| format!("decode query failed: {e}"))?;
            let q = &req.questions[0];
            let ttl = if input.scenario == FuzzMdnsScenario::GoodbyeTtlZero {
                0
            } else {
                input.ttl_secs.max(1)
            };
            let mut answers = Vec::new();
            let mut ad = input.trust_ad;
            match input.scenario {
                FuzzMdnsScenario::CnameCrossScope => {
                    let owner = q.qname.to_lowercase().to_fqdn();
                    if owner == "alias.local." {
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            ttl,
                            Rdata::Cname(
                                Name::from_ascii("target.local.").map_err(|e| e.to_string())?,
                            ),
                        ));
                    } else if owner == "alias-u.local." {
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            ttl,
                            Rdata::Cname(
                                Name::from_ascii("target.example.test.")
                                    .map_err(|e| e.to_string())?,
                            ),
                        ));
                    } else if owner == "front.example.test." {
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            ttl,
                            Rdata::Cname(
                                Name::from_ascii("printer.local.").map_err(|e| e.to_string())?,
                            ),
                        ));
                    } else if q.qtype == RecordType::A {
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            ttl,
                            Rdata::A(Ipv4Addr::new(192, 168, 1, 88)),
                        ));
                    } else if q.qtype == RecordType::Aaaa {
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            ttl,
                            Rdata::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x88)),
                        ));
                    }
                    // Inject matching target record + contradicting NSEC on variant % 3 == 0
                    // to exercise in-packet CNAME-chain contradiction rejection.
                    if kind == QueryTransportKind::Mdns && input.host_variant % 3 == 0 {
                        let t_name =
                            Name::from_ascii("target.local.").map_err(|e| e.to_string())?;
                        let t_rdata = if q.qtype == RecordType::Aaaa {
                            Rdata::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x88))
                        } else {
                            Rdata::A(Ipv4Addr::new(192, 168, 1, 88))
                        };
                        answers.push(Record::new(t_name.clone(), DnsClass::In, 10, t_rdata));
                        answers.push(Record::new(
                            t_name.clone(),
                            DnsClass::In,
                            10,
                            Rdata::Nsec(NsecRecord::from_types(t_name, &[RecordType::Txt])),
                        ));
                    }
                }
                FuzzMdnsScenario::ServiceBindingMdns => {
                    if input.include_nsec_bit && kind == QueryTransportKind::Mdns {
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            10,
                            Rdata::Https(SvcbRecord::alias(
                                Name::from_ascii("edge.example.test.")
                                    .map_err(|e| e.to_string())?,
                            )),
                        ));
                    } else if input.host_variant % 2 == 0 && kind == QueryTransportKind::Mdns {
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            10,
                            Rdata::Nsec(NsecRecord::from_types(q.qname.clone(), &[RecordType::A])),
                        ));
                    } else {
                        answers.push(Record::new(
                            q.qname.clone(),
                            DnsClass::In,
                            10,
                            Rdata::Https(SvcbRecord {
                                priority: 1,
                                target_name: Name::root(),
                                params: vec![
                                    SvcParam::Alpn(vec![b"h2".to_vec()]),
                                    SvcParam::Ipv6Hint(vec![
                                        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x99),
                                        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x99),
                                    ]),
                                ],
                            }),
                        ));
                    }
                }
                _ => {
                    let flush = input.cache_flush && kind == QueryTransportKind::Mdns;
                    if q.qtype == RecordType::A {
                        answers.push(
                            Record::new(
                                q.qname.clone(),
                                DnsClass::In,
                                ttl,
                                Rdata::A(Ipv4Addr::new(192, 168, 1, 60)),
                            )
                            .with_cache_flush(flush),
                        );
                    } else if q.qtype == RecordType::Aaaa {
                        answers.push(
                            Record::new(
                                q.qname.clone(),
                                DnsClass::In,
                                ttl,
                                Rdata::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x60)),
                            )
                            .with_cache_flush(flush),
                        );
                    }
                }
            }
            if kind == QueryTransportKind::Mdns {
                ad = false;
            }
            let resp_msg = Message {
                header: Header {
                    id: req.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: !matches!(kind, QueryTransportKind::Mdns),
                    ra: false,
                    z: false,
                    ad,
                    cd: false,
                    rcode: Rcode::NoError,
                    qdcount: 1,
                    ancount: answers.len() as u16,
                    nscount: 0,
                    arcount: 0,
                },
                questions: vec![q.clone()],
                answers,
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
            };
            let pkt = encode_message_compressed(&resp_msg, wire_mode)
                .map_err(|e| format!("encode response failed: {e}"))?;
            if kind == QueryTransportKind::Mdns {
                let peer = if q.qtype == RecordType::Aaaa {
                    valid_peer_v6
                } else {
                    valid_peer_v4
                };
                machine.handle_event(
                    LookupEvent::ExchangeMdnsResponse {
                        id,
                        from: peer,
                        scope_id: input.scope_id,
                        packet: &pkt,
                        now: LookupTime::same(now),
                    },
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                    FUZZ_WALL_TIME,
                );
            } else {
                machine.handle_event(
                    LookupEvent::ExchangeResponse {
                        id,
                        from: addr,
                        transport: kind,
                        packet: &pkt,
                        now: LookupTime::same(now),
                    },
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                    FUZZ_WALL_TIME,
                );
            }
            if machine.is_exchange_active(id) {
                now = q_deadline.max(now);
                machine.handle_event(
                    LookupEvent::ExchangeTimeout {
                        id,
                        now: LookupTime::same(now),
                    },
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                    FUZZ_WALL_TIME,
                );
            }
        } else if let Some(dl) = machine.next_deadline() {
            now = dl.max(now);
            machine.handle_event(
                LookupEvent::DeadlineExpired { now },
                &mut cache,
                &mut tracker,
                &mut rng,
                FUZZ_WALL_TIME,
            );
        } else {
            return Err("structured mDNS LookupMachine stalled".to_owned());
        }
    }

    // Scenario-specific invariants.
    if input.scenario == FuzzMdnsScenario::GoodbyeTtlZero && seen_mdns {
        let bye = Name::from_ascii("bye.local.").map_err(|e| e.to_string())?;
        for rtype in [RecordType::A, RecordType::Aaaa] {
            if cache
                .lookup(
                    &CacheKey::new(bye.clone(), rtype, CacheScope::Mdns),
                    base_now,
                )
                .is_some()
            {
                return Err("TTL=0 mDNS goodbye record was retained in cache".to_owned());
            }
        }
    }
    if input.scenario == FuzzMdnsScenario::ServiceBindingMdns
        && let Some(LookupResult::ServiceBinding(Ok(LookupServiceBindingAnswer {
            authenticated_data,
            additional_addresses,
            ..
        }))) = &final_result
    {
        if seen_mdns && *authenticated_data {
            return Err("mDNS ServiceBinding falsely reported authenticated_data=true".to_owned());
        }
        for ips in additional_addresses.values() {
            for ip in ips {
                if let IpAddr::V6(v6) = ip
                    && is_ipv6_link_local(*v6)
                {
                    return Err(
                        "ServiceBinding leaked unscoped fe80:: additional address".to_owned()
                    );
                }
            }
        }
    }
    if input.scenario == FuzzMdnsScenario::LookupDualStackScope
        && let Some(LookupResult::Addresses(Ok(addrs))) = &final_result
    {
        for addr in addrs {
            if let SocketAddr::V6(v6) = addr
                && is_ipv6_link_local(*v6.ip())
                && v6.scope_id() != input.scope_id
            {
                return Err(format!(
                    "mDNS fe80:: scope_id mismatch: expected {}, got {}",
                    input.scope_id,
                    v6.scope_id()
                ));
            }
        }
    }
    Ok(())
}
