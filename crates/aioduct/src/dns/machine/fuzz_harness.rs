#![allow(missing_docs)]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use super::exchange::{
    DnsRng, ExchangeAction, ExchangeConfig, ExchangeEvent, ExchangeMachine, QueryTransport,
    QueryTransportKind, SeededDnsRng,
};
use super::lookup::{
    ExchangeId, LookupAction, LookupEndpointAnswer, LookupEvent, LookupMachine,
    LookupMachineConfig, LookupMode, LookupResult, LookupServiceBindingAnswer, MAX_CNAME_HOPS,
    MAX_SVCB_CHAIN_HOPS, RouteProbeId,
};
use crate::AddressFamily;
use crate::core::time::MonoTime;
use crate::dns::addr_select::{AddressSelectionPolicy, SourceAddressInfo, SourceMobility};
use crate::dns::cache::{
    CacheEntry, CacheEntryMeta, CacheInsertOutcome, CacheKey, CacheScope, DnsCache, DnsCacheConfig,
    MAX_DNS_TTL_DURATION, NegativeEntryInput, NegativeKind, PositiveEntryInput,
};
use crate::dns::config::{
    CurrentSystemConfig, DnsConfig, DomainRoute, LookupOptions, LookupSource, MdnsPolicy,
    NameServer, NameServerProtocol, SystemConfigSnapshot, canonicalize_domain,
    parse_doh_endpoint_url, parse_tls_server_name,
};
use crate::dns::hosts::HostsTable;
use crate::dns::mdns::is_mdns_name;
use crate::dns::servers::ServerTracker;
use crate::dns::wire::{
    DnsClass, Header, Message, Name, Opcode, OptRecord, Question, Rcode, Rdata, Record, RecordType,
    SoaRecord, SvcParam, SvcbRecord, TcpFrameDecode, WireMode, decode_message,
    decode_message_resilient, decode_tcp_frame, effective_ttl, encode_message,
    encode_message_compressed, validate_response_matches_query,
};
use crate::dns::{DnsError, DnsResponseMismatchKind};
use crate::endpoint_discovery::service_binding::{ServiceBindingScheme, ServiceEndpoint};
use crate::endpoint_discovery::types::{
    EndpointFamilies, EndpointOutcome, EndpointScope, EndpointSelection, EndpointView,
};

const MAX_EXCHANGE_STEPS: usize = 256;
const MAX_LOOKUP_STEPS: usize = 512;
const MAX_SYNTHETIC_ADVANCE_SECS: u64 = 86_400;

/// Transport protocol selector for structured fuzz server specs.
#[derive(Clone, Copy, Debug)]
pub enum FuzzServerProtocol {
    Udp,
    Tcp,
    DoT,
    DoH,
    DoQ,
}

/// Initial health profile seeded into [`ServerTracker`] before a fuzz run.
#[derive(Clone, Copy, Debug)]
pub enum FuzzServerHealth {
    Fresh,
    FastMeasured,
    SlowMeasured,
    BackedOff,
    Edns0Disabled,
}

/// Upstream server specification for structured exchange/lookup fuzzing.
#[derive(Clone, Debug)]
pub struct FuzzServerSpec {
    pub addr: SocketAddr,
    pub protocol: FuzzServerProtocol,
    pub trust_negative_responses: bool,
    pub initial_health: FuzzServerHealth,
}

/// Scripted RCODE selection for crafted exchange responses.
#[derive(Clone, Copy, Debug)]
pub enum FuzzRcode {
    NoError,
    NxDomain,
    FormErr,
    ServFail,
    NotImp,
    Refused,
    BadVers,
    Custom(u16),
}

/// Scripted answer payload for crafted exchange responses.
#[derive(Clone, Debug)]
pub enum FuzzExchangeAnswer {
    Empty,
    MatchingA(Ipv4Addr),
    MatchingAaaa(Ipv6Addr),
    Cname(String),
    UnrelatedTxt,
}

/// Single scripted event fed to [`ExchangeMachine`].
#[derive(Clone, Debug)]
pub enum FuzzExchangeStepKind {
    CraftedResponse {
        rcode: FuzzRcode,
        tc: bool,
        ad: bool,
        with_edns: bool,
        answer: FuzzExchangeAnswer,
        with_enclosing_soa: bool,
        txid_xor: u16,
        flip_0x20_case: bool,
        tamper_qname: bool,
        tamper_qtype: bool,
        tamper_qclass: bool,
        qr_false: bool,
        tamper_opcode: bool,
        forged_ip: bool,
        forged_port: bool,
        wrong_transport: bool,
        compress: bool,
    },
    RawResponse {
        packet: Vec<u8>,
        tcp_framed: bool,
        forged_ip: bool,
        wrong_transport: bool,
    },
    Timeout,
    TransportError {
        kind: u8,
        stale_addr: bool,
        wrong_transport: bool,
    },
}

/// Timed scripted step for [`ExchangeMachine`].
#[derive(Clone, Debug)]
pub struct FuzzExchangeStep {
    pub advance_ms: u64,
    pub kind: FuzzExchangeStepKind,
}

/// Structured fuzz input driving [`ExchangeMachine`] and [`ServerTracker`].
#[derive(Clone, Debug)]
pub struct StructuredExchangeInput {
    pub rng_seed: u64,
    pub qname: String,
    pub qtype: u16,
    pub servers: Vec<FuzzServerSpec>,
    pub attempts: u8,
    pub timeout_ms: u64,
    pub rotate: bool,
    pub edns0: bool,
    pub use_vc: bool,
    pub trust_ad: bool,
    pub use_0x20: bool,
    pub dnssec_ok: bool,
    pub edns_udp_payload_size: u16,
    pub overall_deadline_ms: Option<u64>,
    pub steps: Vec<FuzzExchangeStep>,
}

/// Address-family policy mirror for structured lookup fuzzing.
#[derive(Clone, Copy, Debug)]
pub enum FuzzAddressFamily {
    Any,
    Ipv4Only,
    Ipv6Only,
    PreferIpv4,
    PreferIpv6,
}

/// Endpoint discovery selection mirror for structured lookup fuzzing.
#[derive(Clone, Debug)]
pub enum FuzzEndpointSelection {
    Initial,
    Refresh {
        same_view: bool,
        fqdn: Option<String>,
        families: u8,
    },
    Pinned {
        same_view: bool,
        fqdn: Option<String>,
        families: u8,
    },
}

/// Lookup source order selector for structured lookup fuzzing.
#[derive(Clone, Copy, Debug)]
pub enum FuzzLookupOrder {
    FilesThenDns,
    DnsThenFiles,
    FilesOnly,
    DnsOnly,
    Empty,
    DuplicatedFilesDns,
}

/// Split-DNS domain route specification for structured lookup fuzzing.
#[derive(Clone, Debug)]
pub struct FuzzDomainRouteSpec {
    pub domain: String,
    pub servers: Vec<FuzzServerSpec>,
    pub search_order: Option<u32>,
    pub timeout_ms: Option<u64>,
}

/// Pre-populated [`DnsCache`] entry specification.
#[derive(Clone, Debug)]
pub struct FuzzPreCacheSpec {
    pub owner: String,
    pub rtype_kind: u8,
    pub route_domain: Option<String>,
    pub negative: bool,
    pub neg_nxdomain: bool,
    pub soa_enclosing: bool,
    pub soa_in_class: bool,
    pub ttl_secs: u32,
    pub soa_minimum: u32,
    pub trust_negative: bool,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
    pub cname_target: String,
}

/// Scripted per-query reply behavior for [`LookupMachine`].
#[derive(Clone, Debug)]
pub enum FuzzLookupReply {
    DirectAddress {
        ips_v4: Vec<Ipv4Addr>,
        ips_v6: Vec<Ipv6Addr>,
        ttl: u32,
        ad: bool,
    },
    InPacketCnameChain {
        hops: u8,
        terminal_kind: u8,
        ttl: u32,
        loop_back: bool,
        to_onion: bool,
        to_localhost: bool,
        to_route: bool,
    },
    SplitCnameHop {
        hop_id: u8,
        loop_back: bool,
        to_onion: bool,
        to_localhost: bool,
        to_route: bool,
        ttl: u32,
    },
    ConflictingCname {
        with_address: bool,
        with_second_cname: bool,
        with_txt: bool,
        with_rrsig: bool,
        ttl: u32,
    },
    Negative {
        nxdomain: bool,
        soa_mode: u8,
        soa_ttl: u32,
        soa_min: u32,
        ad: bool,
    },
    TruncatedUdp {
        ips_v4: Vec<Ipv4Addr>,
        ips_v6: Vec<Ipv6Addr>,
        ttl: u32,
    },
    EdnsFormErr {
        ips_v4: Vec<Ipv4Addr>,
        ips_v6: Vec<Ipv6Addr>,
        ttl: u32,
    },
    ServerError {
        rcode_idx: u8,
    },
    SpoofedThenTimeout {
        tamper_kind: u8,
    },
    Timeout,
    TransportError {
        kind: u8,
    },
    RawBytes {
        packet: Vec<u8>,
    },
    TriggerOverallDeadline,
}

/// Structured fuzz input driving [`LookupMachine`], [`DnsCache`], and
/// [`ServerTracker`].
#[derive(Clone, Debug)]
pub struct StructuredLookupInput {
    pub rng_seed: u64,
    pub is_endpoints: bool,
    pub host: String,
    pub port: u16,
    pub address_family: FuzzAddressFamily,
    pub selection: FuzzEndpointSelection,
    pub overall_deadline_ms: Option<u64>,
    pub servers: Vec<FuzzServerSpec>,
    pub search: Vec<String>,
    pub domain_routes: Vec<FuzzDomainRouteSpec>,
    pub ndots: u8,
    pub timeout_ms: u64,
    pub attempts: u8,
    pub rotate: bool,
    pub edns0: bool,
    pub use_vc: bool,
    pub trust_ad: bool,
    pub no_aaaa: bool,
    pub use_0x20: bool,
    pub lookup_order: FuzzLookupOrder,
    pub hosts_text: String,
    pub cache_max_entries: usize,
    pub cache_min_positive_ttl_secs: u64,
    pub cache_max_positive_ttl_secs: u64,
    pub cache_max_negative_ttl_secs: u64,
    pub cache_stale_grace_secs: u64,
    pub pre_cache: Vec<FuzzPreCacheSpec>,
    pub pre_cache_advance_secs: u64,
    pub replies: Vec<FuzzLookupReply>,
    pub pick_order_bits: u64,
    pub inject_stale_id: bool,
    pub second_lookup_advance_secs: u64,
    pub bump_generation_on_second: bool,
}

/// Raw fuzz entrypoint feeding arbitrary bytes directly into [`ExchangeMachine`]
/// and [`LookupMachine`] (both UDP/TCP wire responses and raw host/hosts inputs).
pub fn check_raw_exchange_and_lookup(data: &[u8]) -> Result<(), String> {
    let base_now = MonoTime::ZERO;
    let qname = Name::from_ascii("app.example.test.")
        .map_err(|err| format!("static fuzz name failed: {err}"))?;
    let s1 = NameServer::udp(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
        53,
    ))
    .map_err(|err| format!("static fuzz UDP server failed: {err}"))?;
    let s2 = NameServer::tcp(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
        53,
    ))
    .map_err(|err| format!("static fuzz TCP server failed: {err}"))?;

    // 1. Raw UDP + TCP exchange fuzzing (with and without 0x20/EDNS0).
    for (use_0x20, use_vc) in [(true, false), (false, true)] {
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(derive_seed(
            data,
            u64::from(use_0x20) | (u64::from(use_vc) << 1),
        ));
        let cfg = ExchangeConfig {
            use_0x20,
            options: LookupOptions {
                use_vc,
                attempts: 1,
                timeout: Duration::from_millis(200),
                ..Default::default()
            },
            ..Default::default()
        };

        let servers = vec![s1.clone(), s2.clone()];
        let mut machine = ExchangeMachine::new(
            qname.clone(),
            RecordType::A,
            DnsClass::In,
            servers,
            cfg,
            Some(base_now.saturating_add(Duration::from_secs(5))),
        );

        let mut now = base_now;
        let mut action = machine.start(&mut tracker, &mut rng, now);
        let mut step_count = 0usize;
        let mut fed_raw = false;

        loop {
            step_count += 1;
            if step_count > MAX_EXCHANGE_STEPS {
                return Err("raw ExchangeMachine exceeded step bound".to_owned());
            }

            match action {
                ExchangeAction::Complete(_) => {
                    if !machine.is_complete() {
                        return Err(
                            "raw ExchangeMachine returned Complete without is_complete()"
                                .to_owned(),
                        );
                    }
                    // Post-completion events must be ignored.
                    let late = machine.handle_event(
                        ExchangeEvent::Response {
                            from: s1.addr,
                            transport: QueryTransportKind::Udp,
                            packet: data,
                            now,
                        },
                        &mut tracker,
                        &mut rng,
                    );
                    if late.is_some() {
                        return Err(
                            "raw ExchangeMachine reacted to event after completion".to_owned()
                        );
                    }
                    break;
                }
                ExchangeAction::SendQuery {
                    server,
                    transport,
                    packet,
                    deadline,
                } => {
                    let query = decode_message(&packet, WireMode::Unicast).map_err(|err| {
                        format!("raw ExchangeMachine emitted invalid query: {err}")
                    })?;

                    if !fed_raw {
                        fed_raw = true;
                        // Forged peer address must always be ignored.
                        let forged = SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
                            server.addr.port().wrapping_add(1).max(1),
                        );
                        if machine
                            .handle_event(
                                ExchangeEvent::Response {
                                    from: forged,
                                    transport: transport.kind(),
                                    packet: data,
                                    now,
                                },
                                &mut tracker,
                                &mut rng,
                            )
                            .is_some()
                        {
                            return Err(
                                "raw ExchangeMachine accepted forged peer packet".to_owned()
                            );
                        }

                        // Feed raw bytes (or deframed TCP payload when frameable) from matching peer.
                        let payload = if transport.is_stream() {
                            match decode_tcp_frame(data) {
                                TcpFrameDecode::Ready { frame, .. } => frame,
                                TcpFrameDecode::Incomplete { .. }
                                | TcpFrameDecode::InvalidLength => data,
                            }
                        } else {
                            data
                        };

                        let expected_valid = decode_message_resilient(payload, WireMode::Unicast)
                            .ok()
                            .is_some_and(|msg| {
                                response_matches_for_mode(
                                    &query,
                                    &msg,
                                    enforce_0x20_for_transport(use_0x20, &transport),
                                )
                            });

                        let res = machine.handle_event(
                            ExchangeEvent::Response {
                                from: server.addr,
                                transport: transport.kind(),
                                packet: payload,
                                now,
                            },
                            &mut tracker,
                            &mut rng,
                        );

                        if transport.is_datagram() && !expected_valid && res.is_some() {
                            return Err(
                                "raw ExchangeMachine did not ignore malformed/mismatched UDP packet"
                                    .to_owned(),
                            );
                        }
                        if transport.is_stream() && !expected_valid {
                            match res {
                                None => {
                                    return Err(
                                        "raw ExchangeMachine ignored malformed/mismatched stream packet"
                                            .to_owned(),
                                    );
                                }
                                Some(ExchangeAction::Complete(Ok(_))) => {
                                    return Err(
                                        "raw ExchangeMachine accepted malformed/mismatched stream packet"
                                            .to_owned(),
                                    );
                                }
                                Some(next) => {
                                    action = next;
                                    continue;
                                }
                            }
                        }
                        if let Some(next) = res {
                            action = next;
                            continue;
                        }
                    }

                    now = deadline.max(now);
                    match machine.handle_event(
                        ExchangeEvent::Timeout { now },
                        &mut tracker,
                        &mut rng,
                    ) {
                        Some(next) => action = next,
                        None => {
                            return Err(
                                "raw ExchangeMachine ignored Timeout while in-flight".to_owned()
                            );
                        }
                    }
                }
            }
        }
    }

    // 2. Raw LookupMachine fuzzing: arbitrary host string, hosts table, and raw wire response bytes.
    let hosts = HostsTable::parse_lossy(data);
    let lossy = String::from_utf8_lossy(data);
    let raw_host_line = lossy
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .take(300)
        .collect::<String>();

    let dns_config = DnsConfig {
        name_servers: vec![s1.clone()],
        search: vec!["corp.test".to_owned()],
        options: LookupOptions {
            attempts: 1,
            timeout: Duration::from_millis(100),
            ..Default::default()
        },
        ..Default::default()
    };

    let current = CurrentSystemConfig {
        snapshot: Arc::new(SystemConfigSnapshot {
            config: dns_config,
            hosts,
        }),
        view: EndpointView::new(),
        generation: 1,
    };

    for (idx, host) in [raw_host_line.as_str(), "app.example.test"]
        .into_iter()
        .enumerate()
    {
        for is_endpoints in [false, true] {
            let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(8));
            let mut tracker = ServerTracker::new();
            let mut rng = SeededDnsRng::new(derive_seed(
                data,
                100 + (idx as u64) * 2 + u64::from(is_endpoints),
            ));
            let deadline = Some(base_now.saturating_add(Duration::from_secs(2)));
            let mode = if is_endpoints {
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
                deadline,
                current.clone(),
                LookupMachineConfig::default(),
            );

            machine.start(&mut cache, &mut tracker, &mut rng, base_now);

            let mut now = base_now;
            let mut in_flight: BTreeMap<ExchangeId, (SocketAddr, QueryTransportKind, MonoTime)> =
                BTreeMap::new();
            let mut in_flight_probes: BTreeMap<RouteProbeId, Vec<SocketAddr>> = BTreeMap::new();
            let mut finish_count = 0usize;
            let mut steps = 0usize;

            loop {
                steps += 1;
                if steps > MAX_LOOKUP_STEPS {
                    return Err("raw LookupMachine exceeded step bound".to_owned());
                }

                while let Some(action) = machine.poll_action() {
                    match action {
                        LookupAction::SendQuery {
                            id,
                            server,
                            transport,
                            packet,
                            deadline: q_deadline,
                        } => {
                            let query =
                                decode_message(&packet, WireMode::Unicast).map_err(|err| {
                                    format!("raw LookupMachine emitted invalid wire query: {err}")
                                })?;
                            if let Some(q) = query.questions.first()
                                && (is_onion_name(&q.qname) || is_localhost_name(&q.qname))
                            {
                                return Err(format!(
                                    "raw LookupMachine leaked special-use name onto wire: {}",
                                    q.qname.to_fqdn()
                                ));
                            }
                            in_flight.insert(id, (server.addr, transport.kind(), q_deadline));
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
                        LookupAction::Finish(_) => {
                            if !in_flight.is_empty() || !in_flight_probes.is_empty() {
                                return Err(format!(
                                    "raw LookupMachine emitted Finish with uncancelled in-flight work (exchanges={}, probes={})",
                                    in_flight.len(),
                                    in_flight_probes.len()
                                ));
                            }
                            finish_count += 1;
                        }
                    }
                }

                if machine.is_complete() {
                    if finish_count != 1 {
                        return Err(format!(
                            "raw LookupMachine completed with finish_count={finish_count}"
                        ));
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
                            now,
                        },
                        &mut cache,
                        &mut tracker,
                        &mut rng,
                    );
                } else if let Some((&id, &(addr, transport, q_deadline))) = in_flight.iter().next()
                {
                    // Feed raw bytes first, then advance to timeout if still active.
                    machine.handle_event(
                        LookupEvent::ExchangeResponse {
                            id,
                            from: addr,
                            transport,
                            packet: data,
                            now,
                        },
                        &mut cache,
                        &mut tracker,
                        &mut rng,
                    );
                    if machine.is_exchange_active(id) {
                        now = q_deadline.max(now);
                        machine.handle_event(
                            LookupEvent::ExchangeTimeout { id, now },
                            &mut cache,
                            &mut tracker,
                            &mut rng,
                        );
                    }
                    in_flight.remove(&id);
                } else if let Some(next_dl) = machine.next_deadline() {
                    now = next_dl.max(now);
                    machine.handle_event(
                        LookupEvent::DeadlineExpired { now },
                        &mut cache,
                        &mut tracker,
                        &mut rng,
                    );
                } else {
                    return Err(
                        "raw LookupMachine stalled with no active exchanges or deadline".to_owned(),
                    );
                }
            }
        }

        // 3. Raw ServiceBinding LookupMachine fuzzing (HTTPS + generic SVCB).
        let sb_deadline = Some(base_now.saturating_add(Duration::from_secs(2)));
        for mode in [
            LookupMode::ServiceBinding {
                host: host.to_owned(),
                port: Some(443),
                scheme: ServiceBindingScheme::Https,
            },
            LookupMode::ServiceBinding {
                host: host.to_owned(),
                port: Some(8443),
                scheme: ServiceBindingScheme::Https,
            },
            LookupMode::ServiceBinding {
                host: host.to_owned(),
                port: Some(9953),
                scheme: ServiceBindingScheme::Svcb {
                    scheme: "dns".to_owned(),
                    default_port: Some(53),
                },
            },
        ] {
            let max_entries = 8;
            let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(max_entries));
            let mut tracker = ServerTracker::new();
            let mut rng = SeededDnsRng::new(derive_seed(data, 500 + idx as u64));
            let mut machine = LookupMachine::new(
                mode,
                sb_deadline,
                current.clone(),
                LookupMachineConfig::default(),
            );
            machine.start(&mut cache, &mut tracker, &mut rng, base_now);

            let mut now = base_now;
            let mut in_flight: BTreeMap<ExchangeId, (SocketAddr, QueryTransportKind, MonoTime)> =
                BTreeMap::new();
            let mut finish_count = 0usize;
            let mut steps = 0usize;

            loop {
                steps += 1;
                if steps > MAX_LOOKUP_STEPS {
                    return Err("raw ServiceBinding LookupMachine exceeded step bound".to_owned());
                }

                while let Some(action) = machine.poll_action() {
                    match action {
                        LookupAction::SendQuery {
                            id,
                            server,
                            transport,
                            packet,
                            deadline: q_deadline,
                        } => {
                            let wire_q =
                                decode_message(&packet, WireMode::Unicast).map_err(|err| {
                                    format!("raw ServiceBinding emitted invalid query: {err}")
                                })?;
                            if let Some(q) = wire_q.questions.first()
                                && (is_onion_name(&q.qname) || is_localhost_name(&q.qname))
                            {
                                return Err(format!(
                                    "raw ServiceBinding leaked special-use name onto wire: {}",
                                    q.qname.to_fqdn()
                                ));
                            }
                            in_flight.insert(id, (server.addr, transport.kind(), q_deadline));
                        }
                        LookupAction::CancelExchange { id } => {
                            in_flight.remove(&id);
                        }
                        LookupAction::ProbeRoutes { .. }
                        | LookupAction::CancelRouteProbe { .. }
                        | LookupAction::EmitAnswer(_) => {
                            return Err(
                                "raw ServiceBinding emitted unexpected address/endpoint action"
                                    .to_owned(),
                            );
                        }
                        LookupAction::Finish(LookupResult::ServiceBinding(res)) => {
                            if !in_flight.is_empty() {
                                return Err(
                                    "raw ServiceBinding emitted Finish with active exchanges"
                                        .to_owned(),
                                );
                            }
                            if let Ok(ans) = &res {
                                verify_service_binding_answer(ans, false, false)?;
                            }
                            if let Ok(parsed_host) = Name::from_ascii(host)
                                && is_onion_name(&parsed_host)
                                && res.is_ok()
                            {
                                return Err(format!(
                                    "raw ServiceBinding unexpectedly succeeded for .onion host {host:?}"
                                ));
                            }
                            finish_count += 1;
                        }
                        LookupAction::Finish(other) => {
                            return Err(format!(
                                "raw ServiceBinding emitted wrong Finish variant: {other:?}"
                            ));
                        }
                    }
                }

                if machine.is_complete() {
                    if finish_count != 1 {
                        return Err(format!(
                            "raw ServiceBinding completed with finish_count={finish_count}"
                        ));
                    }
                    if cache.len() > max_entries {
                        return Err(format!(
                            "raw ServiceBinding exceeded cache capacity: {} > {max_entries}",
                            cache.len()
                        ));
                    }
                    break;
                }

                if let Some((&id, &(addr, transport, q_deadline))) = in_flight.iter().next() {
                    machine.handle_event(
                        LookupEvent::ExchangeResponse {
                            id,
                            from: addr,
                            transport,
                            packet: data,
                            now,
                        },
                        &mut cache,
                        &mut tracker,
                        &mut rng,
                    );
                    if machine.is_exchange_active(id) {
                        now = q_deadline.max(now);
                        machine.handle_event(
                            LookupEvent::ExchangeTimeout { id, now },
                            &mut cache,
                            &mut tracker,
                            &mut rng,
                        );
                    }
                    in_flight.remove(&id);
                } else if let Some(next_dl) = machine.next_deadline() {
                    now = next_dl.max(now);
                    machine.handle_event(
                        LookupEvent::DeadlineExpired { now },
                        &mut cache,
                        &mut tracker,
                        &mut rng,
                    );
                } else {
                    return Err(
                        "raw ServiceBinding stalled with no active exchanges or deadline"
                            .to_owned(),
                    );
                }
            }
        }
    }

    // 4. Raw mDNS ExchangeMachine + LookupMachine fuzzing (`MdnsPolicy::Rfc6762`).
    {
        let mdns_cfg = DnsConfig {
            name_servers: vec![s1.clone()],
            options: LookupOptions {
                attempts: 2,
                timeout: Duration::from_secs(1),
                trust_ad: true,
                ..Default::default()
            },
            mdns_policy: MdnsPolicy::Rfc6762,
            ..Default::default()
        };
        let mdns_current = CurrentSystemConfig {
            snapshot: Arc::new(SystemConfigSnapshot {
                config: mdns_cfg,
                hosts: HostsTable::default(),
            }),
            view: EndpointView::new(),
            generation: 2,
        };
        let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(8));
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(derive_seed(data, 6762));
        let mut machine = LookupMachine::new(
            LookupMode::Resolve {
                host: "printer.local.".to_owned(),
                port: 80,
                address_family: AddressFamily::Any,
            },
            Some(base_now.saturating_add(Duration::from_secs(3))),
            mdns_current,
            LookupMachineConfig::default(),
        );
        machine.start(&mut cache, &mut tracker, &mut rng, base_now);

        let mut now = base_now;
        let mut in_flight: BTreeMap<ExchangeId, (QueryTransportKind, MonoTime)> = BTreeMap::new();
        let mut in_flight_probes: BTreeMap<RouteProbeId, Vec<SocketAddr>> = BTreeMap::new();
        let mut finish_count = 0usize;
        let mut steps = 0usize;

        loop {
            steps += 1;
            if steps > MAX_LOOKUP_STEPS {
                return Err("raw mDNS LookupMachine exceeded step bound".to_owned());
            }

            while let Some(action) = machine.poll_action() {
                match action {
                    LookupAction::SendQuery {
                        id,
                        transport,
                        packet,
                        deadline: q_deadline,
                        ..
                    } => {
                        let decode_mode = if transport == QueryTransport::Mdns {
                            WireMode::Multicast
                        } else {
                            WireMode::Unicast
                        };
                        let wire_q = decode_message(&packet, decode_mode).map_err(|err| {
                            format!("raw mDNS LookupMachine emitted invalid query: {err}")
                        })?;
                        let q_is_mdns = wire_q
                            .questions
                            .first()
                            .is_some_and(|q| is_mdns_name(&q.qname));
                        if q_is_mdns {
                            if transport != QueryTransport::Mdns {
                                return Err(format!(
                                    "raw mDNS LookupMachine leaked link-local name to {transport:?}"
                                ));
                            }
                            if wire_q.header.rd
                                || wire_q.header.ad
                                || wire_q.header.cd
                                || wire_q.edns.is_some()
                            {
                                return Err(
                                    "raw mDNS query violated RFC 6762 flags/EDNS invariants"
                                        .to_owned(),
                                );
                            }
                        } else if transport == QueryTransport::Mdns {
                            return Err(
                                "raw mDNS LookupMachine sent non-mDNS name over mDNS transport"
                                    .to_owned(),
                            );
                        }
                        in_flight.insert(id, (transport.kind(), q_deadline));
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
                    LookupAction::Finish(_) => {
                        if !in_flight.is_empty() || !in_flight_probes.is_empty() {
                            return Err(
                                "raw mDNS LookupMachine emitted Finish with active work".to_owned()
                            );
                        }
                        finish_count += 1;
                    }
                }
            }

            if machine.is_complete() {
                if finish_count != 1 {
                    return Err(format!(
                        "raw mDNS LookupMachine completed with finish_count={finish_count}"
                    ));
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
                        now,
                    },
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                );
            } else if let Some((&id, &(_, q_deadline))) = in_flight.iter().next() {
                // Feed raw bytes from both a wrong-port source (must be ignored)
                // and a valid local-link port-5353 source with inferred scope_id,
                // then expire if still active.
                machine.handle_event(
                    LookupEvent::ExchangeMdnsResponse {
                        id,
                        from: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 5354),
                        scope_id: 3,
                        packet: data,
                        now,
                    },
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                );
                if machine.is_exchange_active(id) {
                    machine.handle_event(
                        LookupEvent::ExchangeMdnsResponse {
                            id,
                            from: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 5353),
                            scope_id: 3,
                            packet: data,
                            now,
                        },
                        &mut cache,
                        &mut tracker,
                        &mut rng,
                    );
                }
                if machine.is_exchange_active(id) {
                    now = q_deadline.max(now);
                    machine.handle_event(
                        LookupEvent::ExchangeTimeout { id, now },
                        &mut cache,
                        &mut tracker,
                        &mut rng,
                    );
                }
                in_flight.remove(&id);
            } else if let Some(next_dl) = machine.next_deadline() {
                now = next_dl.max(now);
                machine.handle_event(
                    LookupEvent::DeadlineExpired { now },
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                );
            } else {
                return Err(
                    "raw mDNS LookupMachine stalled with no active exchanges or deadline"
                        .to_owned(),
                );
            }
        }
    }

    Ok(())
}

/// Structured scenario selector for [`check_structured_service_binding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzServiceBindingScenario {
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
}

impl FuzzServiceBindingScenario {
    /// Map a raw byte to a [`FuzzServiceBindingScenario`].
    pub const fn from_u8(raw: u8) -> Self {
        match raw % 8 {
            0 => Self::AliasChain,
            1 => Self::MixedCnameAndAlias,
            2 => Self::MixedAliasAndService,
            3 => Self::AliasDotUnavailable,
            4 => Self::NegativeCache,
            5 => Self::MalformedAdditionalFallback,
            6 => Self::SplitDnsRoute,
            _ => Self::MalformedAnswerRejection,
        }
    }
}

/// Structure-aware input for [`check_structured_service_binding`].
#[derive(Clone, Debug)]
pub struct StructuredServiceBindingInput {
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
pub fn check_structured_service_binding(
    input: StructuredServiceBindingInput,
) -> Result<(), String> {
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
        vec![DomainRoute {
            domain: "corp.internal".to_owned(),
            name_servers: vec![route_server],
            search_order: None,
            timeout: None,
        }]
    } else {
        Vec::new()
    };

    let dns_config = DnsConfig {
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
    };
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
        machine.start(&mut cache, &mut tracker, &mut rng, base_now);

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
                        active = Some((id, server.addr, transport.kind(), packet));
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
                    now: base_now,
                },
                &mut cache,
                &mut tracker,
                &mut rng,
            );
        }
    }

    Ok(())
}

fn parse_indexed_hop_qname(qname: &Name, prefix: &str) -> Option<usize> {
    let first = qname.labels().next()?;
    let (head, tail) = first.split_at_checked(prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix.as_bytes()) {
        return None;
    }
    std::str::from_utf8(tail).ok()?.parse::<usize>().ok()
}

fn has_unescaped_top_label(fqdn: &str, top_label: &str) -> bool {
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

fn verify_service_binding_answer(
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

/// Structure-aware fuzz harness for [`ExchangeMachine`] and [`ServerTracker`].
pub fn check_structured_exchange(input: StructuredExchangeInput) -> Result<(), String> {
    let base_now = MonoTime::ZERO;
    let qname = match Name::from_ascii(&input.qname) {
        Ok(name) if !name.is_root() => name,
        _ => Name::from_ascii("www.example.test.")
            .map_err(|err| format!("static fallback qname failed: {err}"))?,
    };
    let qtype = RecordType::from_u16(input.qtype);

    let servers: Vec<NameServer> = input
        .servers
        .iter()
        .take(4)
        .map(build_name_server)
        .collect::<Result<Vec<_>, _>>()?;

    let mut tracker = ServerTracker::new();
    seed_tracker_health(&mut tracker, &input.servers, &servers, base_now);

    // Verify ServerTracker::select_order always yields a permutation of 0..servers.len().
    let order_check = tracker.select_order(&servers, input.rotate, base_now);
    verify_permutation(&order_check, servers.len())?;

    let options = LookupOptions {
        attempts: input.attempts.min(5),
        timeout: Duration::from_millis(input.timeout_ms.clamp(10, 5_000)),
        rotate: input.rotate,
        edns0: input.edns0,
        use_vc: input.use_vc,
        trust_ad: input.trust_ad,
        ..Default::default()
    };

    let mut cfg = ExchangeConfig::from_options(options);
    cfg.use_0x20 = input.use_0x20;
    cfg.dnssec_ok = input.dnssec_ok;
    cfg.edns_udp_payload_size = input.edns_udp_payload_size;

    let overall_deadline = input
        .overall_deadline_ms
        .map(|ms| base_now.saturating_add(Duration::from_millis(ms.min(60_000))));
    let max_rounds = usize::from(cfg.options.attempts.max(1));
    let max_transmissions = servers.len().saturating_mul(max_rounds).saturating_mul(3);

    let mut rng = SeededDnsRng::new(input.rng_seed);
    let mut machine = ExchangeMachine::new(
        qname.clone(),
        qtype,
        DnsClass::In,
        servers.clone(),
        cfg.clone(),
        overall_deadline,
    );

    let mut now = base_now;
    let first_action = machine.start(&mut tracker, &mut rng, now);

    // Check immediate start invariants.
    if servers.is_empty() {
        match first_action {
            ExchangeAction::Complete(Err(DnsError::NoNameServers)) if machine.is_complete() => {
                return Ok(());
            }
            other => {
                return Err(format!(
                    "expected immediate NoNameServers for empty servers, got {other:?}"
                ));
            }
        }
    }
    if overall_deadline.is_some_and(|dl| now >= dl) {
        match first_action {
            ExchangeAction::Complete(Err(DnsError::TimedOut)) if machine.is_complete() => {
                return Ok(());
            }
            other => {
                return Err(format!(
                    "expected immediate TimedOut for already-expired deadline, got {other:?}"
                ));
            }
        }
    }

    struct ActiveQueryTrack {
        server: NameServer,
        transport: QueryTransport,
        query: Message,
        deadline: MonoTime,
        edns0_used: bool,
        edns0_retried: bool,
        tcp_fallback_used: bool,
    }

    let mut pending_action: Option<ExchangeAction> = Some(first_action);
    let mut total_transmissions = 0usize;
    let mut script_idx = 0usize;
    let mut loop_steps = 0usize;
    let mut fallback_negative_query: Option<(Message, QueryTransport, bool)> = None;
    let mut active: Option<ActiveQueryTrack> = None;
    let mut next_is_same_attempt_retry = false;

    loop {
        loop_steps += 1;
        if loop_steps > MAX_EXCHANGE_STEPS {
            return Err("structured ExchangeMachine exceeded step cap".to_owned());
        }

        if let Some(action) = pending_action.take() {
            match action {
                ExchangeAction::Complete(result) => {
                    if !machine.is_complete() {
                        return Err(
                            "ExchangeMachine emitted Complete but is_complete() is false"
                                .to_owned(),
                        );
                    }
                    if let Ok(resp) = &result {
                        verify_completed_exchange_response(
                            resp,
                            active
                                .as_ref()
                                .map(|a| (&a.query, &a.transport, a.edns0_used)),
                            fallback_negative_query.as_ref().map(|(q, t, e)| (q, t, *e)),
                            cfg.use_0x20,
                        )?;
                    }
                    // Late events after completion must be ignored.
                    if machine
                        .handle_event(ExchangeEvent::Timeout { now }, &mut tracker, &mut rng)
                        .is_some()
                    {
                        return Err(
                            "ExchangeMachine reacted to Timeout after completion".to_owned()
                        );
                    }
                    break;
                }
                ExchangeAction::SendQuery {
                    server,
                    transport,
                    packet,
                    deadline,
                } => {
                    total_transmissions += 1;
                    if total_transmissions > max_transmissions {
                        return Err(format!(
                            "ExchangeMachine exceeded max transmission bound ({total_transmissions} > {max_transmissions})"
                        ));
                    }
                    if deadline < now {
                        return Err("ExchangeMachine emitted deadline earlier than now".to_owned());
                    }
                    if let Some(limit) = overall_deadline
                        && deadline > limit
                    {
                        return Err(
                            "ExchangeMachine emitted deadline past overall deadline".to_owned()
                        );
                    }

                    let decoded_query =
                        decode_message(&packet, WireMode::Unicast).map_err(|err| {
                            format!("ExchangeMachine emitted invalid wire query: {err}")
                        })?;
                    verify_outbound_query(&decoded_query, &transport, &qname, qtype, &cfg)?;

                    let edns0_used = decoded_query.edns.is_some();
                    let (edns0_retried, tcp_fallback_used) = if next_is_same_attempt_retry {
                        match &active {
                            Some(prev) if prev.server == server => {
                                let retried_edns =
                                    prev.edns0_retried || (prev.edns0_used && !edns0_used);
                                let did_tcp = prev.tcp_fallback_used
                                    || (prev.transport == QueryTransport::Udp
                                        && transport == QueryTransport::Tcp);
                                (retried_edns, did_tcp)
                            }
                            _ => (false, false),
                        }
                    } else {
                        (false, false)
                    };
                    next_is_same_attempt_retry = false;

                    active = Some(ActiveQueryTrack {
                        server,
                        transport,
                        query: decoded_query,
                        deadline,
                        edns0_used,
                        edns0_retried,
                        tcp_fallback_used,
                    });
                }
            }
        }

        let Some(cur) = active.as_ref() else {
            return Err("internal harness bug: active query missing".to_owned());
        };

        // Execute next scripted step, or drive to completion via Timeout once script is exhausted.
        if script_idx < input.steps.len() {
            let step = &input.steps[script_idx];
            script_idx += 1;
            now = now.saturating_add(Duration::from_millis(step.advance_ms.min(10_000)));
            let expired_at_now = overall_deadline.is_some_and(|dl| now >= dl);

            match &step.kind {
                FuzzExchangeStepKind::Timeout => {
                    now = cur.deadline.max(now);
                    match machine.handle_event(
                        ExchangeEvent::Timeout { now },
                        &mut tracker,
                        &mut rng,
                    ) {
                        Some(next) => {
                            active = None;
                            pending_action = Some(next);
                        }
                        None => {
                            return Err(
                                "ExchangeMachine ignored Timeout while in-flight".to_owned()
                            );
                        }
                    }
                }
                FuzzExchangeStepKind::TransportError {
                    kind,
                    stale_addr,
                    wrong_transport,
                } => {
                    let err_addr = if *stale_addr {
                        forged_addr(cur.server.addr, true, false)
                    } else {
                        cur.server.addr
                    };
                    let err_transport = if *wrong_transport {
                        other_transport(cur.transport.kind())
                    } else {
                        cur.transport.kind()
                    };
                    let error = transport_error_from_u8(*kind);
                    let res = machine.handle_event(
                        ExchangeEvent::TransportError {
                            server: err_addr,
                            transport: err_transport,
                            error,
                            now,
                        },
                        &mut tracker,
                        &mut rng,
                    );
                    if (*stale_addr || *wrong_transport) && !expired_at_now {
                        if res.is_some() {
                            return Err(
                                "ExchangeMachine accepted stale/wrong-transport TransportError"
                                    .to_owned(),
                            );
                        }
                        continue;
                    }
                    match res {
                        Some(next) => {
                            active = None;
                            pending_action = Some(next);
                        }
                        None => {
                            return Err(
                                "ExchangeMachine ignored matching TransportError".to_owned()
                            );
                        }
                    }
                }
                FuzzExchangeStepKind::RawResponse {
                    packet,
                    tcp_framed,
                    forged_ip,
                    wrong_transport,
                } => {
                    let from = if *forged_ip {
                        forged_addr(cur.server.addr, true, false)
                    } else {
                        cur.server.addr
                    };
                    let transport = if *wrong_transport {
                        other_transport(cur.transport.kind())
                    } else {
                        cur.transport.kind()
                    };
                    let wire = if *tcp_framed {
                        match decode_tcp_frame(packet) {
                            TcpFrameDecode::Ready { frame, .. } => frame,
                            TcpFrameDecode::Incomplete { .. } | TcpFrameDecode::InvalidLength => {
                                // Simulate driver surfacing TCP framing error on stream transports.
                                if cur.transport.is_stream() && !*forged_ip && !*wrong_transport {
                                    let res = machine.handle_event(
                                        ExchangeEvent::TransportError {
                                            server: cur.server.addr,
                                            transport: cur.transport.kind(),
                                            error: DnsError::Framing(
                                                crate::dns::DnsFramingKind::ZeroLengthFrame,
                                            ),
                                            now,
                                        },
                                        &mut tracker,
                                        &mut rng,
                                    );
                                    if let Some(next) = res {
                                        active = None;
                                        pending_action = Some(next);
                                    }
                                    continue;
                                }
                                packet.as_slice()
                            }
                        }
                    } else {
                        packet.as_slice()
                    };

                    let res = machine.handle_event(
                        ExchangeEvent::Response {
                            from,
                            transport,
                            packet: wire,
                            now,
                        },
                        &mut tracker,
                        &mut rng,
                    );

                    if (*forged_ip || *wrong_transport) && !expired_at_now {
                        if res.is_some() {
                            return Err(
                                "ExchangeMachine accepted raw response with forged peer/transport"
                                    .to_owned(),
                            );
                        }
                        continue;
                    }
                    if let Some(next) = res {
                        if !*forged_ip
                            && !*wrong_transport
                            && let Ok(msg) = decode_message_resilient(wire, WireMode::Unicast)
                            && response_matches_for_mode(
                                &cur.query,
                                &msg,
                                enforce_0x20_for_transport(cfg.use_0x20, &cur.transport),
                            )
                        {
                            let eff_rcode = msg.rcode();
                            let is_edns_retry = cur.edns0_used
                                && !cur.edns0_retried
                                && matches!(
                                    eff_rcode,
                                    Rcode::FormErr | Rcode::BadVers | Rcode::NotImp
                                );
                            let is_tc_fallback =
                                matches!(eff_rcode, Rcode::NoError | Rcode::NxDomain)
                                    && msg.header.tc
                                    && cur.transport == QueryTransport::Udp
                                    && !cur.tcp_fallback_used;
                            if is_edns_retry || is_tc_fallback {
                                next_is_same_attempt_retry = true;
                            } else if !cur.server.trust_negative_responses
                                && !msg.header.tc
                                && matches!(eff_rcode, Rcode::NoError | Rcode::NxDomain)
                                && is_negative_msg(&msg, &qname, qtype, DnsClass::In)
                                && fallback_negative_query.is_none()
                            {
                                fallback_negative_query = Some((
                                    cur.query.clone(),
                                    cur.transport.clone(),
                                    cur.edns0_used,
                                ));
                            }
                        }
                        pending_action = Some(next);
                    }
                }
                FuzzExchangeStepKind::CraftedResponse {
                    rcode,
                    tc,
                    ad,
                    with_edns,
                    answer,
                    with_enclosing_soa,
                    txid_xor,
                    flip_0x20_case,
                    tamper_qname,
                    tamper_qtype,
                    tamper_qclass,
                    qr_false,
                    tamper_opcode,
                    forged_ip,
                    forged_port,
                    wrong_transport,
                    compress,
                } => {
                    let from = if *forged_ip || *forged_port {
                        forged_addr(cur.server.addr, *forged_ip, *forged_port)
                    } else {
                        cur.server.addr
                    };
                    let transport = if *wrong_transport {
                        other_transport(cur.transport.kind())
                    } else {
                        cur.transport.kind()
                    };

                    let (wire, case_actually_flipped) = build_crafted_exchange_wire(
                        &cur.query,
                        *rcode,
                        *tc,
                        *ad,
                        *with_edns,
                        answer,
                        *with_enclosing_soa,
                        *txid_xor,
                        *flip_0x20_case,
                        *tamper_qname,
                        *tamper_qtype,
                        *tamper_qclass,
                        *qr_false,
                        *tamper_opcode,
                        *compress,
                    )?;

                    let peer_mismatch = *forged_ip || *forged_port || *wrong_transport;
                    let wire_mismatch = *txid_xor != 0
                        || *tamper_qname
                        || *tamper_qtype
                        || *tamper_qclass
                        || *qr_false
                        || *tamper_opcode
                        || (enforce_0x20_for_transport(cfg.use_0x20, &cur.transport)
                            && case_actually_flipped);

                    let decoded_for_check = decode_message(&wire, WireMode::Unicast).ok();
                    let is_untrusted_negative_candidate = !peer_mismatch
                        && !wire_mismatch
                        && !*tc
                        && !cur.server.trust_negative_responses
                        && decoded_for_check.as_ref().is_some_and(|m| {
                            matches!(m.rcode(), Rcode::NoError | Rcode::NxDomain)
                                && is_negative_msg(m, &qname, qtype, DnsClass::In)
                        });

                    let res = machine.handle_event(
                        ExchangeEvent::Response {
                            from,
                            transport,
                            packet: &wire,
                            now,
                        },
                        &mut tracker,
                        &mut rng,
                    );

                    if expired_at_now {
                        match res {
                            Some(next) => {
                                pending_action = Some(next);
                                continue;
                            }
                            None => {
                                return Err(
                                    "ExchangeMachine ignored event after overall deadline expired"
                                        .to_owned(),
                                );
                            }
                        }
                    }

                    // Strict RFC 5452 peer/transport check.
                    if peer_mismatch {
                        if res.is_some() {
                            return Err(
                                "ExchangeMachine accepted spoofed source IP/port/transport"
                                    .to_owned(),
                            );
                        }
                        continue;
                    }

                    // Strict RFC 5452 / 0x20 wire match check.
                    if wire_mismatch {
                        if cur.transport.is_datagram() {
                            if res.is_some() {
                                return Err(
                                    "ExchangeMachine failed to ignore spoofed UDP response"
                                        .to_owned(),
                                );
                            }
                            continue;
                        }
                        match res {
                            None => {
                                return Err(
                                    "ExchangeMachine ignored mismatched stream response".to_owned()
                                );
                            }
                            Some(ExchangeAction::Complete(Ok(ref resp))) => {
                                let valid_fallback = !resp.server.trust_negative_responses
                                    && fallback_negative_query.as_ref().is_some_and(
                                        |(q, tr, edns)| {
                                            response_matches_for_mode(
                                                q,
                                                &resp.message,
                                                enforce_0x20_for_transport(cfg.use_0x20, tr),
                                            ) && resp.used_tcp == (*tr == QueryTransport::Tcp)
                                                && resp.edns0_used == *edns
                                        },
                                    );
                                if !valid_fallback {
                                    return Err("ExchangeMachine accepted spoofed stream response"
                                        .to_owned());
                                }
                                active = None;
                                pending_action = res;
                                continue;
                            }
                            Some(next) => {
                                active = None;
                                pending_action = Some(next);
                                continue;
                            }
                        }
                    }

                    // Non-tampered, matching peer & transport response!
                    let Some(next) = res else {
                        return Err("ExchangeMachine ignored valid matching response".to_owned());
                    };

                    let effective_rcode = decoded_for_check
                        .as_ref()
                        .map_or(Rcode::ServFail, Message::rcode);

                    // Verify EDNS0 downgrade invariant.
                    if cur.edns0_used
                        && !cur.edns0_retried
                        && matches!(
                            effective_rcode,
                            Rcode::FormErr | Rcode::BadVers | Rcode::NotImp
                        )
                    {
                        if tracker.edns0_allowed(&cur.server, now) {
                            return Err("ServerTracker did not record EDNS0 failure on downgrade"
                                .to_owned());
                        }
                        match &next {
                            ExchangeAction::SendQuery {
                                server: retry_srv,
                                transport: retry_tr,
                                packet: retry_pkt,
                                ..
                            } => {
                                if *retry_srv != cur.server || *retry_tr != cur.transport {
                                    return Err(
                                        "EDNS0 downgrade retry did not target same server/transport"
                                            .to_owned(),
                                    );
                                }
                                let retry_msg = decode_message(retry_pkt, WireMode::Unicast)
                                    .map_err(|err| {
                                        format!("EDNS0 downgrade query decode failed: {err}")
                                    })?;
                                if retry_msg.edns.is_some() {
                                    return Err("EDNS0 downgrade retry still included OPT record"
                                        .to_owned());
                                }
                                next_is_same_attempt_retry = true;
                            }
                            other => {
                                return Err(format!(
                                    "expected EDNS0 downgrade SendQuery, got {other:?}"
                                ));
                            }
                        }
                    } else if matches!(effective_rcode, Rcode::NoError | Rcode::NxDomain) && *tc {
                        // Verify TC=1 UDP->TCP fallback or stream TC=1 rejection.
                        if cur.transport == QueryTransport::Udp && !cur.tcp_fallback_used {
                            match &next {
                                ExchangeAction::SendQuery {
                                    server: tcp_srv,
                                    transport: tcp_tr,
                                    ..
                                } => {
                                    if *tcp_srv != cur.server || *tcp_tr != QueryTransport::Tcp {
                                        return Err(
                                            "TC=1 UDP fallback did not retry same server over TCP"
                                                .to_owned(),
                                        );
                                    }
                                    next_is_same_attempt_retry = true;
                                }
                                other => {
                                    return Err(format!(
                                        "expected TC=1 TCP fallback SendQuery, got {other:?}"
                                    ));
                                }
                            }
                        } else if let ExchangeAction::Complete(Ok(ref resp)) = next {
                            let valid_fallback = !resp.server.trust_negative_responses
                                && fallback_negative_query
                                    .as_ref()
                                    .is_some_and(|(q, tr, edns)| {
                                        response_matches_for_mode(
                                            q,
                                            &resp.message,
                                            enforce_0x20_for_transport(cfg.use_0x20, tr),
                                        ) && resp.used_tcp == (*tr == QueryTransport::Tcp)
                                            && resp.edns0_used == *edns
                                    });
                            if !valid_fallback {
                                return Err(
                                    "ExchangeMachine accepted TC=1 response over stream/post-fallback"
                                        .to_owned(),
                                );
                            }
                        }
                    } else if is_untrusted_negative_candidate && fallback_negative_query.is_none() {
                        fallback_negative_query =
                            Some((cur.query.clone(), cur.transport.clone(), cur.edns0_used));
                    }

                    pending_action = Some(next);
                }
            }
        } else {
            // Script exhausted: advance to attempt deadline and deliver Timeout.
            now = cur.deadline.max(now);
            match machine.handle_event(ExchangeEvent::Timeout { now }, &mut tracker, &mut rng) {
                Some(next) => {
                    active = None;
                    pending_action = Some(next);
                }
                None => {
                    return Err("ExchangeMachine ignored drain Timeout while in-flight".to_owned());
                }
            }
        }
    }

    Ok(())
}

/// Structure-aware fuzz harness for [`LookupMachine`], [`DnsCache`], and
/// [`ServerTracker`].
pub fn check_structured_lookup(input: StructuredLookupInput) -> Result<(), String> {
    let base_now = MonoTime::ZERO;

    let servers: Vec<NameServer> = input
        .servers
        .iter()
        .take(3)
        .map(build_name_server)
        .collect::<Result<Vec<_>, _>>()?;

    let mut domain_routes: Vec<DomainRoute> = Vec::new();
    for spec in input.domain_routes.iter().take(2) {
        let Some(domain) = canonicalize_domain(&spec.domain) else {
            continue;
        };
        let route_servers: Vec<NameServer> = spec
            .servers
            .iter()
            .take(2)
            .map(build_name_server)
            .collect::<Result<Vec<_>, _>>()?;
        domain_routes.push(DomainRoute {
            domain,
            name_servers: route_servers,
            search_order: spec.search_order,
            timeout: spec
                .timeout_ms
                .map(|ms| Duration::from_millis(ms.clamp(10, 5_000))),
        });
    }

    let lookup_order = match input.lookup_order {
        FuzzLookupOrder::FilesThenDns => vec![LookupSource::Files, LookupSource::Dns],
        FuzzLookupOrder::DnsThenFiles => vec![LookupSource::Dns, LookupSource::Files],
        FuzzLookupOrder::FilesOnly => vec![LookupSource::Files],
        FuzzLookupOrder::DnsOnly => vec![LookupSource::Dns],
        FuzzLookupOrder::Empty => Vec::new(),
        FuzzLookupOrder::DuplicatedFilesDns => {
            vec![LookupSource::Files, LookupSource::Dns, LookupSource::Files]
        }
    };

    let options = LookupOptions {
        ndots: input.ndots.min(5),
        timeout: Duration::from_millis(input.timeout_ms.clamp(20, 2_000)),
        attempts: input.attempts.clamp(1, 3),
        rotate: input.rotate,
        edns0: input.edns0,
        use_vc: input.use_vc,
        trust_ad: input.trust_ad,
        no_aaaa: input.no_aaaa,
        no_reload: false,
        lookup_order,
    };

    let address_selection = (input.pick_order_bits & 0x18) != 0x18;
    let address_selection_policy = if (input.pick_order_bits & 0x18) == 0x10 {
        AddressSelectionPolicy::default()
            .with_precedence(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, 100)
            .unwrap_or_default()
    } else {
        AddressSelectionPolicy::default()
    };

    let dns_config = DnsConfig {
        name_servers: servers.clone(),
        search: input.search.iter().take(4).cloned().collect(),
        domain_routes: domain_routes.clone(),
        options,
        address_selection,
        address_selection_policy,
        ..Default::default()
    };
    let hosts = HostsTable::parse(&input.hosts_text);

    let view = EndpointView::new();
    let other_view = EndpointView::new();
    let mut current = CurrentSystemConfig {
        snapshot: Arc::new(SystemConfigSnapshot {
            config: dns_config.clone(),
            hosts,
        }),
        view: view.clone(),
        generation: 1,
    };

    let cache_cfg = DnsCacheConfig::default()
        .with_max_entries(input.cache_max_entries.min(16))
        .with_min_positive_ttl(Duration::from_secs(
            input.cache_min_positive_ttl_secs.min(60),
        ))
        .with_max_positive_ttl(Duration::from_secs(
            input.cache_max_positive_ttl_secs.clamp(1, 3_600),
        ))
        .with_max_negative_ttl(Duration::from_secs(
            input.cache_max_negative_ttl_secs.min(600),
        ))
        .with_stale_grace(Duration::from_secs(input.cache_stale_grace_secs.min(600)));

    let mut cache = DnsCache::with_generation(cache_cfg, current.generation);
    let mut tracker = ServerTracker::new();
    tracker.sync_generation(current.generation);
    seed_tracker_health(&mut tracker, &input.servers, &servers, base_now);

    // Pre-populate DnsCache and assert strict cache insertion & TTL invariants.
    prepopulate_and_verify_cache(&mut cache, &input.pre_cache, base_now)?;

    let first_now = base_now.saturating_add(Duration::from_secs(
        input.pre_cache_advance_secs.min(MAX_SYNTHETIC_ADVANCE_SECS),
    ));
    let mut rng = SeededDnsRng::new(input.rng_seed);

    let address_family = map_address_family(input.address_family);
    let selection = map_selection(&input.selection, &view, &other_view);
    let first_route_domain = domain_routes.first().map(|r| r.domain.clone());

    let exchange_cfg = ExchangeConfig {
        use_0x20: input.use_0x20,
        ..Default::default()
    };
    let machine_cfg = LookupMachineConfig::default().with_exchange(exchange_cfg);

    let first_end_now = run_single_lookup_pass(
        &input,
        &current,
        &machine_cfg,
        address_family,
        &selection,
        first_route_domain.as_deref(),
        &mut cache,
        &mut tracker,
        &mut rng,
        first_now,
    )?;

    // Second pass against the SAME DnsCache & ServerTracker to exercise cache
    // hits, expiration, serve-stale, EDNS0 cooldown, and generation invalidation.
    let second_now = first_end_now.saturating_add(Duration::from_secs(
        input
            .second_lookup_advance_secs
            .min(MAX_SYNTHETIC_ADVANCE_SECS),
    ));
    if input.bump_generation_on_second {
        current.generation = current.generation.saturating_add(1);
        current.view = EndpointView::new();
    }
    let second_selection = map_selection(&input.selection, &current.view, &other_view);

    let second_end_now = run_single_lookup_pass(
        &input,
        &current,
        &machine_cfg,
        address_family,
        &second_selection,
        first_route_domain.as_deref(),
        &mut cache,
        &mut tracker,
        &mut rng,
        second_now,
    )?;

    if input.bump_generation_on_second
        && (cache.generation() != current.generation || tracker.generation() != current.generation)
    {
        return Err("topology generation sync did not advance cache/tracker".to_owned());
    }

    // Periodically fuzz fatal RNG failures (`abort_fatal`) to verify zero orphan
    // `CancelExchange` / `CancelRouteProbe` actions and clean probe/exchange cleanup.
    if (input.rng_seed & 0x7) == 0 {
        struct CountdownFuzzRng {
            remaining: usize,
            inner: SeededDnsRng,
        }

        impl DnsRng for CountdownFuzzRng {
            fn next_u16(&mut self) -> Result<u16, DnsError> {
                if self.remaining == 0 {
                    return Err(DnsError::Entropy {
                        os_code: None,
                        message: "fuzz entropy failure".to_owned(),
                    });
                }
                self.remaining -= 1;
                self.inner.next_u16()
            }

            fn next_u64(&mut self) -> Result<u64, DnsError> {
                if self.remaining == 0 {
                    return Err(DnsError::Entropy {
                        os_code: None,
                        message: "fuzz entropy failure".to_owned(),
                    });
                }
                self.remaining -= 1;
                self.inner.next_u64()
            }
        }

        let mut fail_rng = CountdownFuzzRng {
            remaining: ((input.pick_order_bits >> 32) % 6) as usize,
            inner: SeededDnsRng::new(input.rng_seed ^ 0xA5A5_5A5A),
        };
        let mut scratch_cache = DnsCache::with_generation(cache.config(), current.generation);
        let mut scratch_tracker = ServerTracker::new();
        scratch_tracker.sync_generation(current.generation);
        let _ = run_single_lookup_pass(
            &input,
            &current,
            &machine_cfg,
            address_family,
            &second_selection,
            first_route_domain.as_deref(),
            &mut scratch_cache,
            &mut scratch_tracker,
            &mut fail_rng,
            second_end_now,
        )?;
    }

    // Verify cache invariants & purge_expired cleanup at far future.
    verify_cache_bounds(&cache)?;
    let far_future = second_end_now.saturating_add(
        cache.config().max_positive_ttl
            + cache.config().max_negative_ttl
            + cache.config().stale_grace
            + Duration::from_secs(10),
    );
    let _ = cache.purge_expired(far_future);
    if !cache.is_empty() {
        return Err("DnsCache retained entries past max_ttl + stale_grace after purge".to_owned());
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_single_lookup_pass(
    input: &StructuredLookupInput,
    current: &CurrentSystemConfig,
    machine_cfg: &LookupMachineConfig,
    address_family: AddressFamily,
    selection: &EndpointSelection,
    first_route_domain: Option<&str>,
    cache: &mut DnsCache,
    tracker: &mut ServerTracker,
    rng: &mut impl DnsRng,
    start_now: MonoTime,
) -> Result<MonoTime, String> {
    let overall_deadline = input
        .overall_deadline_ms
        .map(|ms| start_now.saturating_add(Duration::from_millis(ms.min(30_000))));

    let mode = if input.is_endpoints {
        LookupMode::Endpoints {
            host: input.host.clone(),
            port: input.port,
            address_family,
            selection: selection.clone(),
        }
    } else {
        LookupMode::Resolve {
            host: input.host.clone(),
            port: input.port,
            address_family,
        }
    };
    let mut machine =
        LookupMachine::new(mode, overall_deadline, current.clone(), machine_cfg.clone());

    // Events before start must be safely ignored.
    machine.handle_event(
        LookupEvent::ExchangeTimeout {
            id: ExchangeId(999_999),
            now: start_now,
        },
        cache,
        tracker,
        rng,
    );
    if machine.poll_action().is_some() {
        return Err("LookupMachine emitted action before start()".to_owned());
    }

    machine.start(cache, tracker, rng, start_now);
    // Duplicate start() must be a safe no-op.
    machine.start(cache, tracker, rng, start_now);

    struct InFlightLookupQuery {
        server: NameServer,
        transport: QueryTransport,
        query: Message,
        deadline: MonoTime,
    }

    let mut in_flight: BTreeMap<ExchangeId, InFlightLookupQuery> = BTreeMap::new();
    let mut in_flight_probes: BTreeMap<RouteProbeId, Vec<SocketAddr>> = BTreeMap::new();
    let mut seen_ids: BTreeSet<ExchangeId> = BTreeSet::new();
    let mut seen_probe_ids: BTreeSet<RouteProbeId> = BTreeSet::new();
    let mut cancelled_ids: BTreeSet<ExchangeId> = BTreeSet::new();
    let mut cancelled_probe_ids: BTreeSet<RouteProbeId> = BTreeSet::new();
    let mut max_id_seen: u64 = 0;
    let mut max_probe_id_seen: u64 = 0;
    let mut emitted_answers: Vec<LookupEndpointAnswer> = Vec::new();
    let mut finish_result: Option<LookupResult> = None;
    let mut total_queries_emitted = 0usize;
    let mut reply_cursor = 0usize;
    let mut step = 0usize;
    let mut now = start_now;

    // Per-qtype tracking of synthetic CNAME hops to verify hop cap (<= 8) and no-loop.
    let mut qname_transitions_by_type: BTreeMap<u16, Vec<Name>> = BTreeMap::new();

    let max_candidates = current.snapshot.config.search.len() + 1;
    let no_aaaa = current.snapshot.config.options.no_aaaa;
    let direct_no_wire =
        should_never_emit_wire_query(&input.host, input.is_endpoints, selection, current);

    loop {
        step += 1;
        if step > MAX_LOOKUP_STEPS {
            return Err("structured LookupMachine exceeded step cap".to_owned());
        }

        while let Some(action) = machine.poll_action() {
            if finish_result.is_some() {
                return Err("LookupMachine emitted action after Finish".to_owned());
            }

            match action {
                LookupAction::SendQuery {
                    id,
                    server,
                    transport,
                    packet,
                    deadline,
                } => {
                    total_queries_emitted += 1;
                    if direct_no_wire {
                        return Err(format!(
                            "LookupMachine emitted wire query for special-use/literal host {:?}",
                            input.host
                        ));
                    }
                    if id.as_u64() <= max_id_seen {
                        return Err(format!(
                            "LookupMachine emitted non-monotonic ExchangeId {id:?} (prev max {max_id_seen})"
                        ));
                    }
                    max_id_seen = id.as_u64();
                    seen_ids.insert(id);

                    if !machine.is_exchange_active(id) {
                        return Err(format!(
                            "LookupMachine emitted SendQuery for {id:?} but is_exchange_active returned false"
                        ));
                    }
                    if let Some(limit) = overall_deadline
                        && deadline > limit
                    {
                        return Err(
                            "LookupMachine emitted query deadline past overall deadline".to_owned()
                        );
                    }

                    let query = decode_message(&packet, WireMode::Unicast).map_err(|err| {
                        format!("LookupMachine emitted invalid wire query: {err}")
                    })?;
                    let q = query
                        .questions
                        .first()
                        .ok_or_else(|| "LookupMachine query missing question".to_owned())?;

                    if is_onion_name(&q.qname) || is_localhost_name(&q.qname) {
                        return Err(format!(
                            "LookupMachine leaked special-use QNAME onto wire: {}",
                            q.qname.to_fqdn()
                        ));
                    }
                    if no_aaaa && q.qtype == RecordType::Aaaa {
                        return Err(
                            "LookupMachine issued AAAA query despite no_aaaa=true".to_owned()
                        );
                    }
                    if matches!(address_family, AddressFamily::Ipv4Only)
                        && q.qtype == RecordType::Aaaa
                    {
                        return Err("LookupMachine issued AAAA query under Ipv4Only".to_owned());
                    }
                    if matches!(address_family, AddressFamily::Ipv6Only) && q.qtype == RecordType::A
                    {
                        return Err("LookupMachine issued A query under Ipv6Only".to_owned());
                    }

                    // Track distinct CNAME-hop transitions per qtype.
                    let qname_lc = q.qname.to_lowercase();
                    let transitions = qname_transitions_by_type
                        .entry(q.qtype.to_u16())
                        .or_default();
                    if transitions.last() != Some(&qname_lc) {
                        // Synthetic cname-hop-9+ must never be queried on the wire.
                        if qname_lc.to_fqdn().starts_with("cname-hop-9.")
                            || qname_lc.to_fqdn().starts_with("cname-hop-10.")
                        {
                            return Err(format!(
                                "LookupMachine exceeded MAX_CNAME_HOPS (queried {})",
                                qname_lc.to_fqdn()
                            ));
                        }
                        transitions.push(qname_lc.clone());
                        let max_transitions = max_candidates * (MAX_CNAME_HOPS + 1);
                        if transitions.len() > max_transitions {
                            return Err(format!(
                                "LookupMachine exceeded CNAME transition cap ({} > {max_transitions})",
                                transitions.len()
                            ));
                        }
                        if max_candidates == 1
                            && transitions[..transitions.len() - 1].contains(&qname_lc)
                        {
                            return Err(format!(
                                "LookupMachine looped back to previously queried QNAME {}",
                                qname_lc.to_fqdn()
                            ));
                        }
                    }

                    in_flight.insert(
                        id,
                        InFlightLookupQuery {
                            server,
                            transport,
                            query,
                            deadline,
                        },
                    );
                }
                LookupAction::CancelExchange { id } => {
                    if !seen_ids.contains(&id) {
                        return Err(format!("LookupMachine cancelled unknown ExchangeId {id:?}"));
                    }
                    if !cancelled_ids.insert(id) {
                        return Err(format!("LookupMachine cancelled ExchangeId {id:?} twice"));
                    }
                    in_flight.remove(&id);
                }
                LookupAction::ProbeRoutes { id, destinations } => {
                    if !current.snapshot.config.address_selection {
                        return Err(
                            "LookupMachine emitted ProbeRoutes while address_selection=false"
                                .to_owned(),
                        );
                    }
                    if id.as_u64() <= max_probe_id_seen {
                        return Err(format!(
                            "LookupMachine emitted non-monotonic RouteProbeId {id:?} (prev max {max_probe_id_seen})"
                        ));
                    }
                    max_probe_id_seen = id.as_u64();
                    seen_probe_ids.insert(id);
                    if !machine.is_route_probe_active(id) {
                        return Err(format!(
                            "LookupMachine emitted ProbeRoutes for {id:?} but is_route_probe_active returned false"
                        ));
                    }
                    if destinations.len() < 2 {
                        return Err(format!(
                            "LookupMachine emitted ProbeRoutes for fewer than 2 destinations: {}",
                            destinations.len()
                        ));
                    }
                    in_flight_probes.insert(id, destinations);
                }
                LookupAction::CancelRouteProbe { id } => {
                    if !seen_probe_ids.contains(&id) {
                        return Err(format!(
                            "LookupMachine cancelled unknown RouteProbeId {id:?}"
                        ));
                    }
                    if !cancelled_probe_ids.insert(id) {
                        return Err(format!("LookupMachine cancelled RouteProbeId {id:?} twice"));
                    }
                    in_flight_probes.remove(&id);
                }
                LookupAction::EmitAnswer(ans) => {
                    if !input.is_endpoints {
                        return Err("ResolveRequest LookupMachine emitted EmitAnswer".to_owned());
                    }
                    verify_endpoint_answer(&ans, current, input.port, address_family, selection)?;
                    emitted_answers.push(ans);
                }
                LookupAction::Finish(res) => {
                    if !in_flight.is_empty() || !in_flight_probes.is_empty() {
                        return Err(format!(
                            "LookupMachine emitted Finish with uncancelled in-flight work (exchanges={}, probes={})",
                            in_flight.len(),
                            in_flight_probes.len()
                        ));
                    }
                    finish_result = Some(res);
                }
            }
        }

        if machine.is_complete() {
            let Some(result) = finish_result else {
                return Err("LookupMachine is_complete() without emitting Finish".to_owned());
            };
            // After completion, no exchange or route probe may remain active.
            for &id in &seen_ids {
                if machine.is_exchange_active(id) {
                    return Err(format!(
                        "ExchangeId {id:?} still reported active after LookupMachine completion"
                    ));
                }
            }
            for &id in &seen_probe_ids {
                if machine.is_route_probe_active(id) {
                    return Err(format!(
                        "RouteProbeId {id:?} still reported active after LookupMachine completion"
                    ));
                }
            }
            verify_lookup_result(
                &result,
                &emitted_answers,
                &input.host,
                input.port,
                address_family,
                input.is_endpoints,
                selection,
                current,
            )?;

            // Late event after completion must be a no-op.
            machine.handle_event(LookupEvent::DeadlineExpired { now }, cache, tracker, rng);
            if machine.poll_action().is_some() {
                return Err("LookupMachine emitted action after completion".to_owned());
            }
            break;
        }

        // Optionally inject stale/unknown IDs to test ignore safety.
        if input.inject_stale_id && step == 2 {
            machine.handle_event(
                LookupEvent::ExchangeTimeout {
                    id: ExchangeId(max_id_seen.saturating_add(77)),
                    now,
                },
                cache,
                tracker,
                rng,
            );
            machine.handle_event(
                LookupEvent::RouteProbed {
                    id: RouteProbeId(max_probe_id_seen.saturating_add(77)),
                    sources: &[],
                    now,
                },
                cache,
                tracker,
                rng,
            );
        }

        // Complete an active route probe (or expire the overall deadline while
        // probing to fuzz `MachinePhase::ProbingRoutes` + `CancelRouteProbe`).
        if !in_flight_probes.is_empty()
            && (in_flight.is_empty() || ((input.pick_order_bits >> (step % 64)) & 1) == 0)
        {
            if let Some(dl) = machine.deadline()
                && ((input.pick_order_bits >> ((step + 13) % 64)) & 0x3) == 0x3
            {
                now = dl.max(now);
                machine.handle_event(LookupEvent::DeadlineExpired { now }, cache, tracker, rng);
                continue;
            }
            let probe_keys: Vec<RouteProbeId> = in_flight_probes.keys().copied().collect();
            let chosen_probe = probe_keys[step % probe_keys.len()];
            if let Some(destinations) = in_flight_probes.remove(&chosen_probe) {
                let mut sources: Vec<Option<SourceAddressInfo>> = destinations
                    .iter()
                    .enumerate()
                    .map(
                        |(i, dst)| match (input.pick_order_bits >> ((i * 3 + step) % 60)) & 0x7 {
                            0 => None,
                            1 => Some(SourceAddressInfo {
                                deprecated: true,
                                ..SourceAddressInfo::from_ip(dst.ip())
                            }),
                            2 => Some(SourceAddressInfo {
                                mobility: SourceMobility::Home,
                                ..SourceAddressInfo::from_ip(dst.ip())
                            }),
                            3 => Some(SourceAddressInfo {
                                mobility: SourceMobility::CareOf,
                                encapsulated: true,
                                ..SourceAddressInfo::from_ip(dst.ip())
                            }),
                            // Deliberately inject invalid §4 source (unspecified/multicast) to verify sanitization.
                            4 => Some(SourceAddressInfo::from_ip(IpAddr::V4(
                                Ipv4Addr::UNSPECIFIED,
                            ))),
                            5 => Some(SourceAddressInfo::from_ip(IpAddr::V6(Ipv6Addr::new(
                                0xff02, 0, 0, 0, 0, 0, 0, 1,
                            )))),
                            _ => Some(SourceAddressInfo::from_ip(dst.ip())),
                        },
                    )
                    .collect();
                // Occasionally truncate or extend `sources` to exercise mismatched slice lengths.
                if ((input.pick_order_bits >> ((step + 7) % 64)) & 0x7) == 0 && !sources.is_empty()
                {
                    sources.pop();
                } else if ((input.pick_order_bits >> ((step + 9) % 64)) & 0x7) == 0 {
                    sources.push(None);
                }
                machine.handle_event(
                    LookupEvent::RouteProbed {
                        id: chosen_probe,
                        sources: &sources,
                        now,
                    },
                    cache,
                    tracker,
                    rng,
                );
                continue;
            }
        }

        // Pick which in-flight exchange receives the next scripted event.
        if !in_flight.is_empty() {
            let keys: Vec<ExchangeId> = in_flight.keys().copied().collect();
            let pick_bit = (input.pick_order_bits >> ((step - 1) % 64)) & 1;
            let chosen_id = keys[(pick_bit as usize) % keys.len()];
            let Some(active_q) = in_flight.remove(&chosen_id) else {
                continue;
            };

            let reply = if reply_cursor < input.replies.len() {
                let r = &input.replies[reply_cursor];
                reply_cursor += 1;
                Some(r)
            } else {
                None
            };

            match reply {
                None | Some(FuzzLookupReply::Timeout) => {
                    now = active_q.deadline.max(now);
                    machine.handle_event(
                        LookupEvent::ExchangeTimeout { id: chosen_id, now },
                        cache,
                        tracker,
                        rng,
                    );
                }
                Some(FuzzLookupReply::TriggerOverallDeadline) => {
                    if let Some(dl) = overall_deadline {
                        now = dl.max(now);
                        machine.handle_event(
                            LookupEvent::DeadlineExpired { now },
                            cache,
                            tracker,
                            rng,
                        );
                    } else {
                        now = active_q.deadline.max(now);
                        machine.handle_event(
                            LookupEvent::ExchangeTimeout { id: chosen_id, now },
                            cache,
                            tracker,
                            rng,
                        );
                    }
                }
                Some(FuzzLookupReply::TransportError { kind }) => {
                    now = now.saturating_add(Duration::from_millis(5));
                    machine.handle_event(
                        LookupEvent::ExchangeTransportError {
                            id: chosen_id,
                            server: active_q.server.addr,
                            transport: active_q.transport.kind(),
                            error: transport_error_from_u8(*kind),
                            now,
                        },
                        cache,
                        tracker,
                        rng,
                    );
                }
                Some(FuzzLookupReply::RawBytes { packet }) => {
                    now = now.saturating_add(Duration::from_millis(5));
                    machine.handle_event(
                        LookupEvent::ExchangeResponse {
                            id: chosen_id,
                            from: active_q.server.addr,
                            transport: active_q.transport.kind(),
                            packet,
                            now,
                        },
                        cache,
                        tracker,
                        rng,
                    );
                    if machine.is_exchange_active(chosen_id) {
                        now = active_q.deadline.max(now);
                        machine.handle_event(
                            LookupEvent::ExchangeTimeout { id: chosen_id, now },
                            cache,
                            tracker,
                            rng,
                        );
                    }
                }
                Some(FuzzLookupReply::SpoofedThenTimeout { tamper_kind }) => {
                    now = now.saturating_add(Duration::from_millis(5));
                    let (bad_from, bad_tr, bad_pkt) = build_spoofed_reply(
                        &active_q.query,
                        active_q.server.addr,
                        active_q.transport.kind(),
                        *tamper_kind,
                    )?;
                    machine.handle_event(
                        LookupEvent::ExchangeResponse {
                            id: chosen_id,
                            from: bad_from,
                            transport: bad_tr,
                            packet: &bad_pkt,
                            now,
                        },
                        cache,
                        tracker,
                        rng,
                    );
                    if machine.is_exchange_active(chosen_id) {
                        now = active_q.deadline.max(now);
                        machine.handle_event(
                            LookupEvent::ExchangeTimeout { id: chosen_id, now },
                            cache,
                            tracker,
                            rng,
                        );
                    }
                }
                Some(other_reply) => {
                    now = now.saturating_add(Duration::from_millis(5));
                    let wire = build_lookup_reply_wire(
                        &active_q.query,
                        &active_q.transport,
                        other_reply,
                        first_route_domain,
                    )?;
                    machine.handle_event(
                        LookupEvent::ExchangeResponse {
                            id: chosen_id,
                            from: active_q.server.addr,
                            transport: active_q.transport.kind(),
                            packet: &wire,
                            now,
                        },
                        cache,
                        tracker,
                        rng,
                    );
                    // Immediately verify negative cache safety if this negative response
                    // settled the sub-exchange without emitting a retry.
                    if let FuzzLookupReply::Negative { soa_mode, .. } = other_reply
                        && !machine.is_exchange_active(chosen_id)
                        && let Some(q) = active_q.query.questions.first()
                    {
                        let owner = q.qname.to_lowercase();
                        let scope = route_scope(&current.snapshot.config, &owner);
                        let key = CacheKey::new(owner.clone(), q.qtype, scope);
                        if !active_q.server.trust_negative_responses
                            && matches!(
                                cache.peek(&key, now),
                                Some(CacheEntry::Negative(neg)) if !neg.trust_negative_responses
                            )
                        {
                            return Err(format!(
                                "untrusted negative response cached for {}",
                                owner.to_fqdn()
                            ));
                        }
                        if *soa_mode % 5 != 0
                            && matches!(cache.peek(&key, now), Some(CacheEntry::Negative(_)))
                        {
                            return Err(format!(
                                "invalid/zero-TTL SOA negative response cached for {}",
                                owner.to_fqdn()
                            ));
                        }
                    }
                    if machine.is_exchange_active(chosen_id) {
                        now = active_q.deadline.max(now);
                        machine.handle_event(
                            LookupEvent::ExchangeTimeout { id: chosen_id, now },
                            cache,
                            tracker,
                            rng,
                        );
                    }
                }
            }
        } else if let Some(next_dl) = machine.next_deadline() {
            now = next_dl.max(now);
            machine.handle_event(LookupEvent::DeadlineExpired { now }, cache, tracker, rng);
        } else {
            return Err("LookupMachine stalled with no active exchanges or deadline".to_owned());
        }
    }

    let _ = total_queries_emitted;
    verify_cache_bounds(cache)?;
    Ok(now)
}

fn prepopulate_and_verify_cache(
    cache: &mut DnsCache,
    specs: &[FuzzPreCacheSpec],
    now: MonoTime,
) -> Result<(), String> {
    let cfg = cache.config();
    let responder = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 53);

    for spec in specs.iter().take(6) {
        let Ok(owner) = Name::from_ascii(&spec.owner) else {
            continue;
        };
        if owner.is_root() {
            continue;
        }
        let scope = spec
            .route_domain
            .as_deref()
            .and_then(CacheScope::route)
            .unwrap_or(CacheScope::Global);
        let rtype = match spec.rtype_kind % 3 {
            0 => RecordType::A,
            1 => RecordType::Aaaa,
            _ => RecordType::Cname,
        };
        let key = CacheKey::new(owner.clone(), rtype, scope);
        let meta = CacheEntryMeta {
            responder,
            trust_negative_responses: spec.trust_negative,
            authenticated_data: false,
        };

        if spec.negative {
            let soa_owner = if spec.soa_enclosing {
                enclosing_zone_for(&owner)?
            } else {
                Name::from_ascii("unrelated.invalid.")
                    .map_err(|err| format!("unrelated zone failed: {err}"))?
            };
            let soa_class = if spec.soa_in_class {
                DnsClass::In
            } else {
                DnsClass::Ch
            };
            let soa = make_soa_record(soa_owner, soa_class, spec.ttl_secs, spec.soa_minimum)?;
            let kind = if spec.neg_nxdomain {
                NegativeKind::NxDomain
            } else {
                NegativeKind::NoData
            };
            let outcome = cache.insert_negative(
                key.clone(),
                NegativeEntryInput {
                    kind,
                    target_name: &owner,
                    soa_record: Some(&soa),
                    chain_min_ttl: None,
                    meta,
                },
                now,
            );

            if cfg.max_entries == 0 {
                if outcome != CacheInsertOutcome::Disabled {
                    return Err(format!(
                        "expected Disabled for max_entries=0 negative insert, got {outcome:?}"
                    ));
                }
            } else if !spec.soa_in_class || !spec.soa_enclosing {
                if outcome != CacheInsertOutcome::NotCachedInvalidSoa {
                    return Err(format!(
                        "expected NotCachedInvalidSoa for non-enclosing/non-IN SOA, got {outcome:?}"
                    ));
                }
            } else {
                let raw_neg = effective_ttl(spec.ttl_secs).min(effective_ttl(spec.soa_minimum));
                let capped = Duration::from_secs(u64::from(raw_neg)).min(cfg.max_negative_ttl);
                if capped.is_zero() {
                    if outcome != CacheInsertOutcome::NotCachedZeroTtl {
                        return Err(format!(
                            "expected NotCachedZeroTtl for zero negative TTL, got {outcome:?}"
                        ));
                    }
                } else if let CacheInsertOutcome::Cached { valid_until } = outcome {
                    let stored_ttl = valid_until.saturating_duration_since(now);
                    if stored_ttl > cfg.max_negative_ttl || stored_ttl > MAX_DNS_TTL_DURATION {
                        return Err(format!("cached negative TTL exceeded cap: {stored_ttl:?}"));
                    }
                }
            }
        } else {
            let record = match rtype {
                RecordType::A => Record::new(
                    owner.clone(),
                    DnsClass::In,
                    spec.ttl_secs,
                    Rdata::A(spec.ipv4),
                ),
                RecordType::Aaaa => Record::new(
                    owner.clone(),
                    DnsClass::In,
                    spec.ttl_secs,
                    Rdata::Aaaa(spec.ipv6),
                ),
                _ => {
                    let target = Name::from_ascii(&spec.cname_target)
                        .ok()
                        .filter(|n| !n.is_root())
                        .unwrap_or_else(|| owner.clone());
                    Record::new(
                        owner.clone(),
                        DnsClass::In,
                        spec.ttl_secs,
                        Rdata::Cname(target),
                    )
                }
            };
            let outcome = cache.insert_positive(
                key.clone(),
                PositiveEntryInput {
                    records: vec![record],
                    chain_min_ttl: None,
                    meta,
                },
                now,
            );
            if cfg.max_entries == 0 {
                if outcome != CacheInsertOutcome::Disabled {
                    return Err(format!(
                        "expected Disabled for max_entries=0 positive insert, got {outcome:?}"
                    ));
                }
            } else if let CacheInsertOutcome::Cached { valid_until } = outcome {
                let stored_ttl = valid_until.saturating_duration_since(now);
                if stored_ttl.is_zero()
                    || stored_ttl > cfg.max_positive_ttl
                    || stored_ttl > MAX_DNS_TTL_DURATION
                {
                    return Err(format!("cached positive TTL out of bounds: {stored_ttl:?}"));
                }
                if cfg.min_positive_ttl <= cfg.max_positive_ttl && stored_ttl < cfg.min_positive_ttl
                {
                    return Err(format!(
                        "cached positive TTL fell below min_positive_ttl: {stored_ttl:?}"
                    ));
                }
                // Fresh entry must not be returned by lookup_stale at `now`.
                if cache.lookup_stale(&key, now).is_some() {
                    return Err("lookup_stale returned a fresh entry".to_owned());
                }
            }
        }

        verify_cache_bounds(cache)?;
    }

    Ok(())
}

fn verify_cache_bounds(cache: &DnsCache) -> Result<(), String> {
    let len = cache.len();
    if cache.is_empty() != (len == 0) {
        return Err("DnsCache::is_empty disagrees with len()".to_owned());
    }
    if len > cache.config().max_entries {
        return Err(format!(
            "DnsCache len ({len}) exceeded max_entries ({})",
            cache.config().max_entries
        ));
    }
    Ok(())
}

fn build_name_server(spec: &FuzzServerSpec) -> Result<NameServer, String> {
    let port = if spec.addr.port() == 0 {
        53
    } else {
        spec.addr.port()
    };
    let addr = SocketAddr::new(spec.addr.ip(), port);
    let protocol = match spec.protocol {
        FuzzServerProtocol::Udp => NameServerProtocol::Udp,
        FuzzServerProtocol::Tcp => NameServerProtocol::Tcp,
        FuzzServerProtocol::DoT => NameServerProtocol::DoT {
            tls_server_name: Arc::new(
                parse_tls_server_name("dns.example.test")
                    .map_err(|err| format!("static DoT SNI failed: {err}"))?,
            ),
        },
        FuzzServerProtocol::DoH => NameServerProtocol::DoH {
            endpoint: Arc::new(
                parse_doh_endpoint_url("https://dns.example.test/dns-query")
                    .map_err(|err| format!("static DoH endpoint failed: {err}"))?,
            ),
        },
        FuzzServerProtocol::DoQ => NameServerProtocol::DoQ {
            tls_server_name: "dns.example.test".to_owned(),
        },
    };
    Ok(
        NameServer::new(addr, protocol)
            .with_trust_negative_responses(spec.trust_negative_responses),
    )
}

fn seed_tracker_health(
    tracker: &mut ServerTracker,
    specs: &[FuzzServerSpec],
    servers: &[NameServer],
    now: MonoTime,
) {
    for (spec, server) in specs.iter().zip(servers.iter()) {
        match spec.initial_health {
            FuzzServerHealth::Fresh => {}
            FuzzServerHealth::FastMeasured => {
                tracker.record_success(server, Duration::from_millis(8), now);
            }
            FuzzServerHealth::SlowMeasured => {
                tracker.record_success(server, Duration::from_millis(180), now);
            }
            FuzzServerHealth::BackedOff => {
                tracker.record_failure(server, now);
            }
            FuzzServerHealth::Edns0Disabled => {
                tracker.record_edns0_failure(server, now);
            }
        }
    }
}

fn verify_permutation(order: &[usize], len: usize) -> Result<(), String> {
    if order.len() != len {
        return Err(format!(
            "ServerTracker::select_order returned len {} != {len}",
            order.len()
        ));
    }
    let mut seen = vec![false; len];
    for &idx in order {
        let Some(slot) = seen.get_mut(idx) else {
            return Err(format!(
                "ServerTracker::select_order out of bounds idx {idx}"
            ));
        };
        if *slot {
            return Err(format!("ServerTracker::select_order duplicate idx {idx}"));
        }
        *slot = true;
    }
    Ok(())
}

fn verify_outbound_query(
    query: &Message,
    transport: &QueryTransport,
    expected_name: &Name,
    expected_qtype: RecordType,
    cfg: &ExchangeConfig,
) -> Result<(), String> {
    if query.header.qr {
        return Err("outbound query had QR=1".to_owned());
    }
    if transport.uses_zero_message_id() && query.header.id != 0 {
        return Err(format!(
            "outbound {:?} query had non-zero ID {} (RFC 8484 §4.1 / RFC 9250 §4.2.1)",
            transport.kind(),
            query.header.id
        ));
    }
    if !query.header.rd {
        return Err("outbound query missing RD=1".to_owned());
    }
    if query.header.ad != cfg.options.trust_ad {
        return Err("outbound query AD bit disagreed with trust_ad".to_owned());
    }
    if query.questions.len() != 1 {
        return Err(format!(
            "outbound query had {} questions",
            query.questions.len()
        ));
    }
    let q = &query.questions[0];
    if !q.qname.eq_ignore_ascii_case(expected_name) {
        return Err("outbound query QNAME mismatch".to_owned());
    }
    if !enforce_0x20_for_transport(cfg.use_0x20, transport) && !q.qname.eq_exact_case(expected_name)
    {
        return Err("outbound query altered case despite 0x20 disabled for transport".to_owned());
    }
    if q.qtype != expected_qtype || q.qclass != DnsClass::In {
        return Err("outbound query QTYPE/QCLASS mismatch".to_owned());
    }
    if let Some(opt) = &query.edns {
        if opt.effective_udp_payload_size() < 512 {
            return Err("outbound OPT payload size below 512".to_owned());
        }
        if opt.dnssec_ok != cfg.dnssec_ok {
            return Err("outbound OPT DO bit disagreed with dnssec_ok".to_owned());
        }
    }
    Ok(())
}

fn verify_completed_exchange_response(
    resp: &super::exchange::ExchangeResponse,
    active: Option<(&Message, &QueryTransport, bool)>,
    fallback: Option<(&Message, &QueryTransport, bool)>,
    use_0x20: bool,
) -> Result<(), String> {
    if !resp.message.header.qr {
        return Err("accepted ExchangeResponse had QR=0".to_owned());
    }
    if resp.message.header.tc {
        return Err("accepted ExchangeResponse had TC=1".to_owned());
    }
    if !matches!(resp.message.rcode(), Rcode::NoError | Rcode::NxDomain) {
        return Err(format!(
            "accepted ExchangeResponse had error RCODE {:?}",
            resp.message.rcode()
        ));
    }

    let matches_active = active.is_some_and(|(q, tr, edns)| {
        response_matches_for_mode(q, &resp.message, enforce_0x20_for_transport(use_0x20, tr))
            && resp.used_tcp == (*tr == QueryTransport::Tcp)
            && resp.edns0_used == edns
    });
    let matches_fallback = !resp.server.trust_negative_responses
        && fallback.is_some_and(|(q, tr, edns)| {
            response_matches_for_mode(q, &resp.message, enforce_0x20_for_transport(use_0x20, tr))
                && resp.used_tcp == (*tr == QueryTransport::Tcp)
                && resp.edns0_used == edns
        });

    if !matches_active && !matches_fallback {
        return Err("accepted ExchangeResponse did not match active or fallback query".to_owned());
    }
    Ok(())
}

fn enforce_0x20_for_transport(use_0x20: bool, transport: &QueryTransport) -> bool {
    use_0x20 && !transport.uses_zero_message_id()
}

fn response_matches_for_mode(query: &Message, response: &Message, enforce_0x20: bool) -> bool {
    match validate_response_matches_query(query, response) {
        Ok(()) => true,
        Err(DnsError::ResponseMismatch(DnsResponseMismatchKind::QnameCaseMismatch))
            if !enforce_0x20 =>
        {
            let Some(qq) = query.questions.first() else {
                return false;
            };
            let Some(rq) = response.questions.first() else {
                return false;
            };
            rq.qtype == qq.qtype && rq.qclass == qq.qclass
        }
        Err(_) => false,
    }
}

fn is_negative_msg(message: &Message, qname: &Name, qtype: RecordType, qclass: DnsClass) -> bool {
    match message.rcode() {
        Rcode::NxDomain => true,
        Rcode::NoError => !message.answers.iter().any(|record| {
            (qclass == DnsClass::Any || record.class == qclass)
                && record.name.eq_ignore_ascii_case(qname)
                && (qtype == RecordType::Any
                    || record.rtype() == qtype
                    || record.rtype() == RecordType::Cname)
        }),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_crafted_exchange_wire(
    query: &Message,
    rcode: FuzzRcode,
    tc: bool,
    ad: bool,
    with_edns: bool,
    answer: &FuzzExchangeAnswer,
    with_enclosing_soa: bool,
    txid_xor: u16,
    flip_0x20_case: bool,
    tamper_qname: bool,
    tamper_qtype: bool,
    tamper_qclass: bool,
    qr_false: bool,
    tamper_opcode: bool,
    compress: bool,
) -> Result<(Vec<u8>, bool), String> {
    let orig_q = query
        .questions
        .first()
        .ok_or_else(|| "query missing question".to_owned())?;

    let mut resp_qname = orig_q.qname.clone();
    let mut case_actually_flipped = false;
    if tamper_qname {
        resp_qname = Name::from_ascii("spoofed.invalid.")
            .map_err(|err| format!("spoofed name failed: {err}"))?;
    } else if flip_0x20_case {
        let candidate = orig_q.qname.apply_0x20_bits(&[0xFF; 32]);
        let flipped = if candidate.eq_exact_case(&orig_q.qname) {
            orig_q.qname.apply_0x20_bits(&[0x00; 32])
        } else {
            candidate
        };
        if !flipped.eq_exact_case(&orig_q.qname) {
            resp_qname = flipped;
            case_actually_flipped = true;
        }
    }

    let resp_qtype = if tamper_qtype {
        if orig_q.qtype == RecordType::A {
            RecordType::Aaaa
        } else {
            RecordType::A
        }
    } else {
        orig_q.qtype
    };
    let resp_qclass = if tamper_qclass {
        DnsClass::Ch
    } else {
        orig_q.qclass
    };

    let (base_rcode, ext_rcode, force_edns) = match rcode {
        FuzzRcode::NoError => (Rcode::NoError, 0u8, false),
        FuzzRcode::NxDomain => (Rcode::NxDomain, 0u8, false),
        FuzzRcode::FormErr => (Rcode::FormErr, 0u8, false),
        FuzzRcode::ServFail => (Rcode::ServFail, 0u8, false),
        FuzzRcode::NotImp => (Rcode::NotImp, 0u8, false),
        FuzzRcode::Refused => (Rcode::Refused, 0u8, false),
        FuzzRcode::BadVers => (Rcode::NoError, 1u8, true),
        FuzzRcode::Custom(raw) => (Rcode::from_u16(raw & 0x0f), 0u8, false),
    };

    let mut header = query.header;
    header.id ^= txid_xor;
    header.qr = !qr_false;
    header.ra = true;
    header.tc = tc;
    header.ad = ad;
    header.rcode = base_rcode;
    if tamper_opcode {
        header.opcode = Opcode::Status;
    }

    let mut answers = Vec::new();
    match answer {
        FuzzExchangeAnswer::Empty => {}
        FuzzExchangeAnswer::MatchingA(ip) => {
            answers.push(Record::new(
                orig_q.qname.to_lowercase(),
                DnsClass::In,
                60,
                Rdata::A(*ip),
            ));
        }
        FuzzExchangeAnswer::MatchingAaaa(ip) => {
            answers.push(Record::new(
                orig_q.qname.to_lowercase(),
                DnsClass::In,
                60,
                Rdata::Aaaa(*ip),
            ));
        }
        FuzzExchangeAnswer::Cname(target_str) => {
            let target = Name::from_ascii(target_str)
                .ok()
                .filter(|n| !n.is_root())
                .unwrap_or_else(|| orig_q.qname.to_lowercase());
            answers.push(Record::new(
                orig_q.qname.to_lowercase(),
                DnsClass::In,
                60,
                Rdata::Cname(target),
            ));
        }
        FuzzExchangeAnswer::UnrelatedTxt => {
            let other = Name::from_ascii("other.example.test.")
                .map_err(|err| format!("unrelated name failed: {err}"))?;
            answers.push(Record::new(
                other,
                DnsClass::In,
                60,
                Rdata::Unknown {
                    rtype: RecordType::Txt,
                    data: vec![3, b'f', b'o', b'o'],
                },
            ));
        }
    }

    let mut authorities = Vec::new();
    if with_enclosing_soa {
        let zone = enclosing_zone_for(&orig_q.qname)?;
        authorities.push(make_soa_record(zone, DnsClass::In, 120, 60)?);
    }

    let edns = if with_edns || force_edns {
        Some(OptRecord::new(1232).with_extended_rcode(ext_rcode))
    } else {
        None
    };

    let msg = Message {
        header,
        questions: vec![Question {
            qname: resp_qname,
            qtype: resp_qtype,
            qclass: resp_qclass,
            unicast_response: false,
        }],
        answers,
        authorities,
        additionals: Vec::new(),
        edns,
    };

    let wire = if compress {
        encode_message_compressed(&msg, WireMode::Unicast)
    } else {
        encode_message(&msg, WireMode::Unicast)
    }
    .map_err(|err| format!("failed to encode crafted exchange wire: {err}"))?;

    Ok((wire, case_actually_flipped))
}

fn build_lookup_reply_wire(
    query: &Message,
    transport: &QueryTransport,
    reply: &FuzzLookupReply,
    first_route_domain: Option<&str>,
) -> Result<Vec<u8>, String> {
    let q = query
        .questions
        .first()
        .ok_or_else(|| "lookup query missing question".to_owned())?;
    let owner = q.qname.to_lowercase();
    let mut header = query.header;
    header.qr = true;
    header.ra = true;
    header.tc = false;
    header.rcode = Rcode::NoError;

    let mut answers = Vec::new();
    let mut authorities = Vec::new();
    let mut edns = query.edns.as_ref().map(|_| OptRecord::new(1232));

    match reply {
        FuzzLookupReply::DirectAddress {
            ips_v4,
            ips_v6,
            ttl,
            ad,
        } => {
            header.ad = *ad;
            push_address_records(&mut answers, &owner, q.qtype, ips_v4, ips_v6, *ttl);
        }
        FuzzLookupReply::TruncatedUdp {
            ips_v4,
            ips_v6,
            ttl,
        } => {
            if *transport == QueryTransport::Udp {
                header.tc = true;
            } else {
                push_address_records(&mut answers, &owner, q.qtype, ips_v4, ips_v6, *ttl);
            }
        }
        FuzzLookupReply::EdnsFormErr {
            ips_v4,
            ips_v6,
            ttl,
        } => {
            if query.edns.is_some() {
                header.rcode = Rcode::FormErr;
                edns = None;
            } else {
                push_address_records(&mut answers, &owner, q.qtype, ips_v4, ips_v6, *ttl);
            }
        }
        FuzzLookupReply::ServerError { rcode_idx } => {
            header.rcode = match rcode_idx % 4 {
                0 => Rcode::ServFail,
                1 => Rcode::Refused,
                2 => Rcode::NotImp,
                _ => Rcode::FormErr,
            };
        }
        FuzzLookupReply::Negative {
            nxdomain,
            soa_mode,
            soa_ttl,
            soa_min,
            ad,
        } => {
            header.ad = *ad;
            header.rcode = if *nxdomain {
                Rcode::NxDomain
            } else {
                Rcode::NoError
            };
            match soa_mode % 5 {
                0 => {
                    let zone = enclosing_zone_for(&owner)?;
                    authorities.push(make_soa_record(zone, DnsClass::In, *soa_ttl, *soa_min)?);
                }
                1 => { /* missing SOA */ }
                2 => {
                    let unrelated = Name::from_ascii("unrelated.invalid.")
                        .map_err(|err| format!("unrelated zone failed: {err}"))?;
                    authorities.push(make_soa_record(
                        unrelated,
                        DnsClass::In,
                        *soa_ttl,
                        *soa_min,
                    )?);
                }
                3 => {
                    let zone = enclosing_zone_for(&owner)?;
                    authorities.push(make_soa_record(zone, DnsClass::Ch, *soa_ttl, *soa_min)?);
                }
                _ => {
                    let zone = enclosing_zone_for(&owner)?;
                    authorities.push(make_soa_record(zone, DnsClass::In, 0, 0)?);
                }
            }
        }
        FuzzLookupReply::InPacketCnameChain {
            hops,
            terminal_kind,
            ttl,
            loop_back,
            to_onion,
            to_localhost,
            to_route,
        } => {
            let hop_count = (*hops).clamp(1, 10) as usize;
            let mut cur = owner.clone();
            for idx in 0..hop_count {
                let is_last = idx + 1 == hop_count;
                let next = if is_last && *loop_back {
                    owner.clone()
                } else if is_last && *to_onion {
                    Name::from_ascii("hidden.onion.")
                        .map_err(|err| format!("onion name failed: {err}"))?
                } else if is_last && *to_localhost {
                    Name::from_ascii("sub.localhost.")
                        .map_err(|err| format!("localhost name failed: {err}"))?
                } else if is_last && *to_route {
                    let route_dom = first_route_domain.unwrap_or("corp.internal");
                    Name::from_ascii(&format!("svc.{route_dom}."))
                        .ok()
                        .filter(|n| !n.is_root())
                        .unwrap_or_else(|| cur.clone())
                } else {
                    Name::from_ascii(&format!("cname-hop-{}.cname.test.", idx + 1))
                        .map_err(|err| format!("hop name failed: {err}"))?
                };
                answers.push(Record::new(
                    cur,
                    DnsClass::In,
                    *ttl,
                    Rdata::Cname(next.clone()),
                ));
                cur = next;
            }
            match terminal_kind % 5 {
                0 => {
                    push_address_records(
                        &mut answers,
                        &cur,
                        q.qtype,
                        &[Ipv4Addr::new(192, 0, 2, 44)],
                        &[Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x44)],
                        *ttl,
                    );
                }
                1 => {
                    header.rcode = Rcode::NxDomain;
                    let zone = enclosing_zone_for(&cur)?;
                    authorities.push(make_soa_record(zone, DnsClass::In, 120, 60)?);
                }
                2 => {
                    let zone = enclosing_zone_for(&cur)?;
                    authorities.push(make_soa_record(zone, DnsClass::In, 120, 60)?);
                }
                3 => { /* split CNAME without terminal record or SOA */ }
                _ => {
                    header.rcode = Rcode::NxDomain;
                }
            }
        }
        FuzzLookupReply::SplitCnameHop {
            hop_id,
            loop_back,
            to_onion,
            to_localhost,
            to_route,
            ttl,
        } => {
            let next = if *loop_back {
                owner.clone()
            } else if *to_onion {
                Name::from_ascii("leak.onion.")
                    .map_err(|err| format!("onion name failed: {err}"))?
            } else if *to_localhost {
                Name::from_ascii("loop.localhost.")
                    .map_err(|err| format!("localhost name failed: {err}"))?
            } else if *to_route {
                let route_dom = first_route_domain.unwrap_or("corp.internal");
                Name::from_ascii(&format!("split.{route_dom}."))
                    .ok()
                    .filter(|n| !n.is_root())
                    .unwrap_or_else(|| owner.clone())
            } else {
                let _ = hop_id;
                let next_idx = next_hop_number(&owner).unwrap_or(1);
                Name::from_ascii(&format!("cname-hop-{next_idx}.cname.test."))
                    .map_err(|err| format!("split hop name failed: {err}"))?
            };
            answers.push(Record::new(owner, DnsClass::In, *ttl, Rdata::Cname(next)));
        }
        FuzzLookupReply::ConflictingCname {
            with_address,
            with_second_cname,
            with_txt,
            with_rrsig,
            ttl,
        } => {
            let target_a = Name::from_ascii("target-a.cname.test.")
                .map_err(|err| format!("target-a failed: {err}"))?;
            answers.push(Record::new(
                owner.clone(),
                DnsClass::In,
                *ttl,
                Rdata::Cname(target_a.clone()),
            ));
            if *with_second_cname {
                let target_b = Name::from_ascii("target-b.cname.test.")
                    .map_err(|err| format!("target-b failed: {err}"))?;
                answers.push(Record::new(
                    owner.clone(),
                    DnsClass::In,
                    *ttl,
                    Rdata::Cname(target_b),
                ));
            }
            if *with_address {
                push_address_records(
                    &mut answers,
                    &owner,
                    q.qtype,
                    &[Ipv4Addr::new(192, 0, 2, 77)],
                    &[Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x77)],
                    *ttl,
                );
            }
            if *with_txt {
                answers.push(Record::new(
                    owner.clone(),
                    DnsClass::In,
                    *ttl,
                    Rdata::Unknown {
                        rtype: RecordType::Txt,
                        data: vec![2, b'h', b'i'],
                    },
                ));
            }
            if *with_rrsig {
                answers.push(Record::new(
                    owner,
                    DnsClass::In,
                    *ttl,
                    Rdata::Unknown {
                        rtype: RecordType::Rrsig,
                        data: vec![0, 5, 13, 2],
                    },
                ));
            }
            push_address_records(
                &mut answers,
                &target_a,
                q.qtype,
                &[Ipv4Addr::new(192, 0, 2, 88)],
                &[Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x88)],
                *ttl,
            );
        }
        FuzzLookupReply::SpoofedThenTimeout { .. }
        | FuzzLookupReply::Timeout
        | FuzzLookupReply::TransportError { .. }
        | FuzzLookupReply::RawBytes { .. }
        | FuzzLookupReply::TriggerOverallDeadline => {}
    }

    let msg = Message {
        header,
        questions: query.questions.clone(),
        answers,
        authorities,
        additionals: Vec::new(),
        edns,
    };
    encode_message_compressed(&msg, WireMode::Unicast)
        .map_err(|err| format!("failed to encode lookup reply: {err}"))
}

fn build_spoofed_reply(
    query: &Message,
    server_addr: SocketAddr,
    transport: QueryTransportKind,
    tamper_kind: u8,
) -> Result<(SocketAddr, QueryTransportKind, Vec<u8>), String> {
    let mut from = server_addr;
    let mut tr = transport;
    let mut txid_xor = 0u16;
    let mut flip_0x20 = false;
    let mut tamper_qname = false;

    match tamper_kind % 5 {
        0 => txid_xor = 0x5A5A,
        1 => flip_0x20 = true,
        2 => from = forged_addr(server_addr, true, false),
        3 => tr = other_transport(transport),
        _ => tamper_qname = true,
    }

    let (wire, _) = build_crafted_exchange_wire(
        query,
        FuzzRcode::NoError,
        false,
        false,
        false,
        &FuzzExchangeAnswer::MatchingA(Ipv4Addr::new(203, 0, 113, 66)),
        false,
        txid_xor,
        flip_0x20,
        tamper_qname,
        false,
        false,
        false,
        false,
        false,
    )?;
    Ok((from, tr, wire))
}

fn push_address_records(
    answers: &mut Vec<Record>,
    owner: &Name,
    qtype: RecordType,
    ips_v4: &[Ipv4Addr],
    ips_v6: &[Ipv6Addr],
    ttl: u32,
) {
    match qtype {
        RecordType::A => {
            if ips_v4.is_empty() {
                answers.push(Record::new(
                    owner.clone(),
                    DnsClass::In,
                    ttl,
                    Rdata::A(Ipv4Addr::new(192, 0, 2, 10)),
                ));
            } else {
                for &ip in ips_v4.iter().take(3) {
                    answers.push(Record::new(owner.clone(), DnsClass::In, ttl, Rdata::A(ip)));
                }
            }
        }
        RecordType::Aaaa => {
            if ips_v6.is_empty() {
                answers.push(Record::new(
                    owner.clone(),
                    DnsClass::In,
                    ttl,
                    Rdata::Aaaa(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 10)),
                ));
            } else {
                for &ip in ips_v6.iter().take(3) {
                    answers.push(Record::new(
                        owner.clone(),
                        DnsClass::In,
                        ttl,
                        Rdata::Aaaa(ip),
                    ));
                }
            }
        }
        _ => {}
    }
}

fn verify_endpoint_answer(
    ans: &LookupEndpointAnswer,
    current: &CurrentSystemConfig,
    port: u16,
    address_family: AddressFamily,
    selection: &EndpointSelection,
) -> Result<(), String> {
    if ans.scope.view != current.view {
        return Err("LookupEndpointAnswer scope view mismatch".to_owned());
    }
    if !ans.scope.families.contains(ans.families) {
        return Err("LookupEndpointAnswer families not a subset of scope.families".to_owned());
    }
    if let EndpointSelection::Pinned(pinned) = selection {
        if ans.scope.view != pinned.view || ans.scope.families != pinned.families {
            return Err(
                "LookupEndpointAnswer scope view/families violated Pinned selection".to_owned(),
            );
        }
        let fqdn_matches = match (&ans.scope.fqdn, &pinned.fqdn) {
            (None, None) => true,
            (Some(a), Some(b)) => canonicalize_domain(a) == canonicalize_domain(b),
            _ => false,
        };
        if !fqdn_matches {
            return Err("LookupEndpointAnswer scope fqdn violated Pinned selection".to_owned());
        }
    }
    match &ans.outcome {
        EndpointOutcome::Addresses(addrs) => {
            verify_socket_addrs(addrs, port, address_family)?;
        }
        EndpointOutcome::Failed(_) if ans.valid_until.is_some() => {
            return Err("EndpointOutcome::Failed must not carry valid_until".to_owned());
        }
        EndpointOutcome::NoData | EndpointOutcome::NxDomain | EndpointOutcome::Failed(_) => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_lookup_result(
    result: &LookupResult,
    emitted_answers: &[LookupEndpointAnswer],
    host: &str,
    port: u16,
    address_family: AddressFamily,
    is_endpoints: bool,
    selection: &EndpointSelection,
    current: &CurrentSystemConfig,
) -> Result<(), String> {
    match result {
        LookupResult::Addresses(res) => {
            if is_endpoints {
                return Err("EndpointQuery finished with LookupResult::Addresses".to_owned());
            }
            if let Ok(addrs) = res {
                if addrs.is_empty() {
                    return Err("LookupResult::Addresses(Ok) returned empty Vec".to_owned());
                }
                verify_socket_addrs(addrs, port, address_family)?;
            }
        }
        LookupResult::Endpoints(res) => {
            if !is_endpoints {
                return Err("ResolveRequest finished with LookupResult::Endpoints".to_owned());
            }
            if let EndpointSelection::Pinned(pinned) = selection
                && pinned.view != current.view
                && (res.is_ok() || !emitted_answers.is_empty())
            {
                return Err("Pinned selection with mismatched view succeeded".to_owned());
            }
        }
        LookupResult::ServiceBinding(_) => {
            return Err(
                "unexpected LookupResult::ServiceBinding in address/endpoint check".to_owned(),
            );
        }
    }

    // `.onion.` host must always fail (unless overridden by a non-onion pinned/refresh same-view FQDN).
    let overridden_non_onion = is_endpoints
        && selection
            .scope()
            .is_some_and(|s| s.view == current.view && s.fqdn.is_some());
    if !overridden_non_onion
        && let Ok(name) = Name::from_ascii(host)
        && is_onion_name(&name)
    {
        let succeeded = match result {
            LookupResult::Addresses(Ok(_))
            | LookupResult::Endpoints(Ok(()))
            | LookupResult::ServiceBinding(Ok(_)) => true,
            LookupResult::Addresses(Err(_))
            | LookupResult::Endpoints(Err(_))
            | LookupResult::ServiceBinding(Err(_)) => false,
        };
        if succeeded || !emitted_answers.is_empty() {
            return Err(format!(".onion host {host:?} unexpectedly succeeded"));
        }
    }

    Ok(())
}

fn verify_socket_addrs(
    addrs: &[SocketAddr],
    port: u16,
    address_family: AddressFamily,
) -> Result<(), String> {
    for (idx, addr) in addrs.iter().enumerate() {
        if addr.port() != port {
            return Err(format!(
                "resolved SocketAddr port mismatch: got {}, expected {port}",
                addr.port()
            ));
        }
        if addrs[idx + 1..].contains(addr) {
            return Err(format!("duplicate SocketAddr in lookup result: {addr}"));
        }
        match address_family {
            AddressFamily::Ipv4Only if !addr.is_ipv4() => {
                return Err(format!("Ipv4Only returned non-IPv4 address {addr}"));
            }
            AddressFamily::Ipv6Only if !addr.is_ipv6() => {
                return Err(format!("Ipv6Only returned non-IPv6 address {addr}"));
            }
            _ => {}
        }
    }
    Ok(())
}

fn should_never_emit_wire_query(
    host: &str,
    is_endpoints: bool,
    selection: &EndpointSelection,
    current: &CurrentSystemConfig,
) -> bool {
    // IP literal always short-circuits before DNS.
    if host.parse::<IpAddr>().is_ok()
        || host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|inner| inner.parse::<Ipv6Addr>().ok())
            .is_some()
    {
        return true;
    }

    let effective_host = if is_endpoints
        && let Some(scope) = selection.scope()
        && scope.view == current.view
        && let Some(fqdn) = &scope.fqdn
    {
        fqdn.as_str()
    } else {
        host
    };

    if let Ok(name) = Name::from_ascii(effective_host)
        && (is_onion_name(&name) || is_localhost_name(&name))
    {
        return true;
    }
    false
}

fn is_onion_name(name: &Name) -> bool {
    name.labels()
        .last()
        .is_some_and(|label| label.eq_ignore_ascii_case(b"onion"))
}

fn is_localhost_name(name: &Name) -> bool {
    name.labels()
        .last()
        .is_some_and(|label| label.eq_ignore_ascii_case(b"localhost"))
}

fn enclosing_zone_for(owner: &Name) -> Result<Name, String> {
    let labels: Vec<&[u8]> = owner.labels().collect();
    if labels.len() >= 2 {
        Name::from_labels(labels[1..].iter().copied())
            .map_err(|err| format!("enclosing zone build failed: {err}"))
    } else {
        Ok(owner.to_lowercase())
    }
}

fn make_soa_record(zone: Name, class: DnsClass, ttl: u32, minimum: u32) -> Result<Record, String> {
    let mname =
        Name::from_ascii("ns1.zone.test.").map_err(|err| format!("soa mname failed: {err}"))?;
    let rname = Name::from_ascii("hostmaster.zone.test.")
        .map_err(|err| format!("soa rname failed: {err}"))?;
    Ok(Record::new(
        zone,
        class,
        ttl,
        Rdata::Soa(SoaRecord {
            mname,
            rname,
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum,
        }),
    ))
}

fn route_scope(config: &DnsConfig, owner: &Name) -> CacheScope {
    config
        .route_for_name(owner)
        .map_or(CacheScope::Global, CacheScope::from_route)
}

fn next_hop_number(owner: &Name) -> Option<usize> {
    let first = owner.labels().next()?;
    let text = std::str::from_utf8(first).ok()?;
    let digits = text.strip_prefix("cname-hop-")?;
    let num = digits.parse::<usize>().ok()?;
    Some(num.saturating_add(1))
}

fn forged_addr(addr: SocketAddr, change_ip: bool, change_port: bool) -> SocketAddr {
    let ip = if change_ip {
        match addr.ip() {
            IpAddr::V4(v4) => {
                let mut octets = v4.octets();
                octets[3] = octets[3].wrapping_add(1);
                IpAddr::V4(Ipv4Addr::from(octets))
            }
            IpAddr::V6(v6) => {
                let mut segs = v6.segments();
                segs[7] = segs[7].wrapping_add(1);
                IpAddr::V6(Ipv6Addr::from(segs))
            }
        }
    } else {
        addr.ip()
    };
    let port = if change_port {
        let next = addr.port().wrapping_add(1);
        if next == 0 { 5353 } else { next }
    } else {
        addr.port()
    };
    SocketAddr::new(ip, port)
}

fn other_transport(kind: QueryTransportKind) -> QueryTransportKind {
    match kind {
        QueryTransportKind::Udp => QueryTransportKind::Tcp,
        QueryTransportKind::Tcp => QueryTransportKind::Udp,
        QueryTransportKind::DoT => QueryTransportKind::Tcp,
        QueryTransportKind::DoH => QueryTransportKind::DoT,
        QueryTransportKind::DoQ => QueryTransportKind::DoH,
        QueryTransportKind::Mdns => QueryTransportKind::Udp,
    }
}

fn transport_error_from_u8(kind: u8) -> DnsError {
    match kind % 7 {
        0 => DnsError::Connect {
            kind: std::io::ErrorKind::ConnectionRefused,
            os_code: None,
            message: "refused".to_owned(),
        },
        1 => DnsError::Io {
            kind: std::io::ErrorKind::ConnectionReset,
            os_code: None,
            message: "reset".to_owned(),
        },
        2 => DnsError::UnexpectedEof,
        3 => DnsError::Framing(crate::dns::DnsFramingKind::ZeroLengthFrame),
        4 => DnsError::Tls {
            kind: crate::dns::DnsTlsKind::Certificate,
            message: "certificate verify failed".to_owned(),
        },
        5 => DnsError::Http {
            kind: crate::dns::DnsHttpKind::UnexpectedStatus { status: 503 },
            message: "upstream unavailable".to_owned(),
        },
        _ => DnsError::UnsupportedTransport,
    }
}

fn map_address_family(family: FuzzAddressFamily) -> AddressFamily {
    match family {
        FuzzAddressFamily::Any => AddressFamily::Any,
        FuzzAddressFamily::Ipv4Only => AddressFamily::Ipv4Only,
        FuzzAddressFamily::Ipv6Only => AddressFamily::Ipv6Only,
        FuzzAddressFamily::PreferIpv4 => AddressFamily::PreferIpv4,
        FuzzAddressFamily::PreferIpv6 => AddressFamily::PreferIpv6,
    }
}

fn map_families_tag(tag: u8) -> EndpointFamilies {
    match tag % 3 {
        0 => EndpointFamilies::Both,
        1 => EndpointFamilies::Ipv4,
        _ => EndpointFamilies::Ipv6,
    }
}

fn map_selection(
    spec: &FuzzEndpointSelection,
    same_view: &EndpointView,
    other_view: &EndpointView,
) -> EndpointSelection {
    match spec {
        FuzzEndpointSelection::Initial => EndpointSelection::Initial,
        FuzzEndpointSelection::Refresh {
            same_view: is_same,
            fqdn,
            families,
        } => EndpointSelection::Refresh(EndpointScope {
            fqdn: fqdn.clone(),
            view: if *is_same {
                same_view.clone()
            } else {
                other_view.clone()
            },
            families: map_families_tag(*families),
        }),
        FuzzEndpointSelection::Pinned {
            same_view: is_same,
            fqdn,
            families,
        } => EndpointSelection::Pinned(EndpointScope {
            fqdn: fqdn.clone(),
            view: if *is_same {
                same_view.clone()
            } else {
                other_view.clone()
            },
            families: map_families_tag(*families),
        }),
    }
}

fn derive_seed(data: &[u8], domain_tag: u64) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64 ^ domain_tag;
    for &byte in data.iter().take(128) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structured_exchange_doh_accepts_case_variant_qname_when_use_0x20_enabled() {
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

    #[test]
    fn structured_and_raw_service_binding_fuzz_scenarios_pass_oracles() {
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
}
