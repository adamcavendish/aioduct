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
    LookupMachineConfig, LookupMode, LookupResult, LookupServiceBindingAnswer, LookupTime,
    MAX_CNAME_HOPS, MAX_SVCB_CHAIN_HOPS, RouteProbeId,
};
use crate::AddressFamily;
use crate::core::time::{MonoTime, UnixTime};
use crate::dns::addr_select::{AddressSelectionPolicy, SourceAddressInfo, SourceMobility};
use crate::dns::cache::{
    CacheEntry, CacheEntryMeta, CacheInsertOutcome, CacheKey, CacheScope, DnsCache, DnsCacheConfig,
    MAX_DNS_TTL_DURATION, NegativeEntryInput, NegativeKind, PositiveEntryInput,
};
use crate::dns::config::{
    CurrentSystemConfig, DnsConfig, DnssecPolicy, DomainRoute, LookupOptions, LookupSource,
    MdnsPolicy, NameServer, NameServerProtocol, SystemConfigSnapshot, canonicalize_domain,
    parse_doh_endpoint_url, parse_tls_server_name,
};
use crate::dns::dnssec::MockDnssecCrypto;
use crate::dns::hosts::HostsTable;
use crate::dns::mdns::{
    DEFAULT_MDNS_ATTEMPT_TIMEOUT, DEFAULT_MDNS_MAX_ATTEMPTS, DEFAULT_MDNS_PORT, Ipv4Subnet,
    Ipv6Prefix, MAX_MDNS_CACHE_TTL_SECS, MAX_MDNS_INTERFACES, MDNS_IPV4_ADDR,
    MdnsInterfaceSnapshot, MdnsSourceScope, contiguous_v4_prefix_len, contiguous_v6_prefix_len,
    has_mdns_nsec_negative_proof, ipv4_in_subnet, ipv6_in_prefix, is_dot_local, is_ipv6_link_local,
    is_mdns_name, mdns_nsec_contradicts_answer, mdns_nsec_negative_proof_ttl, socket_addr_scope_id,
};
use crate::dns::servers::ServerTracker;
use crate::dns::wire::{
    DOQ_QUERY_PADDING_BLOCK_SIZE, DnsClass, EDNS_OPT_PADDING, Header, MAX_DNS_MESSAGE_LEN, Message,
    Name, NsecRecord, Opcode, OptRecord, Question, Rcode, Rdata, Record, RecordType, SoaRecord,
    SvcParam, SvcParamKey, SvcbRecord, TcpFrameDecode, WireMode, decode_message,
    decode_message_resilient, decode_tcp_frame, effective_ttl, encode_message,
    encode_message_compressed, validate_response_matches_query,
};
use crate::dns::{DnsError, DnsQuicKind, DnsResponseMismatchKind};
use crate::endpoint_discovery::service_binding::{ServiceBindingScheme, ServiceEndpoint};
use crate::endpoint_discovery::types::{
    EndpointFamilies, EndpointOutcome, EndpointScope, EndpointSelection, EndpointView,
};

const MAX_EXCHANGE_STEPS: usize = 256;
const MAX_LOOKUP_STEPS: usize = 512;
const MAX_SYNTHETIC_ADVANCE_SECS: u64 = 86_400;
const FUZZ_WALL_TIME: UnixTime = UnixTime::from_secs(1_700_000_000);

/// Transport protocol selector for structured fuzz server specs.
#[derive(Clone, Copy, Debug)]
pub enum FuzzServerProtocol {
    Udp,
    Tcp,
    DoT,
    DoH,
    DoH3,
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
        let mut action = machine.start(&mut tracker, &mut rng, LookupTime::same(now));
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
                            now: LookupTime::same(now),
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
                                    now: LookupTime::same(now),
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
                                now: LookupTime::same(now),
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
                        ExchangeEvent::Timeout {
                            now: LookupTime::same(now),
                        },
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
            drive_raw_lookup_machine(
                &mut machine,
                &mut cache,
                &mut tracker,
                &mut rng,
                RawLookupFuzzCtx {
                    base_now,
                    data,
                    response_mode: RawResponseMode::Verbatim,
                    label: "raw LookupMachine",
                },
                |query| {
                    if let Some(q) = query.questions.first()
                        && (is_onion_name(&q.qname) || is_localhost_name(&q.qname))
                    {
                        return Err(format!(
                            "raw LookupMachine leaked special-use name onto wire: {}",
                            q.qname.to_fqdn()
                        ));
                    }
                    Ok(())
                },
            )?;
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
            machine.start(
                &mut cache,
                &mut tracker,
                &mut rng,
                LookupTime::same(base_now),
                FUZZ_WALL_TIME,
            );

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
                            now: LookupTime::same(now),
                        },
                        &mut cache,
                        &mut tracker,
                        &mut rng,
                        FUZZ_WALL_TIME,
                    );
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
                    in_flight.remove(&id);
                } else if let Some(next_dl) = machine.next_deadline() {
                    now = next_dl.max(now);
                    machine.handle_event(
                        LookupEvent::DeadlineExpired { now },
                        &mut cache,
                        &mut tracker,
                        &mut rng,
                        FUZZ_WALL_TIME,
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
        machine.start(
            &mut cache,
            &mut tracker,
            &mut rng,
            LookupTime::same(base_now),
            FUZZ_WALL_TIME,
        );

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
                        now: LookupTime::same(now),
                    },
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                    FUZZ_WALL_TIME,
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
                        now: LookupTime::same(now),
                    },
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                    FUZZ_WALL_TIME,
                );
                if machine.is_exchange_active(id) {
                    machine.handle_event(
                        LookupEvent::ExchangeMdnsResponse {
                            id,
                            from: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 5353),
                            scope_id: 3,
                            packet: data,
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
                in_flight.remove(&id);
            } else if let Some(next_dl) = machine.next_deadline() {
                now = next_dl.max(now);
                machine.handle_event(
                    LookupEvent::DeadlineExpired { now },
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                    FUZZ_WALL_TIME,
                );
            } else {
                return Err(
                    "raw mDNS LookupMachine stalled with no active exchanges or deadline"
                        .to_owned(),
                );
            }
        }
    }

    // 5. Raw DNSSEC-validating `LookupMachine` fuzzing (`DnssecPolicy::Validate`
    //    with `MockDnssecCrypto::permissive()` + multi-server failover + TXID/
    //    Question patching so mutated answers reach `ValidatedExchange`,
    //    `prepare_boundary_prefix_message`, `DnssecValidatorMachine`, and
    //    `zone_trust_snapshot`).
    {
        let dnssec_cfg = DnsConfig {
            name_servers: vec![s1, s2],
            options: LookupOptions {
                attempts: 1,
                timeout: Duration::from_millis(200),
                ..Default::default()
            },
            dnssec_policy: DnssecPolicy::Validate,
            ..Default::default()
        };
        let dnssec_current = CurrentSystemConfig {
            snapshot: Arc::new(SystemConfigSnapshot {
                config: dnssec_cfg,
                hosts: HostsTable::default(),
            }),
            view: EndpointView::new(),
            generation: 3,
        };
        let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(8));
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(derive_seed(data, 4035));
        let mut machine = LookupMachine::new(
            LookupMode::Resolve {
                host: "app.example.test.".to_owned(),
                port: 443,
                address_family: AddressFamily::Ipv4Only,
            },
            Some(base_now.saturating_add(Duration::from_secs(3))),
            dnssec_current,
            LookupMachineConfig::default()
                .with_dnssec_crypto(Arc::new(MockDnssecCrypto::permissive())),
        );
        drive_raw_lookup_machine(
            &mut machine,
            &mut cache,
            &mut tracker,
            &mut rng,
            RawLookupFuzzCtx {
                base_now,
                data,
                response_mode: RawResponseMode::MatchQueryHeader,
                label: "raw DNSSEC LookupMachine",
            },
            |wire_q| {
                if !wire_q.header.cd
                    || wire_q.header.ad
                    || !wire_q.edns.as_ref().is_some_and(|opt| opt.dnssec_ok)
                {
                    return Err(
                        "raw DNSSEC LookupMachine violated DO=1 / CD=1 / AD=0 wire invariants"
                            .to_owned(),
                    );
                }
                Ok(())
            },
        )?;
    }

    Ok(())
}

#[derive(Clone, Copy)]
enum RawResponseMode {
    Verbatim,
    MatchQueryHeader,
}

#[derive(Clone, Copy)]
struct RawLookupFuzzCtx<'a> {
    base_now: MonoTime,
    data: &'a [u8],
    response_mode: RawResponseMode,
    label: &'a str,
}

fn patch_raw_response_for_query(data: &[u8], query: &Message) -> Vec<u8> {
    if let Ok(mut decoded) = decode_message_resilient(data, WireMode::Unicast) {
        decoded.header.id = query.header.id;
        decoded.header.qr = true;
        decoded.header.opcode = query.header.opcode;
        decoded.questions = query.questions.clone();
        if let Ok(encoded) = encode_message(&decoded, WireMode::Unicast) {
            return encoded;
        }
    }
    let mut patched = data.to_vec();
    if patched.len() >= 12 {
        let [hi, lo] = query.header.id.to_be_bytes();
        patched[0] = hi;
        patched[1] = lo;
        patched[2] |= 0x80;
    }
    patched
}

fn drive_raw_lookup_machine<F>(
    machine: &mut LookupMachine,
    cache: &mut DnsCache,
    tracker: &mut ServerTracker,
    rng: &mut SeededDnsRng,
    ctx: RawLookupFuzzCtx<'_>,
    mut check_query: F,
) -> Result<(), String>
where
    F: FnMut(&Message) -> Result<(), String>,
{
    let RawLookupFuzzCtx {
        base_now,
        data,
        response_mode,
        label,
    } = ctx;
    machine.start(
        cache,
        tracker,
        rng,
        LookupTime::same(base_now),
        FUZZ_WALL_TIME,
    );

    let mut now = base_now;
    let mut in_flight: BTreeMap<ExchangeId, (SocketAddr, QueryTransportKind, MonoTime, Message)> =
        BTreeMap::new();
    let mut in_flight_probes: BTreeMap<RouteProbeId, Vec<SocketAddr>> = BTreeMap::new();
    let mut finish_count = 0usize;
    let mut steps = 0usize;

    loop {
        steps += 1;
        if steps > MAX_LOOKUP_STEPS {
            return Err(format!("{label} exceeded step bound"));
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
                    let query = decode_message(&packet, WireMode::Unicast)
                        .map_err(|err| format!("{label} emitted invalid wire query: {err}"))?;
                    check_query(&query)?;
                    in_flight.insert(id, (server.addr, transport.kind(), q_deadline, query));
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
                            "{label} emitted Finish with uncancelled in-flight work (exchanges={}, probes={})",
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
                    "{label} completed with finish_count={finish_count}"
                ));
            }
            return Ok(());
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
                cache,
                tracker,
                rng,
                FUZZ_WALL_TIME,
            );
        } else if let Some((&id, _)) = in_flight.iter().next() {
            let Some((addr, transport, q_deadline, query)) = in_flight.remove(&id) else {
                continue;
            };
            let patched_buf;
            let reply_bytes = match response_mode {
                RawResponseMode::Verbatim => data,
                RawResponseMode::MatchQueryHeader => {
                    patched_buf = patch_raw_response_for_query(data, &query);
                    patched_buf.as_slice()
                }
            };
            machine.handle_event(
                LookupEvent::ExchangeResponse {
                    id,
                    from: addr,
                    transport,
                    packet: reply_bytes,
                    now: LookupTime::same(now),
                },
                cache,
                tracker,
                rng,
                FUZZ_WALL_TIME,
            );
            if machine.is_exchange_active(id) {
                now = q_deadline.max(now);
                machine.handle_event(
                    LookupEvent::ExchangeTimeout {
                        id,
                        now: LookupTime::same(now),
                    },
                    cache,
                    tracker,
                    rng,
                    FUZZ_WALL_TIME,
                );
            }
        } else if let Some(next_dl) = machine.next_deadline() {
            now = next_dl.max(now);
            machine.handle_event(
                LookupEvent::DeadlineExpired { now },
                cache,
                tracker,
                rng,
                FUZZ_WALL_TIME,
            );
        } else {
            return Err(format!(
                "{label} stalled with no active exchanges or deadline"
            ));
        }
    }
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

fn sb_name(s: &str) -> Result<Name, String> {
    Name::from_ascii(s).map_err(|err| format!("name `{s}` parse failed: {err}"))
}

fn sb_server(octets: [u8; 4]) -> Result<NameServer, String> {
    NameServer::udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 53))
        .map_err(|err| format!("server build failed: {err}"))
}

fn sb_snapshot(dns_config: DnsConfig, hosts: HostsTable, generation: u64) -> CurrentSystemConfig {
    CurrentSystemConfig {
        snapshot: Arc::new(SystemConfigSnapshot {
            config: dns_config,
            hosts,
        }),
        view: EndpointView::new(),
        generation,
    }
}

fn sb_rdata(use_https: bool, rec: SvcbRecord) -> Rdata {
    if use_https {
        Rdata::Https(rec)
    } else {
        Rdata::Svcb(rec)
    }
}

fn sb_encode_reply(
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
fn drive_sb_lookup<F>(
    mode: LookupMode,
    deadline: Option<MonoTime>,
    current: &CurrentSystemConfig,
    cache: &mut DnsCache,
    tracker: &mut ServerTracker,
    rng: &mut SeededDnsRng,
    now: MonoTime,
    expected_qtype: RecordType,
    mut respond: F,
) -> Result<
    (
        Result<LookupServiceBindingAnswer, crate::AioductError>,
        usize,
    ),
    String,
>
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
                } => active = Some((id, server.addr, transport.kind(), packet)),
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

fn sb_all_params_record(target: Name, priority: u16) -> SvcbRecord {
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

fn run_service_binding_deep_scenario(input: &StructuredServiceBindingInput) -> Result<(), String> {
    let base_now = MonoTime::ZERO;
    let global_srv = sb_server([192, 0, 2, 53])?;
    let route_srv = sb_server([198, 51, 100, 53])?;
    let qtype = if input.use_https {
        RecordType::Https
    } else {
        RecordType::Svcb
    };
    let make_mode = |host: &str| LookupMode::ServiceBinding {
        host: host.to_owned(),
        port: Some(input.port),
        scheme: if input.use_https {
            ServiceBindingScheme::Https
        } else {
            ServiceBindingScheme::Svcb {
                scheme: "dns".to_owned(),
                default_port: Some(53),
            }
        },
    };
    let deadline = Some(base_now.saturating_add(Duration::from_secs(5)));
    let max_entries = input.cache_max_entries.min(64);
    let mut cache = DnsCache::with_generation(
        DnsCacheConfig::default()
            .with_max_entries(max_entries)
            .with_stale_grace(Duration::from_secs(input.stale_grace_secs.min(60))),
        1,
    );
    let mut tracker = ServerTracker::new();
    let mut rng = SeededDnsRng::new(input.seed);
    let default_cfg = DnsConfig {
        name_servers: vec![global_srv.clone()],
        options: LookupOptions {
            attempts: 1,
            timeout: Duration::from_millis(500),
            trust_ad: input.trust_ad,
            no_aaaa: input.no_aaaa,
            ..Default::default()
        },
        ..Default::default()
    };
    let current = sb_snapshot(default_cfg.clone(), HostsTable::default(), 1);
    let check_cap = |cache: &DnsCache| {
        if cache.len() > max_entries {
            Err(format!(
                "service-binding cache exceeded capacity: {} > {max_entries}",
                cache.len()
            ))
        } else {
            Ok(())
        }
    };

    match input.scenario {
        FuzzServiceBindingScenario::LocalShortCircuits => {
            for host in ["192.0.2.1", "2001:db8::1", "sub.localhost."] {
                let (res, q) = drive_sb_lookup(
                    make_mode(host),
                    deadline,
                    &current,
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                    base_now,
                    qtype,
                    |_, _, _, _| Err("unexpected wire query on local short-circuit".to_owned()),
                )?;
                let ans = res.map_err(|e| format!("short-circuit `{host}` failed: {e}"))?;
                if !ans.is_empty() || q != 0 {
                    return Err(format!("short-circuit `{host}` expected empty/0q: {ans:?}"));
                }
            }
            // Direct `.onion.` rejected with zero wire traffic.
            let (onion_res, q) = drive_sb_lookup(
                make_mode("hidden.onion."),
                deadline,
                &current,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                qtype,
                |_, _, _, _| Err("leaked .onion. query onto wire".to_owned()),
            )?;
            if onion_res.is_ok() || q != 0 {
                return Err(format!("expected .onion. rejection, got {onion_res:?}"));
            }
            // Invalid SVCB scheme name rejected immediately.
            let (bad_res, q) = drive_sb_lookup(
                LookupMode::ServiceBinding {
                    host: "svc.example.test.".to_owned(),
                    port: Some(443),
                    scheme: ServiceBindingScheme::Svcb {
                        scheme: "bad scheme!".to_owned(),
                        default_port: None,
                    },
                },
                deadline,
                &current,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                RecordType::Svcb,
                |_, _, _, _| Err("unexpected wire query for invalid scheme".to_owned()),
            )?;
            if bad_res.is_ok() || q != 0 {
                return Err(format!("expected invalid scheme error, got {bad_res:?}"));
            }
            // `lookup_order = [Files]` skips DNS with zero wire traffic.
            let mut files_cfg = default_cfg.clone();
            files_cfg.options.lookup_order = vec![LookupSource::Files];
            let files_snap = sb_snapshot(files_cfg, HostsTable::default(), 2);
            let (files_res, q) = drive_sb_lookup(
                make_mode("svc.example.test."),
                deadline,
                &files_snap,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                qtype,
                |_, _, _, _| Err("unexpected wire query with Files-only".to_owned()),
            )?;
            if !files_res.is_ok_and(|a| a.is_empty()) || q != 0 {
                return Err("Files-only lookup did not return empty with 0 queries".to_owned());
            }
            // `lookup_order = [Files, Dns]` matching `/etc/hosts` skips DNS.
            let hosts = HostsTable::parse("192.0.2.9 host.example.test\n");
            let mut hd_cfg = default_cfg.clone();
            hd_cfg.options.lookup_order = vec![LookupSource::Files, LookupSource::Dns];
            let hd_snap = sb_snapshot(hd_cfg, hosts, 3);
            let (hd_res, q) = drive_sb_lookup(
                make_mode("host.example.test"),
                deadline,
                &hd_snap,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                qtype,
                |_, _, _, _| Err("unexpected wire query for /etc/hosts match".to_owned()),
            )?;
            if !hd_res.is_ok_and(|a| a.is_empty()) || q != 0 {
                return Err("hosts-matched lookup did not return empty with 0 queries".to_owned());
            }
            // Search list skips `.onion.` suffix and advances past initial NXDOMAIN.
            let mut search_cfg = default_cfg;
            search_cfg.search = vec![
                "onion".to_owned(),
                "first.test".to_owned(),
                "second.test".to_owned(),
            ];
            search_cfg.options.ndots = 2;
            let search_snap = sb_snapshot(search_cfg, HostsTable::default(), 4);
            let (search_res, q) = drive_sb_lookup(
                make_mode("app"),
                deadline,
                &search_snap,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                qtype,
                |qmsg, _, _, _| {
                    let qn = qmsg.questions[0].qname.to_lowercase().to_fqdn();
                    if qn.contains(".onion.") {
                        return Err(format!("search expansion leaked .onion.: {qn}"));
                    }
                    if qn.ends_with(".first.test.") {
                        let zone = enclosing_zone_for(&qmsg.questions[0].qname)?;
                        let soa = make_soa_record(zone, DnsClass::In, 60, 60)?;
                        Ok(Some((
                            Rcode::NxDomain,
                            false,
                            Vec::new(),
                            vec![soa],
                            Vec::new(),
                        )))
                    } else {
                        Ok(Some((
                            Rcode::NoError,
                            true,
                            vec![Record::new(
                                qmsg.questions[0].qname.clone(),
                                DnsClass::In,
                                60,
                                sb_rdata(
                                    input.use_https,
                                    SvcbRecord {
                                        priority: 1,
                                        target_name: Name::root(),
                                        params: vec![SvcParam::Port(443)],
                                    },
                                ),
                            )],
                            Vec::new(),
                            Vec::new(),
                        )))
                    }
                },
            )?;
            let ans = search_res.map_err(|e| format!("search fallback failed: {e}"))?;
            if ans.endpoints.len() != 1 || q != 2 {
                return Err(format!("search fallback unexpected: q={q}, ans={ans:?}"));
            }
        }
        FuzzServiceBindingScenario::DnameAndMultiAliasParams => {
            let mut dname_cfg = default_cfg;
            if input.include_additionals {
                dname_cfg.domain_routes = vec![DomainRoute {
                    domain: "corp.internal".to_owned(),
                    name_servers: vec![route_srv],
                    search_order: None,
                    timeout: None,
                }];
            }
            let snap = sb_snapshot(dname_cfg, HostsTable::default(), 1);
            let host = if input.include_additionals {
                "svc.corp.internal."
            } else {
                "svc.old.example.test."
            };
            let (res, _) = drive_sb_lookup(
                make_mode(host),
                deadline,
                &snap,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                qtype,
                |qmsg, _, _, idx| {
                    let qname = qmsg.questions[0].qname.clone();
                    if idx == 0 {
                        // Answer DNAME synthesis into `alias-rr.example.test.`
                        let owner = if input.include_additionals {
                            sb_name("corp.internal.")?
                        } else {
                            sb_name("old.example.test.")?
                        };
                        let dname_target = sb_name("new.example.test.")?;
                        let synth_target = qname
                            .synthesize_dname_target(&owner, &dname_target)
                            .map_err(|e| format!("synth failed: {e}"))?
                            .ok_or_else(|| "synth returned None for valid DNAME".to_owned())?;
                        let mut answers = vec![
                            Record::new(owner, DnsClass::In, 60, Rdata::Dname(dname_target)),
                            Record::new(
                                qname,
                                DnsClass::In,
                                60,
                                Rdata::Cname(synth_target.clone()),
                            ),
                        ];
                        if !input.loop_back {
                            // Multiple AliasMode records exercise `pick_alias_record_with_prng`.
                            let t1 = sb_name("ep-a.example.test.")?;
                            let t2 = sb_name("ep-b.example.test.")?;
                            answers.push(Record::new(
                                synth_target.clone(),
                                DnsClass::In,
                                60,
                                sb_rdata(input.use_https, SvcbRecord::alias(t1)),
                            ));
                            answers.push(Record::new(
                                synth_target,
                                DnsClass::In,
                                60,
                                sb_rdata(input.use_https, SvcbRecord::alias(t2)),
                            ));
                        }
                        Ok(Some((
                            Rcode::NoError,
                            true,
                            answers,
                            Vec::new(),
                            Vec::new(),
                        )))
                    } else {
                        // Equal-priority ServiceMode records with every SvcParam + filtered `.onion.`
                        let ans = vec![
                            Record::new(
                                qname.clone(),
                                DnsClass::In,
                                60,
                                sb_rdata(
                                    input.use_https,
                                    sb_all_params_record(sb_name("edge1.example.test.")?, 1),
                                ),
                            ),
                            Record::new(
                                qname.clone(),
                                DnsClass::In,
                                60,
                                sb_rdata(
                                    input.use_https,
                                    sb_all_params_record(sb_name("edge2.example.test.")?, 1),
                                ),
                            ),
                            Record::new(
                                qname,
                                DnsClass::In,
                                60,
                                sb_rdata(
                                    input.use_https,
                                    SvcbRecord {
                                        priority: 1,
                                        target_name: sb_name("blocked.onion.")?,
                                        params: vec![SvcParam::Port(443)],
                                    },
                                ),
                            ),
                        ];
                        Ok(Some((Rcode::NoError, true, ans, Vec::new(), Vec::new())))
                    }
                },
            )?;
            let ans = res.map_err(|e| format!("DnameAndMultiAliasParams failed: {e}"))?;
            verify_service_binding_answer(&ans, input.trust_ad, input.no_aaaa)?;
            if ans.endpoints.len() != 2 {
                return Err(format!(
                    "expected 2 non-.onion. ServiceMode endpoints, got {:?}",
                    ans.endpoints
                ));
            }
        }
        FuzzServiceBindingScenario::SpecialTargetsAndErrors => {
            let sub = input.alias_hops % 6;
            let (res, _) = drive_sb_lookup(
                make_mode("svc.example.test."),
                deadline,
                &current,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                qtype,
                |qmsg, _, _, idx| {
                    let qname = qmsg.questions[0].qname.clone();
                    match sub {
                        0 => Ok(Some((
                            Rcode::NoError,
                            false,
                            vec![Record::new(
                                qname,
                                DnsClass::In,
                                60,
                                sb_rdata(
                                    input.use_https,
                                    SvcbRecord::alias(sb_name("secret.onion.")?),
                                ),
                            )],
                            Vec::new(),
                            Vec::new(),
                        ))),
                        1 => Ok(Some((
                            Rcode::NoError,
                            false,
                            vec![Record::new(
                                qname,
                                DnsClass::In,
                                60,
                                sb_rdata(
                                    input.use_https,
                                    SvcbRecord::alias(sb_name("svc.localhost.")?),
                                ),
                            )],
                            Vec::new(),
                            Vec::new(),
                        ))),
                        2 => {
                            // CNAME -> `.` root (hard error at alias_hops=0, fallback at >0).
                            if input.loop_back && idx == 0 {
                                Ok(Some((
                                    Rcode::NoError,
                                    false,
                                    vec![Record::new(
                                        qname,
                                        DnsClass::In,
                                        60,
                                        sb_rdata(
                                            input.use_https,
                                            SvcbRecord::alias(sb_name("mid.example.test.")?),
                                        ),
                                    )],
                                    Vec::new(),
                                    Vec::new(),
                                )))
                            } else {
                                Ok(Some((
                                    Rcode::NoError,
                                    false,
                                    vec![Record::new(
                                        qname,
                                        DnsClass::In,
                                        60,
                                        Rdata::Cname(Name::root()),
                                    )],
                                    Vec::new(),
                                    Vec::new(),
                                )))
                            }
                        }
                        3 => Ok(Some((
                            Rcode::NoError,
                            false,
                            vec![
                                Record::new(
                                    qname.clone(),
                                    DnsClass::In,
                                    60,
                                    Rdata::Cname(sb_name("c.example.test.")?),
                                ),
                                Record::new(
                                    qname,
                                    DnsClass::In,
                                    60,
                                    sb_rdata(
                                        input.use_https,
                                        SvcbRecord {
                                            priority: 1,
                                            target_name: Name::root(),
                                            params: Vec::new(),
                                        },
                                    ),
                                ),
                            ],
                            Vec::new(),
                            Vec::new(),
                        ))),
                        4 => Ok(Some((
                            Rcode::ServFail,
                            false,
                            vec![Record::new(
                                qname,
                                DnsClass::In,
                                60,
                                Rdata::Unknown {
                                    rtype: qtype,
                                    data: vec![0x00, 0x01],
                                },
                            )],
                            Vec::new(),
                            Vec::new(),
                        ))),
                        _ => {
                            // Split CNAME referral without SOA continuing to hop 2.
                            if idx == 0 {
                                Ok(Some((
                                    Rcode::NoError,
                                    false,
                                    vec![Record::new(
                                        qname,
                                        DnsClass::In,
                                        60,
                                        Rdata::Cname(sb_name("next.example.test.")?),
                                    )],
                                    Vec::new(),
                                    Vec::new(),
                                )))
                            } else {
                                Ok(Some((
                                    Rcode::ServFail,
                                    false,
                                    Vec::new(),
                                    Vec::new(),
                                    Vec::new(),
                                )))
                            }
                        }
                    }
                },
            )?;
            match sub {
                0 | 3 | 4 | 5 => {
                    if res.is_ok() {
                        return Err(format!("sub={sub} expected error, got {res:?}"));
                    }
                }
                1 => {
                    let ans = res.map_err(|e| format!("alias->localhost failed: {e}"))?;
                    if ans.alias_target.as_deref() != Some("svc.localhost.") {
                        return Err(format!("alias->localhost wrong target: {ans:?}"));
                    }
                }
                _ => {
                    if input.loop_back {
                        let ans = res.map_err(|e| format!("alias+cname-root failed: {e}"))?;
                        if !ans.is_empty() {
                            return Err(format!("expected empty fallback, got {ans:?}"));
                        }
                    } else if res.is_ok() {
                        return Err("cname-root at alias_hops=0 must error".to_owned());
                    }
                }
            }
        }
        FuzzServiceBindingScenario::StagedAdditionalChainAndWarmCache => {
            let reject_kind = input.alias_hops % 5;
            let hop1 = sb_name("stage1.example.test.")?;
            let hop2 = sb_name("stage2.example.test.")?;
            let hop3 = sb_name("stage3.example.test.")?;
            let route_target = sb_name("outside.corp.internal.")?;
            let mut cfg = default_cfg;
            cfg.domain_routes = vec![DomainRoute {
                domain: "corp.internal".to_owned(),
                name_servers: vec![route_srv],
                search_order: None,
                timeout: None,
            }];
            let snap = sb_snapshot(cfg, HostsTable::default(), 1);
            if reject_kind == 4 {
                // Pre-cache a fresh Answer-rank record at hop1 so staged Additional defers.
                let _ = cache.insert_positive(
                    CacheKey::global(hop1.clone(), qtype),
                    PositiveEntryInput {
                        records: vec![Record::new(
                            hop1.clone(),
                            DnsClass::In,
                            120,
                            sb_rdata(
                                input.use_https,
                                SvcbRecord {
                                    priority: 1,
                                    target_name: Name::root(),
                                    params: vec![SvcParam::Port(9443)],
                                },
                            ),
                        )],
                        chain_min_ttl: None,
                        meta: CacheEntryMeta {
                            responder: global_srv.addr,
                            trust_negative_responses: true,
                            authenticated_data: false,
                        },
                    },
                    base_now,
                );
            }
            for pass in 0..2 {
                let (res, q) = drive_sb_lookup(
                    make_mode("svc.example.test."),
                    deadline,
                    &snap,
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                    base_now,
                    qtype,
                    |qmsg, _, _, _| {
                        let qn = qmsg.questions[0].qname.clone();
                        let qn_lc = qn.to_lowercase().to_fqdn();
                        if qn_lc == "svc.example.test." || qn_lc.ends_with(".svc.example.test.") {
                            let ans = vec![Record::new(
                                qn,
                                DnsClass::In,
                                60,
                                sb_rdata(input.use_https, SvcbRecord::alias(hop1.clone())),
                            )];
                            let add = match reject_kind {
                                0 => vec![
                                    Record::new(
                                        hop1.clone(),
                                        DnsClass::In,
                                        60,
                                        Rdata::Cname(hop2.clone()),
                                    ),
                                    Record::new(
                                        hop2.clone(),
                                        DnsClass::In,
                                        60,
                                        sb_rdata(input.use_https, SvcbRecord::alias(hop3.clone())),
                                    ),
                                    Record::new(
                                        hop3.clone(),
                                        DnsClass::In,
                                        60,
                                        sb_rdata(
                                            input.use_https,
                                            SvcbRecord {
                                                priority: 1,
                                                target_name: Name::root(),
                                                params: vec![SvcParam::Port(8443)],
                                            },
                                        ),
                                    ),
                                    Record::new(
                                        hop3.clone(),
                                        DnsClass::In,
                                        60,
                                        Rdata::A(Ipv4Addr::new(192, 0, 2, 33)),
                                    ),
                                    Record::new(
                                        hop3.clone(),
                                        DnsClass::In,
                                        60,
                                        Rdata::Aaaa(Ipv6Addr::new(
                                            0x2001, 0x0db8, 0, 0, 0, 0, 0, 33,
                                        )),
                                    ),
                                ],
                                1 => vec![Record::new(
                                    hop1.clone(),
                                    DnsClass::In,
                                    60,
                                    sb_rdata(input.use_https, SvcbRecord::alias(Name::root())),
                                )],
                                2 => vec![Record::new(
                                    hop1.clone(),
                                    DnsClass::In,
                                    60,
                                    Rdata::Cname(hop1.clone()),
                                )],
                                3 => vec![Record::new(
                                    hop1.clone(),
                                    DnsClass::In,
                                    60,
                                    sb_rdata(
                                        input.use_https,
                                        SvcbRecord::alias(route_target.clone()),
                                    ),
                                )],
                                _ => vec![Record::new(
                                    hop1.clone(),
                                    DnsClass::In,
                                    60,
                                    sb_rdata(
                                        input.use_https,
                                        SvcbRecord {
                                            priority: 1,
                                            target_name: Name::root(),
                                            params: vec![SvcParam::Port(1234)],
                                        },
                                    ),
                                )],
                            };
                            Ok(Some((Rcode::NoError, input.trust_ad, ans, Vec::new(), add)))
                        } else {
                            Ok(Some((
                                Rcode::NoError,
                                input.trust_ad,
                                vec![Record::new(
                                    qn,
                                    DnsClass::In,
                                    60,
                                    sb_rdata(
                                        input.use_https,
                                        SvcbRecord {
                                            priority: 1,
                                            target_name: Name::root(),
                                            params: vec![SvcParam::Port(443)],
                                        },
                                    ),
                                )],
                                Vec::new(),
                                Vec::new(),
                            )))
                        }
                    },
                )?;
                let ans = res.map_err(|e| format!("staged Additional failed: {e}"))?;
                verify_service_binding_answer(&ans, input.trust_ad, input.no_aaaa)?;
                if reject_kind == 0
                    && (pass == 0 || max_entries >= 6)
                    && ans.endpoints.first().and_then(|e| e.port) != Some(8443)
                {
                    return Err(format!("staged Additional pass={pass} mismatch: {ans:?}"));
                }
                if reject_kind == 0 && (pass == 0 || max_entries >= 6) && ans.authenticated_data {
                    return Err("unvalidated Additional records must clear AD".to_owned());
                }
                if reject_kind == 4
                    && max_entries > 0
                    && ans.endpoints.first().and_then(|e| e.port) != Some(9443)
                {
                    return Err(format!("Answer-rank conflict bypassed: {ans:?}"));
                }
                if reject_kind == 0 && pass == 1 && max_entries >= 6 && q != 0 {
                    return Err(format!(
                        "expected warm staged cached Additional hit, sent {q} queries"
                    ));
                }
            }
        }
        FuzzServiceBindingScenario::AdditionalGlueCnameAndConflicts => {
            let edge = sb_name("edge.example.test.")?;
            let glue1 = sb_name("glue1.example.test.")?;
            let glue2 = sb_name("glue2.example.test.")?;
            let alias = sb_name("alias.example.test.")?;
            let canon = sb_name("canon.example.test.")?;
            let ttl = if input.loop_back { 0 } else { 60 };
            if input.alias_hops % 2 == 1 {
                // Pre-cache Answer-rank negative for AAAA so A resolves from Additional glue.
                let zone = sb_name("example.test.")?;
                let soa = make_soa_record(zone, DnsClass::In, 60, 60)?;
                let _ = cache.insert_negative(
                    CacheKey::global(glue2.clone(), RecordType::Aaaa),
                    NegativeEntryInput {
                        kind: NegativeKind::NoData,
                        target_name: &glue2,
                        soa_record: Some(&soa),
                        chain_min_ttl: None,
                        meta: CacheEntryMeta {
                            responder: global_srv.addr,
                            trust_negative_responses: true,
                            authenticated_data: false,
                        },
                    },
                    base_now,
                );
            }
            let (res, _) = drive_sb_lookup(
                make_mode("svc.example.test."),
                deadline,
                &current,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                qtype,
                |qmsg, _, _, idx| {
                    let qn = qmsg.questions[0].qname.clone();
                    if input.include_additionals {
                        // Answer AliasMode -> Answer CNAME -> NODATA with direct Additional glue (`alias_bridge`).
                        if idx == 0 {
                            Ok(Some((
                                Rcode::NoError,
                                true,
                                vec![Record::new(
                                    qn,
                                    DnsClass::In,
                                    ttl,
                                    sb_rdata(input.use_https, SvcbRecord::alias(alias.clone())),
                                )],
                                Vec::new(),
                                Vec::new(),
                            )))
                        } else {
                            let zone = sb_name("example.test.")?;
                            let soa = make_soa_record(zone, DnsClass::In, 60, 60)?;
                            Ok(Some((
                                Rcode::NoError,
                                true,
                                vec![Record::new(
                                    alias.clone(),
                                    DnsClass::In,
                                    ttl,
                                    Rdata::Cname(canon.clone()),
                                )],
                                vec![soa],
                                vec![
                                    Record::new(
                                        canon.clone(),
                                        DnsClass::In,
                                        ttl,
                                        Rdata::A(Ipv4Addr::new(192, 0, 2, 88)),
                                    ),
                                    Record::new(
                                        canon.clone(),
                                        DnsClass::In,
                                        ttl,
                                        Rdata::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                                    ),
                                ],
                            )))
                        }
                    } else {
                        // ServiceMode target -> Additional CNAME chain -> AAAA (fe80:: filtered) + A,
                        // plus >32 extra targets to exercise budget/cap guards.
                        let mut add = vec![
                            Record::new(
                                edge.clone(),
                                DnsClass::In,
                                ttl,
                                Rdata::Cname(glue1.clone()),
                            ),
                            Record::new(
                                glue1.clone(),
                                DnsClass::In,
                                ttl,
                                Rdata::Cname(glue2.clone()),
                            ),
                            Record::new(
                                glue2.clone(),
                                DnsClass::In,
                                ttl,
                                Rdata::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                            ),
                            Record::new(
                                glue2.clone(),
                                DnsClass::In,
                                ttl,
                                Rdata::Aaaa(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 99)),
                            ),
                            Record::new(
                                glue2.clone(),
                                DnsClass::In,
                                ttl,
                                Rdata::A(Ipv4Addr::new(192, 0, 2, 99)),
                            ),
                        ];
                        let mut ans = vec![Record::new(
                            qn,
                            DnsClass::In,
                            ttl,
                            sb_rdata(
                                input.use_https,
                                SvcbRecord {
                                    priority: 1,
                                    target_name: edge.clone(),
                                    params: Vec::new(),
                                },
                            ),
                        )];
                        if input.alias_hops >= 4 {
                            for i in 0..34u16 {
                                let extra = sb_name(&format!("extra-{i}.example.test."))?;
                                ans.push(Record::new(
                                    qmsg.questions[0].qname.clone(),
                                    DnsClass::In,
                                    ttl,
                                    sb_rdata(
                                        input.use_https,
                                        SvcbRecord {
                                            priority: i + 2,
                                            target_name: extra.clone(),
                                            params: Vec::new(),
                                        },
                                    ),
                                ));
                                add.push(Record::new(
                                    extra,
                                    DnsClass::In,
                                    ttl,
                                    Rdata::A(Ipv4Addr::new(203, 0, 113, (i % 250) as u8)),
                                ));
                            }
                        }
                        Ok(Some((Rcode::NoError, false, ans, Vec::new(), add)))
                    }
                },
            )?;
            let ans = res.map_err(|e| format!("AdditionalGlueCnameAndConflicts failed: {e}"))?;
            verify_service_binding_answer(&ans, input.trust_ad, input.no_aaaa)?;
            for ips in ans.additional_addresses.values() {
                if ips
                    .iter()
                    .any(|ip| matches!(ip, IpAddr::V6(v6) if is_ipv6_link_local(*v6)))
                {
                    return Err("link-local fe80:: leaked into additional_addresses".to_owned());
                }
            }
        }
        FuzzServiceBindingScenario::UntrustedAndNoSoaNegatives => {
            let sub = input.alias_hops % 3;
            let mut cfg = default_cfg;
            cfg.name_servers = vec![
                NameServer::udp(global_srv.addr)
                    .map_err(|e| format!("srv build failed: {e}"))?
                    .with_trust_negative_responses(sub != 0),
            ];
            let snap = sb_snapshot(cfg, HostsTable::default(), 1);
            let target = sb_name("dead.example.test.")?;
            for pass in 0..2 {
                let (res, q) = drive_sb_lookup(
                    make_mode("svc.example.test."),
                    deadline,
                    &snap,
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                    base_now,
                    qtype,
                    |qmsg, _, _, idx| {
                        let qn = qmsg.questions[0].qname.clone();
                        match sub {
                            0 | 1 => Ok(Some((
                                Rcode::NoError,
                                true,
                                Vec::new(),
                                Vec::new(),
                                Vec::new(),
                            ))),
                            _ => {
                                if idx == 0 {
                                    Ok(Some((
                                        Rcode::NoError,
                                        true,
                                        vec![Record::new(
                                            qn,
                                            DnsClass::In,
                                            60,
                                            sb_rdata(
                                                input.use_https,
                                                SvcbRecord::alias(target.clone()),
                                            ),
                                        )],
                                        Vec::new(),
                                        vec![Record::new(
                                            target.clone(),
                                            DnsClass::In,
                                            60,
                                            Rdata::A(Ipv4Addr::new(192, 0, 2, 123)),
                                        )],
                                    )))
                                } else {
                                    let zone = sb_name("example.test.")?;
                                    let soa = make_soa_record(zone, DnsClass::In, 60, 60)?;
                                    Ok(Some((
                                        Rcode::NxDomain,
                                        true,
                                        Vec::new(),
                                        vec![soa],
                                        Vec::new(),
                                    )))
                                }
                            }
                        }
                    },
                )?;
                let ans = res.map_err(|e| format!("UntrustedAndNoSoaNegatives failed: {e}"))?;
                verify_service_binding_answer(&ans, input.trust_ad, input.no_aaaa)?;
                if sub == 0 {
                    if ans.valid_until.is_some() || ans.authenticated_data || (pass == 1 && q == 0)
                    {
                        return Err(format!(
                            "untrusted negative cached or claimed AD: {ans:?} q={q}"
                        ));
                    }
                } else if sub == 1 {
                    if ans.valid_until.is_some() || ans.authenticated_data {
                        return Err(format!("SOA-less negative fabricated expiry/AD: {ans:?}"));
                    }
                } else if ans.alias_target.as_deref() != Some("dead.example.test.")
                    || !ans.additional_addresses.is_empty()
                {
                    return Err(format!(
                        "AliasMode->NXDOMAIN lost alias_target or kept glue: {ans:?}"
                    ));
                }
            }
        }
        FuzzServiceBindingScenario::ServeStaleFallback => {
            let sub = input.alias_hops % 6;
            let host = "svc.example.test.";
            let qname = if input.use_https && input.port == 443 {
                sb_name("svc.example.test.")?
            } else if input.use_https {
                sb_name(&format!("_{}._https.svc.example.test.", input.port))?
            } else if input.port == 53 {
                sb_name("_dns.svc.example.test.")?
            } else {
                sb_name(&format!("_{}._dns.svc.example.test.", input.port))?
            };
            let meta = CacheEntryMeta {
                responder: global_srv.addr,
                trust_negative_responses: true,
                authenticated_data: true,
            };
            let mut stale_cache = DnsCache::with_generation(
                DnsCacheConfig::default()
                    .with_max_entries(16)
                    .with_stale_grace(Duration::from_secs(60)),
                1,
            );
            let target = sb_name("target.example.test.")?;
            match sub {
                0 => {
                    let _ = stale_cache.insert_positive(
                        CacheKey::global(qname.clone(), qtype),
                        PositiveEntryInput {
                            records: vec![Record::new(
                                qname,
                                DnsClass::In,
                                5,
                                sb_rdata(
                                    input.use_https,
                                    SvcbRecord {
                                        priority: 1,
                                        target_name: Name::root(),
                                        params: vec![SvcParam::Port(443)],
                                    },
                                ),
                            )],
                            chain_min_ttl: None,
                            meta,
                        },
                        base_now,
                    );
                }
                1 => {
                    let _ = stale_cache.insert_positive(
                        CacheKey::global(qname.clone(), qtype),
                        PositiveEntryInput {
                            records: vec![Record::new(
                                qname,
                                DnsClass::In,
                                5,
                                sb_rdata(input.use_https, SvcbRecord::alias(target.clone())),
                            )],
                            chain_min_ttl: None,
                            meta,
                        },
                        base_now,
                    );
                    let _ = stale_cache.insert_positive(
                        CacheKey::global(target.clone(), qtype),
                        PositiveEntryInput {
                            records: vec![Record::new(
                                target,
                                DnsClass::In,
                                5,
                                sb_rdata(
                                    input.use_https,
                                    SvcbRecord {
                                        priority: 1,
                                        target_name: Name::root(),
                                        params: vec![SvcParam::Port(8443)],
                                    },
                                ),
                            )],
                            chain_min_ttl: None,
                            meta,
                        },
                        base_now,
                    );
                }
                2 => {
                    let _ = stale_cache.insert_positive(
                        CacheKey::global(qname.clone(), qtype),
                        PositiveEntryInput {
                            records: vec![Record::new(
                                qname,
                                DnsClass::In,
                                5,
                                sb_rdata(input.use_https, SvcbRecord::alias(Name::root())),
                            )],
                            chain_min_ttl: None,
                            meta,
                        },
                        base_now,
                    );
                }
                3 => {
                    let _ = stale_cache.insert_positive(
                        CacheKey::global(qname.clone(), RecordType::Cname),
                        PositiveEntryInput {
                            records: vec![Record::new(
                                qname,
                                DnsClass::In,
                                5,
                                Rdata::Cname(target.clone()),
                            )],
                            chain_min_ttl: None,
                            meta,
                        },
                        base_now,
                    );
                    let _ = stale_cache.insert_positive(
                        CacheKey::global(target.clone(), qtype),
                        PositiveEntryInput {
                            records: vec![Record::new(
                                target,
                                DnsClass::In,
                                5,
                                sb_rdata(
                                    input.use_https,
                                    SvcbRecord {
                                        priority: 1,
                                        target_name: Name::root(),
                                        params: vec![SvcParam::Port(443)],
                                    },
                                ),
                            )],
                            chain_min_ttl: None,
                            meta,
                        },
                        base_now,
                    );
                }
                4 => {
                    let _ = stale_cache.insert_positive(
                        CacheKey::global(qname.clone(), qtype),
                        PositiveEntryInput {
                            records: vec![Record::new(
                                qname,
                                DnsClass::In,
                                5,
                                sb_rdata(
                                    input.use_https,
                                    SvcbRecord::alias(sb_name("sub.localhost.")?),
                                ),
                            )],
                            chain_min_ttl: None,
                            meta,
                        },
                        base_now,
                    );
                }
                _ => {
                    // AliasMode stale + fresh trusted negative at target.
                    let _ = stale_cache.insert_positive(
                        CacheKey::global(qname.clone(), qtype),
                        PositiveEntryInput {
                            records: vec![Record::new(
                                qname,
                                DnsClass::In,
                                5,
                                sb_rdata(input.use_https, SvcbRecord::alias(target.clone())),
                            )],
                            chain_min_ttl: None,
                            meta,
                        },
                        base_now,
                    );
                    let zone = sb_name("example.test.")?;
                    let soa = make_soa_record(zone, DnsClass::In, 60, 60)?;
                    let _ = stale_cache.insert_negative(
                        CacheKey::global(target.clone(), qtype),
                        NegativeEntryInput {
                            kind: NegativeKind::NoData,
                            target_name: &target,
                            soa_record: Some(&soa),
                            chain_min_ttl: None,
                            meta,
                        },
                        base_now.saturating_add(Duration::from_secs(10)),
                    );
                }
            }
            let stale_now = base_now.saturating_add(Duration::from_secs(15));
            let (res, _) = drive_sb_lookup(
                make_mode(host),
                Some(stale_now.saturating_add(Duration::from_secs(5))),
                &current,
                &mut stale_cache,
                &mut tracker,
                &mut rng,
                stale_now,
                qtype,
                |_, _, _, _| {
                    Ok(Some((
                        Rcode::ServFail,
                        false,
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                    )))
                },
            )?;
            let ans = res.map_err(|e| format!("serve-stale sub={sub} failed: {e}"))?;
            if ans.authenticated_data || ans.valid_until.is_some() {
                return Err(format!(
                    "serve-stale sub={sub} leaked AD/valid_until: {ans:?}"
                ));
            }
            if sub == 2 && !ans.service_unavailable {
                return Err(format!("serve-stale '.' lost service_unavailable: {ans:?}"));
            }
            // Also exercise overall deadline expiration -> `AioductError::Timeout`.
            if input.loop_back {
                let mut empty_cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(4));
                let (to_res, _) = drive_sb_lookup(
                    make_mode(host),
                    Some(base_now),
                    &current,
                    &mut empty_cache,
                    &mut tracker,
                    &mut rng,
                    base_now,
                    qtype,
                    |_, _, _, _| Ok(None),
                )?;
                if !matches!(to_res, Err(crate::AioductError::Timeout)) {
                    return Err(format!("expected AioductError::Timeout, got {to_res:?}"));
                }
            }
        }
        FuzzServiceBindingScenario::AdditionalCnameLoopAndCrossOrigin => {
            let target = sb_name("ep.example.test.")?;
            let add_c = sb_name("add-c.example.test.")?;
            let final_t = sb_name("final.example.test.")?;
            let other_origin = sb_name("other.example.test.")?;
            let meta = CacheEntryMeta {
                responder: global_srv.addr,
                trust_negative_responses: true,
                authenticated_data: false,
            };
            // Populate Additional-rank CNAME -> A under `other_origin` (cross-origin!).
            let _ = cache.insert_additional_positive(
                CacheKey::global(target.clone(), RecordType::Cname),
                PositiveEntryInput {
                    records: vec![Record::new(
                        target.clone(),
                        DnsClass::In,
                        60,
                        Rdata::Cname(add_c.clone()),
                    )],
                    chain_min_ttl: None,
                    meta,
                },
                &other_origin,
                base_now,
            );
            let _ = cache.insert_additional_positive(
                CacheKey::global(add_c.clone(), RecordType::A),
                PositiveEntryInput {
                    records: vec![Record::new(
                        add_c.clone(),
                        DnsClass::In,
                        60,
                        Rdata::A(Ipv4Addr::new(203, 0, 113, 200)),
                    )],
                    chain_min_ttl: None,
                    meta,
                },
                &other_origin,
                base_now,
            );
            let bad_dest = match input.alias_hops % 4 {
                0 => sb_name("bad.onion.")?,
                1 => sb_name("bad.localhost.")?,
                2 => Name::root(),
                _ => target.clone(), // loop back
            };
            let (res, _) = drive_sb_lookup(
                make_mode("svc.example.test."),
                deadline,
                &current,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                qtype,
                |qmsg, _, _, _| {
                    let qn = qmsg.questions[0].qname.clone();
                    let add = if input.include_additionals {
                        vec![
                            Record::new(
                                target.clone(),
                                DnsClass::In,
                                60,
                                Rdata::Cname(bad_dest.clone()),
                            ),
                            Record::new(
                                final_t.clone(),
                                DnsClass::In,
                                60,
                                Rdata::A(Ipv4Addr::new(192, 0, 2, 201)),
                            ),
                        ]
                    } else {
                        vec![
                            Record::new(
                                target.clone(),
                                DnsClass::In,
                                60,
                                Rdata::Cname(add_c.clone()),
                            ),
                            Record::new(
                                add_c.clone(),
                                DnsClass::In,
                                60,
                                Rdata::A(Ipv4Addr::new(192, 0, 2, 202)),
                            ),
                        ]
                    };
                    Ok(Some((
                        Rcode::NoError,
                        false,
                        vec![Record::new(
                            qn,
                            DnsClass::In,
                            60,
                            sb_rdata(
                                input.use_https,
                                SvcbRecord {
                                    priority: 1,
                                    target_name: target.clone(),
                                    params: Vec::new(),
                                },
                            ),
                        )],
                        Vec::new(),
                        add,
                    )))
                },
            )?;
            let ans = res.map_err(|e| format!("AdditionalCnameLoopAndCrossOrigin failed: {e}"))?;
            verify_service_binding_answer(&ans, input.trust_ad, input.no_aaaa)?;
            if ans
                .additional_addresses_for("ep.example.test.")
                .contains(&IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200)))
            {
                return Err("cross-origin Additional CNAME/A leaked into answer".to_owned());
            }
        }
        _ => {}
    }

    check_cap(&cache)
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
    let first_action = machine.start(&mut tracker, &mut rng, LookupTime::same(now));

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
    let mut fallback_negative_query: Option<FallbackQueryTrack> = None;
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
                            fallback_negative_query.as_ref(),
                            cfg.use_0x20,
                        )?;
                    }
                    // Late events after completion must be ignored.
                    if machine
                        .handle_event(
                            ExchangeEvent::Timeout {
                                now: LookupTime::same(now),
                            },
                            &mut tracker,
                            &mut rng,
                        )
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
                    verify_outbound_query(
                        &decoded_query,
                        &packet,
                        &transport,
                        &qname,
                        qtype,
                        &cfg,
                    )?;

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
                        ExchangeEvent::Timeout {
                            now: LookupTime::same(now),
                        },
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
                            now: LookupTime::same(now),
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
                                            now: LookupTime::same(now),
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
                            now: LookupTime::same(now),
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
                        if !expired_at_now
                            && !*forged_ip
                            && !*wrong_transport
                            && let Ok(msg) = decode_message_resilient(wire, WireMode::Unicast)
                            && response_matches_for_mode(
                                &cur.query,
                                &msg,
                                enforce_0x20_for_transport(cfg.use_0x20, &cur.transport),
                            )
                        {
                            let is_doq_forbidden_keepalive =
                                matches!(cur.transport, QueryTransport::DoQ { .. })
                                    && msg.has_edns_tcp_keepalive();
                            let eff_rcode = msg.rcode();
                            let is_edns_retry = !is_doq_forbidden_keepalive
                                && cur.edns0_used
                                && !cur.edns0_retried
                                && !matches!(cur.transport, QueryTransport::DoQ { .. })
                                && matches!(
                                    eff_rcode,
                                    Rcode::FormErr | Rcode::BadVers | Rcode::NotImp
                                );
                            let is_tc_fallback = !is_doq_forbidden_keepalive
                                && matches!(eff_rcode, Rcode::NoError | Rcode::NxDomain)
                                && msg.header.tc
                                && cur.transport == QueryTransport::Udp
                                && !cur.tcp_fallback_used;
                            if is_edns_retry || is_tc_fallback {
                                next_is_same_attempt_retry = true;
                            } else if !is_doq_forbidden_keepalive
                                && !cur.server.trust_negative_responses
                                && !msg.header.tc
                                && matches!(eff_rcode, Rcode::NoError | Rcode::NxDomain)
                                && is_negative_msg(&msg, &qname, qtype, DnsClass::In)
                            {
                                maybe_record_fallback_negative(
                                    &mut fallback_negative_query,
                                    &cur.server,
                                    &cur.query,
                                    &cur.transport,
                                    cur.edns0_used,
                                );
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
                            now: LookupTime::same(now),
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
                                let valid_fallback = response_matches_fallback(
                                    resp,
                                    fallback_negative_query.as_ref(),
                                    cfg.use_0x20,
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

                    // Verify EDNS0 downgrade invariant (suppressed on DoQ per RFC 9250 §5.4).
                    if cur.edns0_used
                        && !cur.edns0_retried
                        && !matches!(cur.transport, QueryTransport::DoQ { .. })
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
                            let valid_fallback = response_matches_fallback(
                                resp,
                                fallback_negative_query.as_ref(),
                                cfg.use_0x20,
                            );
                            if !valid_fallback {
                                return Err(
                                    "ExchangeMachine accepted TC=1 response over stream/post-fallback"
                                        .to_owned(),
                                );
                            }
                        }
                    } else if is_untrusted_negative_candidate {
                        maybe_record_fallback_negative(
                            &mut fallback_negative_query,
                            &cur.server,
                            &cur.query,
                            &cur.transport,
                            cur.edns0_used,
                        );
                    }

                    pending_action = Some(next);
                }
            }
        } else {
            // Script exhausted: advance to attempt deadline and deliver Timeout.
            now = cur.deadline.max(now);
            match machine.handle_event(
                ExchangeEvent::Timeout {
                    now: LookupTime::same(now),
                },
                &mut tracker,
                &mut rng,
            ) {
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
            now: LookupTime::same(start_now),
        },
        cache,
        tracker,
        rng,
        FUZZ_WALL_TIME,
    );
    if machine.poll_action().is_some() {
        return Err("LookupMachine emitted action before start()".to_owned());
    }

    machine.start(
        cache,
        tracker,
        rng,
        LookupTime::same(start_now),
        FUZZ_WALL_TIME,
    );
    // Duplicate start() must be a safe no-op.
    machine.start(
        cache,
        tracker,
        rng,
        LookupTime::same(start_now),
        FUZZ_WALL_TIME,
    );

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
            machine.handle_event(
                LookupEvent::DeadlineExpired { now },
                cache,
                tracker,
                rng,
                FUZZ_WALL_TIME,
            );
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
                    now: LookupTime::same(now),
                },
                cache,
                tracker,
                rng,
                FUZZ_WALL_TIME,
            );
            machine.handle_event(
                LookupEvent::RouteProbed {
                    id: RouteProbeId(max_probe_id_seen.saturating_add(77)),
                    sources: &[],
                    now: LookupTime::same(now),
                },
                cache,
                tracker,
                rng,
                FUZZ_WALL_TIME,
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
                machine.handle_event(
                    LookupEvent::DeadlineExpired { now },
                    cache,
                    tracker,
                    rng,
                    FUZZ_WALL_TIME,
                );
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
                        now: LookupTime::same(now),
                    },
                    cache,
                    tracker,
                    rng,
                    FUZZ_WALL_TIME,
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
                        LookupEvent::ExchangeTimeout {
                            id: chosen_id,
                            now: LookupTime::same(now),
                        },
                        cache,
                        tracker,
                        rng,
                        FUZZ_WALL_TIME,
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
                            FUZZ_WALL_TIME,
                        );
                    } else {
                        now = active_q.deadline.max(now);
                        machine.handle_event(
                            LookupEvent::ExchangeTimeout {
                                id: chosen_id,
                                now: LookupTime::same(now),
                            },
                            cache,
                            tracker,
                            rng,
                            FUZZ_WALL_TIME,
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
                            now: LookupTime::same(now),
                        },
                        cache,
                        tracker,
                        rng,
                        FUZZ_WALL_TIME,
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
                            now: LookupTime::same(now),
                        },
                        cache,
                        tracker,
                        rng,
                        FUZZ_WALL_TIME,
                    );
                    if machine.is_exchange_active(chosen_id) {
                        now = active_q.deadline.max(now);
                        machine.handle_event(
                            LookupEvent::ExchangeTimeout {
                                id: chosen_id,
                                now: LookupTime::same(now),
                            },
                            cache,
                            tracker,
                            rng,
                            FUZZ_WALL_TIME,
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
                            now: LookupTime::same(now),
                        },
                        cache,
                        tracker,
                        rng,
                        FUZZ_WALL_TIME,
                    );
                    if machine.is_exchange_active(chosen_id) {
                        now = active_q.deadline.max(now);
                        machine.handle_event(
                            LookupEvent::ExchangeTimeout {
                                id: chosen_id,
                                now: LookupTime::same(now),
                            },
                            cache,
                            tracker,
                            rng,
                            FUZZ_WALL_TIME,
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
                            now: LookupTime::same(now),
                        },
                        cache,
                        tracker,
                        rng,
                        FUZZ_WALL_TIME,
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
                            LookupEvent::ExchangeTimeout {
                                id: chosen_id,
                                now: LookupTime::same(now),
                            },
                            cache,
                            tracker,
                            rng,
                            FUZZ_WALL_TIME,
                        );
                    }
                }
            }
        } else if let Some(next_dl) = machine.next_deadline() {
            now = next_dl.max(now);
            machine.handle_event(
                LookupEvent::DeadlineExpired { now },
                cache,
                tracker,
                rng,
                FUZZ_WALL_TIME,
            );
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
        FuzzServerProtocol::DoH3 => NameServerProtocol::DoH3 {
            endpoint: Arc::new(
                parse_doh_endpoint_url("https://dns.example.test/dns-query")
                    .map_err(|err| format!("static DoH3 endpoint failed: {err}"))?,
            ),
        },
        FuzzServerProtocol::DoQ => NameServerProtocol::DoQ {
            tls_server_name: Arc::new(
                parse_tls_server_name("dns.example.test")
                    .map_err(|err| format!("static DoQ SNI failed: {err}"))?,
            ),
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
    packet: &[u8],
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
    if matches!(transport, QueryTransport::DoQ { .. }) {
        let Some(opt) = &query.edns else {
            return Err(
                "outbound DoQ query omitted mandatory EDNS(0) OPT record (RFC 9250 §5.4)"
                    .to_owned(),
            );
        };
        if query.has_edns_tcp_keepalive() {
            return Err(
                "outbound DoQ query included forbidden edns-tcp-keepalive (RFC 9250 §5.5.2)"
                    .to_owned(),
            );
        }
        let pad_opts: Vec<_> = opt
            .options
            .iter()
            .filter(|o| o.code == EDNS_OPT_PADDING)
            .collect();
        if pad_opts.len() != 1 {
            return Err(format!(
                "outbound DoQ query must carry exactly one EDNS(0) Padding option, found {}",
                pad_opts.len()
            ));
        }
        if opt.options.last().map(|o| o.code) != Some(EDNS_OPT_PADDING) {
            return Err(
                "outbound DoQ query Padding option must be last EDNS(0) option (RFC 8467 §3)"
                    .to_owned(),
            );
        }
        if !pad_opts[0].data.iter().all(|&b| b == 0) {
            return Err("outbound DoQ query Padding option contained non-zero octets".to_owned());
        }
        if packet.len() <= MAX_DNS_MESSAGE_LEN
            && !packet.len().is_multiple_of(DOQ_QUERY_PADDING_BLOCK_SIZE)
        {
            return Err(format!(
                "outbound DoQ query length {} is not a {}-octet multiple (RFC 8467 §4.1)",
                packet.len(),
                DOQ_QUERY_PADDING_BLOCK_SIZE
            ));
        }
    } else if matches!(
        transport,
        QueryTransport::Udp | QueryTransport::Tcp | QueryTransport::Mdns
    ) && query
        .edns
        .as_ref()
        .is_some_and(|opt| opt.has_option(EDNS_OPT_PADDING))
    {
        return Err(
            "plaintext DNS query included forbidden EDNS(0) Padding option (RFC 7830 §6)"
                .to_owned(),
        );
    }
    Ok(())
}

struct FallbackQueryTrack {
    server: NameServer,
    query: Message,
    transport: QueryTransport,
    edns0_used: bool,
}

fn maybe_record_fallback_negative(
    slot: &mut Option<FallbackQueryTrack>,
    server: &NameServer,
    query: &Message,
    transport: &QueryTransport,
    edns0_used: bool,
) {
    let should_store = slot
        .as_ref()
        .is_none_or(|existing| !existing.server.is_encrypted() && server.is_encrypted());
    if should_store {
        *slot = Some(FallbackQueryTrack {
            server: server.clone(),
            query: query.clone(),
            transport: transport.clone(),
            edns0_used,
        });
    }
}

fn response_matches_fallback(
    resp: &super::exchange::ExchangeResponse,
    fallback: Option<&FallbackQueryTrack>,
    use_0x20: bool,
) -> bool {
    !resp.server.trust_negative_responses
        && fallback.is_some_and(|fb| {
            resp.server == fb.server
                && response_matches_for_mode(
                    &fb.query,
                    &resp.message,
                    enforce_0x20_for_transport(use_0x20, &fb.transport),
                )
                && resp.used_tcp == (fb.transport == QueryTransport::Tcp)
                && resp.edns0_used == fb.edns0_used
        })
}

fn verify_completed_exchange_response(
    resp: &super::exchange::ExchangeResponse,
    active: Option<(&Message, &QueryTransport, bool)>,
    fallback: Option<&FallbackQueryTrack>,
    use_0x20: bool,
) -> Result<(), String> {
    if !resp.message.header.qr {
        return Err("accepted ExchangeResponse had QR=0".to_owned());
    }
    if resp.message.header.tc {
        return Err("accepted ExchangeResponse had TC=1".to_owned());
    }
    if resp.server.is_doq() && resp.message.has_edns_tcp_keepalive() {
        return Err(
            "accepted DoQ ExchangeResponse contained forbidden edns-tcp-keepalive (RFC 9250 §5.5.2)"
                .to_owned(),
        );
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
    let matches_fallback = response_matches_fallback(resp, fallback, use_0x20);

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
            let class_matches = qclass == DnsClass::Any || record.class == qclass;
            if !class_matches {
                return false;
            }
            if record.rtype() == RecordType::Dname && qname.is_strict_subdomain_of(&record.name) {
                return true;
            }
            record.name.eq_ignore_ascii_case(qname)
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
        QueryTransportKind::DoH3 => QueryTransportKind::DoH,
        QueryTransportKind::DoQ => QueryTransportKind::DoH3,
        QueryTransportKind::Mdns => QueryTransportKind::Udp,
    }
}

fn transport_error_from_u8(kind: u8) -> DnsError {
    match kind % 13 {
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
        6 => DnsError::Quic {
            kind: DnsQuicKind::TimedOut,
            message: "quic timed out".to_owned(),
        },
        7 => DnsError::Quic {
            kind: DnsQuicKind::Protocol,
            message: "doq protocol error".to_owned(),
        },
        8 => DnsError::Quic {
            kind: DnsQuicKind::StreamReset {
                code: DnsQuicKind::DOQ_INTERNAL_ERROR,
            },
            message: "doq stream reset".to_owned(),
        },
        9 => DnsError::Quic {
            kind: DnsQuicKind::StreamStopped {
                code: Some(DnsQuicKind::DOQ_REQUEST_CANCELLED),
            },
            message: "doq stream stopped".to_owned(),
        },
        10 => DnsError::Quic {
            kind: DnsQuicKind::ApplicationClose {
                code: DnsQuicKind::DOQ_PROTOCOL_ERROR,
            },
            message: "doq protocol close".to_owned(),
        },
        11 => DnsError::Quic {
            kind: DnsQuicKind::StatelessReset,
            message: "quic stateless reset".to_owned(),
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

/// Scenario selector for [`check_structured_mdns`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzMdnsScenario {
    /// One-shot mDNS `ExchangeMachine` filtering (port/IP/opcode/RCODE/TC/txid/
    /// qtype/qclass/DNSSEC-NSEC/contradiction) and valid answer acceptance.
    ExchangeFilters,
    /// One-shot mDNS `ExchangeMachine` case-flip tolerance, cache-flush bit
    /// (`0x8000`), high TTL clamping (`<= 10s`), and explicit `scope_id`
    /// preservation.
    ExchangeCaseFlushAndTtl,
    /// Synthesized RFC 6762 §6.1 `NSEC` negative proofs (Answer vs Authority,
    /// multi-window `> 255`, DNSSEC `NSEC` bit rejection, contradictory pairs,
    /// and `CacheScope::Mdns` caching + expiry).
    NsecNegativeAndCache,
    /// Dual-stack `A` + `AAAA` mDNS `LookupMachine` resolution with `fe80::`
    /// `scope_id` propagation vs fail-closed `0`.
    LookupDualStackScope,
    /// Policy precedence: `MdnsPolicy::Disabled` keeps `.local.` off mDNS,
    /// split-DNS `DomainRoute` (`svc.cluster.local.`) overrides mDNS, and
    /// RFC 6762 §21 suppresses appending `.local.` to multi-label relative
    /// names.
    PolicyPrecedenceAndSearch,
    /// Cross-scope `CNAME` chasing (`.local.` -> `.local.`, `.local.` ->
    /// unicast, unicast -> `.local.`, CNAME loops, and in-packet CNAME +
    /// contradicting `NSEC`).
    CnameCrossScope,
    /// `TTL == 0` goodbye records are never retained in `CacheScope::Mdns`
    /// even when `min_positive_ttl > 0`.
    GoodbyeTtlZero,
    /// RFC 9460 `ServiceBinding` (`HTTPS`) over mDNS with AliasMode
    /// cross-scope, `fe80::` `ipv6hint` suppression, and synthesized `NSEC`
    /// negative proof.
    ServiceBindingMdns,
    /// Exchange timeouts and `TransportError`s cap at 2 rounds (1s floor) and
    /// never poison `ServerTracker`.
    TimeoutAndNoPoison,
}

impl FuzzMdnsScenario {
    /// Map a raw byte to a [`FuzzMdnsScenario`].
    pub const fn from_u8(raw: u8) -> Self {
        match raw % 9 {
            0 => Self::ExchangeFilters,
            1 => Self::ExchangeCaseFlushAndTtl,
            2 => Self::NsecNegativeAndCache,
            3 => Self::LookupDualStackScope,
            4 => Self::PolicyPrecedenceAndSearch,
            5 => Self::CnameCrossScope,
            6 => Self::GoodbyeTtlZero,
            7 => Self::ServiceBindingMdns,
            _ => Self::TimeoutAndNoPoison,
        }
    }
}

/// Structured fuzz input driving RFC 6762 mDNS `ExchangeMachine`,
/// `LookupMachine`, `DnsCache` (`CacheScope::Mdns`), and `ServiceBinding`.
#[derive(Clone, Debug)]
pub struct StructuredMdnsInput {
    pub seed: u64,
    pub scenario: FuzzMdnsScenario,
    pub host_variant: u8,
    pub ttl_secs: u32,
    pub cache_flush: bool,
    pub flip_case: bool,
    pub scope_id: u32,
    pub nsec_in_authority: bool,
    pub include_nsec_bit: bool,
    pub include_cname_bit: bool,
    pub trust_ad: bool,
    pub no_aaaa: bool,
    pub use_endpoints: bool,
    pub advance_secs: u64,
}

/// Directly fuzz pure RFC 6762 primitives in `dns::mdns`, `CacheScope::Mdns`,
/// and `dns::system_conf::mdns_if::normalize_kame_link_local` (when compiled
/// with `dns` on native targets).
pub fn check_mdns_primitives(data: &[u8]) -> Result<(), String> {
    // 1. Domain routing predicates (case-insensitivity, trailing dot, single
    //    label, IPv4/IPv6 link-local reverse zones, near-misses).
    let lossy = String::from_utf8_lossy(data);
    let candidate_line = lossy.lines().next().unwrap_or("");
    let fixed_domains = [
        "local.",
        "local",
        "printer.local.",
        "PRINTER.LOCAL.",
        "_http._tcp.local.",
        "sub.svc.cluster.local.",
        "254.169.in-addr.arpa.",
        "10.1.254.169.IN-ADDR.ARPA.",
        "8.e.f.ip6.arpa.",
        "9.e.f.ip6.arpa.",
        "a.e.f.ip6.arpa.",
        "b.e.f.ip6.arpa.",
        "1.0.0.0.B.E.F.IP6.ARPA.",
        "1.0.0.0.A.e.F.ip6.arpa",
        ".",
        "example.com.",
        "notlocal.",
        "local.example.com.",
        "localhost.",
        "253.169.in-addr.arpa.",
        "169.254.in-addr.arpa.",
        "c.e.f.ip6.arpa.",
        "7.e.f.ip6.arpa.",
        "8.d.f.ip6.arpa.",
        "e.f.ip6.arpa.",
    ];
    for text in fixed_domains
        .into_iter()
        .chain(std::iter::once(candidate_line))
    {
        let Ok(name) = Name::from_ascii(text) else {
            continue;
        };
        let lower = name.to_lowercase();
        let dot_local = is_dot_local(&name);
        let mdns = is_mdns_name(&name);
        if dot_local && !mdns {
            return Err(format!(
                "is_dot_local(true) but is_mdns_name(false) for {text}"
            ));
        }
        if dot_local != is_dot_local(&lower) || mdns != is_mdns_name(&lower) {
            return Err(format!(
                "mDNS domain predicate lost case-insensitivity for {text}"
            ));
        }
    }

    // 2. Subnet masks, prefix helpers, and link-local / scope-id helpers.
    let byte_at = |i: usize| data.get(i).copied().unwrap_or(0);
    let v4_ip = Ipv4Addr::new(byte_at(0), byte_at(1), byte_at(2), byte_at(3));
    let v4_mask = Ipv4Addr::new(byte_at(4), byte_at(5), byte_at(6), byte_at(7));
    if let Some(prefix) = contiguous_v4_prefix_len(v4_mask) {
        if !(1..=32).contains(&prefix) {
            return Err(format!("contiguous_v4_prefix_len out of range: {prefix}"));
        }
        if !ipv4_in_subnet(v4_ip, v4_ip, prefix) {
            return Err("ipv4_in_subnet failed reflexivity check".to_owned());
        }
    }
    if ipv4_in_subnet(v4_ip, v4_ip, 0) || ipv4_in_subnet(v4_ip, v4_ip, 33) {
        return Err("ipv4_in_subnet accepted invalid prefix length".to_owned());
    }

    let mut v6_octets = [0u8; 16];
    let mut v6_mask_octets = [0u8; 16];
    for i in 0..16 {
        v6_octets[i] = byte_at(i);
        v6_mask_octets[i] = byte_at(16 + i);
    }
    let v6_ip = Ipv6Addr::from(v6_octets);
    let v6_mask = Ipv6Addr::from(v6_mask_octets);
    if let Some(prefix) = contiguous_v6_prefix_len(v6_mask) {
        if !(1..=128).contains(&prefix) {
            return Err(format!("contiguous_v6_prefix_len out of range: {prefix}"));
        }
        if !ipv6_in_prefix(v6_ip, v6_ip, prefix) {
            return Err("ipv6_in_prefix failed reflexivity check".to_owned());
        }
    }
    if ipv6_in_prefix(v6_ip, v6_ip, 0) || ipv6_in_prefix(v6_ip, v6_ip, 129) {
        return Err("ipv6_in_prefix accepted invalid prefix length".to_owned());
    }
    let scope_in = u32::from(byte_at(8));
    let v6_sock = SocketAddr::V6(std::net::SocketAddrV6::new(
        v6_ip,
        DEFAULT_MDNS_PORT,
        0,
        scope_in,
    ));
    if socket_addr_scope_id(v6_sock) != scope_in
        || socket_addr_scope_id(SocketAddr::new(IpAddr::V4(v4_ip), DEFAULT_MDNS_PORT)) != 0
    {
        return Err("socket_addr_scope_id mismatch".to_owned());
    }
    let is_ll = is_ipv6_link_local(v6_ip);

    #[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
    {
        let (norm_addr, norm_scope) =
            crate::dns::system_conf::mdns_if::normalize_kame_link_local(v6_octets, scope_in);
        if is_ll {
            let norm_octets = norm_addr.octets();
            if norm_octets[2] != 0 || norm_octets[3] != 0 {
                return Err(
                    "normalize_kame_link_local failed to clear embedded scope bytes".to_owned(),
                );
            }
            if scope_in != 0 && norm_scope != scope_in {
                return Err("normalize_kame_link_local overwrote explicit scope_id".to_owned());
            }
            let embedded = u32::from(u16::from_be_bytes([v6_octets[2], v6_octets[3]]));
            if scope_in == 0 && norm_scope != embedded {
                return Err("normalize_kame_link_local failed to extract embedded scope".to_owned());
            }
        } else if norm_addr != v6_ip || norm_scope != scope_in {
            return Err(
                "normalize_kame_link_local modified non-link-local IPv6 address".to_owned(),
            );
        }
    }
    #[cfg(not(all(feature = "dns", not(target_arch = "wasm32"))))]
    let _ = is_ll;

    // 3. MdnsInterfaceSnapshot invariants (egress dedup/cap, RFC 6762 §11
    //    source validation, and unambiguous scope_id inference).
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    // Always include a link-local + LAN upgrade pair on if_index 2.
    ipv4.push(Ipv4Subnet {
        addr: Ipv4Addr::new(169, 254, 1, byte_at(0).max(1)),
        prefix_len: 16,
        if_index: 2,
        ipv6_scope_id: 22,
    });
    ipv4.push(Ipv4Subnet {
        addr: Ipv4Addr::new(192, 168, 1, byte_at(1).max(1)),
        prefix_len: if byte_at(2) % 8 == 0 {
            0
        } else {
            (byte_at(2) % 32).max(1)
        },
        if_index: 2,
        ipv6_scope_id: if byte_at(3) % 4 == 0 { 0 } else { 22 },
    });
    // Include data-driven entries and exercise the MAX_MDNS_INTERFACES cap.
    let extra_count = usize::from(byte_at(4) % 72);
    for idx in 0..extra_count {
        let b = byte_at(5 + idx % 24);
        let addr = match idx % 6 {
            0 => Ipv4Addr::UNSPECIFIED,
            1 => Ipv4Addr::LOCALHOST,
            2 => Ipv4Addr::new(224, 0, 0, 251),
            _ => Ipv4Addr::new(10, (idx / 16) as u8, b, ((idx % 254) + 1) as u8),
        };
        ipv4.push(Ipv4Subnet {
            addr,
            prefix_len: 24,
            if_index: if idx % 7 == 0 { 0 } else { (idx as u32) + 10 },
            ipv6_scope_id: if idx % 5 == 0 { 0 } else { (idx as u32) + 100 },
        });
        ipv6.push(Ipv6Prefix {
            addr: if idx % 2 == 0 {
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, (idx as u16) + 1)
            } else {
                Ipv6Addr::new(0x2001, 0x0db8, idx as u16, 0, 0, 0, 0, 1)
            },
            prefix_len: if idx % 9 == 0 { 0 } else { 64 },
            if_index: if idx % 7 == 0 { 0 } else { (idx as u32) + 100 },
        });
    }
    let snapshot = MdnsInterfaceSnapshot { ipv4, ipv6 };

    #[cfg(any(test, all(feature = "dns", not(target_arch = "wasm32"))))]
    {
        let v4_egress = snapshot.ipv4_egress_addrs();
        if v4_egress.len() > MAX_MDNS_INTERFACES {
            return Err(format!(
                "ipv4_egress_addrs exceeded cap: {}",
                v4_egress.len()
            ));
        }
        for addr in &v4_egress {
            if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
                return Err(format!("ipv4_egress_addrs emitted invalid address {addr}"));
            }
        }
        let v6_egress = snapshot.ipv6_egress_if_indices();
        if v6_egress.len() > MAX_MDNS_INTERFACES {
            return Err(format!(
                "ipv6_egress_if_indices exceeded cap: {}",
                v6_egress.len()
            ));
        }
        let mut seen_v6 = BTreeSet::new();
        for &idx in &v6_egress {
            if idx == 0 || !seen_v6.insert(idx) {
                return Err(format!(
                    "ipv6_egress_if_indices emitted invalid/duplicate index {idx}"
                ));
            }
        }
    }

    for src in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_MDNS_PORT),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), DEFAULT_MDNS_PORT),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), DEFAULT_MDNS_PORT),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb)),
            DEFAULT_MDNS_PORT,
        ),
    ] {
        if snapshot.is_source_on_local_link(src, MdnsSourceScope::LocalLink)
            || snapshot.is_source_on_local_link(src, MdnsSourceScope::Loopback)
        {
            return Err(format!("unspecified/multicast source accepted: {src}"));
        }
    }
    let lo4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_MDNS_PORT);
    let lo6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), DEFAULT_MDNS_PORT);
    if !snapshot.is_source_on_local_link(lo4, MdnsSourceScope::Loopback)
        || !snapshot.is_source_on_local_link(lo6, MdnsSourceScope::Loopback)
        || snapshot.is_source_on_local_link(lo4, MdnsSourceScope::LocalLink)
        || snapshot.is_source_on_local_link(lo6, MdnsSourceScope::LocalLink)
    {
        return Err("loopback scope validation invariant failed".to_owned());
    }
    let mapped_v6 = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(192, 168, 1, 99).to_ipv6_mapped()),
        DEFAULT_MDNS_PORT,
    );
    if snapshot.is_source_on_local_link(mapped_v6, MdnsSourceScope::LocalLink) {
        return Err("IPv4-mapped IPv6 accepted under LocalLink".to_owned());
    }
    let _ = snapshot.is_source_on_local_link(v6_sock, MdnsSourceScope::LocalLink);
    let inferred = snapshot.infer_scope_id(v6_sock);
    if scope_in != 0 && inferred != 0 && inferred != scope_in {
        return Err(format!(
            "infer_scope_id fabricated {inferred} for scoped source {scope_in}"
        ));
    }
    let _ = snapshot.infer_scope_id(SocketAddr::new(IpAddr::V4(v4_ip), DEFAULT_MDNS_PORT));
    let _ = snapshot.infer_scope_id(SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        DEFAULT_MDNS_PORT,
        0,
        0,
    )));

    // Empty-v6 snapshot must never accept IPv6 LocalLink sources.
    let v4_only = MdnsInterfaceSnapshot {
        ipv4: snapshot.ipv4,
        ipv6: Vec::new(),
    };
    if v4_only.is_source_on_local_link(v6_sock, MdnsSourceScope::LocalLink) {
        return Err("v4-only snapshot accepted IPv6 source".to_owned());
    }

    // 4. NSEC inspection invariants against raw decoded multicast packets.
    if let Ok(msg) = decode_message_resilient(data, WireMode::Multicast) {
        let printer = Name::from_ascii("printer.local.")
            .map_err(|err| format!("static printer.local. failed: {err}"))?;
        for qtype in [
            RecordType::A,
            RecordType::Aaaa,
            RecordType::Cname,
            RecordType::Https,
            RecordType::Any,
            RecordType::Nsec,
            RecordType::Opt,
            RecordType::Unknown(257),
        ] {
            let ttl_opt = mdns_nsec_negative_proof_ttl(&msg, &printer, qtype);
            let flag = has_mdns_nsec_negative_proof(&msg, &printer, qtype);
            if ttl_opt.is_some() != flag {
                return Err(
                    "mdns_nsec_negative_proof_ttl/has_mdns_nsec_negative_proof mismatch".to_owned(),
                );
            }
            if let Some(ttl) = ttl_opt
                && (qtype == RecordType::Any || ttl > MAX_MDNS_CACHE_TTL_SECS)
            {
                return Err(format!(
                    "invalid NSEC negative proof ttl={ttl} for qtype={qtype:?}"
                ));
            }
            let contradicts = mdns_nsec_contradicts_answer(&msg, &printer, qtype);
            if contradicts && matches!(qtype, RecordType::Any | RecordType::Nsec | RecordType::Opt)
            {
                return Err(format!(
                    "mdns_nsec_contradicts_answer flagged pseudo-type {qtype:?}"
                ));
            }
        }
    }

    // 5. CacheScope::Mdns TTL clamping & goodbye TTL==0 invariants.
    let cache_cfg = DnsCacheConfig::default()
        .with_max_entries(8)
        .with_min_positive_ttl(Duration::from_secs(5))
        .with_max_positive_ttl(Duration::from_secs(600))
        .with_max_negative_ttl(Duration::from_secs(300));
    if cache_cfg.effective_positive_ttl(&CacheScope::Mdns, 0) != Duration::ZERO {
        return Err("CacheScope::Mdns overrode TTL=0 goodbye via min_positive_ttl".to_owned());
    }
    if cache_cfg.effective_positive_ttl(&CacheScope::Mdns, 120)
        != Duration::from_secs(u64::from(MAX_MDNS_CACHE_TTL_SECS))
    {
        return Err("CacheScope::Mdns failed to clamp high positive TTL to 10s".to_owned());
    }
    let mut cache = DnsCache::new(cache_cfg);
    let printer = Name::from_ascii("printer.local.")
        .map_err(|err| format!("static printer.local. failed: {err}"))?;
    let responder = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        DEFAULT_MDNS_PORT,
    );
    let ttl_in = u32::from(byte_at(0)) * 2;
    let out = cache.insert_mdns_nsec_negative(
        printer.clone(),
        RecordType::Aaaa,
        ttl_in,
        responder,
        MonoTime::ZERO,
    );
    if ttl_in == 0 && out.is_cached() {
        return Err("insert_mdns_nsec_negative cached TTL=0 record".to_owned());
    }
    if let CacheInsertOutcome::Cached { valid_until } = out {
        let dur = valid_until.saturating_duration_since(MonoTime::ZERO);
        if dur > Duration::from_secs(u64::from(MAX_MDNS_CACHE_TTL_SECS)) {
            return Err(format!(
                "insert_mdns_nsec_negative exceeded 10s cap: {dur:?}"
            ));
        }
        // Global scope must stay isolated from CacheScope::Mdns.
        if cache
            .lookup(&CacheKey::global(printer, RecordType::Aaaa), MonoTime::ZERO)
            .is_some()
        {
            return Err("CacheScope::Mdns leaked into CacheScope::Global".to_owned());
        }
    }

    Ok(())
}

/// Structured RFC 6762 mDNS verification covering `ExchangeMachine`,
/// `LookupMachine`, `DnsCache` (`CacheScope::Mdns`), and `ServiceBinding`.
pub fn check_structured_mdns(input: StructuredMdnsInput) -> Result<(), String> {
    let base_now = MonoTime::ZERO;
    let mdns_server = NameServer::mdns();
    let unicast_server = NameServer::udp(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
        53,
    ))
    .map_err(|err| format!("static UDP server failed: {err}"))?;
    let valid_peer_v4 = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        DEFAULT_MDNS_PORT,
    );
    let valid_peer_v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x50),
        DEFAULT_MDNS_PORT,
        0,
        input.scope_id,
    ));

    let make_response_for_query = |query_bytes: &[u8],
                                   rcode: Rcode,
                                   qr: bool,
                                   tc: bool,
                                   opcode: Opcode,
                                   txid_xor: u16,
                                   qtype_override: Option<RecordType>,
                                   qclass_override: Option<DnsClass>,
                                   flip_case: bool,
                                   answers: Vec<Record>,
                                   authorities: Vec<Record>|
     -> Result<Vec<u8>, String> {
        let req = decode_message(query_bytes, WireMode::Multicast)
            .map_err(|err| format!("decode mDNS query failed: {err}"))?;
        let mut q = req.questions.first().cloned().ok_or("missing question")?;
        if flip_case {
            q.qname = q.qname.apply_0x20_bits(&[0xFF]);
        }
        if let Some(qt) = qtype_override {
            q.qtype = qt;
        }
        if let Some(qc) = qclass_override {
            q.qclass = qc;
        }
        let header = Header {
            id: req.header.id ^ txid_xor,
            qr,
            opcode,
            aa: true,
            tc,
            rd: false,
            ra: false,
            z: false,
            ad: true,
            cd: false,
            rcode,
            qdcount: 1,
            ancount: answers.len() as u16,
            nscount: authorities.len() as u16,
            arcount: 0,
        };
        let msg = Message {
            header,
            questions: vec![q],
            answers,
            authorities,
            additionals: Vec::new(),
            edns: None,
        };
        encode_message_compressed(&msg, WireMode::Multicast)
            .map_err(|err| format!("encode mDNS response failed: {err}"))
    };

    let verify_outbound_mdns_query =
        |packet: &[u8], deadline: MonoTime, now: MonoTime| -> Result<Message, String> {
            let wire_q = decode_message(packet, WireMode::Multicast)
                .map_err(|err| format!("invalid outbound mDNS query: {err}"))?;
            if wire_q.header.id == 0 {
                return Err("outbound one-shot mDNS query used reserved TXID 0".to_owned());
            }
            if wire_q.header.rd || wire_q.header.ad || wire_q.header.cd || wire_q.edns.is_some() {
                return Err("outbound mDNS query violated RFC 6762 flags/EDNS".to_owned());
            }
            let wait = deadline.saturating_duration_since(now);
            if wait > DEFAULT_MDNS_ATTEMPT_TIMEOUT {
                return Err(format!("mDNS attempt timeout exceeded 1s floor: {wait:?}"));
            }
            Ok(wire_q)
        };

    match input.scenario {
        FuzzMdnsScenario::ExchangeFilters => {
            let qname = Name::from_ascii("printer.local.")
                .map_err(|err| format!("static qname failed: {err}"))?;
            let mut tracker = ServerTracker::new();
            let mut rng = SeededDnsRng::new(input.seed);
            let mut machine = ExchangeMachine::new(
                qname.clone(),
                RecordType::A,
                DnsClass::In,
                vec![mdns_server.clone()],
                ExchangeConfig {
                    use_0x20: true,
                    wire_mode: WireMode::Multicast,
                    options: LookupOptions {
                        attempts: DEFAULT_MDNS_MAX_ATTEMPTS,
                        timeout: Duration::from_secs(5),
                        trust_ad: input.trust_ad,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                Some(base_now.saturating_add(Duration::from_secs(3))),
            );
            let ExchangeAction::SendQuery {
                transport,
                packet,
                deadline,
                ..
            } = machine.start(&mut tracker, &mut rng, LookupTime::same(base_now))
            else {
                return Err("mDNS ExchangeMachine did not start with SendQuery".to_owned());
            };
            if transport != QueryTransport::Mdns {
                return Err("mDNS ExchangeMachine selected non-mDNS transport".to_owned());
            }
            verify_outbound_mdns_query(&packet, deadline, base_now)?;

            let a_rr = Record::new(
                qname.clone(),
                DnsClass::In,
                input.ttl_secs.max(10),
                Rdata::A(Ipv4Addr::new(192, 168, 1, 77)),
            );
            // Every invalid/spoofed packet below MUST be silently ignored.
            let bad_cases: Vec<(SocketAddr, QueryTransportKind, Vec<u8>)> = vec![
                // Wrong port
                (
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 5354),
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                // Wrong transport kind
                (
                    valid_peer_v4,
                    QueryTransportKind::Udp,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                // Unspecified, multicast, loopback, IPv4-mapped sources
                (
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_MDNS_PORT),
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    MDNS_IPV4_ADDR,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_MDNS_PORT),
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    SocketAddr::new(
                        IpAddr::V6(Ipv4Addr::new(192, 168, 1, 50).to_ipv6_mapped()),
                        DEFAULT_MDNS_PORT,
                    ),
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                // qr=false, tc=true, non-zero opcode, non-zero rcode
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        false,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        true,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Status,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NxDomain,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![],
                        vec![],
                    )?,
                ),
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::ServFail,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![],
                        vec![],
                    )?,
                ),
                // txid, qtype, qclass mismatches
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0x0001,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        Some(RecordType::Aaaa),
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        Some(DnsClass::Ch),
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                // Empty packet without NSEC
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![],
                        vec![],
                    )?,
                ),
                // DNSSEC NSEC (with NSEC bit set) is not valid mDNS proof
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![Record::new(
                            qname.clone(),
                            DnsClass::In,
                            10,
                            Rdata::Nsec(NsecRecord::from_types(
                                qname.clone(),
                                &[RecordType::Aaaa, RecordType::Nsec],
                            )),
                        )],
                        vec![],
                    )?,
                ),
                // Contradictory positive A + synthesized NSEC asserting only AAAA
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![
                            a_rr.clone(),
                            Record::new(
                                qname.clone(),
                                DnsClass::In,
                                10,
                                Rdata::Nsec(NsecRecord::from_types(
                                    qname.clone(),
                                    &[RecordType::Aaaa],
                                )),
                            ),
                        ],
                        vec![],
                    )?,
                ),
                // Conflicting duplicate CNAME targets at one owner
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![
                            Record::new(
                                qname.clone(),
                                DnsClass::In,
                                10,
                                Rdata::Cname(
                                    Name::from_ascii("a.local.").map_err(|e| e.to_string())?,
                                ),
                            ),
                            Record::new(
                                qname.clone(),
                                DnsClass::In,
                                10,
                                Rdata::Cname(
                                    Name::from_ascii("b.local.").map_err(|e| e.to_string())?,
                                ),
                            ),
                        ],
                        vec![],
                    )?,
                ),
            ];

            for (idx, (from, kind, pkt)) in bad_cases.into_iter().enumerate() {
                let res = if kind == QueryTransportKind::Mdns {
                    machine.handle_event(
                        ExchangeEvent::MdnsResponse {
                            from,
                            scope_id: input.scope_id,
                            packet: &pkt,
                            now: LookupTime::same(base_now),
                        },
                        &mut tracker,
                        &mut rng,
                    )
                } else {
                    machine.handle_event(
                        ExchangeEvent::Response {
                            from,
                            transport: kind,
                            packet: &pkt,
                            now: LookupTime::same(base_now),
                        },
                        &mut tracker,
                        &mut rng,
                    )
                };
                if res.is_some() {
                    return Err(format!(
                        "mDNS ExchangeMachine failed to ignore bad case #{idx}"
                    ));
                }
            }

            // Now deliver valid answer and verify acceptance + TTL clamping.
            let good_pkt = make_response_for_query(
                &packet,
                Rcode::NoError,
                true,
                false,
                Opcode::Query,
                0,
                None,
                None,
                input.flip_case,
                vec![a_rr],
                vec![],
            )?;
            let Some(ExchangeAction::Complete(Ok(resp))) = machine.handle_event(
                ExchangeEvent::MdnsResponse {
                    from: valid_peer_v4,
                    scope_id: input.scope_id,
                    packet: &good_pkt,
                    now: LookupTime::same(base_now),
                },
                &mut tracker,
                &mut rng,
            ) else {
                return Err("mDNS ExchangeMachine rejected valid response".to_owned());
            };
            if resp.used_tcp || resp.edns0_used || resp.responder_scope_id != input.scope_id {
                return Err("mDNS ExchangeResponse metadata mismatch".to_owned());
            }
            for rr in &resp.message.answers {
                if rr.ttl() > MAX_MDNS_CACHE_TTL_SECS {
                    return Err(format!(
                        "mDNS ExchangeResponse failed to clamp TTL: {}",
                        rr.ttl()
                    ));
                }
            }
            Ok(())
        }
        FuzzMdnsScenario::ExchangeCaseFlushAndTtl => {
            let qname = Name::from_ascii("Printer.Local.")
                .map_err(|err| format!("static qname failed: {err}"))?;
            let mut tracker = ServerTracker::new();
            let mut rng = SeededDnsRng::new(input.seed);
            let mut machine = ExchangeMachine::new(
                qname.clone(),
                RecordType::Aaaa,
                DnsClass::In,
                vec![mdns_server],
                ExchangeConfig {
                    use_0x20: true,
                    wire_mode: WireMode::Multicast,
                    options: LookupOptions {
                        attempts: 2,
                        timeout: Duration::from_secs(1),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                Some(base_now.saturating_add(Duration::from_secs(3))),
            );
            let ExchangeAction::SendQuery {
                packet, deadline, ..
            } = machine.start(&mut tracker, &mut rng, LookupTime::same(base_now))
            else {
                return Err("mDNS ExchangeMachine did not emit SendQuery".to_owned());
            };
            verify_outbound_mdns_query(&packet, deadline, base_now)?;
            let rr = Record::new(
                qname,
                DnsClass::In,
                input.ttl_secs,
                Rdata::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x42)),
            )
            .with_cache_flush(input.cache_flush);
            let pkt = make_response_for_query(
                &packet,
                Rcode::NoError,
                true,
                false,
                Opcode::Query,
                0,
                None,
                None,
                input.flip_case,
                vec![rr],
                vec![],
            )?;
            let Some(ExchangeAction::Complete(Ok(resp))) = machine.handle_event(
                ExchangeEvent::MdnsResponse {
                    from: valid_peer_v6,
                    scope_id: input.scope_id,
                    packet: &pkt,
                    now: LookupTime::same(base_now),
                },
                &mut tracker,
                &mut rng,
            ) else {
                return Err("mDNS case-flipped/cache-flush response rejected".to_owned());
            };
            if resp.responder_scope_id != input.scope_id {
                return Err("mDNS ExchangeMachine altered explicit responder scope_id".to_owned());
            }
            let got = resp.message.answers.first().ok_or("missing answer")?;
            if got.cache_flush != input.cache_flush || got.ttl() > MAX_MDNS_CACHE_TTL_SECS {
                return Err("cache_flush or TTL clamping invariant failed".to_owned());
            }
            Ok(())
        }
        FuzzMdnsScenario::NsecNegativeAndCache => {
            let name = Name::from_ascii("sensor.local.")
                .map_err(|err| format!("static qname failed: {err}"))?;
            let mut types = vec![RecordType::A];
            if input.include_nsec_bit {
                types.push(RecordType::Nsec);
            }
            if input.include_cname_bit {
                types.push(RecordType::Cname);
            }
            if input.host_variant % 2 == 0 {
                types.push(RecordType::Unknown(257));
            }
            let nsec_rr = Record::new(
                name.clone(),
                DnsClass::In,
                input.ttl_secs,
                Rdata::Nsec(NsecRecord::from_types(
                    Name::from_ascii("other.local.").map_err(|e| e.to_string())?,
                    &types,
                )),
            );
            let msg = Message {
                header: Header::new_query(1),
                questions: Vec::new(),
                answers: if input.nsec_in_authority {
                    Vec::new()
                } else {
                    vec![nsec_rr.clone()]
                },
                authorities: if input.nsec_in_authority {
                    vec![nsec_rr]
                } else {
                    Vec::new()
                },
                additionals: Vec::new(),
                edns: None,
            };
            let expected_effective = effective_ttl(input.ttl_secs).min(MAX_MDNS_CACHE_TTL_SECS);
            let ttl_opt = mdns_nsec_negative_proof_ttl(&msg, &name, RecordType::Aaaa);
            let should_prove = !input.include_nsec_bit && !input.include_cname_bit;
            if should_prove {
                if ttl_opt != Some(expected_effective) {
                    return Err(format!(
                        "unexpected NSEC proof TTL: got={ttl_opt:?}, expected=Some({expected_effective})"
                    ));
                }
            } else if ttl_opt.is_some() {
                return Err(format!(
                    "unexpected NSEC proof result: got={ttl_opt:?}, expected=None"
                ));
            }

            let mut cache = DnsCache::new(
                DnsCacheConfig::default()
                    .with_max_entries(8)
                    .with_max_negative_ttl(Duration::from_secs(60)),
            );
            let out = cache.insert_mdns_nsec_negative(
                name.clone(),
                RecordType::Aaaa,
                input.ttl_secs,
                valid_peer_v4,
                base_now,
            );
            let key = CacheKey::new(name, RecordType::Aaaa, CacheScope::Mdns);
            if expected_effective == 0 {
                if !matches!(out, CacheInsertOutcome::NotCachedZeroTtl) {
                    return Err(format!(
                        "insert_mdns_nsec_negative did not reject zero/MSB-set TTL: raw={}, got={out:?}",
                        input.ttl_secs
                    ));
                }
                if cache.lookup(&key, base_now).is_some() {
                    return Err(
                        "CacheScope::Mdns NSEC negative entry cached zero/MSB-set TTL".to_owned(),
                    );
                }
            } else {
                if !out.is_cached() {
                    return Err(format!(
                        "insert_mdns_nsec_negative failed on positive effective TTL: raw={}, effective={expected_effective}, got={out:?}",
                        input.ttl_secs
                    ));
                }
                if cache.lookup(&key, base_now).is_none() {
                    return Err(
                        "CacheScope::Mdns NSEC negative entry missing immediately after insert"
                            .to_owned(),
                    );
                }
                let advance_secs = input.advance_secs.min(30);
                let later = base_now.saturating_add(Duration::from_secs(advance_secs));
                let hit = cache.lookup(&key, later);
                if advance_secs >= u64::from(expected_effective) {
                    if hit.is_some() {
                        return Err(
                            "CacheScope::Mdns NSEC negative entry stayed fresh past expiry"
                                .to_owned(),
                        );
                    }
                } else if hit.is_none() {
                    return Err(
                        "CacheScope::Mdns NSEC negative entry expired before expected TTL"
                            .to_owned(),
                    );
                }
            }
            Ok(())
        }
        FuzzMdnsScenario::LookupDualStackScope
        | FuzzMdnsScenario::PolicyPrecedenceAndSearch
        | FuzzMdnsScenario::CnameCrossScope
        | FuzzMdnsScenario::GoodbyeTtlZero
        | FuzzMdnsScenario::ServiceBindingMdns => run_structured_mdns_lookup_scenario(
            input,
            &unicast_server,
            valid_peer_v4,
            valid_peer_v6,
        ),
        FuzzMdnsScenario::TimeoutAndNoPoison => {
            let qname = Name::from_ascii("missing.local.")
                .map_err(|err| format!("static qname failed: {err}"))?;
            let mut tracker = ServerTracker::new();
            let mut rng = SeededDnsRng::new(input.seed);
            let mut machine = ExchangeMachine::new(
                qname,
                RecordType::A,
                DnsClass::In,
                vec![mdns_server.clone()],
                ExchangeConfig {
                    wire_mode: WireMode::Multicast,
                    options: LookupOptions {
                        attempts: DEFAULT_MDNS_MAX_ATTEMPTS,
                        timeout: Duration::from_secs(5),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                Some(base_now.saturating_add(Duration::from_secs(3))),
            );
            let mut now = base_now;
            let mut rounds = 0u8;
            let mut action = machine.start(&mut tracker, &mut rng, LookupTime::same(now));
            loop {
                match action {
                    ExchangeAction::SendQuery {
                        server,
                        transport,
                        packet,
                        deadline,
                    } => {
                        rounds += 1;
                        if rounds > DEFAULT_MDNS_MAX_ATTEMPTS {
                            return Err("mDNS ExchangeMachine exceeded 2 attempt rounds".to_owned());
                        }
                        verify_outbound_mdns_query(&packet, deadline, now)?;
                        if rounds == 1 {
                            // Wrong addr transport error must be ignored.
                            let ignored = machine.handle_event(
                                ExchangeEvent::TransportError {
                                    server: unicast_server.addr,
                                    transport: transport.kind(),
                                    error: DnsError::TimedOut,
                                    now: LookupTime::same(now),
                                },
                                &mut tracker,
                                &mut rng,
                            );
                            if ignored.is_some() {
                                return Err(
                                    "mDNS ExchangeMachine accepted wrong-server TransportError"
                                        .to_owned(),
                                );
                            }
                            now = deadline;
                            action = machine
                                .handle_event(
                                    ExchangeEvent::Timeout {
                                        now: LookupTime::same(now),
                                    },
                                    &mut tracker,
                                    &mut rng,
                                )
                                .ok_or("mDNS ExchangeMachine ignored first Timeout")?;
                        } else {
                            action = machine
                                .handle_event(
                                    ExchangeEvent::TransportError {
                                        server: server.addr,
                                        transport: transport.kind(),
                                        error: DnsError::Io {
                                            kind: std::io::ErrorKind::NetworkUnreachable,
                                            os_code: None,
                                            message: "fuzz".to_owned(),
                                        },
                                        now: LookupTime::same(now),
                                    },
                                    &mut tracker,
                                    &mut rng,
                                )
                                .ok_or("mDNS ExchangeMachine ignored second TransportError")?;
                        }
                    }
                    ExchangeAction::Complete(Err(_)) => {
                        if rounds != DEFAULT_MDNS_MAX_ATTEMPTS {
                            return Err(format!(
                                "expected {DEFAULT_MDNS_MAX_ATTEMPTS} mDNS rounds, got {rounds}"
                            ));
                        }
                        if !tracker.edns0_allowed(&mdns_server, now) {
                            return Err("mDNS failures poisoned ServerTracker".to_owned());
                        }
                        break;
                    }
                    ExchangeAction::Complete(Ok(_)) => {
                        return Err("unexpected Ok without response".to_owned());
                    }
                }
            }
            Ok(())
        }
    }
}

fn run_structured_mdns_lookup_scenario(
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

    let dns_config = DnsConfig {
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
    };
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
                    in_flight.insert(id, (server.addr, transport.kind(), packet, deadline));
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
    fn structured_exchange_tracks_encrypted_fallback_negative_upgrade() {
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
        let server = |last_octet: u8, port: u16, protocol: FuzzServerProtocol, trust_negative| {
            FuzzServerSpec {
                addr: SocketAddr::from((Ipv4Addr::new(192, 0, 2, last_octet), port)),
                protocol,
                trust_negative_responses: trust_negative,
                initial_health: FuzzServerHealth::Fresh,
            }
        };
        let base_input =
            |servers: Vec<FuzzServerSpec>,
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

    #[test]
    fn is_negative_msg_treats_strict_ancestor_dname_as_positive() {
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

    #[test]
    fn mdns_fuzz_harness_covers_all_scenarios_and_primitives() {
        check_mdns_primitives(b"PRINTER.LOCAL.\x00\x05\xfe\x80\x00\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01")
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

    #[test]
    fn service_binding_deep_scenarios_cover_all_variants() {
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
}
