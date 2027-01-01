use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aioduct::__fuzz::dns_machine::cache::{DnsCache, DnsCacheConfig};
use aioduct::__fuzz::dns_machine::endpoint_types::{EndpointSelection, EndpointView};
use aioduct::__fuzz::dns_machine::exchange::{
    ExchangeAction, ExchangeConfig, ExchangeEvent, ExchangeMachine, QueryTransport,
    QueryTransportKind, SeededDnsRng,
};
use aioduct::__fuzz::dns_machine::fuzz_shim::{DnsConfigFields, name_server_addr};
use aioduct::__fuzz::dns_machine::hosts::HostsTable;
use aioduct::__fuzz::dns_machine::lookup::{
    ExchangeId, LookupAction, LookupEvent, LookupMachine, LookupMachineConfig, LookupMode,
    LookupResult, LookupTime, RouteProbeId,
};
use aioduct::__fuzz::dns_machine::mdns::is_mdns_name;
use aioduct::__fuzz::dns_machine::servers::ServerTracker;
use aioduct::__fuzz::dns_machine::service_binding::ServiceBindingScheme;
use aioduct::__fuzz::dns_machine::time::MonoTime;
use aioduct::__fuzz::dns_machine::wire::{
    DnsClass, Message, Name, RecordType, TcpFrameDecode, WireMode, decode_message,
    decode_message_resilient, decode_tcp_frame, encode_message,
};
use aioduct::__fuzz::dns_machine::{
    AddressFamily, CurrentSystemConfig, DnssecPolicy, LookupOptions, MdnsPolicy, MockDnssecCrypto,
    NameServer, SourceAddressInfo, SystemConfigSnapshot,
};

use crate::common::*;
use crate::service_binding::verify_service_binding_answer;
use crate::types::*;

/// and [`LookupMachine`] (both UDP/TCP wire responses and raw host/hosts inputs).
pub(crate) fn check_raw_exchange_and_lookup(data: &[u8]) -> Result<(), String> {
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
                            from: name_server_addr(&s1),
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
                            name_server_addr(&server).port().wrapping_add(1).max(1),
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
                                from: name_server_addr(&server),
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

    let dns_config = DnsConfigFields {
        name_servers: vec![s1.clone()],
        search: vec!["corp.test".to_owned()],
        options: LookupOptions {
            attempts: 1,
            timeout: Duration::from_millis(100),
            ..Default::default()
        },
        ..Default::default()
    }
    .build();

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
                            in_flight.insert(
                                id,
                                (name_server_addr(&server), transport.kind(), q_deadline),
                            );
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
        let mdns_cfg = DnsConfigFields {
            name_servers: vec![s1.clone()],
            options: LookupOptions {
                attempts: 2,
                timeout: Duration::from_secs(1),
                trust_ad: true,
                ..Default::default()
            },
            mdns_policy: MdnsPolicy::Rfc6762,
            ..Default::default()
        }
        .build();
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
        let dnssec_cfg = DnsConfigFields {
            name_servers: vec![s1, s2],
            options: LookupOptions {
                attempts: 1,
                timeout: Duration::from_millis(200),
                ..Default::default()
            },
            dnssec_policy: DnssecPolicy::Validate,
            ..Default::default()
        }
        .build();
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
pub(crate) enum RawResponseMode {
    Verbatim,
    MatchQueryHeader,
}

#[derive(Clone, Copy)]
pub(crate) struct RawLookupFuzzCtx<'a> {
    base_now: MonoTime,
    data: &'a [u8],
    response_mode: RawResponseMode,
    label: &'a str,
}

pub(crate) fn patch_raw_response_for_query(data: &[u8], query: &Message) -> Vec<u8> {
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

pub(crate) fn drive_raw_lookup_machine<F>(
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
                    in_flight.insert(
                        id,
                        (
                            name_server_addr(&server),
                            transport.kind(),
                            q_deadline,
                            query,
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
