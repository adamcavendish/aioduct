use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aioduct::__fuzz::dns_machine::cache::{
    CacheEntry, CacheEntryMeta, CacheInsertOutcome, CacheKey, CacheScope, DnsCache, DnsCacheConfig,
    MAX_DNS_TTL_DURATION, NegativeEntryInput, NegativeKind, PositiveEntryInput,
};
use aioduct::__fuzz::dns_machine::endpoint_types::{EndpointSelection, EndpointView};
use aioduct::__fuzz::dns_machine::exchange::{
    DnsRng, ExchangeConfig, QueryTransport, SeededDnsRng,
};
use aioduct::__fuzz::dns_machine::fuzz_shim::{
    DnsConfigFields, dns_config_address_selection, dns_config_options, dns_config_search,
    domain_route_domain, make_domain_route, name_server_addr, name_server_trust_negative,
};
use aioduct::__fuzz::dns_machine::hosts::HostsTable;
use aioduct::__fuzz::dns_machine::lookup::{
    ExchangeId, LookupAction, LookupEndpointAnswer, LookupEvent, LookupMachine,
    LookupMachineConfig, LookupMode, LookupResult, LookupTime, MAX_CNAME_HOPS, RouteProbeId,
};
use aioduct::__fuzz::dns_machine::servers::ServerTracker;
use aioduct::__fuzz::dns_machine::time::MonoTime;
use aioduct::__fuzz::dns_machine::wire::{
    DnsClass, Message, Name, Rdata, Record, RecordType, WireMode, decode_message, effective_ttl,
};
use aioduct::__fuzz::dns_machine::{
    AddressFamily, AddressSelectionPolicy, CurrentSystemConfig, DnsError, DomainRoute,
    LookupOptions, LookupSource, NameServer, SourceAddressInfo, SourceMobility,
    SystemConfigSnapshot, canonicalize_domain,
};
use arbitrary::Unstructured;

use crate::common::*;
use crate::generators::build_lookup_input;
use crate::types::*;

pub(crate) fn fuzz_structured_lookup(data: &[u8]) {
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

/// Structure-aware fuzz harness for [`LookupMachine`] and [`ServerTracker`].
pub(crate) fn check_structured_lookup(input: StructuredLookupInput) -> Result<(), String> {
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
        domain_routes.push(make_domain_route(
            domain,
            route_servers,
            spec.search_order,
            spec.timeout_ms
                .map(|ms| Duration::from_millis(ms.clamp(10, 5_000))),
        ));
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

    let dns_config = DnsConfigFields {
        name_servers: servers.clone(),
        search: input.search.iter().take(4).cloned().collect(),
        domain_routes: domain_routes.clone(),
        options,
        address_selection,
        address_selection_policy,
        ..Default::default()
    }
    .build();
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
    let first_route_domain = domain_routes.first().map(domain_route_domain);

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
        first_route_domain,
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
        first_route_domain,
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
            first_route_domain,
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
pub(crate) fn run_single_lookup_pass(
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

    let max_candidates = dns_config_search(&current.snapshot.config).len() + 1;
    let no_aaaa = dns_config_options(&current.snapshot.config).no_aaaa;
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
                    if !dns_config_address_selection(&current.snapshot.config) {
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
                            server: name_server_addr(&active_q.server),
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
                            from: name_server_addr(&active_q.server),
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
                        name_server_addr(&active_q.server),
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
                            from: name_server_addr(&active_q.server),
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
                        if !name_server_trust_negative(&active_q.server)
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

pub(crate) fn prepopulate_and_verify_cache(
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

pub(crate) fn verify_cache_bounds(cache: &DnsCache) -> Result<(), String> {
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
