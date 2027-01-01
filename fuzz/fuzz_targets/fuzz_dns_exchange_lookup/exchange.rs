use std::time::Duration;

use aioduct::__fuzz::dns_machine::exchange::{
    ExchangeAction, ExchangeConfig, ExchangeEvent, ExchangeMachine, QueryTransport, SeededDnsRng,
};
use aioduct::__fuzz::dns_machine::fuzz_shim::{name_server_addr, name_server_trust_negative};
use aioduct::__fuzz::dns_machine::lookup::LookupTime;
use aioduct::__fuzz::dns_machine::servers::ServerTracker;
use aioduct::__fuzz::dns_machine::time::MonoTime;
use aioduct::__fuzz::dns_machine::wire::{
    DnsClass, Message, Name, Rcode, RecordType, TcpFrameDecode, WireMode, decode_message,
    decode_message_resilient, decode_tcp_frame,
};
use aioduct::__fuzz::dns_machine::{DnsError, DnsFramingKind, LookupOptions, NameServer};
use arbitrary::Unstructured;

use crate::common::*;
use crate::generators::build_exchange_input;
use crate::types::*;

pub(crate) fn fuzz_structured_exchange(data: &[u8]) {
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

/// Structure-aware fuzz harness for [`ExchangeMachine`] and [`ServerTracker`].
pub(crate) fn check_structured_exchange(input: StructuredExchangeInput) -> Result<(), String> {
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
                        forged_addr(name_server_addr(&cur.server), true, false)
                    } else {
                        name_server_addr(&cur.server)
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
                        forged_addr(name_server_addr(&cur.server), true, false)
                    } else {
                        name_server_addr(&cur.server)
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
                                            server: name_server_addr(&cur.server),
                                            transport: cur.transport.kind(),
                                            error: DnsError::Framing(
                                                DnsFramingKind::ZeroLengthFrame,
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
                                && !name_server_trust_negative(&cur.server)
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
                        forged_addr(name_server_addr(&cur.server), *forged_ip, *forged_port)
                    } else {
                        name_server_addr(&cur.server)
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
                        && !name_server_trust_negative(&cur.server)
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
