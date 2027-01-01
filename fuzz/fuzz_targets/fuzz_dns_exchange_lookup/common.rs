use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aioduct::__fuzz::dns_machine::cache::CacheScope;
use aioduct::__fuzz::dns_machine::endpoint_types::{
    EndpointFamilies, EndpointOutcome, EndpointScope, EndpointSelection, EndpointView,
};
use aioduct::__fuzz::dns_machine::exchange::{ExchangeConfig, QueryTransport, QueryTransportKind};
use aioduct::__fuzz::dns_machine::fuzz_shim::{
    dns_config_route_scope, name_server_is_doq, name_server_is_encrypted, name_server_new,
    name_server_trust_negative,
};
use aioduct::__fuzz::dns_machine::lookup::{LookupEndpointAnswer, LookupResult};
use aioduct::__fuzz::dns_machine::servers::ServerTracker;
use aioduct::__fuzz::dns_machine::time::MonoTime;
use aioduct::__fuzz::dns_machine::wire::{
    DOQ_QUERY_PADDING_BLOCK_SIZE, DnsClass, EDNS_OPT_PADDING, MAX_DNS_MESSAGE_LEN, Message, Name,
    Opcode, OptRecord, Question, Rcode, Rdata, Record, RecordType, SoaRecord, WireMode,
    encode_message, encode_message_compressed, validate_response_matches_query,
};
use aioduct::__fuzz::dns_machine::{
    AddressFamily, CurrentSystemConfig, DnsConfig, DnsError, DnsFramingKind, DnsHttpKind,
    DnsQuicKind, DnsResponseMismatchKind, DnsTlsKind, NameServer, NameServerProtocol,
    canonicalize_domain, parse_doh_endpoint_url, parse_tls_server_name,
};

use crate::types::*;

pub(crate) fn build_name_server(spec: &FuzzServerSpec) -> Result<NameServer, String> {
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
        name_server_new(addr, protocol)
            .with_trust_negative_responses(spec.trust_negative_responses),
    )
}

pub(crate) fn seed_tracker_health(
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

pub(crate) fn verify_permutation(order: &[usize], len: usize) -> Result<(), String> {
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

pub(crate) fn verify_outbound_query(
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

pub(crate) struct FallbackQueryTrack {
    server: NameServer,
    query: Message,
    transport: QueryTransport,
    edns0_used: bool,
}

pub(crate) fn maybe_record_fallback_negative(
    slot: &mut Option<FallbackQueryTrack>,
    server: &NameServer,
    query: &Message,
    transport: &QueryTransport,
    edns0_used: bool,
) {
    let should_store = slot.as_ref().is_none_or(|existing| {
        !name_server_is_encrypted(&existing.server) && name_server_is_encrypted(server)
    });
    if should_store {
        *slot = Some(FallbackQueryTrack {
            server: server.clone(),
            query: query.clone(),
            transport: transport.clone(),
            edns0_used,
        });
    }
}

pub(crate) fn response_matches_fallback(
    resp: &aioduct::__fuzz::dns_machine::exchange::ExchangeResponse,
    fallback: Option<&FallbackQueryTrack>,
    use_0x20: bool,
) -> bool {
    !name_server_trust_negative(&resp.server)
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

pub(crate) fn verify_completed_exchange_response(
    resp: &aioduct::__fuzz::dns_machine::exchange::ExchangeResponse,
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
    if name_server_is_doq(&resp.server) && resp.message.has_edns_tcp_keepalive() {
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

pub(crate) fn enforce_0x20_for_transport(use_0x20: bool, transport: &QueryTransport) -> bool {
    use_0x20 && !transport.uses_zero_message_id()
}

pub(crate) fn response_matches_for_mode(
    query: &Message,
    response: &Message,
    enforce_0x20: bool,
) -> bool {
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

pub(crate) fn is_negative_msg(
    message: &Message,
    qname: &Name,
    qtype: RecordType,
    qclass: DnsClass,
) -> bool {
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
pub(crate) fn build_crafted_exchange_wire(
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

pub(crate) fn build_lookup_reply_wire(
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

pub(crate) fn build_spoofed_reply(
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

pub(crate) fn push_address_records(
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

pub(crate) fn verify_endpoint_answer(
    ans: &LookupEndpointAnswer,
    current: &CurrentSystemConfig,
    port: u16,
    address_family: AddressFamily,
    selection: &EndpointSelection,
) -> Result<(), String> {
    if ans.scope.view != current.view {
        return Err("LookupEndpointAnswer scope view mismatch".to_owned());
    }
    if ans.scope.families != EndpointFamilies::Both && ans.scope.families != ans.families {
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
        _ => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_lookup_result(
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
        && endpoint_selection_scope(selection)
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

pub(crate) fn verify_socket_addrs(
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

pub(crate) fn should_never_emit_wire_query(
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
        && let Some(scope) = endpoint_selection_scope(selection)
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

pub(crate) fn endpoint_selection_scope(selection: &EndpointSelection) -> Option<&EndpointScope> {
    match selection {
        EndpointSelection::Initial => None,
        EndpointSelection::Refresh(scope) | EndpointSelection::Pinned(scope) => Some(scope),
        _ => None,
    }
}

pub(crate) fn is_onion_name(name: &Name) -> bool {
    name.labels()
        .last()
        .is_some_and(|label| label.eq_ignore_ascii_case(b"onion"))
}

pub(crate) fn is_localhost_name(name: &Name) -> bool {
    name.labels()
        .last()
        .is_some_and(|label| label.eq_ignore_ascii_case(b"localhost"))
}

pub(crate) fn enclosing_zone_for(owner: &Name) -> Result<Name, String> {
    let labels: Vec<&[u8]> = owner.labels().collect();
    if labels.len() >= 2 {
        Name::from_labels(labels[1..].iter().copied())
            .map_err(|err| format!("enclosing zone build failed: {err}"))
    } else {
        Ok(owner.to_lowercase())
    }
}

pub(crate) fn make_soa_record(
    zone: Name,
    class: DnsClass,
    ttl: u32,
    minimum: u32,
) -> Result<Record, String> {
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

pub(crate) fn route_scope(config: &DnsConfig, owner: &Name) -> CacheScope {
    dns_config_route_scope(config, owner)
}

pub(crate) fn next_hop_number(owner: &Name) -> Option<usize> {
    let first = owner.labels().next()?;
    let text = std::str::from_utf8(first).ok()?;
    let digits = text.strip_prefix("cname-hop-")?;
    let num = digits.parse::<usize>().ok()?;
    Some(num.saturating_add(1))
}

pub(crate) fn forged_addr(addr: SocketAddr, change_ip: bool, change_port: bool) -> SocketAddr {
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

pub(crate) fn other_transport(kind: QueryTransportKind) -> QueryTransportKind {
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

pub(crate) fn transport_error_from_u8(kind: u8) -> DnsError {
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
        3 => DnsError::Framing(DnsFramingKind::ZeroLengthFrame),
        4 => DnsError::Tls {
            kind: DnsTlsKind::Certificate,
            message: "certificate verify failed".to_owned(),
        },
        5 => DnsError::Http {
            kind: DnsHttpKind::UnexpectedStatus { status: 503 },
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

pub(crate) fn map_address_family(family: FuzzAddressFamily) -> AddressFamily {
    match family {
        FuzzAddressFamily::Any => AddressFamily::Any,
        FuzzAddressFamily::Ipv4Only => AddressFamily::Ipv4Only,
        FuzzAddressFamily::Ipv6Only => AddressFamily::Ipv6Only,
        FuzzAddressFamily::PreferIpv4 => AddressFamily::PreferIpv4,
        FuzzAddressFamily::PreferIpv6 => AddressFamily::PreferIpv6,
    }
}

pub(crate) fn map_families_tag(tag: u8) -> EndpointFamilies {
    match tag % 3 {
        0 => EndpointFamilies::Both,
        1 => EndpointFamilies::Ipv4,
        _ => EndpointFamilies::Ipv6,
    }
}

pub(crate) fn map_selection(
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

pub(crate) fn derive_seed(data: &[u8], domain_tag: u64) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64 ^ domain_tag;
    for &byte in data.iter().take(128) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}
