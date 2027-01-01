use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use arbitrary::Unstructured;

use crate::types::*;

pub(crate) fn udp_server(
    octets: [u8; 4],
    trust_negative: bool,
    health: FuzzServerHealth,
) -> FuzzServerSpec {
    FuzzServerSpec {
        addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 53),
        protocol: FuzzServerProtocol::Udp,
        trust_negative_responses: trust_negative,
        initial_health: health,
    }
}

pub(crate) fn base_lookup_input(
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

pub(crate) fn build_exchange_input(
    u: &mut Unstructured<'_>,
) -> arbitrary::Result<StructuredExchangeInput> {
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

pub(crate) fn build_lookup_input(
    u: &mut Unstructured<'_>,
) -> arbitrary::Result<StructuredLookupInput> {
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

pub(crate) fn gen_server_spec(
    u: &mut Unstructured<'_>,
    idx: u8,
) -> arbitrary::Result<FuzzServerSpec> {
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

pub(crate) fn gen_exchange_step(u: &mut Unstructured<'_>) -> arbitrary::Result<FuzzExchangeStep> {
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

pub(crate) fn gen_lookup_reply(u: &mut Unstructured<'_>) -> arbitrary::Result<FuzzLookupReply> {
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

pub(crate) fn gen_domain(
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

pub(crate) fn gen_label(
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
