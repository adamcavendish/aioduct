use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use aioduct::__fuzz::dns_machine::cache::{
    CacheEntryMeta, CacheKey, DnsCache, DnsCacheConfig, NegativeEntryInput, NegativeKind,
    PositiveEntryInput,
};
use aioduct::__fuzz::dns_machine::exchange::SeededDnsRng;
use aioduct::__fuzz::dns_machine::fuzz_shim::{
    DnsConfigFields, make_domain_route, name_server_addr,
};
use aioduct::__fuzz::dns_machine::hosts::HostsTable;
use aioduct::__fuzz::dns_machine::lookup::LookupMode;
use aioduct::__fuzz::dns_machine::mdns::is_ipv6_link_local;
use aioduct::__fuzz::dns_machine::servers::ServerTracker;
use aioduct::__fuzz::dns_machine::service_binding::ServiceBindingScheme;
use aioduct::__fuzz::dns_machine::time::MonoTime;
use aioduct::__fuzz::dns_machine::wire::{
    DnsClass, Name, Rcode, Rdata, Record, RecordType, SvcParam, SvcbRecord,
};
use aioduct::__fuzz::dns_machine::{AioductError, LookupOptions, LookupSource, NameServer};

use crate::common::*;
use crate::service_binding::*;

pub(crate) fn run_service_binding_deep_scenario(
    input: &StructuredServiceBindingInput,
) -> Result<(), String> {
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
    let default_cfg = DnsConfigFields {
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
    let current = sb_snapshot(default_cfg.clone().build(), HostsTable::default(), 1);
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
            let files_snap = sb_snapshot(files_cfg.build(), HostsTable::default(), 2);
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
            let hd_snap = sb_snapshot(hd_cfg.build(), hosts, 3);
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
            let search_snap = sb_snapshot(search_cfg.build(), HostsTable::default(), 4);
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
                dname_cfg.domain_routes = vec![make_domain_route(
                    "corp.internal".to_owned(),
                    vec![route_srv],
                    None,
                    None,
                )];
            }
            let snap = sb_snapshot(dname_cfg.build(), HostsTable::default(), 1);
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
            cfg.domain_routes = vec![make_domain_route(
                "corp.internal".to_owned(),
                vec![route_srv],
                None,
                None,
            )];
            let snap = sb_snapshot(cfg.build(), HostsTable::default(), 1);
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
                            responder: name_server_addr(&global_srv),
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
                            responder: name_server_addr(&global_srv),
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
                NameServer::udp(name_server_addr(&global_srv))
                    .map_err(|e| format!("srv build failed: {e}"))?
                    .with_trust_negative_responses(sub != 0),
            ];
            let snap = sb_snapshot(cfg.build(), HostsTable::default(), 1);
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
                responder: name_server_addr(&global_srv),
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
                if !matches!(to_res, Err(AioductError::Timeout)) {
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
                responder: name_server_addr(&global_srv),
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
