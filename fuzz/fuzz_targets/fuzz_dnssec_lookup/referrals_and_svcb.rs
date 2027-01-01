use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use aioduct::__fuzz::dns_machine::cache::{DnsCache, DnsCacheConfig};
use aioduct::__fuzz::dns_machine::endpoint_types::{
    EndpointOutcome, EndpointSelection, EndpointView,
};
use aioduct::__fuzz::dns_machine::fuzz_shim::{
    DnsConfigFields, dns_config_options_mut, dns_config_with_dnssec,
    dns_config_with_dnssec_trust_anchors, name_server_addr,
};
use aioduct::__fuzz::dns_machine::hosts::HostsTable;
use aioduct::__fuzz::dns_machine::lookup::{
    LookupMachine, LookupMachineConfig, LookupMode, LookupResult,
};
use aioduct::__fuzz::dns_machine::mdns::is_dot_local;
use aioduct::__fuzz::dns_machine::servers::ServerTracker;
use aioduct::__fuzz::dns_machine::service_binding::ServiceBindingScheme;
use aioduct::__fuzz::dns_machine::time::{MonoTime, UnixTime};
use aioduct::__fuzz::dns_machine::wire::{
    DnsClass, Name, NsecRecord, Rcode, Rdata, Record, RecordType, SvcParam, SvcbRecord, WireMode,
    decode_message_resilient, encode_message,
};
use aioduct::__fuzz::dns_machine::{
    AddressFamily, AioductError, CurrentSystemConfig, DnsError, DnssecPolicy, DomainRoute,
    LookupOptions, MdnsPolicy, SystemConfigSnapshot,
};
use aioduct::__fuzz::dnssec::{DnssecCrypto, MockDnssecCrypto};

use crate::common::*;

/// `.localhost.`, mDNS `.local.`, split-DNS `DomainRoute`, and signed `CNAME`
/// into an `Insecure` zone.
pub(crate) fn check_dnssec_boundary_prefix_and_referrals(data: &[u8]) -> Result<(), String> {
    let mut c = Cursor::new(data);
    let hierarchy = SignedHierarchy::new(c.u8_or(7));
    let scenario = c.u8_or(0) % 5;
    let s1 = udp_server([198, 51, 100, 1], 53)?;
    let corp_srv = udp_server([10, 0, 0, 53], 53)?;
    let base_now = MonoTime::ZERO.saturating_add(Duration::from_secs(10));
    let wall_now = UnixTime::from_secs(i64::from(BASE_WALL_SECS));

    let mut cfg = dns_config_with_dnssec_trust_anchors(
        dns_config_with_dnssec(
            DnsConfigFields {
                name_servers: vec![s1],
                domain_routes: vec![
                    DomainRoute::new("corp.example.test.", vec![corp_srv.clone()])
                        .map_err(|e| format!("corp route failed: {e}"))?,
                    DomainRoute::new("svc.cluster.local.", vec![corp_srv.clone()])
                        .map_err(|e| format!("cluster.local route failed: {e}"))?,
                ],
                mdns_policy: MdnsPolicy::Rfc6762,
                options: LookupOptions {
                    attempts: 1,
                    timeout: Duration::from_millis(500),
                    ..Default::default()
                },
                ..Default::default()
            }
            .build(),
            DnssecPolicy::Validate,
        ),
        [hierarchy.root_anchor()?],
    );
    dns_config_options_mut(&mut cfg).trust_ad = c.bool_or(false);

    let current = CurrentSystemConfig {
        snapshot: Arc::new(SystemConfigSnapshot {
            hosts: HostsTable::default(),
            config: cfg,
        }),
        view: EndpointView::new(),
        generation: 1,
    };
    let machine_cfg =
        LookupMachineConfig::default().with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
    let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(32));
    let mut tracker = ServerTracker::new();
    let mut rng = SeededRng::new(u64::from(c.u32_or(99)));
    let example = name("example.test.")?;

    match scenario {
        0 | 1 => {
            // Signed CNAME crossing into .onion. (reject, zero leak) or .localhost. (loopback, zero leak).
            let target = if scenario == 0 {
                name("secret.onion.")?
            } else {
                name("loop.localhost.")?
            };
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host: "alias.example.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            false,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    let cname = Record::new(
                        q0.qname.clone(),
                        DnsClass::In,
                        120,
                        Rdata::Cname(target.clone()),
                    );
                    let cname_sig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&cname),
                        BASE_EXPIRATION,
                    )?;
                    // Attach bogus out-of-scope authority SOA/NSEC to verify BoundaryPrefix strips it.
                    let bad_auth = soa_rr(&target, 60, 60)?;
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        vec![cname, cname_sig],
                        vec![bad_auth],
                        Vec::new(),
                    )?))
                },
            )?;
            if scenario == 0 {
                if let LookupResult::Addresses(Ok(_)) = out.finish {
                    return Err("CNAME to .onion. succeeded instead of failing closed".to_owned());
                }
            } else if let LookupResult::Addresses(Err(e)) = out.finish {
                return Err(format!("CNAME to .localhost. failed: {e}"));
            }
        }
        2 => {
            // Signed CNAME crossing into split-DNS DomainRoute (`corp.example.test.`).
            let corp = name("corp.example.test.")?;
            let corp_target = name("int.corp.example.test.")?;
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host: "portal.example.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let include_parent_nsec = c.bool_or(true);
            let out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            false,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    let q_lc = q0.qname.to_lowercase();
                    if q_lc == name("portal.example.test.")? {
                        let cname = Record::new(
                            q0.qname.clone(),
                            DnsClass::In,
                            120,
                            Rdata::Cname(corp_target.clone()),
                        );
                        let sig = hierarchy.sign_rrset(
                            &example,
                            &hierarchy.example_key,
                            std::slice::from_ref(&cname),
                            BASE_EXPIRATION,
                        )?;
                        let mut auth = Vec::new();
                        if include_parent_nsec {
                            let deleg = Record::new(
                                corp.clone(),
                                DnsClass::In,
                                120,
                                Rdata::Nsec(NsecRecord::from_types(
                                    name("zzz.example.test.")?,
                                    &[
                                        RecordType::Ns,
                                        RecordType::Ds,
                                        RecordType::Nsec,
                                        RecordType::Rrsig,
                                    ],
                                )),
                            );
                            let dsig = hierarchy.sign_rrset(
                                &example,
                                &hierarchy.example_key,
                                std::slice::from_ref(&deleg),
                                BASE_EXPIRATION,
                            )?;
                            auth.extend([deleg, dsig]);
                        }
                        Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::NoError,
                            false,
                            vec![cname, sig],
                            auth,
                            Vec::new(),
                        )?))
                    } else {
                        let rr = a_rr(&q0.qname, 120, Ipv4Addr::new(10, 0, 0, 77));
                        let sig = hierarchy.sign_rrset(
                            &corp,
                            &hierarchy.corp_key,
                            std::slice::from_ref(&rr),
                            BASE_EXPIRATION,
                        )?;
                        Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::NoError,
                            false,
                            vec![rr, sig],
                            Vec::new(),
                            Vec::new(),
                        )?))
                    }
                },
            )?;
            if let LookupResult::Addresses(Err(e)) = out.finish {
                return Err(format!("split-DNS CNAME referral failed: {e}"));
            }
        }
        3 => {
            // RFC 6672 DNAME-only or DNAME+synthesized CNAME (plus YXDOMAIN case).
            let include_synth = c.bool_or(true);
            let yxdomain = c.bool_or(false);
            let dname_owner = name("sub.example.test.")?;
            let dname_target = if yxdomain {
                name(&format!("{}.example.test.", "a".repeat(60)))?
            } else {
                name("real.example.test.")?
            };
            let host = if yxdomain {
                format!("{}.{}.sub.example.test.", "b".repeat(60), "c".repeat(60))
            } else {
                "leaf.sub.example.test.".to_owned()
            };
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host,
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            false,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    if q0.qname.to_lowercase() == name("leaf.real.example.test.")? {
                        let rr = a_rr(&q0.qname, 120, Ipv4Addr::new(192, 0, 2, 88));
                        let sig = hierarchy.sign_rrset(
                            &example,
                            &hierarchy.example_key,
                            std::slice::from_ref(&rr),
                            BASE_EXPIRATION,
                        )?;
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::NoError,
                            false,
                            vec![rr, sig],
                            Vec::new(),
                            Vec::new(),
                        )?));
                    }
                    let dname = Record::new(
                        dname_owner.clone(),
                        DnsClass::In,
                        120,
                        Rdata::Dname(dname_target.clone()),
                    );
                    let dsig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&dname),
                        BASE_EXPIRATION,
                    )?;
                    let mut ans = vec![dname, dsig];
                    if yxdomain {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::YxDomain,
                            false,
                            ans,
                            Vec::new(),
                            Vec::new(),
                        )?));
                    }
                    if include_synth {
                        ans.push(Record::new(
                            q0.qname.clone(),
                            DnsClass::In,
                            120,
                            Rdata::Cname(name("leaf.real.example.test.")?),
                        ));
                    }
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        ans,
                        Vec::new(),
                        Vec::new(),
                    )?))
                },
            )?;
            let _ = out;
        }
        _ => {
            // Signed CNAME to unsigned.example.test. (Insecure with signed_ttl_cap) or local route.
            let target_host = if c.bool_or(true) {
                name("u.unsigned.example.test.")?
            } else {
                name("svc.cluster.local.")?
            };
            let is_local = is_dot_local(&target_host);
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host: if is_local {
                        "api.svc.cluster.local.".to_owned()
                    } else {
                        "hop.example.test.".to_owned()
                    },
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            true,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    if q0.qname.to_lowercase() == name("hop.example.test.")? {
                        let cname = Record::new(
                            q0.qname.clone(),
                            DnsClass::In,
                            300,
                            Rdata::Cname(target_host.clone()),
                        );
                        let sig = hierarchy.sign_rrset(
                            &example,
                            &hierarchy.example_key,
                            std::slice::from_ref(&cname),
                            BASE_WALL_SECS + 30,
                        )?;
                        Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::NoError,
                            true,
                            vec![cname, sig],
                            Vec::new(),
                            Vec::new(),
                        )?))
                    } else if is_local {
                        let rr = a_rr(&q0.qname, 120, Ipv4Addr::new(10, 96, 0, 1));
                        let sig = hierarchy.sign_rrset(
                            &name("svc.cluster.local.")?,
                            &hierarchy.corp_key,
                            std::slice::from_ref(&rr),
                            BASE_EXPIRATION,
                        )?;
                        Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::NoError,
                            true,
                            vec![rr, sig],
                            Vec::new(),
                            Vec::new(),
                        )?))
                    } else {
                        let rr = a_rr(&q0.qname, 300, Ipv4Addr::new(192, 0, 2, 91));
                        Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::NoError,
                            true,
                            vec![rr],
                            Vec::new(),
                            Vec::new(),
                        )?))
                    }
                },
            )?;
            let _ = out;
        }
    }

    Ok(())
}

/// Track 3: `LookupMode::ServiceBinding` (`SVCB`/`HTTPS`) under DNSSEC:
/// `Secure` ServiceMode/AliasMode, `Insecure` forged-`AD` override,
/// unvalidated Additional-section glue suppression, RFC 9460 §3.1
/// `suppressed_protected_failure`, and `Bogus` fail-closed.
pub(crate) fn check_dnssec_service_binding(data: &[u8]) -> Result<(), String> {
    let mut c = Cursor::new(data);
    let hierarchy = SignedHierarchy::new(c.u8_or(13));
    let scenario = c.u8_or(0) % 5;
    let s_udp = udp_server([198, 51, 100, 1], 53)?;
    let s_dot = dot_server([198, 51, 100, 2], 853, "dns.example.test")?;
    let base_now = MonoTime::ZERO.saturating_add(Duration::from_secs(10));
    let wall_now = UnixTime::from_secs(i64::from(BASE_WALL_SECS));
    let example = name("example.test.")?;

    let servers = if scenario == 3 {
        vec![s_dot.clone(), s_udp.clone()]
    } else {
        vec![s_udp.clone()]
    };
    let mut cfg = dns_config_with_dnssec_trust_anchors(
        dns_config_with_dnssec(
            DnsConfigFields {
                name_servers: servers,
                options: LookupOptions {
                    attempts: 1,
                    timeout: Duration::from_millis(500),
                    trust_ad: true,
                    rotate: false,
                    ..Default::default()
                },
                ..Default::default()
            }
            .build(),
            DnssecPolicy::Validate,
        ),
        [hierarchy.root_anchor()?],
    );
    dns_config_options_mut(&mut cfg).trust_ad = true;
    let current = CurrentSystemConfig {
        snapshot: Arc::new(SystemConfigSnapshot {
            hosts: HostsTable::default(),
            config: cfg,
        }),
        view: EndpointView::new(),
        generation: 1,
    };
    let machine_cfg =
        LookupMachineConfig::default().with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
    let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(32));
    let mut tracker = ServerTracker::new();
    let mut rng = SeededRng::new(u64::from(c.u32_or(77)));

    let host = if scenario == 1 {
        "svc.unsigned.example.test.".to_owned()
    } else {
        "svc.example.test.".to_owned()
    };
    let mut m = LookupMachine::new(
        LookupMode::ServiceBinding {
            host,
            port: None,
            scheme: ServiceBindingScheme::Https,
        },
        Some(base_now.saturating_add(Duration::from_secs(5))),
        current,
        machine_cfg,
    );

    let out = run_lookup_loop(
        &mut m,
        &mut cache,
        &mut tracker,
        &mut rng,
        base_now,
        wall_now,
        |srv, _, q, _| {
            if scenario == 3 && name_server_addr(srv) == name_server_addr(&s_dot) {
                return Ok(ReplyAction::Error(DnsError::UnexpectedEof));
            }
            if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                return Ok(ReplyAction::Udp(encode_reply(
                    q,
                    rc,
                    true,
                    ans,
                    auth,
                    Vec::new(),
                )?));
            }
            let q0 = &q.questions[0];
            let target = name("edge.example.test.")?;
            let is_target_query = q0.qname.to_lowercase() == target;
            let https_rr = Record::new(
                q0.qname.clone(),
                DnsClass::In,
                120,
                Rdata::Https(SvcbRecord {
                    priority: if is_target_query || c.bool_or(true) {
                        1
                    } else {
                        0
                    },
                    target_name: if is_target_query {
                        Name::root()
                    } else {
                        target.clone()
                    },
                    params: vec![SvcParam::Alpn(vec![b"h2".to_vec()])],
                }),
            );
            match scenario {
                0 => {
                    // Secure HTTPS ServiceMode/AliasMode with optional untrusted Additional glue.
                    let sig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&https_rr),
                        BASE_EXPIRATION,
                    )?;
                    let glue = a_rr(&target, 120, Ipv4Addr::new(192, 0, 2, 123));
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        vec![https_rr, sig],
                        Vec::new(),
                        vec![glue],
                    )?))
                }
                1 => {
                    // Insecure HTTPS with forged upstream AD=1 -> authenticated_data must be false.
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        true,
                        vec![https_rr],
                        Vec::new(),
                        Vec::new(),
                    )?))
                }
                2 => {
                    // Unvalidated Additional-section glue must not be trusted.
                    let sig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&https_rr),
                        BASE_EXPIRATION,
                    )?;
                    let glue_a = a_rr(&target, 120, Ipv4Addr::new(192, 0, 2, 200));
                    let glue_https = Record::new(
                        target.clone(),
                        DnsClass::In,
                        120,
                        Rdata::Https(SvcbRecord {
                            priority: 1,
                            target_name: Name::root(),
                            params: vec![SvcParam::Alpn(vec![b"h3".to_vec()])],
                        }),
                    );
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        vec![https_rr, sig],
                        Vec::new(),
                        vec![glue_a, glue_https],
                    )?))
                }
                3 => {
                    // Protected DoT failed; unprotected UDP sibling returns unsigned negative.
                    let soa = soa_rr(&example, 60, 60)?;
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        Vec::new(),
                        vec![soa],
                        Vec::new(),
                    )?))
                }
                _ => {
                    // Bogus HTTPS must fail closed.
                    let mut sig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&https_rr),
                        BASE_EXPIRATION,
                    )?;
                    if let Rdata::Rrsig(ref mut r) = sig.rdata
                        && let Some(first) = r.signature.first_mut()
                    {
                        *first ^= 0x77;
                    }
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        true,
                        vec![https_rr, sig],
                        Vec::new(),
                        Vec::new(),
                    )?))
                }
            }
        },
    )?;

    match scenario {
        0 | 2 => {
            if let LookupResult::ServiceBinding(Ok(ans)) = &out.finish {
                if !ans.authenticated_data {
                    return Err("Secure HTTPS answer lost authenticated_data=true".to_owned());
                }
                if !ans.additional_addresses.is_empty() {
                    return Err(
                        "unvalidated Additional glue leaked under DNSSEC Validate".to_owned()
                    );
                }
            }
        }
        1 => {
            if let LookupResult::ServiceBinding(Ok(ans)) = &out.finish
                && ans.authenticated_data
            {
                return Err("Insecure HTTPS answer trusted forged upstream AD=1".to_owned());
            }
        }
        3 => {
            if let LookupResult::ServiceBinding(Ok(_)) = &out.finish {
                return Err(
                    "suppressed_protected_failure masked DoT failure with Insecure reply"
                        .to_owned(),
                );
            }
        }
        _ => {
            if !matches!(
                out.finish,
                LookupResult::ServiceBinding(Err(AioductError::Dns(DnsError::DnssecValidation(_))))
            ) {
                return Err(format!(
                    "Bogus HTTPS did not fail closed with DnssecValidation: {:?}",
                    out.finish
                ));
            }
        }
    }

    Ok(())
}

/// Track 4: DoH `Age` SOA subtraction ordering under DNSSEC and adversarial
/// raw-wire responses on both initial queries and `DS`/`DNSKEY` sub-queries.
pub(crate) fn check_dnssec_doh_age_and_raw_wire(data: &[u8]) -> Result<(), String> {
    let mut c = Cursor::new(data);
    let hierarchy = SignedHierarchy::new(c.u8_or(19));
    let mode_sel = c.u8_or(0) % 3;
    let s1 = if mode_sel == 0 {
        doh_server([198, 51, 100, 3], 443, "https://dns.example.test/dns-query")?
    } else {
        udp_server([198, 51, 100, 1], 53)?
    };
    let base_now = MonoTime::ZERO.saturating_add(Duration::from_secs(10));
    let wall_now = UnixTime::from_secs(i64::from(BASE_WALL_SECS));

    let cfg = dns_config_with_dnssec_trust_anchors(
        dns_config_with_dnssec(
            DnsConfigFields {
                name_servers: vec![s1],
                options: LookupOptions {
                    attempts: 1,
                    timeout: Duration::from_millis(300),
                    ..Default::default()
                },
                ..Default::default()
            }
            .build(),
            DnssecPolicy::Validate,
        ),
        [hierarchy.root_anchor()?],
    );
    let current = CurrentSystemConfig {
        snapshot: Arc::new(SystemConfigSnapshot {
            hosts: HostsTable::default(),
            config: cfg,
        }),
        view: EndpointView::new(),
        generation: 1,
    };
    let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(16));
    let mut tracker = ServerTracker::new();
    let mut rng = SeededRng::new(u64::from(c.u32_or(55)));

    if mode_sel == 0 {
        // DoH Age subtraction must happen after DNSSEC verifies the signed SOA RDATA.
        let age_secs = c.u32_or(30) % 400;
        let machine_cfg =
            LookupMachineConfig::default().with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
        let mut m = LookupMachine::new(
            LookupMode::Endpoints {
                host: "aged.example.test.".to_owned(),
                port: 443,
                address_family: AddressFamily::Ipv4Only,
                selection: EndpointSelection::Initial,
            },
            Some(base_now.saturating_add(Duration::from_secs(5))),
            current,
            machine_cfg,
        );
        let example = name("example.test.")?;
        let out = run_lookup_loop(
            &mut m,
            &mut cache,
            &mut tracker,
            &mut rng,
            base_now,
            wall_now,
            |_, _, q, _| {
                if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                    return Ok(ReplyAction::Doh {
                        packet: encode_reply(q, rc, false, ans, auth, Vec::new())?,
                        age_secs,
                    });
                }
                let soa = soa_rr(&example, 300, 120)?;
                let soa_sig = hierarchy.sign_rrset(
                    &example,
                    &hierarchy.example_key,
                    std::slice::from_ref(&soa),
                    BASE_EXPIRATION,
                )?;
                let nsec = Record::new(
                    example.clone(),
                    DnsClass::In,
                    300,
                    Rdata::Nsec(NsecRecord::from_types(
                        name("zzzz.example.test.")?,
                        &[
                            RecordType::Soa,
                            RecordType::Ns,
                            RecordType::Nsec,
                            RecordType::Rrsig,
                        ],
                    )),
                );
                let nsec_sig = hierarchy.sign_rrset(
                    &example,
                    &hierarchy.example_key,
                    std::slice::from_ref(&nsec),
                    BASE_EXPIRATION,
                )?;
                Ok(ReplyAction::Doh {
                    packet: encode_reply(
                        q,
                        Rcode::NxDomain,
                        false,
                        Vec::new(),
                        vec![soa, soa_sig, nsec, nsec_sig],
                        Vec::new(),
                    )?,
                    age_secs,
                })
            },
        )?;
        if !out
            .answers
            .iter()
            .any(|(o, _)| matches!(o, EndpointOutcome::NxDomain))
        {
            return Err(format!(
                "DoH Age={age_secs} broke Secure NXDOMAIN validation: {:?}",
                out.answers
            ));
        }
        return Ok(());
    }

    // Raw-wire mutation fuzzing with permissive or strict MockDnssecCrypto.
    let crypto: Arc<dyn DnssecCrypto> = if c.bool_or(true) {
        Arc::new(MockDnssecCrypto::permissive())
    } else {
        Arc::new(MockDnssecCrypto::strict())
    };
    let machine_cfg = LookupMachineConfig::default().with_dnssec_crypto(crypto);
    let mode = if mode_sel == 1 {
        LookupMode::Resolve {
            host: "app.example.test.".to_owned(),
            port: 443,
            address_family: AddressFamily::Any,
        }
    } else {
        LookupMode::ServiceBinding {
            host: "svc.example.test.".to_owned(),
            port: None,
            scheme: ServiceBindingScheme::Https,
        }
    };
    let mut m = LookupMachine::new(
        mode,
        Some(base_now.saturating_add(Duration::from_secs(3))),
        current,
        machine_cfg,
    );
    let raw = c.rest();
    let _out = run_lookup_loop(
        &mut m,
        &mut cache,
        &mut tracker,
        &mut rng,
        base_now,
        wall_now,
        |_, _, q, _| {
            let pkt = if let Ok(mut decoded) = decode_message_resilient(raw, WireMode::Unicast) {
                decoded.header.id = q.header.id;
                decoded.header.qr = true;
                decoded.header.opcode = q.header.opcode;
                decoded.questions = q.questions.clone();
                encode_message(&decoded, WireMode::Unicast).unwrap_or_else(|_| raw.to_vec())
            } else {
                raw.to_vec()
            };
            Ok(ReplyAction::Udp(pkt))
        },
    )?;
    Ok(())
}
