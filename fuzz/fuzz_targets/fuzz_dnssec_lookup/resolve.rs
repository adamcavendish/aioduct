use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use aioduct::__fuzz::dns_machine::cache::{
    CacheKey, CacheScope, DEFAULT_MAX_ZONE_TRUST_ENTRIES, DnsCache, DnsCacheConfig,
};
use aioduct::__fuzz::dns_machine::endpoint_types::{
    EndpointOutcome, EndpointSelection, EndpointView,
};
use aioduct::__fuzz::dns_machine::fuzz_shim::{
    DnsConfigFields, dns_config_dnssec_validates_scope, dns_config_options_mut,
    dns_config_with_dnssec, dns_config_with_dnssec_trust_anchors, name_server_addr,
};
use aioduct::__fuzz::dns_machine::hosts::HostsTable;
use aioduct::__fuzz::dns_machine::lookup::{
    LookupMachine, LookupMachineConfig, LookupMode, LookupResult,
};
use aioduct::__fuzz::dns_machine::servers::ServerTracker;
use aioduct::__fuzz::dns_machine::time::{MonoTime, UnixTime};
use aioduct::__fuzz::dns_machine::wire::{
    DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE, DNSKEY_PROTOCOL_DNSSEC, DnsClass, Name, NsecRecord, Rcode,
    Rdata, Record, RecordType, effective_ttl,
};
use aioduct::__fuzz::dns_machine::{
    AddressFamily, AioductError, CurrentSystemConfig, DnsError, DnssecPolicy, LookupOptions,
    LookupSource, NameServer, SystemConfigSnapshot,
};
use aioduct::__fuzz::dnssec::{
    DnssecTrustAnchor, InsecureReason, MockDnssecCrypto, ValidatedZoneKeys, VerifiedZoneUpdate,
    ZoneTrust,
};

use crate::common::*;

/// `DnssecTrustAnchor` / `DnsConfig` policy invariants.
pub(crate) fn check_zone_trust_cache_and_config(data: &[u8]) -> Result<(), String> {
    let mut c = Cursor::new(data);
    let _ = DnssecTrustAnchor::iana_root();

    let zone_choice = c.u8_or(0) % 5;
    let zone_str = match zone_choice {
        0 => ".",
        1 => "test.",
        2 => "example.test.",
        3 => "bad..name",
        _ => "",
    };
    let digest_type = c.u8_or(2) % 6;
    let digest_len = usize::from(c.u8_or(32) % 64);
    let digest = c.bytes_padded(digest_len);
    let ds_res = DnssecTrustAnchor::from_ds(
        zone_str,
        c.u16_or(1234),
        c.u8_or(ALG_ED25519),
        digest_type,
        digest,
    );
    if zone_str.is_empty() || zone_str == "bad..name" {
        if ds_res.is_ok() {
            return Err("DnssecTrustAnchor::from_ds accepted invalid zone name".to_owned());
        }
    } else if digest_len == 0 && ds_res.is_ok() {
        return Err("DnssecTrustAnchor::from_ds accepted empty digest".to_owned());
    }

    let protocol = c.u8_or(DNSKEY_PROTOCOL_DNSSEC);
    let flags = c.u16_or(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP);
    let key_len = usize::from(c.u8_or(32) % 64);
    let key_bytes = c.bytes_padded(key_len);
    let key_res = DnssecTrustAnchor::from_dnskey(zone_str, flags, protocol, ALG_ED25519, key_bytes);
    if protocol != DNSKEY_PROTOCOL_DNSSEC && key_res.is_ok() {
        return Err("DnssecTrustAnchor::from_dnskey accepted non-DNSSEC protocol".to_owned());
    }

    let policy = if c.bool_or(true) {
        DnssecPolicy::Validate
    } else {
        DnssecPolicy::Disabled
    };
    let s1 = udp_server([198, 51, 100, 1], 53)?;
    let cfg = dns_config_with_dnssec(
        DnsConfigFields {
            name_servers: vec![s1],
            ..Default::default()
        }
        .build(),
        policy,
    );
    if dns_config_dnssec_validates_scope(&cfg, &CacheScope::Mdns) {
        return Err("dnssec_validates_scope must stay false for CacheScope::Mdns".to_owned());
    }
    let route_scope = CacheScope::route("corp.example.test.")
        .ok_or_else(|| "static route scope failed".to_owned())?;
    if dns_config_dnssec_validates_scope(&cfg, &CacheScope::Global)
        != (policy == DnssecPolicy::Validate)
        || dns_config_dnssec_validates_scope(&cfg, &route_scope)
            != (policy == DnssecPolicy::Validate)
    {
        return Err("dnssec_validates_scope disagreed with DnssecPolicy".to_owned());
    }

    let max_entries = usize::from(c.u8_or(4) % 8);
    let max_pos = Duration::from_secs(u64::from(c.u16_or(300) % 600));
    let max_neg = Duration::from_secs(u64::from(c.u16_or(60) % 300));
    let mut cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(max_entries)
            .with_max_positive_ttl(max_pos)
            .with_max_negative_ttl(max_neg),
    );
    let base_now = MonoTime::ZERO.saturating_add(Duration::from_secs(10));
    let base_wall = UnixTime::from_secs(i64::from(BASE_WALL_SECS));
    let zones = [
        Name::root(),
        name("test.")?,
        name("example.test.")?,
        name("a.example.test.")?,
        name("b.example.test.")?,
    ];

    let expected_zone_trust_cap = if max_entries == 0 {
        0
    } else {
        DEFAULT_MAX_ZONE_TRUST_ENTRIES
    };
    let op_count = usize::from(c.u8_or(6) % 16) + 1;
    let mut current_gen = 0u64;
    for _ in 0..op_count {
        let op = c.u8_or(0) % 6;
        let scope = match c.u8_or(0) % 3 {
            0 => CacheScope::Global,
            1 => route_scope.clone(),
            _ => CacheScope::Mdns,
        };
        let zone = zones[usize::from(c.u8_or(0)) % zones.len()].clone();
        match op {
            0 | 1 => {
                let ttl = effective_ttl(c.u32_or(120) % 900);
                let sig_rem = c.u32_or(180) % 900;
                let update = if c.bool_or(true) {
                    VerifiedZoneUpdate {
                        zone,
                        class: DnsClass::In,
                        trust: ZoneTrust::Secure(ValidatedZoneKeys {
                            keys: Arc::from([make_key(c.u8_or(1))]),
                            ttl,
                            sig_remaining_secs: sig_rem,
                        }),
                    }
                } else {
                    VerifiedZoneUpdate {
                        zone,
                        class: DnsClass::In,
                        trust: ZoneTrust::Insecure {
                            reason: InsecureReason::UnsignedDelegation,
                            ttl,
                        },
                    }
                };
                cache.insert_zone_trust(&scope, &[update], base_now, base_wall);
                if cache.zone_trust_len() > expected_zone_trust_cap {
                    return Err("zone trust cache exceeded capacity".to_owned());
                }
            }
            2 => {
                let advance = u64::from(c.u16_or(0) % 1000);
                let now = base_now.saturating_add(Duration::from_secs(advance));
                let wall = if c.bool_or(false) {
                    UnixTime::from_secs(i64::from(BASE_WALL_SECS).saturating_sub(10))
                } else {
                    UnixTime::from_secs(i64::from(BASE_WALL_SECS).saturating_add(advance as i64))
                };
                let _snap = cache.zone_trust_snapshot(&scope, &zone, DnsClass::In, now, wall);
                if cache.zone_trust_len() > expected_zone_trust_cap {
                    return Err("zone trust cache grew past capacity on snapshot".to_owned());
                }
            }
            3 => {
                cache.clear();
                if cache.zone_trust_len() != 0 {
                    return Err("DnsCache::clear did not clear zone trust".to_owned());
                }
            }
            4 => {
                current_gen += 1;
                cache.sync_generation(current_gen);
                if cache.zone_trust_len() != 0 {
                    return Err("DnsCache::sync_generation did not clear zone trust".to_owned());
                }
            }
            _ => {
                // Verify mDNS never retains zone trust entries.
                let before = cache.zone_trust_len();
                let update = VerifiedZoneUpdate {
                    zone,
                    class: DnsClass::In,
                    trust: ZoneTrust::Insecure {
                        reason: InsecureReason::NoTrustAnchor,
                        ttl: 60,
                    },
                };
                cache.insert_zone_trust(&CacheScope::Mdns, &[update], base_now, base_wall);
                if cache.zone_trust_len() != before {
                    return Err("CacheScope::Mdns inserted into zone trust cache".to_owned());
                }
            }
        }
    }

    Ok(())
}

/// Track 1: End-to-end signed hierarchy resolution, warm zone-trust reuse,
/// `Insecure` forged-`AD` override, `Secure` negative proofs, multi-server
/// `Bogus` failover with subquery pinning, dual-stack fail-closed, clock
/// before Unix epoch, and bypasses.
pub(crate) fn check_dnssec_resolve_and_failover(data: &[u8]) -> Result<(), String> {
    let mut c = Cursor::new(data);
    let hierarchy = SignedHierarchy::new(c.u8_or(1));
    let scenario = c.u8_or(0) % 6;
    let use_endpoints = c.bool_or(false);
    let af = match c.u8_or(0) % 3 {
        0 => AddressFamily::Ipv4Only,
        1 => AddressFamily::Ipv6Only,
        _ => AddressFamily::Any,
    };
    let upstream_ad = c.bool_or(false);
    let s1 = udp_server([198, 51, 100, 1], 53)?;
    let s2 = udp_server([198, 51, 100, 2], 53)?;
    let base_now = MonoTime::ZERO.saturating_add(Duration::from_secs(10));
    let wall_now = UnixTime::from_secs(i64::from(BASE_WALL_SECS));

    let make_current = |servers: Vec<NameServer>,
                        trust_neg: bool,
                        include_hosts: bool|
     -> Result<CurrentSystemConfig, String> {
        let mut options = LookupOptions {
            attempts: 1,
            timeout: Duration::from_millis(500),
            trust_ad: upstream_ad,
            rotate: false,
            ..Default::default()
        };
        if include_hosts {
            options.lookup_order = vec![LookupSource::Dns, LookupSource::Files];
        }
        let hosts = if include_hosts {
            HostsTable::parse("192.0.2.250 app.example.test\n")
        } else {
            HostsTable::default()
        };
        let mut cfg = dns_config_with_dnssec_trust_anchors(
            dns_config_with_dnssec(
                DnsConfigFields {
                    name_servers: servers
                        .into_iter()
                        .map(|s| s.with_trust_negative_responses(trust_neg))
                        .collect(),
                    search: vec!["example.test".to_owned()],
                    options,
                    hosts: hosts.clone(),
                    ..Default::default()
                }
                .build(),
                DnssecPolicy::Validate,
            ),
            [hierarchy.root_anchor()?],
        );
        dns_config_options_mut(&mut cfg).trust_ad = upstream_ad;
        Ok(CurrentSystemConfig {
            snapshot: Arc::new(SystemConfigSnapshot { hosts, config: cfg }),
            view: EndpointView::new(),
            generation: 1,
        })
    };

    let machine_cfg =
        LookupMachineConfig::default().with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
    let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(32));
    let mut tracker = ServerTracker::new();
    let mut rng = SeededRng::new(u64::from(c.u32_or(42)));

    match scenario {
        0 => {
            // Positive Secure chain + RRSIG TTL clamp + warm zone-trust reuse.
            let current = make_current(vec![s1.clone()], false, false)?;
            let sig_life = u32::from(c.u8_or(45) % 90).max(5);
            let mode = if use_endpoints {
                LookupMode::Endpoints {
                    host: "app.example.test.".to_owned(),
                    port: 443,
                    address_family: af,
                    selection: EndpointSelection::Initial,
                }
            } else {
                LookupMode::Resolve {
                    host: "app.example.test.".to_owned(),
                    port: 443,
                    address_family: af,
                }
            };
            let mut m = LookupMachine::new(
                mode,
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current.clone(),
                machine_cfg.clone(),
            );
            let out1 = run_lookup_loop(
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
                            upstream_ad,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    let rr = match q0.qtype {
                        RecordType::A => a_rr(&q0.qname, 300, Ipv4Addr::new(192, 0, 2, 10)),
                        _ => aaaa_rr(
                            &q0.qname,
                            300,
                            Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 10),
                        ),
                    };
                    let sig = hierarchy.sign_rrset(
                        &name("example.test.")?,
                        &hierarchy.example_key,
                        std::slice::from_ref(&rr),
                        BASE_WALL_SECS + sig_life,
                    )?;
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        upstream_ad,
                        vec![rr, sig],
                        Vec::new(),
                        Vec::new(),
                    )?))
                },
            )?;
            match &out1.finish {
                LookupResult::Addresses(Err(e)) | LookupResult::Endpoints(Err(e)) => {
                    return Err(format!("secure positive lookup failed: {e}"));
                }
                _ => {}
            }
            if out1.subqueries.is_empty() {
                return Err("cold DNSSEC lookup emitted no DS/DNSKEY sub-queries".to_owned());
            }
            let key_a = CacheKey::global(name("app.example.test.")?, RecordType::A);
            let key_aaaa = CacheKey::global(name("app.example.test.")?, RecordType::Aaaa);
            for k in [key_a, key_aaaa] {
                if let Some(entry) = cache.peek(&k, base_now) {
                    if !entry.authenticated_data() {
                        return Err("Secure entry cached with authenticated_data=false".to_owned());
                    }
                    if entry.remaining_ttl(base_now) > Duration::from_secs(u64::from(sig_life)) {
                        return Err("Secure entry TTL exceeded RRSIG remaining lifetime".to_owned());
                    }
                }
            }
            // Second lookup (different qname in same zone) must reuse warm zone trust.
            let warm_mode = LookupMode::Resolve {
                host: "api.example.test.".to_owned(),
                port: 443,
                address_family: AddressFamily::Ipv4Only,
            };
            let mut m2 = LookupMachine::new(
                warm_mode,
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let out2 = run_lookup_loop(
                &mut m2,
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
                            upstream_ad,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    let rr = a_rr(&q0.qname, 300, Ipv4Addr::new(192, 0, 2, 11));
                    let sig = hierarchy.sign_rrset(
                        &name("example.test.")?,
                        &hierarchy.example_key,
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
                },
            )?;
            if let LookupResult::Addresses(Err(e)) = out2.finish {
                return Err(format!("warm DNSSEC lookup failed: {e}"));
            }
            if out2
                .subqueries
                .iter()
                .any(|(_, z, _)| z.to_fqdn() == "example.test." || z.to_fqdn() == ".")
            {
                return Err("warm zone-trust lookup re-queried cached apex DNSKEY/DS".to_owned());
            }
        }
        1 => {
            // Insecure delegation with forged upstream AD=1 must produce AD=false.
            let current = make_current(vec![s1], true, false)?;
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host: "web.unsigned.example.test.".to_owned(),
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
                    let rr = a_rr(&q0.qname, 120, Ipv4Addr::new(192, 0, 2, 20));
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        true,
                        vec![rr],
                        Vec::new(),
                        Vec::new(),
                    )?))
                },
            )?;
            if let LookupResult::Addresses(Err(e)) = out.finish {
                return Err(format!("insecure delegation failed: {e}"));
            }
            let key = CacheKey::global(name("web.unsigned.example.test.")?, RecordType::A);
            if let Some(entry) = cache.peek(&key, base_now)
                && entry.authenticated_data()
            {
                return Err("Insecure delegation trusted forged upstream AD=1".to_owned());
            }
        }
        2 => {
            // Secure NXDOMAIN/NODATA trusted even with trust_negative_responses=false.
            let current = make_current(vec![s1], false, false)?;
            let is_nx = c.bool_or(true);
            let mut m = LookupMachine::new(
                LookupMode::Endpoints {
                    host: "missing.example.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                    selection: EndpointSelection::Initial,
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
                    let example = name("example.test.")?;
                    let soa = soa_rr(&example, 120, 120)?;
                    let soa_sig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&soa),
                        BASE_EXPIRATION,
                    )?;
                    let (rc, nsec_owner, nsec_next, types) = if is_nx {
                        (
                            Rcode::NxDomain,
                            name("example.test.")?,
                            name("zzzz.example.test.")?,
                            &[
                                RecordType::Soa,
                                RecordType::Ns,
                                RecordType::Nsec,
                                RecordType::Rrsig,
                            ][..],
                        )
                    } else {
                        (
                            Rcode::NoError,
                            q.questions[0].qname.clone(),
                            name("zzzz.example.test.")?,
                            &[RecordType::Txt, RecordType::Nsec, RecordType::Rrsig][..],
                        )
                    };
                    let nsec = Record::new(
                        nsec_owner,
                        DnsClass::In,
                        120,
                        Rdata::Nsec(NsecRecord::from_types(nsec_next, types)),
                    );
                    let nsec_sig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&nsec),
                        BASE_EXPIRATION,
                    )?;
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        rc,
                        false,
                        Vec::new(),
                        vec![soa, soa_sig, nsec, nsec_sig],
                        Vec::new(),
                    )?))
                },
            )?;
            let expected_ok = out.answers.iter().any(|(o, _)| {
                if is_nx {
                    matches!(o, EndpointOutcome::NxDomain)
                } else {
                    matches!(o, EndpointOutcome::NoData)
                }
            });
            if !expected_ok {
                return Err(format!(
                    "expected Secure negative outcome (is_nx={is_nx}), got {:?}",
                    out.answers
                ));
            }
        }
        3 => {
            // Multi-server Bogus failover: s1 returns bad sig / tampered DS; s2 succeeds.
            let current = make_current(vec![s1.clone(), s2], false, false)?;
            let tamper_subquery = c.bool_or(false);
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host: "app.example.test.".to_owned(),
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
                |srv, _, q, _| {
                    let is_s1 = name_server_addr(srv) == name_server_addr(&s1);
                    if let Some((rc, ans, auth)) =
                        hierarchy.answer_subquery(q, is_s1 && tamper_subquery)?
                    {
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
                    let rr = a_rr(&q0.qname, 120, Ipv4Addr::new(192, 0, 2, 30));
                    let mut sig = hierarchy.sign_rrset(
                        &name("example.test.")?,
                        &hierarchy.example_key,
                        std::slice::from_ref(&rr),
                        BASE_EXPIRATION,
                    )?;
                    if is_s1
                        && !tamper_subquery
                        && let Rdata::Rrsig(ref mut r) = sig.rdata
                        && let Some(first) = r.signature.first_mut()
                    {
                        *first ^= 0xaa;
                    }
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        vec![rr, sig],
                        Vec::new(),
                        Vec::new(),
                    )?))
                },
            )?;
            match out.finish {
                LookupResult::Addresses(Ok(addrs)) if !addrs.is_empty() => {}
                other => {
                    return Err(format!(
                        "multi-server Bogus failover did not recover via s2: {other:?}"
                    ));
                }
            }
        }
        4 => {
            // Dual-stack A Secure + AAAA Bogus fails closed without leaking /etc/hosts.
            let current = make_current(vec![s1], false, true)?;
            let mut m = LookupMachine::new(
                if use_endpoints {
                    LookupMode::Endpoints {
                        host: "app.example.test.".to_owned(),
                        port: 443,
                        address_family: AddressFamily::Any,
                        selection: EndpointSelection::Initial,
                    }
                } else {
                    LookupMode::Resolve {
                        host: "app.example.test.".to_owned(),
                        port: 443,
                        address_family: AddressFamily::Any,
                    }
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
                    let rr = match q0.qtype {
                        RecordType::A => a_rr(&q0.qname, 120, Ipv4Addr::new(192, 0, 2, 40)),
                        _ => aaaa_rr(
                            &q0.qname,
                            120,
                            Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 40),
                        ),
                    };
                    let mut sig = hierarchy.sign_rrset(
                        &name("example.test.")?,
                        &hierarchy.example_key,
                        std::slice::from_ref(&rr),
                        BASE_EXPIRATION,
                    )?;
                    if q0.qtype == RecordType::Aaaa
                        && let Rdata::Rrsig(ref mut r) = sig.rdata
                        && let Some(first) = r.signature.first_mut()
                    {
                        *first ^= 0x55;
                    }
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        vec![rr, sig],
                        Vec::new(),
                        Vec::new(),
                    )?))
                },
            )?;
            let is_bogus = matches!(
                &out.finish,
                LookupResult::Addresses(Err(AioductError::Dns(DnsError::DnssecValidation(_))))
                    | LookupResult::Endpoints(Err(AioductError::Dns(DnsError::DnssecValidation(
                        _
                    ))))
            );
            if !is_bogus {
                return Err(format!(
                    "dual-stack AAAA Bogus did not fail closed with DnssecValidation: {:?}",
                    out.finish
                ));
            }
        }
        _ => {
            // Verify UnixTime::from_secs(0) and bypasses (.localhost., .onion., IP literal) emit zero leaked queries.
            let current = make_current(vec![s1, s2], false, false)?;
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host: "app.example.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current.clone(),
                machine_cfg.clone(),
            );
            let _out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                UnixTime::from_secs(0),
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
                    let rr = a_rr(&q0.qname, 120, Ipv4Addr::new(192, 0, 2, 50));
                    let sig = hierarchy.sign_rrset(
                        &name("example.test.")?,
                        &hierarchy.example_key,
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
                },
            )?;
            // Verify bypasses (.localhost., .onion., IP literal) emit zero queries.
            for host in ["localhost.", "hidden.onion.", "192.0.2.99"] {
                let mut bm = LookupMachine::new(
                    LookupMode::Resolve {
                        host: host.to_owned(),
                        port: 443,
                        address_family: AddressFamily::Ipv4Only,
                    },
                    Some(base_now.saturating_add(Duration::from_secs(5))),
                    current.clone(),
                    machine_cfg.clone(),
                );
                let bout = run_lookup_loop(
                    &mut bm,
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                    base_now,
                    wall_now,
                    |_, _, _, _| Err("bypassed lookup emitted unexpected wire query".to_owned()),
                )?;
                if bout.non_mdns_queries != 0 || bout.mdns_queries != 0 {
                    return Err(format!("bypassed host `{host}` leaked wire query"));
                }
            }
        }
    }

    Ok(())
}
