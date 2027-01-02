use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::core::time::{MonoTime, UnixTime};
use crate::dns::config::NameServer;
use crate::dns::dnssec::{InsecureReason, ValidatedZoneKeys, VerifiedZoneUpdate, ZoneTrust};
use crate::dns::wire::{
    DNSKEY_FLAG_ZONE, DNSKEY_PROTOCOL_DNSSEC, DnskeyRecord, Rdata, SoaRecord, SvcbRecord,
};

fn name(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn a_record(owner: &str, ttl: u32, ip: Ipv4Addr) -> Record {
    Record::new(name(owner), DnsClass::In, ttl, Rdata::A(ip))
}

fn aaaa_record(owner: &str, ttl: u32, ip: Ipv6Addr) -> Record {
    Record::new(name(owner), DnsClass::In, ttl, Rdata::Aaaa(ip))
}

fn cname_record(owner: &str, ttl: u32, target: &str) -> Record {
    Record::new(name(owner), DnsClass::In, ttl, Rdata::Cname(name(target)))
}

fn soa_record(owner: &str, class: DnsClass, ttl: u32, minimum: u32) -> Record {
    Record::new(
        name(owner),
        class,
        ttl,
        Rdata::Soa(SoaRecord {
            mname: name("ns1.example.com."),
            rname: name("hostmaster.example.com."),
            serial: 2026121501,
            refresh: 7200,
            retry: 900,
            expire: 1_209_600,
            minimum,
        }),
    )
}

fn meta(
    responder: &str,
    trust_negative_responses: bool,
    authenticated_data: bool,
) -> CacheEntryMeta {
    CacheEntryMeta {
        responder: addr(responder),
        trust_negative_responses,
        authenticated_data,
    }
}

fn positive_input(
    records: Vec<Record>,
    chain_min_ttl: Option<u32>,
    meta: CacheEntryMeta,
) -> PositiveEntryInput {
    PositiveEntryInput {
        records,
        chain_min_ttl,
        meta,
    }
}

#[test]
fn cache_types_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync + 'static>() {}

    assert_send_sync::<CacheScope>();
    assert_send_sync::<CacheKey>();
    assert_send_sync::<DnsCacheConfig>();
    assert_send_sync::<CacheEntryMeta>();
    assert_send_sync::<PositiveEntryInput>();
    assert_send_sync::<CacheInsertOutcome>();
    assert_send_sync::<NegativeKind>();
    assert_send_sync::<CachedPositive>();
    assert_send_sync::<CachedNegative>();
    assert_send_sync::<CacheEntry>();
    assert_send_sync::<DnsCache>();
    #[cfg(not(target_arch = "wasm32"))]
    assert_send_sync::<SharedDnsCache>();
}

#[test]
fn positive_hit_miss_metadata_and_whole_rrset_replacement() {
    let t0 = MonoTime::ZERO;
    let mut cache = DnsCache::default();
    let key_a = CacheKey::global(name("api.example.com."), RecordType::A);
    let key_aaaa = CacheKey::global(name("api.example.com."), RecordType::Aaaa);

    assert!(cache.is_empty());
    assert_eq!(cache.lookup(&key_a, t0), None);
    assert_eq!(cache.peek(&key_a, t0), None);

    let first_records = vec![
        a_record("api.example.com.", 120, Ipv4Addr::new(192, 0, 2, 1)),
        a_record("api.example.com.", 120, Ipv4Addr::new(192, 0, 2, 2)),
    ];
    let outcome = cache.insert_positive(
        key_a.clone(),
        positive_input(first_records.clone(), None, meta("1.1.1.1:53", true, true)),
        t0,
    );
    assert_eq!(
        outcome,
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(120)),
        }
    );
    assert!(outcome.is_cached());
    assert_eq!(
        outcome.valid_until(),
        Some(t0.plus(Duration::from_secs(120)))
    );
    assert_eq!(cache.len(), 1);

    // Distinct record type does not collide.
    assert_eq!(cache.lookup(&key_aaaa, t0), None);

    let t1 = t0.plus(Duration::from_secs(20));
    let hit = cache
        .lookup(&key_a, t1)
        .expect("expected fresh positive hit");
    assert_eq!(hit.inserted_at(), t0);
    assert_eq!(hit.valid_until(), t0.plus(Duration::from_secs(120)));
    assert_eq!(hit.remaining_ttl(t1), Duration::from_secs(100));
    assert_eq!(hit.responder(), addr("1.1.1.1:53"));
    assert!(hit.trust_negative_responses());
    assert!(hit.authenticated_data());
    match hit {
        CacheEntry::Positive(pos) => {
            assert_eq!(pos.records, first_records);
            assert!(pos.is_fresh(t1));
            assert_eq!(pos.remaining_ttl(t1), Duration::from_secs(100));
        }
        CacheEntry::Negative(_) => panic!("expected positive entry"),
    }

    //= references/rfc/rfc2181.txt#section-5.4
    //= type=test
    //# Servers must never merge RRs from a response with RRs in their cache
    //# to form an RRSet.
    let replacement = vec![a_record(
        "api.example.com.",
        60,
        Ipv4Addr::new(198, 51, 100, 9),
    )];
    let replaced = cache.insert_positive(
        key_a.clone(),
        positive_input(replacement.clone(), None, meta("8.8.8.8:53", false, false)),
        t1,
    );
    assert_eq!(
        replaced,
        CacheInsertOutcome::Cached {
            valid_until: t1.plus(Duration::from_secs(60)),
        }
    );
    assert_eq!(cache.len(), 1);
    let hit = cache.lookup(&key_a, t1).expect("expected replaced entry");
    assert_eq!(hit.responder(), addr("8.8.8.8:53"));
    assert!(!hit.trust_negative_responses());
    assert!(!hit.authenticated_data());
    match hit {
        CacheEntry::Positive(pos) => assert_eq!(pos.records, replacement),
        CacheEntry::Negative(_) => panic!("expected positive entry"),
    }

    // Empty positive RRset is rejected without disturbing existing entry.
    let rejected = cache.insert_positive(
        key_a.clone(),
        positive_input(Vec::new(), None, meta("9.9.9.9:53", true, false)),
        t1,
    );
    assert_eq!(rejected, CacheInsertOutcome::RejectedEmptyRrset);
    assert!(!rejected.is_cached());
    assert_eq!(rejected.valid_until(), None);
    assert_eq!(cache.len(), 1);
    assert!(cache.lookup(&key_a, t1).is_some());
    cache.lru.assert_invariants();
}

#[test]
fn rfc4343_ascii_case_folding_and_non_ascii_isolation() {
    let t0 = MonoTime::ZERO;
    let mut cache = DnsCache::default();

    let mixed_key = CacheKey::global(name("WWW.Example.COM."), RecordType::A);
    assert_eq!(mixed_key.name().to_string(), "www.example.com.");
    assert_eq!(mixed_key.rtype(), RecordType::A);
    assert_eq!(mixed_key.scope(), &CacheScope::Global);

    cache.insert_positive(
        mixed_key,
        positive_input(
            vec![a_record(
                "WWW.Example.COM.",
                60,
                Ipv4Addr::new(203, 0, 113, 1),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );

    let lower_key = CacheKey::global(name("www.example.com."), RecordType::A);
    let flipped_key = CacheKey::global(name("wWw.eXaMpLe.CoM."), RecordType::A);
    assert!(cache.lookup(&lower_key, t0).is_some());
    assert!(cache.lookup(&flipped_key, t0).is_some());

    // RFC 4343 §3: non-ASCII octets 0xDD and 0xFD must NOT fold to each other.
    let upper_latin = Name::from_labels([&[0xDDu8][..], b"example"]).unwrap();
    let lower_latin = Name::from_labels([&[0xFDu8][..], b"example"]).unwrap();
    let k_upper = CacheKey::global(upper_latin.clone(), RecordType::A);
    let k_lower = CacheKey::global(lower_latin.clone(), RecordType::A);
    assert_ne!(k_upper, k_lower);

    cache.insert_positive(
        k_upper.clone(),
        positive_input(
            vec![Record::new(
                upper_latin,
                DnsClass::In,
                60,
                Rdata::A(Ipv4Addr::new(192, 0, 2, 10)),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert!(cache.lookup(&k_upper, t0).is_some());
    assert!(cache.lookup(&k_lower, t0).is_none());
    cache.lru.assert_invariants();
}

#[test]
fn split_dns_scope_isolation_and_route_canonicalization() {
    let t0 = MonoTime::ZERO;
    let mut cache = DnsCache::default();

    let route = DomainRoute {
        domain: "corp.internal".to_owned(),
        name_servers: vec![NameServer::udp(addr("10.0.0.53:53")).unwrap()],
        search_order: Some(10),
        timeout: None,
    };
    let scope_from_route = CacheScope::from_route(&route);
    let scope_mixed = CacheScope::route("CORP.Internal.").unwrap();
    let scope_raw = CacheScope::Route("CORP.INTERNAL.".into());
    let scope_sub = CacheScope::route("vpn.corp.internal").unwrap();

    assert_eq!(scope_from_route, scope_mixed);
    assert_eq!(scope_from_route, scope_raw);
    assert_eq!(scope_from_route.as_route(), Some("corp.internal"));
    assert_eq!(CacheScope::Global.as_route(), None);
    assert_ne!(scope_from_route, CacheScope::Global);
    assert_ne!(scope_from_route, scope_sub);
    assert_eq!(CacheScope::route(""), None);
    assert_eq!(CacheScope::route("."), None);
    assert_eq!(CacheScope::route("bad..corp"), None);

    let global_key = CacheKey::new(
        name("svc.corp.internal."),
        RecordType::A,
        CacheScope::Global,
    );
    let corp_key = CacheKey::new(name("svc.corp.internal."), RecordType::A, scope_from_route);
    let sub_key = CacheKey::new(name("svc.corp.internal."), RecordType::A, scope_sub);

    cache.insert_positive(
        global_key.clone(),
        positive_input(
            vec![a_record(
                "svc.corp.internal.",
                60,
                Ipv4Addr::new(198, 51, 100, 1),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    cache.insert_positive(
        corp_key.clone(),
        positive_input(
            vec![a_record(
                "svc.corp.internal.",
                60,
                Ipv4Addr::new(10, 0, 1, 2),
            )],
            None,
            meta("10.0.0.53:53", true, false),
        ),
        t0,
    );
    cache.insert_positive(
        sub_key.clone(),
        positive_input(
            vec![a_record(
                "svc.corp.internal.",
                60,
                Ipv4Addr::new(10, 99, 1, 2),
            )],
            None,
            meta("10.99.0.53:53", true, false),
        ),
        t0,
    );

    assert_eq!(cache.len(), 3);
    assert_eq!(
        cache.lookup(&global_key, t0).unwrap().responder(),
        addr("1.1.1.1:53")
    );
    assert_eq!(
        cache
            .lookup(
                &CacheKey::new(name("SVC.CORP.INTERNAL."), RecordType::A, scope_mixed),
                t0
            )
            .unwrap()
            .responder(),
        addr("10.0.0.53:53")
    );
    assert_eq!(
        cache.lookup(&sub_key, t0).unwrap().responder(),
        addr("10.99.0.53:53")
    );

    // Invalidating the global entry does not affect split-DNS routes.
    assert!(cache.invalidate(&global_key));
    assert!(!cache.invalidate(&global_key));
    assert!(cache.lookup(&global_key, t0).is_none());
    assert!(cache.lookup(&corp_key, t0).is_some());
    assert!(cache.lookup(&sub_key, t0).is_some());
    cache.lru.assert_invariants();
}

#[test]
fn sync_generation_clears_entries_on_topology_change() {
    let t0 = MonoTime::ZERO;
    let mut cache = DnsCache::with_generation(DnsCacheConfig::default(), 5);
    assert_eq!(cache.generation(), 5);

    let pos_key = CacheKey::global(name("vpn.example.com."), RecordType::A);
    let neg_key = CacheKey::global(name("missing.example.com."), RecordType::Aaaa);
    let soa = soa_record("example.com.", DnsClass::In, 300, 120);

    cache.insert_positive(
        pos_key.clone(),
        positive_input(
            vec![a_record(
                "vpn.example.com.",
                300,
                Ipv4Addr::new(10, 1, 2, 3),
            )],
            None,
            meta("10.0.0.53:53", true, false),
        ),
        t0,
    );
    cache.insert_negative(
        neg_key.clone(),
        NegativeEntryInput {
            kind: NegativeKind::NxDomain,
            target_name: neg_key.name(),
            soa_record: Some(&soa),
            chain_min_ttl: None,
            meta: meta("10.0.0.53:53", true, false),
        },
        t0,
    );
    assert_eq!(cache.len(), 2);

    // Same generation is a no-op.
    assert!(!cache.sync_generation(5));
    assert_eq!(cache.len(), 2);
    assert!(cache.lookup(&pos_key, t0).is_some());
    assert!(cache.lookup(&neg_key, t0).is_some());

    // Generation bump clears both positive and negative entries.
    assert!(cache.sync_generation(6));
    assert_eq!(cache.generation(), 6);
    assert!(cache.is_empty());
    assert!(cache.lookup(&pos_key, t0).is_none());
    assert!(cache.lookup(&neg_key, t0).is_none());

    // Switching to another config with a lower generation also clears.
    cache.insert_positive(
        pos_key.clone(),
        positive_input(
            vec![a_record(
                "vpn.example.com.",
                60,
                Ipv4Addr::new(192, 0, 2, 44),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert_eq!(cache.len(), 1);
    assert!(cache.sync_generation(0));
    assert_eq!(cache.generation(), 0);
    assert!(cache.is_empty());

    // `clear()` preserves generation and config.
    cache.insert_positive(
        pos_key.clone(),
        positive_input(
            vec![a_record(
                "vpn.example.com.",
                60,
                Ipv4Addr::new(192, 0, 2, 44),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    cache.clear();
    assert!(cache.is_empty());
    assert_eq!(cache.generation(), 0);
    cache.lru.assert_invariants();
}

#[test]
fn positive_rrset_uniform_ttl_chain_clamp_bit31_and_policy_caps() {
    let t0 = MonoTime::ZERO;
    let mut cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_positive_ttl(Duration::from_secs(3600))
            .with_stale_grace(Duration::from_secs(60)),
    );
    let key = CacheKey::global(name("multi.example.com."), RecordType::A);

    //= references/rfc/rfc2181.txt#section-5.2
    //= type=test
    //# Consequently the use of differing TTLs in an RRSet is hereby
    //# deprecated, the TTLs of all RRs in an RRSet must be the same.
    let outcome = cache.insert_positive(
        key.clone(),
        positive_input(
            vec![
                a_record("multi.example.com.", 300, Ipv4Addr::new(192, 0, 2, 1)),
                a_record("multi.example.com.", 45, Ipv4Addr::new(192, 0, 2, 2)),
                a_record("multi.example.com.", 180, Ipv4Addr::new(192, 0, 2, 3)),
            ],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert_eq!(
        outcome,
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(45)),
        }
    );
    match cache.lookup(&key, t0).unwrap() {
        CacheEntry::Positive(pos) => {
            assert!(
                pos.records
                    .iter()
                    .all(|rec| rec.raw_ttl() == 45 && rec.ttl() == 45)
            );
        }
        CacheEntry::Negative(_) => panic!("expected positive entry"),
    }

    // CNAME + target chain clamped by explicit `chain_min_ttl`.
    let alias_key = CacheKey::global(name("alias.example.com."), RecordType::A);
    let chained = cache.insert_positive(
        alias_key.clone(),
        positive_input(
            vec![
                cname_record("alias.example.com.", 300, "target.example.com."),
                a_record("target.example.com.", 300, Ipv4Addr::new(192, 0, 2, 9)),
            ],
            Some(25),
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert_eq!(
        chained,
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(25)),
        }
    );
    match cache.lookup(&alias_key, t0).unwrap() {
        CacheEntry::Positive(pos) => {
            assert_eq!(pos.records.len(), 2);
            assert!(pos.records.iter().all(|rec| rec.ttl() == 25));
        }
        CacheEntry::Negative(_) => panic!("expected positive entry"),
    }

    //= references/rfc/rfc2181.txt#section-8
    //= type=test
    //# Implementations are always free to place an upper bound on any TTL
    //# received, and treat any larger values as if they were that upper
    //# bound.  The TTL specifies a maximum time to live, not a mandatory
    //# time to live.
    let long_key = CacheKey::global(name("long.example.com."), RecordType::A);
    let capped = cache.insert_positive(
        long_key.clone(),
        positive_input(
            vec![a_record(
                "long.example.com.",
                MAX_TTL,
                Ipv4Addr::new(192, 0, 2, 8),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert_eq!(
        capped,
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(3600)),
        }
    );
    match cache.lookup(&long_key, t0).unwrap() {
        CacheEntry::Positive(pos) => assert_eq!(pos.records[0].ttl(), 3600),
        CacheEntry::Negative(_) => panic!("expected positive entry"),
    }

    // Config caps exceeding RFC 2181 MAX_TTL are normalized to MAX_TTL.
    let huge_cfg = DnsCache::new(DnsCacheConfig {
        max_positive_ttl: Duration::MAX,
        max_negative_ttl: Duration::MAX,
        ..DnsCacheConfig::default()
    });
    assert_eq!(huge_cfg.config().max_positive_ttl, MAX_DNS_TTL_DURATION);
    assert_eq!(huge_cfg.config().max_negative_ttl, MAX_DNS_TTL_DURATION);

    //= references/rfc/rfc2181.txt#section-8
    //= type=test
    //# Implementations should treat TTL values received with the most
    //# significant bit set as if the entire value received was zero.
    // A record with MSB set in TTL is treated as 0 and removes any prior entry.
    let bit31_outcome = cache.insert_positive(
        key.clone(),
        positive_input(
            vec![
                a_record("multi.example.com.", 300, Ipv4Addr::new(192, 0, 2, 1)),
                a_record(
                    "multi.example.com.",
                    0x8000_003C,
                    Ipv4Addr::new(192, 0, 2, 2),
                ),
            ],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert_eq!(bit31_outcome, CacheInsertOutcome::NotCachedZeroTtl);
    assert!(cache.lookup(&key, t0).is_none());
    assert!(
        cache
            .lookup_stale(&key, t0.plus(Duration::from_secs(50)))
            .is_none()
    );

    // MSB set in `chain_min_ttl` also yields effective TTL 0 and evicts prior entry.
    let chain_bit31 = cache.insert_positive(
        alias_key.clone(),
        positive_input(
            vec![a_record(
                "alias.example.com.",
                300,
                Ipv4Addr::new(192, 0, 2, 9),
            )],
            Some(0x8000_0001),
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert_eq!(chain_bit31, CacheInsertOutcome::NotCachedZeroTtl);
    assert!(cache.lookup(&alias_key, t0).is_none());
    cache.lru.assert_invariants();
}

#[test]
fn ttl_zero_evicts_prior_and_stale_entries_while_min_positive_ttl_overrides() {
    let t0 = MonoTime::ZERO;
    let mut cache =
        DnsCache::new(DnsCacheConfig::default().with_stale_grace(Duration::from_secs(120)));
    let key = CacheKey::global(name("volatile.example.com."), RecordType::A);

    cache.insert_positive(
        key.clone(),
        positive_input(
            vec![a_record(
                "volatile.example.com.",
                30,
                Ipv4Addr::new(192, 0, 2, 1),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );

    // Move into stale grace window; stale entry is initially retrievable.
    let t_stale = t0.plus(Duration::from_secs(45));
    assert!(cache.lookup_stale(&key, t_stale).is_some());

    //= references/rfc/rfc8767.txt#section-7
    //= type=test
    //# The continuing prohibition against using data with a 0-second TTL
    //# beyond the current transaction explicitly extends to it being
    //# unusable even for stale fallback, as it is not to be cached at all.
    let zero_outcome = cache.insert_positive(
        key.clone(),
        positive_input(
            vec![a_record(
                "volatile.example.com.",
                0,
                Ipv4Addr::new(192, 0, 2, 2),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t_stale,
    );
    assert_eq!(zero_outcome, CacheInsertOutcome::NotCachedZeroTtl);
    assert!(cache.lookup(&key, t_stale).is_none());
    assert!(cache.lookup_stale(&key, t_stale).is_none());
    assert!(cache.is_empty());

    // Explicit `min_positive_ttl` caches TTL=0 / short records up to `max_positive_ttl`.
    let mut floored = DnsCache::new(
        DnsCacheConfig::default()
            .with_min_positive_ttl(Duration::from_secs(15))
            .with_max_positive_ttl(Duration::from_secs(10)),
    );
    // `max_positive_ttl` (10s) caps `min_positive_ttl` (15s).
    let capped_floor = floored.insert_positive(
        key.clone(),
        positive_input(
            vec![a_record(
                "volatile.example.com.",
                0,
                Ipv4Addr::new(192, 0, 2, 3),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert_eq!(
        capped_floor,
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(10)),
        }
    );
    assert!(
        floored
            .lookup(&key, t0.plus(Duration::from_secs(9)))
            .is_some()
    );
    assert!(
        floored
            .lookup(&key, t0.plus(Duration::from_secs(10)))
            .is_none()
    );

    // `max_positive_ttl == 0` disables positive caching cleanly.
    let mut zero_cap = DnsCache::new(
        DnsCacheConfig::default()
            .with_min_positive_ttl(Duration::from_secs(10))
            .with_max_positive_ttl(Duration::ZERO),
    );
    assert_eq!(
        zero_cap.insert_positive(
            key,
            positive_input(
                vec![a_record(
                    "volatile.example.com.",
                    60,
                    Ipv4Addr::new(192, 0, 2, 4)
                )],
                None,
                meta("1.1.1.1:53", true, false),
            ),
            t0,
        ),
        CacheInsertOutcome::NotCachedZeroTtl
    );
    assert!(zero_cap.is_empty());
}

#[test]
fn negative_caching_rfc2308_ttl_soa_validation_and_trust_preservation() {
    let t0 = MonoTime::ZERO;
    let mut cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_min_positive_ttl(Duration::from_secs(60))
            .with_max_negative_ttl(Duration::from_secs(180)),
    );

    let nx_key = CacheKey::global(name("missing.sub.example.com."), RecordType::A);
    let nodata_key = CacheKey::global(name("missing.sub.example.com."), RecordType::Aaaa);

    //= references/rfc/rfc2308.txt#section-5
    //= type=test
    //# When the authoritative server creates this record its TTL
    //# is taken from the minimum of the SOA.MINIMUM field and SOA's TTL.
    // Case 1: soa.minimum (45) < soa.ttl (300) -> 45s.
    let soa_min_smaller = soa_record("EXAMPLE.COM.", DnsClass::In, 300, 45);
    let nx_outcome = cache.insert_negative(
        nx_key.clone(),
        NegativeEntryInput {
            kind: NegativeKind::NxDomain,
            target_name: nx_key.name(),
            soa_record: Some(&soa_min_smaller),
            chain_min_ttl: None,
            meta: meta("10.0.0.53:53", false, true),
        },
        t0,
    );
    assert_eq!(
        nx_outcome,
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(45)),
        }
    );

    // Negative entry is keyed per (Name, RecordType, CacheScope): AAAA is still a miss.
    assert!(cache.lookup(&nodata_key, t0).is_none());

    // Untrusted negative metadata (`trust_negative_responses == false`) is preserved.
    match cache.lookup(&nx_key, t0).expect("expected cached NXDOMAIN") {
        CacheEntry::Negative(neg) => {
            assert_eq!(neg.kind, NegativeKind::NxDomain);
            assert_eq!(neg.soa_owner, name("example.com."));
            assert_eq!(neg.responder, addr("10.0.0.53:53"));
            assert!(!neg.trust_negative_responses);
            assert!(neg.authenticated_data);
            assert_eq!(neg.inserted_at, t0);
            assert_eq!(neg.valid_until, t0.plus(Duration::from_secs(45)));
            assert!(neg.is_fresh(t0));
            assert_eq!(
                neg.remaining_ttl(t0.plus(Duration::from_secs(5))),
                Duration::from_secs(40)
            );
        }
        CacheEntry::Positive(_) => panic!("expected negative entry"),
    }

    // Case 2: soa.ttl (90) < soa.minimum (600) -> 90s; NODATA with trusted responder.
    let soa_ttl_smaller = soa_record("sub.example.com.", DnsClass::In, 90, 600);
    let nodata_outcome = cache.insert_negative(
        nodata_key.clone(),
        NegativeEntryInput {
            kind: NegativeKind::NoData,
            target_name: nodata_key.name(),
            soa_record: Some(&soa_ttl_smaller),
            chain_min_ttl: None,
            meta: meta("1.1.1.1:53", true, false),
        },
        t0,
    );
    assert_eq!(
        nodata_outcome,
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(90)),
        }
    );
    match cache.lookup(&nodata_key, t0).unwrap() {
        CacheEntry::Negative(neg) => {
            assert_eq!(neg.kind, NegativeKind::NoData);
            assert!(neg.trust_negative_responses);
            assert!(!neg.authenticated_data);
        }
        CacheEntry::Positive(_) => panic!("expected negative entry"),
    }

    // Case 3: capped by `max_negative_ttl` (180s) when both soa.ttl and soa.minimum exceed it.
    let long_key = CacheKey::global(name("cap.example.com."), RecordType::A);
    let soa_long = soa_record(".", DnsClass::In, 900, 600);
    assert_eq!(
        cache.insert_negative(
            long_key,
            NegativeEntryInput {
                kind: NegativeKind::NxDomain,
                target_name: &name("cap.example.com."),
                soa_record: Some(&soa_long),
                chain_min_ttl: None,
                meta: meta("1.1.1.1:53", true, false),
            },
            t0,
        ),
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(180)),
        }
    );

    // Case 4: CNAME-followed negative validates SOA against final `target_name`
    // and clamps by `chain_min_ttl`.
    let cname_nx_key = CacheKey::global(name("alias.example.com."), RecordType::A);
    let target_name = name("dead.other.test.");
    let target_soa = soa_record("other.test.", DnsClass::In, 120, 120);
    assert_eq!(
        cache.insert_negative(
            cname_nx_key.clone(),
            NegativeEntryInput {
                kind: NegativeKind::NxDomain,
                target_name: &target_name,
                soa_record: Some(&target_soa),
                chain_min_ttl: Some(30),
                meta: meta("1.1.1.1:53", true, false),
            },
            t0,
        ),
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(30)),
        }
    );
    match cache.lookup(&cname_nx_key, t0).unwrap() {
        CacheEntry::Negative(neg) => assert_eq!(neg.soa_owner, name("other.test.")),
        CacheEntry::Positive(_) => panic!("expected negative entry"),
    }

    // Case 5: SOA validation failures and TTL==0 MUST NOT cache (even when
    // `min_positive_ttl` is non-zero) and MUST remove any stale prior entry.
    let victim = CacheKey::global(name("victim.example.com."), RecordType::A);
    let seed_positive = |cache: &mut DnsCache| {
        cache.insert_positive(
            victim.clone(),
            positive_input(
                vec![a_record(
                    "victim.example.com.",
                    120,
                    Ipv4Addr::new(192, 0, 2, 7),
                )],
                None,
                meta("1.1.1.1:53", true, false),
            ),
            t0,
        );
        assert!(cache.lookup(&victim, t0).is_some());
    };

    //= references/rfc/rfc2308.txt#section-5
    //= type=test
    //# Negative responses without SOA records SHOULD NOT be cached as there
    //# is no way to prevent the negative responses looping forever between a
    //# pair of servers even with a short TTL.
    seed_positive(&mut cache);
    assert_eq!(
        cache.insert_negative(
            victim.clone(),
            NegativeEntryInput {
                kind: NegativeKind::NxDomain,
                target_name: victim.name(),
                soa_record: None,
                chain_min_ttl: None,
                meta: meta("1.1.1.1:53", true, false),
            },
            t0,
        ),
        CacheInsertOutcome::NotCachedInvalidSoa
    );
    assert!(cache.lookup(&victim, t0).is_none());

    // Non-IN class SOA rejected + prior removed.
    seed_positive(&mut cache);
    let ch_soa = soa_record("example.com.", DnsClass::Ch, 120, 120);
    assert_eq!(
        cache.insert_negative(
            victim.clone(),
            NegativeEntryInput {
                kind: NegativeKind::NxDomain,
                target_name: victim.name(),
                soa_record: Some(&ch_soa),
                chain_min_ttl: None,
                meta: meta("1.1.1.1:53", true, false),
            },
            t0,
        ),
        CacheInsertOutcome::NotCachedInvalidSoa
    );
    assert!(cache.lookup(&victim, t0).is_none());

    //= references/rfc/rfc2308.txt#section-5
    //= type=test
    //# This is done by
    //# including the SOA record from the zone in the authority section of
    //# the reply.
    // Non-enclosing SOA rejected + prior removed.
    seed_positive(&mut cache);
    let wrong_zone_soa = soa_record("notexample.com.", DnsClass::In, 120, 120);
    assert_eq!(
        cache.insert_negative(
            victim.clone(),
            NegativeEntryInput {
                kind: NegativeKind::NoData,
                target_name: victim.name(),
                soa_record: Some(&wrong_zone_soa),
                chain_min_ttl: None,
                meta: meta("1.1.1.1:53", true, false),
            },
            t0,
        ),
        CacheInsertOutcome::NotCachedInvalidSoa
    );
    assert!(cache.lookup(&victim, t0).is_none());

    // Non-SOA record rejected + prior removed.
    seed_positive(&mut cache);
    let not_soa = a_record("example.com.", 120, Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(
        cache.insert_negative(
            victim.clone(),
            NegativeEntryInput {
                kind: NegativeKind::NoData,
                target_name: victim.name(),
                soa_record: Some(&not_soa),
                chain_min_ttl: None,
                meta: meta("1.1.1.1:53", true, false),
            },
            t0,
        ),
        CacheInsertOutcome::NotCachedInvalidSoa
    );
    assert!(cache.lookup(&victim, t0).is_none());

    // SOA TTL == 0, SOA MINIMUM == 0, MSB bit-31 set on SOA TTL or MINIMUM,
    // or zero/MSB-set chain_min_ttl -> NotCachedZeroTtl (unaffected by
    // `min_positive_ttl == 60s`!) and removes prior entry.
    for (bad_soa, chain_bound) in [
        (soa_record("example.com.", DnsClass::In, 0, 120), None),
        (soa_record("example.com.", DnsClass::In, 120, 0), None),
        (
            soa_record("example.com.", DnsClass::In, 0x8000_0064, 120),
            None,
        ),
        (
            soa_record("example.com.", DnsClass::In, 120, 0x8000_0064),
            None,
        ),
        (soa_record("example.com.", DnsClass::In, 120, 120), Some(0)),
        (
            soa_record("example.com.", DnsClass::In, 120, 120),
            Some(0x8000_0005),
        ),
    ] {
        seed_positive(&mut cache);
        assert_eq!(
            cache.insert_negative(
                victim.clone(),
                NegativeEntryInput {
                    kind: NegativeKind::NxDomain,
                    target_name: victim.name(),
                    soa_record: Some(&bad_soa),
                    chain_min_ttl: chain_bound,
                    meta: meta("1.1.1.1:53", true, false),
                },
                t0,
            ),
            CacheInsertOutcome::NotCachedZeroTtl
        );
        assert!(cache.lookup(&victim, t0).is_none());
    }

    // `max_negative_ttl == 0` prevents negative caching and evicts prior entry.
    let mut zero_neg_cap =
        DnsCache::new(DnsCacheConfig::default().with_max_negative_ttl(Duration::ZERO));
    zero_neg_cap.insert_positive(
        victim.clone(),
        positive_input(
            vec![a_record(
                "victim.example.com.",
                120,
                Ipv4Addr::new(192, 0, 2, 7),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    let valid_soa = soa_record("example.com.", DnsClass::In, 120, 120);
    assert_eq!(
        zero_neg_cap.insert_negative(
            victim.clone(),
            NegativeEntryInput {
                kind: NegativeKind::NoData,
                target_name: victim.name(),
                soa_record: Some(&valid_soa),
                chain_min_ttl: None,
                meta: meta("1.1.1.1:53", true, false),
            },
            t0,
        ),
        CacheInsertOutcome::NotCachedZeroTtl
    );
    assert!(zero_neg_cap.lookup(&victim, t0).is_none());

    // `select_negative_soa` picks enclosing IN-class SOA with minimal negative TTL.
    let target = name("host.example.com.");
    let authorities = vec![
        a_record("example.com.", 10, Ipv4Addr::new(192, 0, 2, 1)),
        soa_record("example.com.", DnsClass::Ch, 5, 5),
        soa_record("other.com.", DnsClass::In, 1, 1),
        soa_record("example.com.", DnsClass::In, 200, 120),
        soa_record(".", DnsClass::In, 60, 90),
    ];
    let selected = select_negative_soa(&authorities, &target).expect("expected enclosing IN SOA");
    assert_eq!(selected.name, name("."));
    assert_eq!(selected.ttl(), 60);
    assert!(select_negative_soa(&authorities[..3], &target).is_none());
    cache.lru.assert_invariants();
}

#[test]
fn exact_expiry_boundary_and_rfc8767_stale_grace_window() {
    let t0 = MonoTime::ZERO;
    let one_ns = Duration::from_nanos(1);

    // 1. Default (`stale_grace == 0`): exact `now < valid_until` freshness
    //    boundary and immediate eviction on expired access.
    let mut strict = DnsCache::default();
    let pos_key = CacheKey::global(name("exact.example.com."), RecordType::A);
    let neg_key = CacheKey::global(name("exact-neg.example.com."), RecordType::A);
    let soa = soa_record("example.com.", DnsClass::In, 30, 30);

    strict.insert_positive(
        pos_key.clone(),
        positive_input(
            vec![a_record(
                "exact.example.com.",
                30,
                Ipv4Addr::new(192, 0, 2, 5),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    strict.insert_negative(
        neg_key.clone(),
        NegativeEntryInput {
            kind: NegativeKind::NxDomain,
            target_name: neg_key.name(),
            soa_record: Some(&soa),
            chain_min_ttl: None,
            meta: meta("1.1.1.1:53", true, false),
        },
        t0,
    );

    let valid_until = t0.plus(Duration::from_secs(30));
    assert!(strict.lookup(&pos_key, valid_until.minus(one_ns)).is_some());
    assert!(strict.lookup(&neg_key, valid_until.minus(one_ns)).is_some());
    assert!(
        strict
            .lookup_stale(&pos_key, valid_until.minus(one_ns))
            .is_none()
    );

    //= references/rfc/rfc2308.txt#section-5
    //= type=test
    //# This TTL decrements in a similar manner to a normal cached answer and
    //# upon reaching zero (0) indicates the cached negative answer MUST NOT
    //# be used again.
    assert!(strict.lookup(&pos_key, valid_until).is_none());
    assert!(strict.lookup(&neg_key, valid_until).is_none());
    assert!(strict.is_empty());

    // `lookup_stale` with `stale_grace == 0` also evicts an expired entry.
    strict.insert_positive(
        pos_key.clone(),
        positive_input(
            vec![a_record(
                "exact.example.com.",
                10,
                Ipv4Addr::new(192, 0, 2, 5),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert!(
        strict
            .lookup_stale(&pos_key, t0.plus(Duration::from_secs(10)))
            .is_none()
    );
    assert!(strict.is_empty());

    // 2. Serve-stale enabled (`stale_grace == 20s`).
    let mut stale_cache =
        DnsCache::new(DnsCacheConfig::default().with_stale_grace(Duration::from_secs(20)));
    stale_cache.insert_positive(
        pos_key.clone(),
        positive_input(
            vec![a_record(
                "exact.example.com.",
                30,
                Ipv4Addr::new(192, 0, 2, 6),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );

    // Before expiry: fresh `lookup` hits; `lookup_stale` returns None and retains entry.
    assert!(
        stale_cache
            .lookup_stale(&pos_key, valid_until.minus(one_ns))
            .is_none()
    );
    assert!(
        stale_cache
            .lookup(&pos_key, valid_until.minus(one_ns))
            .is_some()
    );

    //= references/rfc/rfc8767.txt#section-4
    //= type=test
    //# If the data is
    //# unable to be authoritatively refreshed when the TTL expires, the
    //# record MAY be used as though it is unexpired.
    // At exact expiry `now == valid_until`: normal `lookup` returns None but retains
    // entry for `lookup_stale`.
    assert!(stale_cache.lookup(&pos_key, valid_until).is_none());
    assert_eq!(stale_cache.len(), 1);
    let stale_hit = stale_cache
        .lookup_stale(&pos_key, valid_until)
        .expect("expected stale hit at valid_until");
    assert_eq!(stale_hit.remaining_ttl(valid_until), Duration::ZERO);

    let grace_end = valid_until.plus(Duration::from_secs(20));
    assert!(
        stale_cache
            .lookup(&pos_key, grace_end.minus(one_ns))
            .is_none()
    );
    assert!(
        stale_cache
            .lookup_stale(&pos_key, grace_end.minus(one_ns))
            .is_some()
    );

    // At exact end of grace window (`now == valid_until + stale_grace`), entry is evicted.
    assert!(stale_cache.lookup_stale(&pos_key, grace_end).is_none());
    assert!(stale_cache.is_empty());

    // Normal `lookup` past grace window also evicts immediately.
    stale_cache.insert_positive(
        pos_key.clone(),
        positive_input(
            vec![a_record(
                "exact.example.com.",
                30,
                Ipv4Addr::new(192, 0, 2, 6),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert!(stale_cache.lookup(&pos_key, grace_end).is_none());
    assert!(stale_cache.is_empty());

    // Expired lookup within grace window does NOT promote ahead of fresh entries,
    // while `lookup_stale` DOES promote.
    let k_stale = CacheKey::global(name("stale-order.example.com."), RecordType::A);
    let k_fresh = CacheKey::global(name("fresh-order.example.com."), RecordType::A);
    stale_cache.insert_positive(
        k_stale.clone(),
        positive_input(
            vec![a_record(
                "stale-order.example.com.",
                10,
                Ipv4Addr::new(192, 0, 2, 11),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    stale_cache.insert_positive(
        k_fresh.clone(),
        positive_input(
            vec![a_record(
                "fresh-order.example.com.",
                100,
                Ipv4Addr::new(192, 0, 2, 12),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert_eq!(
        stale_cache.lru.keys_mru_to_lru(),
        vec![k_fresh.clone(), k_stale.clone()]
    );
    assert!(
        stale_cache
            .lookup(&k_stale, t0.plus(Duration::from_secs(15)))
            .is_none()
    );
    assert_eq!(
        stale_cache.lru.keys_mru_to_lru(),
        vec![k_fresh.clone(), k_stale.clone()]
    );
    assert!(
        stale_cache
            .lookup_stale(&k_stale, t0.plus(Duration::from_secs(15)))
            .is_some()
    );
    assert_eq!(
        stale_cache.lru.keys_mru_to_lru(),
        vec![k_stale.clone(), k_fresh.clone()]
    );

    // `purge_expired` keeps fresh and in-grace entries while evicting expired ones.
    let k_dead = CacheKey::global(name("dead-order.example.com."), RecordType::A);
    stale_cache.insert_positive(
        k_dead.clone(),
        positive_input(
            vec![a_record(
                "dead-order.example.com.",
                5,
                Ipv4Addr::new(192, 0, 2, 13),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    // At t0 + 25s: k_dead (5 + 20 = 25) is expired past grace; k_stale (10 + 20 = 30)
    // is still in grace; k_fresh (100) is fresh.
    assert_eq!(
        stale_cache.purge_expired(t0.plus(Duration::from_secs(25))),
        1
    );
    assert_eq!(stale_cache.lru.keys_mru_to_lru(), vec![k_stale, k_fresh]);

    // Stale negative entry obeys exact grace window boundaries and preserves trust flag.
    let stale_neg_key = CacheKey::global(name("stale-neg.example.com."), RecordType::A);
    stale_cache.insert_negative(
        stale_neg_key.clone(),
        NegativeEntryInput {
            kind: NegativeKind::NoData,
            target_name: stale_neg_key.name(),
            soa_record: Some(&soa),
            chain_min_ttl: None,
            meta: meta("10.0.0.53:53", false, false),
        },
        t0,
    );
    assert!(stale_cache.lookup(&stale_neg_key, valid_until).is_none());
    match stale_cache
        .lookup_stale(&stale_neg_key, valid_until)
        .expect("expected stale negative hit inside grace window")
    {
        CacheEntry::Negative(neg) => {
            assert_eq!(neg.kind, NegativeKind::NoData);
            assert!(!neg.trust_negative_responses);
        }
        CacheEntry::Positive(_) => panic!("expected negative entry"),
    }
    assert!(
        stale_cache
            .lookup_stale(&stale_neg_key, grace_end)
            .is_none()
    );
    stale_cache.lru.assert_invariants();
}

#[test]
fn bounded_lru_promotion_eviction_overwrite_free_list_and_disabled_mode() {
    let t0 = MonoTime::ZERO;

    // 1. Disabled mode (`max_entries == 0`).
    let mut disabled = DnsCache::new(DnsCacheConfig::default().with_max_entries(0));
    let k0 = CacheKey::global(name("disabled.example.com."), RecordType::A);
    let soa = soa_record("example.com.", DnsClass::In, 60, 60);
    assert_eq!(
        disabled.insert_positive(
            k0.clone(),
            positive_input(Vec::new(), None, meta("1.1.1.1:53", true, false)),
            t0,
        ),
        CacheInsertOutcome::RejectedEmptyRrset
    );
    assert_eq!(
        disabled.insert_positive(
            k0.clone(),
            positive_input(
                vec![a_record(
                    "disabled.example.com.",
                    60,
                    Ipv4Addr::new(192, 0, 2, 1)
                )],
                None,
                meta("1.1.1.1:53", true, false),
            ),
            t0,
        ),
        CacheInsertOutcome::Disabled
    );
    assert_eq!(
        disabled.insert_negative(
            k0.clone(),
            NegativeEntryInput {
                kind: NegativeKind::NxDomain,
                target_name: k0.name(),
                soa_record: Some(&soa),
                chain_min_ttl: None,
                meta: meta("1.1.1.1:53", true, false),
            },
            t0,
        ),
        CacheInsertOutcome::Disabled
    );
    assert!(disabled.is_empty());
    assert_eq!(disabled.lru.slot_count(), 0);
    assert!(disabled.lookup(&k0, t0).is_none());
    assert!(disabled.lookup_stale(&k0, t0).is_none());
    disabled.lru.assert_invariants();

    // 2. Single-slot boundary (`max_entries == 1`).
    let mut single = DnsCache::new(DnsCacheConfig::default().with_max_entries(1));
    let ka = CacheKey::global(name("a.example.com."), RecordType::A);
    let kb = CacheKey::global(name("b.example.com."), RecordType::A);
    single.insert_positive(
        ka.clone(),
        positive_input(
            vec![a_record("a.example.com.", 60, Ipv4Addr::new(192, 0, 2, 1))],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    single.lru.assert_invariants();
    single.insert_positive(
        kb.clone(),
        positive_input(
            vec![a_record("b.example.com.", 60, Ipv4Addr::new(192, 0, 2, 2))],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert_eq!(single.len(), 1);
    assert_eq!(single.lru.slot_count(), 1);
    assert!(single.lookup(&ka, t0).is_none());
    assert!(single.lookup(&kb, t0).is_some());
    assert!(single.invalidate(&kb));
    assert!(single.is_empty());
    single.lru.assert_invariants();

    // 3. Capacity 3: exact promotion, eviction, overwrite, and free-list reuse.
    let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(3));
    let k1 = CacheKey::global(name("one.example.com."), RecordType::A);
    let k2 = CacheKey::global(name("two.example.com."), RecordType::A);
    let k3 = CacheKey::global(name("three.example.com."), RecordType::A);
    let k4 = CacheKey::global(name("four.example.com."), RecordType::A);

    for (i, key) in [k1.clone(), k2.clone(), k3.clone()].into_iter().enumerate() {
        cache.insert_positive(
            key,
            positive_input(
                vec![a_record(
                    "item.example.com.",
                    60,
                    Ipv4Addr::new(192, 0, 2, (i + 1) as u8),
                )],
                None,
                meta("1.1.1.1:53", true, false),
            ),
            t0,
        );
    }
    assert_eq!(
        cache.lru.keys_mru_to_lru(),
        vec![k3.clone(), k2.clone(), k1.clone()]
    );

    // Promote `k1` via lookup -> order becomes [k1, k3, k2].
    assert!(cache.lookup(&k1, t0).is_some());
    assert_eq!(
        cache.lru.keys_mru_to_lru(),
        vec![k1.clone(), k3.clone(), k2.clone()]
    );

    // Overwrite `k2` -> promotes `k2` without evicting `k1` or `k3`.
    cache.insert_positive(
        k2.clone(),
        positive_input(
            vec![a_record(
                "two.example.com.",
                90,
                Ipv4Addr::new(192, 0, 2, 22),
            )],
            None,
            meta("8.8.8.8:53", true, false),
        ),
        t0,
    );
    assert_eq!(
        cache.lru.keys_mru_to_lru(),
        vec![k2.clone(), k1.clone(), k3.clone()]
    );

    // Insert `k4` -> evicts LRU tail `k3` and reuses its slot.
    cache.insert_positive(
        k4.clone(),
        positive_input(
            vec![a_record(
                "four.example.com.",
                60,
                Ipv4Addr::new(192, 0, 2, 4),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert_eq!(cache.len(), 3);
    assert_eq!(cache.lru.slot_count(), 3);
    assert!(cache.lookup(&k3, t0).is_none());
    assert_eq!(cache.lru.keys_mru_to_lru(), vec![k4, k2, k1]);
    cache.lru.assert_invariants();

    // 4. Deterministic churn stress test verifying bounded `slot_count` and
    //    doubly-linked list + free-list invariants at every iteration (Miri-checked).
    let mut churn = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(8)
            .with_stale_grace(Duration::from_secs(5)),
    );
    let keys: Vec<CacheKey> = (0..16)
        .map(|i| {
            let scope = if i % 3 == 0 {
                CacheScope::Route("corp.test".into())
            } else {
                CacheScope::Global
            };
            CacheKey::new(
                name(&format!("host-{i}.example.com.")),
                RecordType::A,
                scope,
            )
        })
        .collect();

    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next_rand = || -> usize {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        (state >> 32) as usize
    };

    let iters = if cfg!(miri) { 40u64 } else { 250u64 };
    for iter in 0..iters {
        let now = t0.plus(Duration::from_secs(iter / 5));
        let key = keys[next_rand() % keys.len()].clone();
        match next_rand() % 6 {
            0 | 1 => {
                let ttl = ((next_rand() % 10) + 1) as u32;
                churn.insert_positive(
                    key,
                    positive_input(
                        vec![a_record(
                            "host.example.com.",
                            ttl,
                            Ipv4Addr::new(192, 0, 2, 1),
                        )],
                        None,
                        meta("1.1.1.1:53", true, false),
                    ),
                    now,
                );
            }
            2 => {
                let _ = churn.lookup(&key, now);
            }
            3 => {
                let _ = churn.lookup_stale(&key, now);
            }
            4 => {
                let _ = churn.invalidate(&key);
            }
            _ => {
                let _ = churn.purge_expired(now);
            }
        }
        assert!(churn.lru.slot_count() <= 8);
        churn.lru.assert_invariants();
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_dns_cache_coordinates_operations_and_generation_sync() {
    let t0 = MonoTime::ZERO;
    let shared = SharedDnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(16)
            .with_stale_grace(Duration::from_secs(10)),
    );
    let clone = &shared;
    let key = CacheKey::global(name("shared.example.com."), RecordType::Aaaa);
    let soa = soa_record("example.com.", DnsClass::In, 60, 60);

    assert_eq!(shared.config().max_entries, 16);
    assert_eq!(shared.generation(), 0);
    assert!(shared.is_empty());

    let inserted = shared.insert_positive(
        key.clone(),
        positive_input(
            vec![aaaa_record(
                "shared.example.com.",
                30,
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            )],
            None,
            meta("[2001:4860:4860::8888]:53", true, true),
        ),
        t0,
    );
    assert!(inserted.is_cached());
    assert_eq!(clone.len(), 1);
    assert!(
        clone
            .lookup(&key, t0.plus(Duration::from_secs(10)))
            .is_some()
    );
    assert!(
        clone
            .lookup(&key, t0.plus(Duration::from_secs(30)))
            .is_none()
    );
    assert!(
        clone
            .lookup_stale(&key, t0.plus(Duration::from_secs(35)))
            .is_some()
    );
    assert_eq!(clone.purge_expired(t0.plus(Duration::from_secs(40))), 1);
    assert!(shared.is_empty());

    let neg_key = CacheKey::global(name("missing.example.com."), RecordType::A);
    assert!(
        shared
            .insert_negative(
                neg_key.clone(),
                NegativeEntryInput {
                    kind: NegativeKind::NoData,
                    target_name: neg_key.name(),
                    soa_record: Some(&soa),
                    chain_min_ttl: None,
                    meta: meta("1.1.1.1:53", false, false),
                },
                t0,
            )
            .is_cached()
    );
    assert!(clone.invalidate(&neg_key));
    assert!(shared.is_empty());

    shared.insert_positive(
        key.clone(),
        positive_input(
            vec![a_record(
                "shared.example.com.",
                60,
                Ipv4Addr::new(192, 0, 2, 1),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert!(clone.sync_generation(1));
    assert_eq!(shared.generation(), 1);
    assert!(shared.is_empty());

    let observed_gen = shared.with_cache(|cache| cache.generation());
    assert_eq!(observed_gen, 1);

    shared.clear();
    assert!(shared.is_empty());
}

#[test]
fn additional_rank_respects_rfc2181_trust_isolation_and_answer_supersession() {
    let t0 = MonoTime::ZERO;
    let mut cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(16)
            .with_stale_grace(Duration::from_secs(60)),
    );
    let key = CacheKey::global(name("glue.example.com."), RecordType::A);
    let origin = name("origin.example.com.");
    let other_origin = name("other.example.com.");
    let m = meta("1.1.1.1:53", true, false);

    // 1. Additional-rank entry is visible ONLY to same-origin `lookup_for_origin`,
    //    never to `lookup`, `lookup_stale`, `peek`, or cross-origin lookups (RFC 2181 §5.4.1).
    let add_out = cache.insert_additional_positive(
        key.clone(),
        positive_input(
            vec![a_record(
                "glue.example.com.",
                30,
                Ipv4Addr::new(192, 0, 2, 10),
            )],
            None,
            m,
        ),
        &origin,
        t0,
    );
    assert!(add_out.is_cached());
    assert_eq!(cache.additional_len(), 1);
    assert!(
        cache
            .lookup(&key, t0.plus(Duration::from_secs(5)))
            .is_none()
    );
    assert!(cache.peek(&key, t0.plus(Duration::from_secs(5))).is_none());
    assert!(
        cache
            .lookup_stale(&key, t0.plus(Duration::from_secs(5)))
            .is_none()
    );
    assert!(
        cache
            .lookup_for_origin(&key, &other_origin, t0.plus(Duration::from_secs(5)))
            .is_none(),
        "cross-origin lookup must never see another domain's Additional-rank entry"
    );
    let found = cache
        .lookup_for_origin(&key, &origin, t0.plus(Duration::from_secs(5)))
        .expect("Additional entry should be visible to same-origin lookup_for_origin");
    assert!(matches!(
        found,
        CacheEntry::Positive(p)
            if matches!(&p.rank, CacheRank::Additional { referred_by } if *referred_by == origin)
    ));
    // Past TTL (35s > 30s), Additional entry is not retained for stale fallback and is evicted.
    assert!(
        cache
            .lookup_stale(&key, t0.plus(Duration::from_secs(35)))
            .is_none()
    );
    assert_eq!(cache.additional_len(), 0);
    assert!(
        cache
            .lookup_for_origin(&key, &origin, t0.plus(Duration::from_secs(35)))
            .is_none()
    );
    // Re-insert fresh Additional entry to verify Answer-rank supersession.
    assert!(
        cache
            .insert_additional_positive(
                key.clone(),
                positive_input(
                    vec![a_record(
                        "glue.example.com.",
                        30,
                        Ipv4Addr::new(192, 0, 2, 10)
                    )],
                    None,
                    m,
                ),
                &origin,
                t0,
            )
            .is_cached()
    );

    // 2. Answer-rank insert supersedes Additional-rank cleanly.
    let ans_out = cache.insert_positive(
        key.clone(),
        positive_input(
            vec![a_record(
                "glue.example.com.",
                60,
                Ipv4Addr::new(192, 0, 2, 20),
            )],
            None,
            m,
        ),
        t0,
    );
    assert!(ans_out.is_cached());
    assert_eq!(cache.additional_len(), 0);
    assert!(matches!(
        cache.lookup(&key, t0.plus(Duration::from_secs(5))),
        Some(CacheEntry::Positive(p)) if p.rank == CacheRank::Answer
    ));

    // 3. Lower-rank Additional insert MUST NOT overwrite retained Answer-rank
    //    (fresh OR within stale_grace), nor remove it on TTL == 0.
    let rej_fresh = cache.insert_additional_positive(
        key.clone(),
        positive_input(
            vec![a_record(
                "glue.example.com.",
                300,
                Ipv4Addr::new(6, 6, 6, 6),
            )],
            None,
            m,
        ),
        &origin,
        t0.plus(Duration::from_secs(5)),
    );
    assert_eq!(rej_fresh, CacheInsertOutcome::RejectedLowerRank);

    let rej_zero = cache.insert_additional_positive(
        key.clone(),
        positive_input(
            vec![a_record("glue.example.com.", 0, Ipv4Addr::new(6, 6, 6, 6))],
            None,
            m,
        ),
        &origin,
        t0.plus(Duration::from_secs(5)),
    );
    assert_eq!(rej_zero, CacheInsertOutcome::RejectedLowerRank);

    // Still protected while inside stale_grace (60s < 70s < 120s).
    let rej_stale = cache.insert_additional_positive(
        key.clone(),
        positive_input(
            vec![a_record(
                "glue.example.com.",
                300,
                Ipv4Addr::new(6, 6, 6, 6),
            )],
            None,
            m,
        ),
        &origin,
        t0.plus(Duration::from_secs(70)),
    );
    assert_eq!(rej_stale, CacheInsertOutcome::RejectedLowerRank);
    assert!(
        cache
            .lookup_stale(&key, t0.plus(Duration::from_secs(70)))
            .is_some()
    );

    // 4. Negative Answer-rank entries (trusted AND untrusted) block Additional-rank overwrites.
    let neg_key = CacheKey::global(name("absent.example.com."), RecordType::A);
    let soa = soa_record("example.com.", DnsClass::In, 60, 60);
    assert!(
        cache
            .insert_negative(
                neg_key.clone(),
                NegativeEntryInput {
                    kind: NegativeKind::NoData,
                    target_name: neg_key.name(),
                    soa_record: Some(&soa),
                    chain_min_ttl: None,
                    meta: m,
                },
                t0,
            )
            .is_cached()
    );
    assert_eq!(
        cache.insert_additional_positive(
            neg_key,
            positive_input(
                vec![a_record(
                    "absent.example.com.",
                    60,
                    Ipv4Addr::new(6, 6, 6, 6)
                )],
                None,
                m,
            ),
            &origin,
            t0.plus(Duration::from_secs(5)),
        ),
        CacheInsertOutcome::RejectedLowerRank
    );

    let untrusted_neg_key = CacheKey::global(name("untrusted-neg.example.com."), RecordType::A);
    let m_untrusted = meta("1.1.1.1:53", false, false);
    assert!(
        cache
            .insert_negative(
                untrusted_neg_key.clone(),
                NegativeEntryInput {
                    kind: NegativeKind::NoData,
                    target_name: untrusted_neg_key.name(),
                    soa_record: Some(&soa),
                    chain_min_ttl: None,
                    meta: m_untrusted,
                },
                t0,
            )
            .is_cached()
    );
    assert_eq!(
        cache.insert_additional_positive(
            untrusted_neg_key,
            positive_input(
                vec![a_record(
                    "untrusted-neg.example.com.",
                    60,
                    Ipv4Addr::new(6, 6, 6, 6)
                )],
                None,
                m,
            ),
            &origin,
            t0.plus(Duration::from_secs(5)),
        ),
        CacheInsertOutcome::RejectedLowerRank
    );
}

#[test]
fn additional_rank_never_retains_stale_never_evicts_answer_and_enforces_cname_exclusivity() {
    let t0 = MonoTime::ZERO;
    let origin = name("origin.example.com.");
    let mut cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(2)
            .with_stale_grace(Duration::from_secs(60)),
    );
    let m_ad = meta("1.1.1.1:53", true, true);

    // 1. Additional-rank inserts force `authenticated_data == false` (RFC 4035 §3.2.3)
    //    and are NEVER retained across `stale_grace` after expiry.
    let add_key = CacheKey::global(name("add-ttl.example.com."), RecordType::A);
    assert!(
        cache
            .insert_additional_positive(
                add_key.clone(),
                positive_input(
                    vec![a_record(
                        "add-ttl.example.com.",
                        10,
                        Ipv4Addr::new(192, 0, 2, 11),
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0,
            )
            .is_cached()
    );
    match cache
        .lookup_for_origin(&add_key, &origin, t0.plus(Duration::from_secs(5)))
        .expect("fresh Additional entry must be visible")
    {
        CacheEntry::Positive(pos) => {
            assert_eq!(
                pos.rank,
                CacheRank::Additional {
                    referred_by: origin.clone()
                }
            );
            assert!(
                !pos.authenticated_data,
                "Additional-rank entry must never inherit outer AD=1"
            );
        }
        CacheEntry::Negative(_) => panic!("expected positive Additional entry"),
    }
    // Exactly at expiry (`t0 + 10s`), Additional entry is NOT retained despite 60s stale_grace.
    assert!(
        cache
            .lookup_for_origin(&add_key, &origin, t0.plus(Duration::from_secs(10)))
            .is_none()
    );
    assert!(
        cache.is_empty(),
        "expired Additional entry must be evicted immediately without stale_grace retention"
    );
    assert_eq!(cache.additional_len(), 0);

    // `purge_expired` also evicts expired Additional while preserving in-grace Answer.
    let ans_key1 = CacheKey::global(name("ans1.example.com."), RecordType::A);
    assert!(
        cache
            .insert_positive(
                ans_key1.clone(),
                positive_input(
                    vec![a_record(
                        "ans1.example.com.",
                        10,
                        Ipv4Addr::new(192, 0, 2, 1),
                    )],
                    None,
                    m_ad,
                ),
                t0,
            )
            .is_cached()
    );
    assert!(
        cache
            .insert_additional_positive(
                add_key.clone(),
                positive_input(
                    vec![a_record(
                        "add-ttl.example.com.",
                        10,
                        Ipv4Addr::new(192, 0, 2, 11),
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0,
            )
            .is_cached()
    );
    assert_eq!(cache.purge_expired(t0.plus(Duration::from_secs(15))), 1);
    // Repeated purge at the exact same timestamp is an O(1) no-op.
    assert_eq!(cache.purge_expired(t0.plus(Duration::from_secs(15))), 0);
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.additional_len(), 0);
    assert!(
        cache
            .lookup_stale(&ans_key1, t0.plus(Duration::from_secs(15)))
            .is_some()
    );

    // 2. Full-cache protection: Additional inserts MUST NOT evict retained Answer-rank
    //    entries (even stale-grace Answer-rank entries), but MAY evict another Additional slot.
    let ans_key2 = CacheKey::global(name("ans2.example.com."), RecordType::A);
    assert!(
        cache
            .insert_positive(
                ans_key2.clone(),
                positive_input(
                    vec![a_record(
                        "ans2.example.com.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 2),
                    )],
                    None,
                    m_ad,
                ),
                t0,
            )
            .is_cached()
    );
    assert_eq!(cache.len(), 2);
    // Both slots are retained Answer-rank (`ans_key1` is in stale_grace at t0+15s, `ans_key2` fresh).
    assert_eq!(
        cache.insert_additional_positive(
            CacheKey::global(name("evict-attempt.example.com."), RecordType::A),
            positive_input(
                vec![a_record(
                    "evict-attempt.example.com.",
                    60,
                    Ipv4Addr::new(192, 0, 2, 99),
                )],
                None,
                m_ad,
            ),
            &origin,
            t0.plus(Duration::from_secs(15)),
        ),
        CacheInsertOutcome::NotCachedCapacityFull
    );
    assert!(
        cache
            .lookup_stale(&ans_key1, t0.plus(Duration::from_secs(15)))
            .is_some()
    );
    assert!(
        cache
            .lookup(&ans_key2, t0.plus(Duration::from_secs(15)))
            .is_some()
    );

    // If one slot holds an Additional entry and the other holds an Answer entry, a new
    // Additional insert evicts the Additional slot and preserves the Answer entry.
    assert!(cache.invalidate(&ans_key1));
    let add_slot1 = CacheKey::global(name("add-slot1.example.com."), RecordType::A);
    let add_slot2 = CacheKey::global(name("add-slot2.example.com."), RecordType::A);
    assert!(
        cache
            .insert_additional_positive(
                add_slot1.clone(),
                positive_input(
                    vec![a_record(
                        "add-slot1.example.com.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 51),
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0.plus(Duration::from_secs(16)),
            )
            .is_cached()
    );
    assert!(
        cache
            .insert_additional_positive(
                add_slot2.clone(),
                positive_input(
                    vec![a_record(
                        "add-slot2.example.com.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 52),
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0.plus(Duration::from_secs(17)),
            )
            .is_cached()
    );
    assert!(
        cache
            .lookup(&ans_key2, t0.plus(Duration::from_secs(17)))
            .is_some()
    );
    assert!(
        cache
            .lookup_for_origin(&add_slot1, &origin, t0.plus(Duration::from_secs(17)))
            .is_none()
    );
    assert!(
        cache
            .lookup_for_origin(&add_slot2, &origin, t0.plus(Duration::from_secs(17)))
            .is_some()
    );

    // Answer-rank insert into a full cache where an Additional entry is MRU
    // and an Answer entry is LRU MUST evict the lower-rank Additional entry
    // first rather than causing priority inversion.
    let ans_key3 = CacheKey::global(name("ans3.example.com."), RecordType::A);
    assert!(
        cache
            .insert_positive(
                ans_key3.clone(),
                positive_input(
                    vec![a_record(
                        "ans3.example.com.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 3),
                    )],
                    None,
                    m_ad,
                ),
                t0.plus(Duration::from_secs(18)),
            )
            .is_cached()
    );
    assert_eq!(cache.additional_len(), 0);
    assert!(
        cache
            .lookup(&ans_key2, t0.plus(Duration::from_secs(18)))
            .is_some(),
        "Answer-rank insert must evict MRU Additional slot before LRU Answer slot"
    );
    assert!(
        cache
            .lookup_for_origin(&add_slot2, &origin, t0.plus(Duration::from_secs(18)))
            .is_none()
    );

    // 3. Cross-RRtype CNAME exclusivity (RFC 1034 §3.6.2 + RFC 2181 §5.4.1):
    //    - Retained Answer-rank CNAME rejects Additional A/AAAA/SVCB/HTTPS at same owner.
    //    - Retained Answer-rank A/AAAA/SVCB/HTTPS rejects Additional CNAME at same owner.
    let mut cname_cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(16));
    let owner = name("alias.example.com.");
    assert!(
        cname_cache
            .insert_positive(
                CacheKey::global(owner.clone(), RecordType::Cname),
                positive_input(
                    vec![Record::new(
                        owner.clone(),
                        DnsClass::In,
                        60,
                        Rdata::Cname(name("target.example.com.")),
                    )],
                    None,
                    m_ad,
                ),
                t0,
            )
            .is_cached()
    );
    assert_eq!(
        cname_cache.insert_additional_positive(
            CacheKey::global(owner.clone(), RecordType::A),
            positive_input(
                vec![a_record(
                    "alias.example.com.",
                    60,
                    Ipv4Addr::new(192, 0, 2, 77)
                )],
                None,
                m_ad,
            ),
            &origin,
            t0.plus(Duration::from_secs(1)),
        ),
        CacheInsertOutcome::RejectedLowerRank
    );

    let host_owner = name("host.example.com.");
    assert!(
        cname_cache
            .insert_positive(
                CacheKey::global(host_owner.clone(), RecordType::A),
                positive_input(
                    vec![a_record(
                        "host.example.com.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 88)
                    )],
                    None,
                    m_ad,
                ),
                t0,
            )
            .is_cached()
    );
    assert_eq!(
        cname_cache.insert_additional_positive(
            CacheKey::global(host_owner.clone(), RecordType::Cname),
            positive_input(
                vec![Record::new(
                    host_owner,
                    DnsClass::In,
                    60,
                    Rdata::Cname(name("hijack.example.com.")),
                )],
                None,
                m_ad,
            ),
            &origin,
            t0.plus(Duration::from_secs(1)),
        ),
        CacheInsertOutcome::RejectedLowerRank
    );

    // 4. Additional-vs-Additional CNAME exclusivity (RFC 1034 §3.6.2):
    //    inserting Additional CNAME evicts lower-rank Additional A, and vice versa.
    let add_owner = name("add-only.example.com.");
    let add_a_key = CacheKey::global(add_owner.clone(), RecordType::A);
    let add_cname_key = CacheKey::global(add_owner.clone(), RecordType::Cname);
    assert!(
        cname_cache
            .insert_additional_positive(
                add_a_key.clone(),
                positive_input(
                    vec![a_record(
                        "add-only.example.com.",
                        300,
                        Ipv4Addr::new(192, 0, 2, 1)
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0,
            )
            .is_cached()
    );
    assert!(
        cname_cache
            .insert_additional_positive(
                add_cname_key.clone(),
                positive_input(
                    vec![Record::new(
                        add_owner.clone(),
                        DnsClass::In,
                        60,
                        Rdata::Cname(name("new-edge.example.com.")),
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0.plus(Duration::from_secs(1)),
            )
            .is_cached()
    );
    assert!(
        cname_cache
            .lookup_for_origin(&add_a_key, &origin, t0.plus(Duration::from_secs(1)))
            .is_none(),
        "inserting Additional CNAME must evict stale lower-rank Additional A"
    );
    assert!(
        cname_cache
            .insert_additional_positive(
                add_a_key.clone(),
                positive_input(
                    vec![a_record(
                        "add-only.example.com.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 2)
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0.plus(Duration::from_secs(2)),
            )
            .is_cached()
    );
    assert!(
        cname_cache
            .lookup_for_origin(&add_cname_key, &origin, t0.plus(Duration::from_secs(2)))
            .is_none(),
        "inserting Additional A must evict stale lower-rank Additional CNAME"
    );

    // 5. Retained Answer-rank NXDOMAIN blocks cross-type Additional inserts,
    //    and `invalidate_additional_for_owner` evicts Additional entries cleanly.
    let nx_owner = name("ghost.example.com.");
    let soa = soa_record("example.com.", DnsClass::In, 60, 60);
    assert!(
        cname_cache
            .insert_negative(
                CacheKey::global(nx_owner.clone(), RecordType::A),
                NegativeEntryInput {
                    kind: NegativeKind::NxDomain,
                    target_name: &nx_owner,
                    soa_record: Some(&soa),
                    chain_min_ttl: None,
                    meta: m_ad,
                },
                t0,
            )
            .is_cached()
    );
    assert!(cname_cache.has_fresh_answer_rank_conflict(
        &CacheKey::global(nx_owner.clone(), RecordType::Aaaa),
        t0.plus(Duration::from_secs(1))
    ));
    assert_eq!(
        cname_cache.insert_additional_positive(
            CacheKey::global(nx_owner.clone(), RecordType::Cname),
            positive_input(
                vec![Record::new(
                    nx_owner,
                    DnsClass::In,
                    60,
                    Rdata::Cname(name("evil.example.com.")),
                )],
                None,
                m_ad,
            ),
            &origin,
            t0.plus(Duration::from_secs(1)),
        ),
        CacheInsertOutcome::RejectedLowerRank
    );
    cname_cache.invalidate_additional_for_owner(&add_owner, &CacheScope::Global);
    assert!(
        cname_cache
            .lookup_for_origin(&add_a_key, &origin, t0.plus(Duration::from_secs(2)))
            .is_none()
    );

    // 6. Trusted Answer-rank `insert_negative(NxDomain)` evicts pre-existing
    //    lower-rank Additional entries across all RRtypes for `(owner, scope)`,
    //    even when the negative reply carries no SOA (`NotCachedInvalidSoa`).
    let pre_nx = name("pre-nx.example.com.");
    let pre_https = CacheKey::global(pre_nx.clone(), RecordType::Https);
    let pre_aaaa = CacheKey::global(pre_nx.clone(), RecordType::Aaaa);
    assert!(
        cname_cache
            .insert_additional_positive(
                pre_https.clone(),
                positive_input(
                    vec![Record::new(
                        pre_nx.clone(),
                        DnsClass::In,
                        300,
                        Rdata::Https(SvcbRecord {
                            priority: 1,
                            target_name: Name::root(),
                            params: Vec::new(),
                        }),
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0,
            )
            .is_cached()
    );
    assert!(
        cname_cache
            .insert_additional_positive(
                pre_aaaa.clone(),
                positive_input(
                    vec![aaaa_record(
                        "pre-nx.example.com.",
                        300,
                        "2001:db8::7".parse().unwrap(),
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0,
            )
            .is_cached()
    );
    assert_eq!(
        cname_cache.insert_negative(
            CacheKey::global(pre_nx.clone(), RecordType::A),
            NegativeEntryInput {
                kind: NegativeKind::NxDomain,
                target_name: &pre_nx,
                soa_record: None,
                chain_min_ttl: None,
                meta: m_ad,
            },
            t0.plus(Duration::from_secs(1)),
        ),
        CacheInsertOutcome::NotCachedInvalidSoa
    );
    assert!(
        cname_cache
            .lookup_for_origin(&pre_https, &origin, t0.plus(Duration::from_secs(1)))
            .is_none()
    );
    assert!(
        cname_cache
            .lookup_for_origin(&pre_aaaa, &origin, t0.plus(Duration::from_secs(1)))
            .is_none()
    );

    // 7. Reclaiming a conflicting Additional entry in a full 2-slot cache
    //    MUST NOT spuriously evict an unrelated LRU Additional entry.
    let mut two_slot = DnsCache::new(DnsCacheConfig::default().with_max_entries(2));
    let bar_a = CacheKey::global(name("bar.example.com."), RecordType::A);
    let foo_a = CacheKey::global(name("foo.example.com."), RecordType::A);
    let foo_cname = CacheKey::global(name("foo.example.com."), RecordType::Cname);
    assert!(
        two_slot
            .insert_additional_positive(
                bar_a.clone(),
                positive_input(
                    vec![a_record(
                        "bar.example.com.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 1)
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0,
            )
            .is_cached()
    );
    assert!(
        two_slot
            .insert_additional_positive(
                foo_a.clone(),
                positive_input(
                    vec![a_record(
                        "foo.example.com.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 2)
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0,
            )
            .is_cached()
    );
    assert!(
        two_slot
            .insert_additional_positive(
                foo_cname.clone(),
                positive_input(
                    vec![Record::new(
                        name("foo.example.com."),
                        DnsClass::In,
                        60,
                        Rdata::Cname(name("target.example.com.")),
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0.plus(Duration::from_secs(1)),
            )
            .is_cached()
    );
    assert_eq!(two_slot.len(), 2);
    assert_eq!(two_slot.additional_len(), 2);
    assert!(
        two_slot
            .lookup_for_origin(&bar_a, &origin, t0.plus(Duration::from_secs(1)))
            .is_some(),
        "unrelated LRU Additional slot must not be evicted when reclaiming conflicting slot"
    );
    assert!(
        two_slot
            .lookup_for_origin(&foo_a, &origin, t0.plus(Duration::from_secs(1)))
            .is_none()
    );
    assert!(
        two_slot
            .lookup_for_origin(&foo_cname, &origin, t0.plus(Duration::from_secs(1)))
            .is_some()
    );

    // 8. Trusted NODATA on `RecordType::Cname` does NOT evict Additional `A`
    //    records, and TTL=0 Additional `A` evicts conflicting lower-rank Additional `CNAME`.
    let cn_nodata_owner = name("nodata-cname.example.com.");
    let cn_nodata_a = CacheKey::global(cn_nodata_owner.clone(), RecordType::A);
    assert!(
        cname_cache
            .insert_additional_positive(
                cn_nodata_a.clone(),
                positive_input(
                    vec![a_record(
                        "nodata-cname.example.com.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 44),
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0,
            )
            .is_cached()
    );
    assert!(
        cname_cache
            .insert_negative(
                CacheKey::global(cn_nodata_owner.clone(), RecordType::Cname),
                NegativeEntryInput {
                    kind: NegativeKind::NoData,
                    target_name: &cn_nodata_owner,
                    soa_record: Some(&soa),
                    chain_min_ttl: None,
                    meta: m_ad,
                },
                t0.plus(Duration::from_secs(1)),
            )
            .is_cached()
    );
    assert!(
        cname_cache
            .lookup_for_origin(&cn_nodata_a, &origin, t0.plus(Duration::from_secs(1)))
            .is_some(),
        "CNAME NODATA must not evict non-conflicting Additional A records"
    );
    assert_eq!(
        two_slot.insert_additional_positive(
            foo_a.clone(),
            positive_input(
                vec![a_record("foo.example.com.", 0, Ipv4Addr::new(192, 0, 2, 3))],
                None,
                m_ad,
            ),
            &origin,
            t0.plus(Duration::from_secs(2)),
        ),
        CacheInsertOutcome::NotCachedZeroTtl
    );
    assert!(
        two_slot
            .lookup_for_origin(&foo_cname, &origin, t0.plus(Duration::from_secs(2)))
            .is_none(),
        "TTL=0 Additional A must evict conflicting lower-rank Additional CNAME"
    );
    assert_eq!(two_slot.additional_len(), 1);

    // 9. Expired Additional entries are evicted immediately on `lookup`, `peek`,
    //    and `lookup_for_origin`, and `remove_lru_matching` skips past
    //    Answer-rank tail slots to evict a newer Additional slot.
    let mut mixed_lru = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(2)
            .with_stale_grace(Duration::from_secs(60)),
    );
    let k_ans_tail = CacheKey::global(name("tail-ans.example.com."), RecordType::A);
    let k_add_mid = CacheKey::global(name("mid-add.example.com."), RecordType::A);
    let k_add_new = CacheKey::global(name("new-add.example.com."), RecordType::A);
    assert!(
        mixed_lru
            .insert_positive(
                k_ans_tail.clone(),
                positive_input(
                    vec![a_record(
                        "tail-ans.example.com.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 1)
                    )],
                    None,
                    m_ad,
                ),
                t0,
            )
            .is_cached()
    );
    assert!(
        mixed_lru
            .insert_additional_positive(
                k_add_mid.clone(),
                positive_input(
                    vec![a_record(
                        "mid-add.example.com.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 2)
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0.plus(Duration::from_secs(1)),
            )
            .is_cached()
    );
    // Cache LRU order is [k_add_mid (MRU), k_ans_tail (LRU)]. Inserting `k_add_new`
    // must scan past Answer-rank `k_ans_tail` and evict `k_add_mid` instead.
    assert!(
        mixed_lru
            .insert_additional_positive(
                k_add_new.clone(),
                positive_input(
                    vec![a_record(
                        "new-add.example.com.",
                        10,
                        Ipv4Addr::new(192, 0, 2, 3)
                    )],
                    None,
                    m_ad,
                ),
                &origin,
                t0.plus(Duration::from_secs(2)),
            )
            .is_cached()
    );
    assert!(
        mixed_lru
            .lookup(&k_ans_tail, t0.plus(Duration::from_secs(2)))
            .is_some()
    );
    assert!(
        mixed_lru
            .lookup_for_origin(&k_add_mid, &origin, t0.plus(Duration::from_secs(2)))
            .is_none()
    );
    // At t0 + 15s (`k_add_new` expired), `lookup` evicts it immediately.
    assert!(
        mixed_lru
            .lookup(&k_add_new, t0.plus(Duration::from_secs(15)))
            .is_none()
    );
    assert_eq!(mixed_lru.len(), 1);
    assert_eq!(mixed_lru.additional_len(), 0);
    mixed_lru.lru.assert_invariants();
    two_slot.lru.assert_invariants();

    // 10. Same-key Answer-rank protection applies even for record types outside
    //     `ALL_CACHED_RECORD_TYPES` (such as `TXT`).
    let mut txt_cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(4));
    let txt_key = CacheKey::global(name("txt.example.com."), RecordType::Txt);
    let txt_ans = Record::new(
        name("txt.example.com."),
        DnsClass::In,
        60,
        Rdata::Unknown {
            rtype: RecordType::Txt,
            data: b"\x04good".to_vec(),
        },
    );
    let txt_add = Record::new(
        name("txt.example.com."),
        DnsClass::In,
        60,
        Rdata::Unknown {
            rtype: RecordType::Txt,
            data: b"\x03bad".to_vec(),
        },
    );
    assert!(
        txt_cache
            .insert_positive(
                txt_key.clone(),
                positive_input(vec![txt_ans], None, m_ad),
                t0,
            )
            .is_cached()
    );
    assert!(txt_cache.has_fresh_answer_rank_conflict(&txt_key, t0.plus(Duration::from_secs(1))));
    assert_eq!(
        txt_cache.insert_additional_positive(
            txt_key.clone(),
            positive_input(vec![txt_add], None, m_ad),
            &origin,
            t0.plus(Duration::from_secs(1)),
        ),
        CacheInsertOutcome::RejectedLowerRank
    );
    txt_cache.lru.assert_invariants();

    cache.lru.assert_invariants();
    cname_cache.lru.assert_invariants();
}

#[test]
fn mono_time_pre_zero_crossing_and_clock_overflow_boundaries() {
    let mut cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(16)
            .with_stale_grace(Duration::from_secs(60)),
    );
    let m_ok = meta("1.1.1.1:53", true, false);
    let origin = name("origin.example.com.");

    // 1. Pre-ZERO insertion crossing `MonoTime::ZERO` into positive timeline.
    let pre_zero = MonoTime::ZERO.minus(Duration::from_secs(10));
    let key = CacheKey::global(name("pre-zero.example.com."), RecordType::A);
    let expected_expiry = MonoTime::ZERO.plus(Duration::from_secs(20));
    assert_eq!(
        cache.insert_positive(
            key.clone(),
            positive_input(
                vec![a_record(
                    "pre-zero.example.com.",
                    30,
                    Ipv4Addr::new(192, 0, 2, 11),
                )],
                None,
                m_ok,
            ),
            pre_zero,
        ),
        CacheInsertOutcome::Cached {
            valid_until: expected_expiry,
        }
    );
    assert!(
        cache
            .lookup(&key, MonoTime::ZERO.minus(Duration::from_nanos(1)))
            .is_some()
    );
    assert_eq!(
        cache
            .lookup(&key, MonoTime::ZERO)
            .unwrap()
            .remaining_ttl(MonoTime::ZERO),
        Duration::from_secs(20)
    );
    assert!(cache.lookup(&key, expected_expiry).is_none());
    assert!(cache.lookup_stale(&key, expected_expiry).is_some());
    assert!(
        cache
            .lookup_stale(&key, expected_expiry.plus(Duration::from_secs(60)))
            .is_none()
    );

    // 2. Deterministic `NotCachedClockOverflow` near `MonoTime::MAX` for
    //    positive, negative, and Additional-rank entries.
    let near_max = MonoTime::MAX.minus(Duration::from_secs(5));
    let pos_overflow_key = CacheKey::global(name("overflow-pos.example.com."), RecordType::A);
    assert_eq!(
        cache.insert_positive(
            pos_overflow_key.clone(),
            positive_input(
                vec![a_record(
                    "overflow-pos.example.com.",
                    10,
                    Ipv4Addr::new(192, 0, 2, 12),
                )],
                None,
                m_ok,
            ),
            near_max,
        ),
        CacheInsertOutcome::NotCachedClockOverflow
    );
    assert!(cache.lookup(&pos_overflow_key, near_max).is_none());

    let neg_overflow_key = CacheKey::global(name("overflow-neg.example.com."), RecordType::A);
    let soa = soa_record("example.com.", DnsClass::In, 60, 60);
    assert_eq!(
        cache.insert_negative(
            neg_overflow_key.clone(),
            NegativeEntryInput {
                kind: NegativeKind::NxDomain,
                target_name: neg_overflow_key.name(),
                soa_record: Some(&soa),
                chain_min_ttl: None,
                meta: m_ok,
            },
            MonoTime::MAX,
        ),
        CacheInsertOutcome::NotCachedClockOverflow
    );
    assert!(cache.lookup(&neg_overflow_key, MonoTime::MAX).is_none());

    let add_overflow_key = CacheKey::global(name("overflow-add.example.com."), RecordType::A);
    assert_eq!(
        cache.insert_additional_positive(
            add_overflow_key.clone(),
            positive_input(
                vec![a_record(
                    "overflow-add.example.com.",
                    10,
                    Ipv4Addr::new(192, 0, 2, 13),
                )],
                None,
                m_ok,
            ),
            &origin,
            near_max,
        ),
        CacheInsertOutcome::NotCachedClockOverflow
    );
    assert!(
        cache
            .lookup_for_origin(&add_overflow_key, &origin, near_max)
            .is_none()
    );

    // 3. Wide span (`MonoTime::MIN` -> `MonoTime::MAX`) purges cleanly without panicking.
    let min_key = CacheKey::global(name("min-span.example.com."), RecordType::A);
    assert!(
        cache
            .insert_positive(
                min_key.clone(),
                positive_input(
                    vec![a_record(
                        "min-span.example.com.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 14),
                    )],
                    None,
                    m_ok,
                ),
                MonoTime::MIN,
            )
            .is_cached()
    );
    assert_eq!(
        cache
            .lookup(&min_key, MonoTime::MIN)
            .unwrap()
            .remaining_ttl(MonoTime::MIN),
        Duration::from_secs(60)
    );
    assert_eq!(cache.purge_expired(MonoTime::MAX), 1);
    assert!(cache.is_empty());
    cache.lru.assert_invariants();

    // 4. Backward clock steps (`now < inserted_at`) keep entries fresh, never
    //    surface them as stale, and invalidate `last_purge_at` so a subsequent
    //    shorter-TTL insert still expires on time.
    let t_later = MonoTime::ZERO.plus(Duration::from_secs(100));
    let t_earlier = MonoTime::ZERO.plus(Duration::from_secs(20));
    let back_key = CacheKey::global(name("backward.example.com."), RecordType::A);
    assert!(
        cache
            .insert_positive(
                back_key.clone(),
                positive_input(
                    vec![a_record(
                        "backward.example.com.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 15),
                    )],
                    None,
                    m_ok,
                ),
                t_later,
            )
            .is_cached()
    );
    assert_eq!(
        cache
            .lookup(&back_key, t_earlier)
            .unwrap()
            .remaining_ttl(t_earlier),
        Duration::from_secs(140)
    );
    assert!(cache.lookup_stale(&back_key, t_earlier).is_none());

    // Purge at `t_later`, then insert a shorter-lived entry at `t_earlier`
    // whose `valid_until` (`t_earlier + 10s = 30s`) is <= `last_purge_at` (100s).
    assert_eq!(cache.purge_expired(t_later), 0);
    let short_key = CacheKey::global(name("backward-short.example.com."), RecordType::A);
    assert!(
        cache
            .insert_positive(
                short_key.clone(),
                positive_input(
                    vec![a_record(
                        "backward-short.example.com.",
                        10,
                        Ipv4Addr::new(192, 0, 2, 16),
                    )],
                    None,
                    m_ok,
                ),
                t_earlier,
            )
            .is_cached()
    );
    assert_eq!(cache.purge_expired(t_later), 1);
    assert!(cache.lookup(&short_key, t_later).is_none());
    assert!(cache.lookup(&back_key, t_later).is_some());
    cache.lru.assert_invariants();
}

#[test]
fn mdns_cache_scope_isolation_scope_id_and_nsec_negative_caching() {
    let t0 = MonoTime::ZERO;
    let host = name("printer.local.");
    let mdns_key = CacheKey::new(host.clone(), RecordType::Aaaa, CacheScope::Mdns);
    let global_key = CacheKey::global(host.clone(), RecordType::Aaaa);
    let route_key = CacheKey::new(
        host.clone(),
        RecordType::Aaaa,
        CacheScope::Route("local".into()),
    );
    let mut keys = HashSet::new();
    assert!(keys.insert(mdns_key.clone()));
    assert!(keys.insert(global_key.clone()));
    assert!(keys.insert(route_key.clone()));
    assert_eq!(keys.len(), 3);

    let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(16));
    let responder: SocketAddr = "192.168.1.50:5353".parse().unwrap();
    let m = CacheEntryMeta {
        responder,
        trust_negative_responses: false,
        authenticated_data: false,
    };

    // 1. `insert_positive_with_scope` preserves explicit IPv6 `scope_id` for
    //    IPv4-delivered mDNS AAAA records without leaking to Global scope.
    let v6_rr = Record::new(
        host.clone(),
        DnsClass::In,
        10,
        Rdata::Aaaa("fe80::1".parse().unwrap()),
    );
    assert_eq!(
        cache.insert_positive_with_scope(
            mdns_key.clone(),
            positive_input(vec![v6_rr], None, m),
            7,
            t0,
        ),
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(10))
        }
    );
    assert!(cache.lookup(&global_key, t0).is_none());
    match cache.lookup(&mdns_key, t0).unwrap() {
        CacheEntry::Positive(pos) => assert_eq!(pos.responder_scope_id, 7),
        other => panic!("expected positive entry, got {other:?}"),
    }

    // 2. `insert_mdns_nsec_negative` clamps TTL to <= 10s, marks trusted/non-AD,
    //    evicts conflicting lower-rank Additional CNAME, and rejects TTL=0/MSB-set.
    let nsec_host = name("nsec-device.local.");
    let nsec_mdns_key = CacheKey::new(nsec_host.clone(), RecordType::Aaaa, CacheScope::Mdns);
    let add_cname = CacheKey::new(nsec_host.clone(), RecordType::Cname, CacheScope::Mdns);
    assert!(
        cache
            .insert_additional_positive(
                add_cname.clone(),
                positive_input(
                    vec![Record::new(
                        nsec_host.clone(),
                        DnsClass::In,
                        10,
                        Rdata::Cname(name("other.local.")),
                    )],
                    None,
                    m,
                ),
                &nsec_host,
                t0,
            )
            .is_cached()
    );
    assert_eq!(
        cache.insert_mdns_nsec_negative(nsec_host.clone(), RecordType::Aaaa, 3600, responder, t0),
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(10))
        }
    );
    assert!(
        cache
            .lookup_for_origin(&add_cname, &nsec_host, t0)
            .is_none(),
        "mDNS NSEC NoData must evict conflicting Additional CNAME"
    );
    match cache
        .lookup(&nsec_mdns_key, t0.plus(Duration::from_secs(5)))
        .unwrap()
    {
        CacheEntry::Negative(neg) => {
            assert_eq!(neg.kind, NegativeKind::NoData);
            assert!(neg.trust_negative_responses);
            assert!(!neg.authenticated_data);
            assert_eq!(neg.valid_until, t0.plus(Duration::from_secs(10)));
        }
        other => panic!("expected negative NSEC entry, got {other:?}"),
    }
    assert_eq!(
        cache.insert_mdns_nsec_negative(nsec_host.clone(), RecordType::Aaaa, 0, responder, t0),
        CacheInsertOutcome::NotCachedZeroTtl
    );
    assert!(cache.lookup(&nsec_mdns_key, t0).is_none());
    assert_eq!(
        cache.insert_mdns_nsec_negative(nsec_host, RecordType::Aaaa, 0x8000_0005, responder, t0),
        CacheInsertOutcome::NotCachedZeroTtl
    );

    // 3. Non-default `min_positive_ttl` > 10s never extends mDNS TTL beyond
    //    10s or revives `TTL == 0` goodbye records, and SOA negative TTL under
    //    `CacheScope::Mdns` is also bounded to <= 10s.
    let min_cfg = DnsCacheConfig::default()
        .with_max_entries(16)
        .with_min_positive_ttl(Duration::from_secs(30));
    assert_eq!(
        min_cfg.effective_positive_ttl(&CacheScope::Mdns, 0),
        Duration::ZERO
    );
    assert_eq!(
        min_cfg.effective_positive_ttl(&CacheScope::Mdns, 120),
        Duration::from_secs(10)
    );
    assert_eq!(
        min_cfg.effective_positive_ttl(&CacheScope::Global, 0),
        Duration::from_secs(30)
    );
    let mut min_cache = DnsCache::new(min_cfg);
    let goodbye_key = CacheKey::new(name("goodbye.local."), RecordType::A, CacheScope::Mdns);
    assert_eq!(
        min_cache.insert_positive(
            goodbye_key.clone(),
            positive_input(
                vec![a_record(
                    "goodbye.local.",
                    0,
                    Ipv4Addr::new(192, 168, 1, 90)
                )],
                None,
                m,
            ),
            t0,
        ),
        CacheInsertOutcome::NotCachedZeroTtl
    );
    assert!(min_cache.lookup(&goodbye_key, t0).is_none());
    assert_eq!(
        min_cache.insert_positive(
            goodbye_key,
            positive_input(
                vec![a_record(
                    "goodbye.local.",
                    120,
                    Ipv4Addr::new(192, 168, 1, 90)
                )],
                None,
                m,
            ),
            t0,
        ),
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(10)),
        }
    );
    let local_soa = soa_record("local.", DnsClass::In, 120, 120);
    let neg_owner = name("soa-clamped.local.");
    assert_eq!(
        min_cache.insert_negative(
            CacheKey::new(neg_owner.clone(), RecordType::A, CacheScope::Mdns),
            NegativeEntryInput {
                kind: NegativeKind::NoData,
                target_name: &neg_owner,
                soa_record: Some(&local_soa),
                chain_min_ttl: None,
                meta: m,
            },
            t0,
        ),
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(10)),
        }
    );
    min_cache.lru.assert_invariants();
    cache.lru.assert_invariants();
}

#[test]
fn zone_trust_cache_enforces_scope_isolation_ttl_decrement_eviction_and_generation_clear() {
    let t0 = MonoTime::ZERO;
    let w0 = UnixTime::from_secs(1_700_000_000);
    let key = DnskeyRecord {
        flags: DNSKEY_FLAG_ZONE,
        protocol: DNSKEY_PROTOCOL_DNSSEC,
        algorithm: 15,
        public_key: vec![0x42; 32],
    };

    // 1. Disabled cache (`max_entries == 0`) disables zone-trust caching too.
    let mut disabled = DnsCache::new(DnsCacheConfig::default().with_max_entries(0));
    disabled.insert_zone_trust(
        &CacheScope::Global,
        &[VerifiedZoneUpdate {
            zone: name("example.com."),
            class: DnsClass::In,
            trust: ZoneTrust::Secure(ValidatedZoneKeys {
                keys: Arc::from([key.clone()]),
                ttl: 300,
                sig_remaining_secs: 600,
            }),
        }],
        t0,
        w0,
    );
    assert_eq!(disabled.zone_trust_len(), 0);
    assert!(
        disabled
            .zone_trust_snapshot(
                &CacheScope::Global,
                &name("example.com."),
                DnsClass::In,
                t0,
                w0,
            )
            .get(&name("example.com."), DnsClass::In)
            .is_none()
    );

    // 2. Scope isolation (`Global` vs `Route` vs `Mdns` rejected), zero-TTL
    //    suppression, and monotonic + wall-clock decrement without clamping
    //    `sig_remaining_secs` down to RRset TTL (RFC 4035 §§5.3.1, 5.3.3).
    let mut cache = DnsCache::with_generation(DnsCacheConfig::default().with_max_entries(64), 1);
    let route_scope = CacheScope::route("corp.internal").unwrap();
    let updates = vec![
        VerifiedZoneUpdate {
            zone: name("."),
            class: DnsClass::In,
            trust: ZoneTrust::Secure(ValidatedZoneKeys {
                keys: Arc::from([key.clone()]),
                ttl: 100,
                sig_remaining_secs: 600,
            }),
        },
        VerifiedZoneUpdate {
            zone: name("unsigned.example."),
            class: DnsClass::In,
            trust: ZoneTrust::Insecure {
                reason: InsecureReason::UnsignedDelegation,
                ttl: 50,
            },
        },
        // Zero TTL must not be cached.
        VerifiedZoneUpdate {
            zone: name("ephemeral.example."),
            class: DnsClass::In,
            trust: ZoneTrust::Insecure {
                reason: InsecureReason::UnsignedDelegation,
                ttl: 0,
            },
        },
    ];
    // mDNS scope must never cache zone trust.
    cache.insert_zone_trust(&CacheScope::Mdns, &updates, t0, w0);
    assert_eq!(cache.zone_trust_len(), 0);

    cache.insert_zone_trust(&CacheScope::Global, &updates, t0, w0);
    assert_eq!(cache.zone_trust_len(), 2);

    // Route scope is completely isolated from Global scope.
    assert!(
        cache
            .zone_trust_snapshot(&route_scope, &name("corp.internal."), DnsClass::In, t0, w0)
            .get(&name("."), DnsClass::In)
            .is_none()
    );
    cache.insert_zone_trust(
        &route_scope,
        &[VerifiedZoneUpdate {
            zone: name("corp.internal."),
            class: DnsClass::In,
            trust: ZoneTrust::Insecure {
                reason: InsecureReason::NoTrustAnchor,
                ttl: 80,
            },
        }],
        t0,
        w0,
    );
    assert_eq!(cache.zone_trust_len(), 3);

    // At t0 + 30s: root had ttl=100, sig_remaining=600 -> `ttl` decrements to
    // 70 while `sig_remaining_secs` stays at its true 570 (NOT clamped to 70!).
    let t30 = t0.plus(Duration::from_secs(30));
    let w30 = w0.checked_add(Duration::from_secs(30)).unwrap();
    let snap_30 = cache.zone_trust_snapshot(
        &CacheScope::Global,
        &name("www.unsigned.example."),
        DnsClass::In,
        t30,
        w30,
    );
    match snap_30.get(&name("."), DnsClass::In) {
        Some(ZoneTrust::Secure(keys)) => {
            assert_eq!(keys.ttl, 70);
            assert_eq!(keys.sig_remaining_secs, 570);
        }
        other => panic!("expected Secure root zone trust, got {other:?}"),
    }
    // Verify shorter `sig_remaining_secs` (80 < 120 ttl) clamps cached TTL to 80
    // while keeping `sig_remaining_secs = 80` (both 50 at +30s).
    cache.insert_zone_trust(
        &CacheScope::Global,
        &[VerifiedZoneUpdate {
            zone: name("short-sig.example."),
            class: DnsClass::In,
            trust: ZoneTrust::Secure(ValidatedZoneKeys {
                keys: Arc::from([key.clone()]),
                ttl: 120,
                sig_remaining_secs: 80,
            }),
        }],
        t0,
        w0,
    );
    match cache
        .zone_trust_snapshot(
            &CacheScope::Global,
            &name("short-sig.example."),
            DnsClass::In,
            t30,
            w30,
        )
        .get(&name("short-sig.example."), DnsClass::In)
    {
        Some(ZoneTrust::Secure(keys)) => {
            assert_eq!(keys.ttl, 50);
            assert_eq!(keys.sig_remaining_secs, 50);
        }
        other => panic!("expected clamped short-sig zone trust, got {other:?}"),
    }
    // Verify OS suspend / forward NTP wall-clock jump (monotonic frozen at t0,
    // wall clock advances past TTL) immediately evicts stale zone trust!
    let w_suspend = w0.checked_add(Duration::from_secs(200)).unwrap();
    assert!(
        cache
            .zone_trust_snapshot(
                &CacheScope::Global,
                &name("short-sig.example."),
                DnsClass::In,
                t0,
                w_suspend,
            )
            .get(&name("."), DnsClass::In)
            .is_none(),
        "forward wall-clock jump across suspend/NTP must evict stale zone trust"
    );
    // Re-seed and verify backward NTP wall-clock step also evicts cached zone trust.
    cache.insert_zone_trust(&CacheScope::Global, &updates, t0, w0);
    let w_back = UnixTime::from_secs(w0.seconds() - 5);
    assert!(
        cache
            .zone_trust_snapshot(&CacheScope::Global, &name("."), DnsClass::In, t0, w_back)
            .get(&name("."), DnsClass::In)
            .is_none(),
        "backward wall-clock step must evict cached zone trust"
    );

    // Re-seed for remaining assertions.
    cache.insert_zone_trust(&CacheScope::Global, &updates, t0, w0);
    cache.insert_zone_trust(
        &route_scope,
        &[VerifiedZoneUpdate {
            zone: name("corp.internal."),
            class: DnsClass::In,
            trust: ZoneTrust::Insecure {
                reason: InsecureReason::NoTrustAnchor,
                ttl: 80,
            },
        }],
        t0,
        w0,
    );
    assert!(matches!(
        snap_30.get(&name("unsigned.example."), DnsClass::In),
        Some(ZoneTrust::Insecure {
            reason: InsecureReason::UnsignedDelegation,
            ttl: 20
        })
    ));
    assert!(snap_30.get(&name("corp.internal."), DnsClass::In).is_none());

    // At t0 + 50s: `unsigned.example.` is expired and omitted from snapshot;
    // `purge_expired` evicts it while keeping live entries.
    let t50 = t0.plus(Duration::from_secs(50));
    let w50 = w0.checked_add(Duration::from_secs(50)).unwrap();
    let snap_50 = cache.zone_trust_snapshot(
        &CacheScope::Global,
        &name("www.unsigned.example."),
        DnsClass::In,
        t50,
        w50,
    );
    assert!(
        snap_50
            .get(&name("unsigned.example."), DnsClass::In)
            .is_none()
    );
    assert!(snap_50.get(&name("."), DnsClass::In).is_some());
    cache.purge_expired(t50);
    assert_eq!(cache.zone_trust_len(), 2);

    // 3. `sync_generation` and `clear` flush all cached zone trust entries.
    assert!(!cache.sync_generation(1));
    assert_eq!(cache.zone_trust_len(), 2);
    assert!(cache.sync_generation(2));
    assert_eq!(cache.zone_trust_len(), 0);

    // 4. Bounded LRU cap (`DEFAULT_MAX_ZONE_TRUST_ENTRIES = 256`) + ancestor
    //    MRU promotion keeps hot root `"."` and `"example."` cached while 300
    //    cold leaf zones churn through the LRU.
    cache.insert_zone_trust(
        &CacheScope::Global,
        &[
            VerifiedZoneUpdate {
                zone: name("."),
                class: DnsClass::In,
                trust: ZoneTrust::Secure(ValidatedZoneKeys {
                    keys: Arc::from([key.clone()]),
                    ttl: 600,
                    sig_remaining_secs: 600,
                }),
            },
            VerifiedZoneUpdate {
                zone: name("example."),
                class: DnsClass::In,
                trust: ZoneTrust::Secure(ValidatedZoneKeys {
                    keys: Arc::from([key]),
                    ttl: 600,
                    sig_remaining_secs: 600,
                }),
            },
        ],
        t0,
        w0,
    );
    for idx in 0..300 {
        let leaf = name(&format!("z{idx}.example."));
        // Promote `leaf`'s ancestor chain (`example.` and `.`) to MRU right
        // before the 256-entry LRU cap overflows so hot ancestors stay pinned
        // without O(N^2) snapshot rebuilds per insertion under Miri.
        if idx == 200 {
            let _ = cache.zone_trust_snapshot(&CacheScope::Global, &leaf, DnsClass::In, t0, w0);
        }
        cache.insert_zone_trust(
            &CacheScope::Global,
            &[VerifiedZoneUpdate {
                zone: leaf,
                class: DnsClass::In,
                trust: ZoneTrust::Insecure {
                    reason: InsecureReason::UnsignedDelegation,
                    ttl: 600,
                },
            }],
            t0,
            w0,
        );
    }
    assert_eq!(cache.zone_trust_len(), 256);
    let hot_snap = cache.zone_trust_snapshot(
        &CacheScope::Global,
        &name("new.example."),
        DnsClass::In,
        t0,
        w0,
    );
    assert!(
        hot_snap.get(&name("."), DnsClass::In).is_some(),
        "root zone trust must remain pinned at MRU across leaf churn"
    );
    assert!(
        hot_snap.get(&name("example."), DnsClass::In).is_some(),
        "hot enclosing TLD must remain pinned at MRU across leaf churn"
    );
    cache.clear();
    assert_eq!(cache.zone_trust_len(), 0);

    // 5. RFC 4035 §5.3.3: `min_positive_ttl` MUST NOT extend a positive entry
    //    past an explicit RRSIG `chain_min_ttl` ceiling (neither for `Secure`
    //    nor for `Insecure` answers preceded by signed CNAME/DNAME hops).
    let mut min_ttl_cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(16)
            .with_min_positive_ttl(Duration::from_secs(60)),
    );
    let rrsig_key = CacheKey::global(name("signed-short.example."), RecordType::A);
    assert_eq!(
        min_ttl_cache.insert_positive(
            rrsig_key.clone(),
            positive_input(
                vec![a_record(
                    "signed-short.example.",
                    300,
                    Ipv4Addr::new(192, 0, 2, 42),
                )],
                Some(12),
                meta("1.1.1.1:53", true, true),
            ),
            t0,
        ),
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(12)),
        }
    );
    let signed_to_insecure_key =
        CacheKey::global(name("signed-cname-target.example."), RecordType::A);
    assert_eq!(
        min_ttl_cache.insert_positive(
            signed_to_insecure_key,
            positive_input(
                vec![a_record(
                    "signed-cname-target.example.",
                    300,
                    Ipv4Addr::new(192, 0, 2, 43),
                )],
                Some(15),
                meta("1.1.1.1:53", true, false),
            ),
            t0,
        ),
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_secs(15)),
        }
    );
    assert_eq!(
        min_ttl_cache.insert_positive(
            rrsig_key,
            positive_input(
                vec![a_record(
                    "signed-short.example.",
                    300,
                    Ipv4Addr::new(192, 0, 2, 42),
                )],
                Some(0),
                meta("1.1.1.1:53", true, true),
            ),
            t0,
        ),
        CacheInsertOutcome::NotCachedZeroTtl
    );

    // 6. RFC 2308 §5 / RFC 4035 §5.2: `ZoneTrust::Insecure` derives from
    //    negative DS proofs and must be capped at `max_negative_ttl` (default
    //    300s), never `max_positive_ttl` (24h).
    let mut neg_cap_cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(16)
            .with_max_negative_ttl(Duration::from_secs(300)),
    );
    neg_cap_cache.insert_zone_trust(
        &CacheScope::Global,
        &[VerifiedZoneUpdate {
            zone: name("unsigned-long.example."),
            class: DnsClass::In,
            trust: ZoneTrust::Insecure {
                reason: InsecureReason::UnsignedDelegation,
                ttl: 3600,
            },
        }],
        t0,
        w0,
    );
    assert_eq!(
        neg_cap_cache
            .zone_trust_snapshot(
                &CacheScope::Global,
                &name("www.unsigned-long.example."),
                DnsClass::In,
                t0,
                w0,
            )
            .get(&name("unsigned-long.example."), DnsClass::In),
        Some(&ZoneTrust::Insecure {
            reason: InsecureReason::UnsignedDelegation,
            ttl: 300,
        })
    );
}

#[test]
fn trusted_nxdomain_evicts_sibling_positives_answer_cname_exclusivity_and_subsecond_ttl() {
    let t0 = MonoTime::ZERO;
    let owner = name("gone.example.com.");
    let soa = soa_record("example.com.", DnsClass::In, 300, 60);

    // 1. RFC 2308 §2.1: trusted Answer-rank NXDOMAIN evicts stale Answer-rank
    //    positive entries across sibling types at `(owner, scope)` while
    //    leaving sibling negative entries untouched and ignoring untrusted NXDOMAIN.
    let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(64));
    cache.insert_positive(
        CacheKey::global(owner.clone(), RecordType::A),
        positive_input(
            vec![a_record(
                "gone.example.com.",
                300,
                Ipv4Addr::new(192, 0, 2, 10),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    cache.insert_positive(
        CacheKey::global(owner.clone(), RecordType::Https),
        positive_input(
            vec![Record::new(
                owner.clone(),
                DnsClass::In,
                300,
                Rdata::Https(SvcbRecord {
                    priority: 1,
                    target_name: Name::root(),
                    params: Vec::new(),
                }),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    // Untrusted NXDOMAIN must NOT evict Answer-rank sibling positives.
    let _ = cache.insert_negative(
        CacheKey::global(owner.clone(), RecordType::Aaaa),
        NegativeEntryInput {
            kind: NegativeKind::NxDomain,
            soa_record: Some(&soa),
            target_name: &owner,
            chain_min_ttl: None,
            meta: meta("10.0.0.1:53", false, false),
        },
        t0,
    );
    assert!(
        cache
            .lookup(&CacheKey::global(owner.clone(), RecordType::A), t0)
            .is_some(),
        "untrusted NXDOMAIN must not evict sibling Answer-rank A"
    );

    // Trusted NXDOMAIN on AAAA MUST evict Answer-rank A and HTTPS at `(owner, Global)`.
    assert!(matches!(
        cache.insert_negative(
            CacheKey::global(owner.clone(), RecordType::Aaaa),
            NegativeEntryInput {
                kind: NegativeKind::NxDomain,
                soa_record: Some(&soa),
                target_name: &owner,
                chain_min_ttl: None,
                meta: meta("1.1.1.1:53", true, false),
            },
            t0,
        ),
        CacheInsertOutcome::Cached { .. }
    ));
    assert!(
        cache
            .lookup(&CacheKey::global(owner.clone(), RecordType::A), t0)
            .is_none(),
        "trusted NXDOMAIN must evict stale Answer-rank A at same (owner, scope)"
    );
    assert!(
        cache
            .lookup(&CacheKey::global(owner.clone(), RecordType::Https), t0)
            .is_none(),
        "trusted NXDOMAIN must evict stale Answer-rank HTTPS at same (owner, scope)"
    );

    // 2. RFC 1034 §3.6.2: Answer-rank `insert_positive` self-enforces CNAME vs
    //    non-CNAME mutual exclusivity directly inside `DnsCache`.
    let alias_owner = name("alias.example.com.");
    cache.insert_positive(
        CacheKey::global(alias_owner.clone(), RecordType::Cname),
        positive_input(
            vec![cname_record(
                "alias.example.com.",
                300,
                "target.example.com.",
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    cache.insert_positive(
        CacheKey::global(alias_owner.clone(), RecordType::A),
        positive_input(
            vec![a_record(
                "alias.example.com.",
                300,
                Ipv4Addr::new(192, 0, 2, 20),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert!(
        cache
            .lookup(
                &CacheKey::global(alias_owner.clone(), RecordType::Cname),
                t0
            )
            .is_none(),
        "Answer-rank A insert must evict conflicting Answer-rank CNAME"
    );

    // Re-inserting Answer-rank CNAME evicts conflicting Answer-rank A.
    cache.insert_positive(
        CacheKey::global(alias_owner.clone(), RecordType::Cname),
        positive_input(
            vec![cname_record(
                "alias.example.com.",
                300,
                "target2.example.com.",
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert!(
        cache
            .lookup(&CacheKey::global(alias_owner.clone(), RecordType::A), t0)
            .is_none(),
        "Answer-rank CNAME insert must evict conflicting Answer-rank A"
    );

    // Non-cacheable TTL=0 Answer-rank A still evicts stale Answer-rank CNAME.
    assert_eq!(
        cache.insert_positive(
            CacheKey::global(alias_owner.clone(), RecordType::A),
            positive_input(
                vec![a_record(
                    "alias.example.com.",
                    0,
                    Ipv4Addr::new(192, 0, 2, 21)
                )],
                None,
                meta("1.1.1.1:53", true, false),
            ),
            t0,
        ),
        CacheInsertOutcome::NotCachedZeroTtl
    );
    assert!(
        cache
            .lookup(
                &CacheKey::global(alias_owner.clone(), RecordType::Cname),
                t0
            )
            .is_none(),
        "TTL=0 Answer-rank A must still evict conflicting Answer-rank CNAME"
    );

    // 3. Sub-second positive TTL caps keep exact sub-second `valid_until` while
    //    clamping stored `Record::raw_ttl` to at least 1s (never 0).
    let mut subsec_cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(16)
            .with_max_positive_ttl(Duration::from_millis(500))
            .with_min_positive_ttl(Duration::from_millis(250)),
    );
    let subsec_key = CacheKey::global(name("subsec.example.com."), RecordType::A);
    assert_eq!(
        subsec_cache.insert_positive(
            subsec_key.clone(),
            positive_input(
                vec![a_record(
                    "subsec.example.com.",
                    60,
                    Ipv4Addr::new(192, 0, 2, 30),
                )],
                None,
                meta("1.1.1.1:53", true, false),
            ),
            t0,
        ),
        CacheInsertOutcome::Cached {
            valid_until: t0.plus(Duration::from_millis(500)),
        }
    );
    match subsec_cache.lookup(&subsec_key, t0.plus(Duration::from_millis(200))) {
        Some(CacheEntry::Positive(pos)) => {
            assert_eq!(pos.records[0].ttl(), 1);
        }
        other => panic!("expected fresh sub-second positive hit, got {other:?}"),
    }
    assert!(
        subsec_cache
            .lookup(&subsec_key, t0.plus(Duration::from_millis(500)))
            .is_none(),
        "sub-second cache entry must still expire at exact 500ms boundary"
    );

    // 4. Non-standard RR types (e.g. TXT) participate in trusted NXDOMAIN and
    //    CNAME exclusivity; trusted NODATA evicts Answer-rank CNAME; Answer-rank
    //    positive inserts evict cross-type NXDOMAIN while preserving sibling NODATA.
    let txt_owner = name("txt-coherence.example.com.");
    let txt_rtype = RecordType::from_u16(16); // TXT
    let txt_record = Record::new(
        txt_owner.clone(),
        DnsClass::In,
        300,
        Rdata::Unknown {
            rtype: txt_rtype,
            data: vec![3, b'f', b'o', b'o'],
        },
    );
    cache.insert_positive(
        CacheKey::global(txt_owner.clone(), txt_rtype),
        positive_input(
            vec![txt_record.clone()],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    // Trusted NXDOMAIN on A evicts cached TXT at `(txt_owner, Global)`.
    let _ = cache.insert_negative(
        CacheKey::global(txt_owner.clone(), RecordType::A),
        NegativeEntryInput {
            kind: NegativeKind::NxDomain,
            soa_record: Some(&soa),
            target_name: &txt_owner,
            chain_min_ttl: None,
            meta: meta("1.1.1.1:53", true, false),
        },
        t0,
    );
    assert!(
        cache
            .lookup(&CacheKey::global(txt_owner.clone(), txt_rtype), t0)
            .is_none(),
        "trusted NXDOMAIN must evict non-standard positive RR types like TXT"
    );

    // Answer-rank positive A evicts contradicted cross-type NXDOMAIN(AAAA)
    // (explicitly verified present right before `insert_positive`), and
    // separately preserves sibling NODATA(HTTPS) while a subsequent trusted
    // NXDOMAIN evicts that contradictory sibling NODATA (RFC 2308 §§2.1-2.2).
    let nx_owner = name("revived.example.com.");
    let _ = cache.insert_negative(
        CacheKey::global(nx_owner.clone(), RecordType::Aaaa),
        NegativeEntryInput {
            kind: NegativeKind::NxDomain,
            soa_record: Some(&soa),
            target_name: &nx_owner,
            chain_min_ttl: None,
            meta: meta("1.1.1.1:53", true, false),
        },
        t0,
    );
    assert!(
        cache.has_fresh_answer_rank_nxdomain_for_owner(&nx_owner, &CacheScope::Global, t0),
        "NXDOMAIN(AAAA) must be present immediately before insert_positive(A)"
    );
    cache.insert_positive(
        CacheKey::global(nx_owner.clone(), RecordType::A),
        positive_input(
            vec![a_record(
                "revived.example.com.",
                300,
                Ipv4Addr::new(192, 0, 2, 44),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert!(
        cache
            .lookup(&CacheKey::global(nx_owner.clone(), RecordType::Aaaa), t0)
            .is_none(),
        "Answer-rank positive A must evict contradicted cross-type NXDOMAIN"
    );

    // Sibling NODATA(HTTPS) survives Answer-rank positive A, and is later
    // evicted if a trusted NXDOMAIN arrives for the owner.
    let _ = cache.insert_negative(
        CacheKey::global(nx_owner.clone(), RecordType::Https),
        NegativeEntryInput {
            kind: NegativeKind::NoData,
            soa_record: Some(&soa),
            target_name: &nx_owner,
            chain_min_ttl: None,
            meta: meta("1.1.1.1:53", true, false),
        },
        t0,
    );
    cache.insert_positive(
        CacheKey::global(nx_owner.clone(), RecordType::A),
        positive_input(
            vec![a_record(
                "revived.example.com.",
                300,
                Ipv4Addr::new(192, 0, 2, 45),
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert!(
        matches!(
            cache.lookup(&CacheKey::global(nx_owner.clone(), RecordType::Https), t0),
            Some(CacheEntry::Negative(neg)) if neg.kind == NegativeKind::NoData
        ),
        "Answer-rank positive A must preserve sibling NODATA"
    );
    let _ = cache.insert_negative(
        CacheKey::global(nx_owner.clone(), RecordType::A),
        NegativeEntryInput {
            kind: NegativeKind::NxDomain,
            soa_record: Some(&soa),
            target_name: &nx_owner,
            chain_min_ttl: None,
            meta: meta("1.1.1.1:53", true, false),
        },
        t0,
    );
    assert!(
        cache
            .lookup(&CacheKey::global(nx_owner, RecordType::Https), t0)
            .is_none(),
        "trusted NXDOMAIN must evict contradictory sibling NODATA"
    );

    // Answer-rank CNAME insert evicts cached non-standard TXT AND sibling negatives.
    cache.insert_positive(
        CacheKey::global(txt_owner.clone(), txt_rtype),
        positive_input(vec![txt_record], None, meta("1.1.1.1:53", true, false)),
        t0,
    );
    cache.insert_positive(
        CacheKey::global(txt_owner.clone(), RecordType::Cname),
        positive_input(
            vec![cname_record(
                "txt-coherence.example.com.",
                300,
                "target.example.com.",
            )],
            None,
            meta("1.1.1.1:53", true, false),
        ),
        t0,
    );
    assert!(
        cache
            .lookup(&CacheKey::global(txt_owner.clone(), txt_rtype), t0)
            .is_none(),
        "Answer-rank CNAME must evict non-standard TXT"
    );
    assert!(
        cache
            .lookup(&CacheKey::global(txt_owner.clone(), RecordType::A), t0)
            .is_none(),
        "Answer-rank CNAME must evict sibling NXDOMAIN(A)"
    );

    // Trusted non-CNAME NODATA directly evicts Answer-rank CNAME (RFC 1034 §3.6.2).
    let _ = cache.insert_negative(
        CacheKey::global(txt_owner.clone(), RecordType::A),
        NegativeEntryInput {
            kind: NegativeKind::NoData,
            soa_record: Some(&soa),
            target_name: &txt_owner,
            chain_min_ttl: None,
            meta: meta("1.1.1.1:53", true, false),
        },
        t0,
    );
    assert!(
        cache
            .lookup(&CacheKey::global(txt_owner, RecordType::Cname), t0)
            .is_none(),
        "trusted non-CNAME NODATA must evict stale Answer-rank CNAME"
    );

    // 5. Read-side conflict checks (`has_fresh_answer_rank_nxdomain_for_owner`,
    //    `check_answer_rank_conflict` / `insert_additional_positive`) MUST also
    //    honor non-standard RR types (e.g. TXT) and trusted NODATA MUST evict
    //    contradicted cross-type NXDOMAIN (RFC 2308 §§2.1-2.2, RFC 1034 §3.6.2).
    let txt_nx_owner = name("txt-nx.example.com.");
    let ref_origin = name("https.example.com.");
    let _ = cache.insert_negative(
        CacheKey::global(txt_nx_owner.clone(), txt_rtype),
        NegativeEntryInput {
            kind: NegativeKind::NxDomain,
            soa_record: Some(&soa),
            target_name: &txt_nx_owner,
            chain_min_ttl: None,
            meta: meta("1.1.1.1:53", true, false),
        },
        t0,
    );
    assert!(
        cache.has_fresh_answer_rank_nxdomain_for_owner(&txt_nx_owner, &CacheScope::Global, t0),
        "fresh trusted NXDOMAIN on TXT must be detected by owner-wide NXDOMAIN check"
    );
    assert_eq!(
        cache.insert_additional_positive(
            CacheKey::global(txt_nx_owner.clone(), RecordType::A),
            positive_input(
                vec![a_record(
                    "txt-nx.example.com.",
                    120,
                    Ipv4Addr::new(192, 0, 2, 60)
                )],
                None,
                meta("1.1.1.1:53", true, false),
            ),
            &ref_origin,
            t0,
        ),
        CacheInsertOutcome::RejectedLowerRank,
        "Additional A must be rejected when fresh trusted NXDOMAIN exists on TXT"
    );

    // Trusted NODATA (even on CNAME) proves the owner exists and evicts the
    // contradicted cross-type NXDOMAIN on TXT.
    let _ = cache.insert_negative(
        CacheKey::global(txt_nx_owner.clone(), RecordType::Cname),
        NegativeEntryInput {
            kind: NegativeKind::NoData,
            soa_record: Some(&soa),
            target_name: &txt_nx_owner,
            chain_min_ttl: None,
            meta: meta("1.1.1.1:53", true, false),
        },
        t0,
    );
    assert!(
        !cache.has_fresh_answer_rank_nxdomain_for_owner(&txt_nx_owner, &CacheScope::Global, t0),
        "trusted NODATA must evict contradicted cross-type NXDOMAIN"
    );
    assert!(
        cache
            .lookup(&CacheKey::global(txt_nx_owner, txt_rtype), t0)
            .is_none()
    );

    // Fresh Answer-rank TXT blocks lower-rank Additional CNAME (RFC 1034 §3.6.2).
    let txt_pos_owner = name("txt-pos.example.com.");
    let txt_pos_record = Record::new(
        txt_pos_owner.clone(),
        DnsClass::In,
        300,
        Rdata::Unknown {
            rtype: txt_rtype,
            data: vec![3, b'b', b'a', b'r'],
        },
    );
    cache.insert_positive(
        CacheKey::global(txt_pos_owner.clone(), txt_rtype),
        positive_input(vec![txt_pos_record], None, meta("1.1.1.1:53", true, false)),
        t0,
    );
    assert_eq!(
        cache.insert_additional_positive(
            CacheKey::global(txt_pos_owner, RecordType::Cname),
            positive_input(
                vec![cname_record(
                    "txt-pos.example.com.",
                    120,
                    "dst.example.com."
                )],
                None,
                meta("1.1.1.1:53", true, false),
            ),
            &ref_origin,
            t0,
        ),
        CacheInsertOutcome::RejectedLowerRank,
        "Additional CNAME must be rejected when Answer-rank TXT exists at owner"
    );
}
