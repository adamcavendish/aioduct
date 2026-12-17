use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::*;
use crate::dns::config::NameServer;
use crate::dns::wire::{Rdata, SoaRecord};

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
    let t0 = Instant::now();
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
            valid_until: t0 + Duration::from_secs(120),
        }
    );
    assert!(outcome.is_cached());
    assert_eq!(outcome.valid_until(), Some(t0 + Duration::from_secs(120)));
    assert_eq!(cache.len(), 1);

    // Distinct record type does not collide.
    assert_eq!(cache.lookup(&key_aaaa, t0), None);

    let t1 = t0 + Duration::from_secs(20);
    let hit = cache
        .lookup(&key_a, t1)
        .expect("expected fresh positive hit");
    assert_eq!(hit.inserted_at(), t0);
    assert_eq!(hit.valid_until(), t0 + Duration::from_secs(120));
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
            valid_until: t1 + Duration::from_secs(60),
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
    let t0 = Instant::now();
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
    let t0 = Instant::now();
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
    let t0 = Instant::now();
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
    let t0 = Instant::now();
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
            valid_until: t0 + Duration::from_secs(45),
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
            valid_until: t0 + Duration::from_secs(25),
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
            valid_until: t0 + Duration::from_secs(3600),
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
            .lookup_stale(&key, t0 + Duration::from_secs(50))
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
    let t0 = Instant::now();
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
    let t_stale = t0 + Duration::from_secs(45);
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
            valid_until: t0 + Duration::from_secs(10),
        }
    );
    assert!(floored.lookup(&key, t0 + Duration::from_secs(9)).is_some());
    assert!(floored.lookup(&key, t0 + Duration::from_secs(10)).is_none());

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
    let t0 = Instant::now();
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
            valid_until: t0 + Duration::from_secs(45),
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
            assert_eq!(neg.valid_until, t0 + Duration::from_secs(45));
            assert!(neg.is_fresh(t0));
            assert_eq!(
                neg.remaining_ttl(t0 + Duration::from_secs(5)),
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
            valid_until: t0 + Duration::from_secs(90),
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
            valid_until: t0 + Duration::from_secs(180),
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
            valid_until: t0 + Duration::from_secs(30),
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
    let t0 = Instant::now();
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

    let valid_until = t0 + Duration::from_secs(30);
    assert!(strict.lookup(&pos_key, valid_until - one_ns).is_some());
    assert!(strict.lookup(&neg_key, valid_until - one_ns).is_some());
    assert!(
        strict
            .lookup_stale(&pos_key, valid_until - one_ns)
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
            .lookup_stale(&pos_key, t0 + Duration::from_secs(10))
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
            .lookup_stale(&pos_key, valid_until - one_ns)
            .is_none()
    );
    assert!(stale_cache.lookup(&pos_key, valid_until - one_ns).is_some());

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

    let grace_end = valid_until + Duration::from_secs(20);
    assert!(stale_cache.lookup(&pos_key, grace_end - one_ns).is_none());
    assert!(
        stale_cache
            .lookup_stale(&pos_key, grace_end - one_ns)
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
            .lookup(&k_stale, t0 + Duration::from_secs(15))
            .is_none()
    );
    assert_eq!(
        stale_cache.lru.keys_mru_to_lru(),
        vec![k_fresh.clone(), k_stale.clone()]
    );
    assert!(
        stale_cache
            .lookup_stale(&k_stale, t0 + Duration::from_secs(15))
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
    assert_eq!(stale_cache.purge_expired(t0 + Duration::from_secs(25)), 1);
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
    let t0 = Instant::now();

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
        let now = t0 + Duration::from_secs(iter / 5);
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
    let t0 = Instant::now();
    let shared = SharedDnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(16)
            .with_stale_grace(Duration::from_secs(10)),
    );
    let clone = shared.clone();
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
    assert!(clone.lookup(&key, t0 + Duration::from_secs(10)).is_some());
    assert!(clone.lookup(&key, t0 + Duration::from_secs(30)).is_none());
    assert!(
        clone
            .lookup_stale(&key, t0 + Duration::from_secs(35))
            .is_some()
    );
    assert_eq!(clone.purge_expired(t0 + Duration::from_secs(40)), 1);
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
