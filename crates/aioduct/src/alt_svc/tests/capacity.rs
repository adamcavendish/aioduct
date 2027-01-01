use futures_util::FutureExt;
use http::StatusCode;
use http::uri::Authority;

use super::*;

fn alternatives(protocol: &str, count: u16) -> String {
    (1..=count)
        .map(|port| format!(r#"{protocol}=":{port}""#))
        .collect::<Vec<_>>()
        .join(", ")
}

fn advertise(cache: &AltSvcCache, origin: &PoolOrigin, field: &str) {
    let entries = parse_alt_svc_headers_at([field], Duration::ZERO, cache.now()).unwrap();
    cache.insert(origin.clone(), entries);
}

#[test]
fn dial_validation_uses_the_first_fresh_service_and_its_effective_authority() {
    let cache = AltSvcCache::new();
    let authority: Authority = "Example.test:443".parse().unwrap();
    let mut key = crate::pool::PoolKey::new(Scheme::HTTPS, authority.clone());
    key.select_h3_endpoint(&authority, None);
    assert!(cache.still_selects(&key, false));
    advertise(&cache, &key.origin, r#"h3="EXAMPLE.test:443""#);
    assert!(cache.still_selects(&key, false));
    advertise(&cache, &key.origin, r#"h3=":8443""#);
    assert!(!cache.still_selects(&key, false));
    advertise(&cache, &key.origin, "clear");
    assert!(cache.still_selects(&key, false));
    key.select_h3_endpoint(&authority, Some(&(None, 8443)));
    for (field, expected) in [
        (r#"h2=":443", h3=":8443""#, true),
        (r#"h3="EXAMPLE.test:8443""#, true),
        (r#"h3=":443", h3=":8443""#, false),
        (r#"h3=":443"; ma=0, h3=":8443""#, true),
        (r#"h3="other.test:8443""#, false),
        ("clear", false),
    ] {
        advertise(&cache, &key.origin, field);
        assert_eq!(cache.still_selects(&key, true), expected, "{field}");
    }
    let mut entries = parse_alt_svc_headers_at(
        [r#"h3=":8443"; ma=10, h3=":443""#],
        Duration::ZERO,
        cache.now(),
    )
    .unwrap();
    entries[0].recorded_at = entries[0].recorded_at.minus(Duration::from_secs(11));
    cache.insert(key.origin.clone(), entries);
    assert!(!cache.still_selects(&key, true));
    key.select_h3_endpoint(&authority, Some(&(None, 443)));
    assert!(cache.still_selects(&key, true));

    key.select_h3_endpoint(&authority, Some(&(Some("[2001:db8::1]".into()), 8443)));
    advertise(&cache, &key.origin, r#"h3="[2001:0db8:0:0:0:0:0:1]:8443""#);
    assert!(cache.still_selects(&key, true));
    advertise(
        &cache,
        &https_origin("other.test"),
        &alternatives("h2", 5000),
    );
    assert!(!cache.still_selects(&key, true));
}

#[test]
fn rejecting_h3_wakes_dials_and_preserves_unrelated_entries_and_capacity() {
    let cache = AltSvcCache::new();
    let authority: Authority = "example.test".parse().unwrap();
    let mut key = PoolKey::new(Scheme::HTTPS, authority.clone());
    advertise(
        &cache,
        &key.origin,
        r#"h3=":443", h2=":443", h3="EXAMPLE.test:443", h3=":8443""#,
    );
    let changed = cache
        .current_origin_h3(&key.origin, |_, event| event.listen())
        .unwrap();
    cache.observe_h3_response(&key, true, StatusCode::MISDIRECTED_REQUEST);
    key.select_h3_endpoint(&authority, None);
    cache.observe_h3_response(&key, false, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(cache.origin_h3_port(&key.origin), Some(443));
    cache.observe_h3_response(&key, true, StatusCode::MISDIRECTED_REQUEST);
    assert!(changed.now_or_never().is_some());
    assert_eq!(cache.origin_h3_port(&key.origin), None);
    assert_eq!(cache.lookup_h3(&key.origin), Some((None, 8443)));
    let inner = cache.inner.get().unwrap().lock().unwrap();
    assert_eq!(inner.count, 2);
    assert_eq!(
        inner.origins.peek(&key.origin).unwrap().entries[0].protocol,
        Version::HTTP_2
    );
}

#[test]
fn fifo_counts_services_and_reading_the_oldest_origin_keeps_its_position() {
    let cache = AltSvcCache::new();
    let a = https_origin("a.example");
    let b = https_origin("b.example");
    let c = https_origin("c.example");
    advertise(&cache, &a, r#"h3=":101", h3=":102""#);
    advertise(&cache, &b, &alternatives("h2", 4998));
    assert_eq!(cache.lookup_h3(&a), Some((None, 101)));

    // Partial eviction trims lower-preference tail entries (:102), keeping :101.
    advertise(&cache, &c, r#"h3=":201""#);
    assert_eq!(cache.lookup_h3(&a), Some((None, 101)));
    advertise(&cache, &c, r#"h3=":201", h3=":202""#);
    assert_eq!(cache.lookup_h3(&a), None);
}

#[test]
fn replacement_moves_to_the_tail_and_clear_returns_capacity() {
    let cache = AltSvcCache::new();
    let a = https_origin("a.example");
    let b = https_origin("b.example");
    let c = https_origin("c.example");
    let d = https_origin("d.example");
    advertise(&cache, &a, r#"h3=":101""#);
    advertise(&cache, &b, r#"h3=":201""#);
    advertise(&cache, &a, r#"h3=":102""#);
    advertise(&cache, &c, &alternatives("h2", 4998));
    assert_eq!(cache.lookup_h3(&b), Some((None, 201)));
    advertise(&cache, &d, r#"h3=":301""#);
    assert_eq!(cache.lookup_h3(&b), None);
    assert_eq!(cache.lookup_h3(&a), Some((None, 102)));

    advertise(&cache, &c, "clear");
    advertise(&cache, &b, &alternatives("h2", 4998));
    assert_eq!(cache.lookup_h3(&a), Some((None, 102)));
    assert_eq!(cache.lookup_h3(&d), Some((None, 301)));
}

//= references/rfc/rfc7838.txt#section-3
//= type=test
//# When multiple values are present, the order of the values reflects
//# the server's preference (with the first value being the most
//# preferred alternative).
#[test]
fn a_single_oversized_field_keeps_its_first_5000_preferred_alternatives_in_order() {
    let cache = AltSvcCache::new();
    let a = https_origin("a.example");
    let field = alternatives("h3", 5002);
    let entries = parse_alt_svc_headers_at([field.as_str()], Duration::ZERO, cache.now()).unwrap();
    assert_eq!(entries.len(), 5000);
    assert_eq!(entries.front().unwrap().port, 1);
    assert_eq!(entries.back().unwrap().port, 5000);
    cache.insert(a.clone(), entries);
    assert_eq!(cache.lookup_h3(&a), Some((None, 1)));
    advertise(&cache, &https_origin("b.example"), r#"h2=":8443""#);
    // Tail entry (:5000) is evicted first, preserving the highest-preference :1.
    assert_eq!(cache.lookup_h3(&a), Some((None, 1)));
    let state = cache.inner.get().unwrap().lock().unwrap();
    assert_eq!(
        state.origins.peek(&a).unwrap().entries.back().unwrap().port,
        4999
    );
}

#[test]
fn one_visit_origins_retain_at_most_5000_advertisements() {
    let cache = AltSvcCache::new();
    let entries = parse_alt_svc_headers_at([r#"h3=":443""#], Duration::ZERO, cache.now()).unwrap();
    for index in 0..10_000 {
        cache.insert(
            https_origin(&format!("host{index}.example")),
            entries.clone(),
        );
    }
    assert_eq!(cache.lookup_h3(&https_origin("host4999.example")), None);
    assert_eq!(
        cache.lookup_h3(&https_origin("host5000.example")),
        Some((None, 443))
    );
    let state = cache.inner.get().unwrap().lock().unwrap();
    assert_eq!((state.origins.len(), state.count), (5000, 5000));
}

#[test]
fn lookup_returns_expired_capacity_without_moving_the_remaining_services() {
    let cache = AltSvcCache::new();
    let a = https_origin("a.example");
    let b = https_origin("b.example");
    let mut entries = parse_alt_svc_headers_at(
        [r#"h3=":101"; ma=1, h3=":102""#],
        Duration::ZERO,
        cache.now(),
    )
    .unwrap();
    entries[0].recorded_at = entries[0].recorded_at.minus(Duration::from_secs(2));
    cache.insert(a.clone(), entries);
    advertise(&cache, &b, &alternatives("h2", 4998));
    assert_eq!(cache.lookup_h3(&a), Some((None, 102)));
    advertise(&cache, &https_origin("c.example"), r#"h2=":443""#);
    assert_eq!(cache.lookup_h3(&a), Some((None, 102)));
    advertise(&cache, &https_origin("d.example"), r#"h2=":443""#);
    assert_eq!(cache.lookup_h3(&a), None);
}

fn assert_managed_h3_watch_survives_renewal_and_wakes_on_partial_eviction<
    R: crate::runtime::RuntimeCompletion,
>(
    rt: &crate::runtime::fake::FakeHandle,
) {
    rt.block_on(async {
        let cache = AltSvcCache::new_with_clock(LazyMonoClock::for_runtime::<R>());
        let a = https_origin("a.example");
        advertise(&cache, &a, r#"h3=":443""#);
        let mut lost = std::pin::pin!(cache.origin_h3_withdrawn::<R>(&a));
        assert!(futures_util::poll!(&mut lost).is_pending());
        // Place :8443 ahead of :443 so partial tail eviction drops :443 while keeping :8443.
        advertise(&cache, &a, r#"h3=":8443", h3=":443""#);
        assert!(futures_util::poll!(&mut lost).is_pending());
        let evict = async {
            let mut yielded = false;
            std::future::poll_fn(|cx| {
                if !yielded {
                    yielded = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                } else {
                    std::task::Poll::Ready(())
                }
            })
            .await;
            advertise(
                &cache,
                &https_origin("b.example"),
                &alternatives("h2", 4999),
            );
        };
        let joined = futures_util::future::join(lost, evict);
        crate::timeout::race_deadline(joined, R::sleep(Duration::from_secs(3)))
            .await
            .expect("origin_h3_withdrawn should wake on partial eviction");
        assert_eq!(cache.origin_h3_port(&a), None);
        assert_eq!(cache.lookup_h3(&a), Some((None, 8443)));
    });
}

#[test]
fn managed_h3_watch_survives_renewal_and_wakes_on_partial_eviction() {
    crate::runtime::fake::FakeRuntime::enter(
        assert_managed_h3_watch_survives_renewal_and_wakes_on_partial_eviction::<
            crate::runtime::fake::FakeRuntime,
        >,
    );
    crate::runtime::fake::FakeLocalRuntime::enter(
        assert_managed_h3_watch_survives_renewal_and_wakes_on_partial_eviction::<
            crate::runtime::fake::FakeLocalRuntime,
        >,
    );
}

#[test]
fn managed_lookup_returns_expired_capacity_before_another_origin_is_evicted() {
    let cache = AltSvcCache::new();
    let (a, b) = (https_origin("a.example"), https_origin("b.example"));
    advertise(&cache, &a, r#"h3=":443""#);
    let field = alternatives("h3", 4999);
    let mut entries =
        parse_alt_svc_headers_at([field.as_str()], Duration::ZERO, cache.now()).unwrap();
    for entry in &mut entries {
        entry.max_age = Duration::ZERO;
    }
    cache.insert(b.clone(), entries);
    assert_eq!(cache.origin_h3_port(&b), None);
    advertise(&cache, &https_origin("c.example"), r#"h3=":443""#);
    assert_eq!(cache.origin_h3_port(&a), Some(443));
    let state = cache.inner.get().unwrap().lock().unwrap();
    assert_eq!(state.count, 2);
    assert!(!state.origins.contains(&b));
}

#[test]
fn expiry_frees_the_storage_of_a_mostly_empty_origin() {
    let cache = AltSvcCache::new();
    let a = https_origin("a.example");
    let field = alternatives("h3", 5000);
    let mut entries =
        parse_alt_svc_headers_at([field.as_str()], Duration::ZERO, cache.now()).unwrap();
    for entry in entries.iter_mut().skip(1) {
        entry.max_age = Duration::from_secs(1);
        entry.recorded_at = entry.recorded_at.minus(Duration::from_secs(2));
    }
    cache.insert(a.clone(), entries);
    assert_eq!(cache.lookup_h3(&a), Some((None, 1)));
    let state = cache.inner.get().unwrap().lock().unwrap();
    assert_eq!(state.count, 1);
    assert!(state.origins.peek(&a).unwrap().entries.capacity() <= 4);
}
