use super::*;

#[tokio::test]
async fn zero_idle_timeout_retires_h1_at_return_and_h2_after_its_last_exchange() {
    let pool = ConnectionPool::<BoxBodySend>::for_runtime::<DevPollRuntime>()
        .with_idle_timeout(Duration::ZERO);
    let key = key_https("example.com");
    let h1 = make_h1_conn().await;
    let h1_group = h1.task_group.clone().unwrap();
    pool.checkin(key.clone(), h1);
    assert!(h1_group.is_closing());

    let mut h2 = make_h2_conn().await;
    let group = crate::runtime::task_group::TaskGroup::default();
    h2.task_group = Some(group.clone());
    let watch = pool.track_exchanges(&key, &mut h2, true);
    let live = h2.take_active_stream_permit().unwrap();
    pool.checkin(key.clone(), h2);
    assert!(!group.is_closing());
    drop(live);
    tokio::time::timeout(Duration::from_secs(2), watch)
        .await
        .unwrap();
    assert!(group.is_closing());
    assert!(pool.inner.lock().unwrap().physical.lock().cached.is_empty());
    assert_eq!(pool.snapshot().idle_timeout_evictions, 2);
}

#[tokio::test]
async fn reaper_removes_expired_connections() {
    let pool = ConnectionPool::<BoxBodySend>::for_runtime::<DevPollRuntime>()
        .with_max_idle_per_host(1)
        .with_idle_timeout(Duration::from_millis(50));
    pool.ensure_reaper::<DevPollRuntime>();
    let k = key("example.com:80");

    let conn = make_h1_conn().await;
    let group = conn.task_group.clone().unwrap();
    pool.checkin(k.clone(), conn);

    tokio::time::sleep(Duration::from_millis(150)).await;

    assert!(
        !pool
            .inner
            .lock()
            .unwrap()
            .physical
            .lock()
            .cached
            .contains_key(&k)
    );
    assert!(
        group.is_closing(),
        "the reaper must close idle H1 without a checkout"
    );
}

#[tokio::test]
async fn reaper_removes_connections_past_max_lifetime() {
    let pool = ConnectionPool::<BoxBodySend>::for_runtime::<DevPollRuntime>()
        .with_max_idle_per_host(1)
        .with_idle_timeout(Duration::from_secs(30))
        .with_max_lifetime(Duration::from_millis(50));
    pool.ensure_reaper::<DevPollRuntime>();
    let k = key("example.com:80");

    let conn = make_h1_conn().await.with_created_at(pool.now());
    pool.checkin(k.clone(), conn);

    tokio::time::sleep(Duration::from_millis(150)).await;

    assert!(
        pool.checkout(&k).is_none(),
        "reaper should remove connections older than max lifetime"
    );
}

#[tokio::test]
async fn exchange_watcher_counts_lifetime_eviction_once() {
    let pool = ConnectionPool::for_runtime::<DevPollRuntime>()
        .without_reaper()
        .with_max_lifetime(Duration::from_millis(75));
    let key = key_https("example.com");
    let mut conn = make_h2_conn().await.with_created_at(pool.now());
    let group = crate::runtime::task_group::TaskGroup::default();
    conn.task_group = Some(group.clone());
    let watch = pool.track_exchanges(&key, &mut conn, true);
    let first = conn.take_active_stream_permit().unwrap();
    pool.checkin(key.clone(), conn);
    assert!(
        pool.inner
            .lock()
            .unwrap()
            .physical
            .lock()
            .cached
            .contains_key(&key)
    );

    // Returning the exchange wakes the watcher before any checkout or sweep.
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(first);
    tokio::time::timeout(Duration::from_secs(2), watch)
        .await
        .unwrap();
    assert!(group.is_closing());
    assert!(pool.checkout(&key).is_none());
    let stats = pool.snapshot();
    assert_eq!(
        (
            stats.max_lifetime_evictions,
            stats.checkout_not_ready_evictions
        ),
        (1, 0)
    );
}

#[tokio::test]
async fn reaper_cleans_san_index_for_expired_connections() {
    let pool = ConnectionPool::<BoxBodySend>::for_runtime::<DevPollRuntime>()
        .with_max_idle_per_host(1)
        .with_idle_timeout(Duration::from_millis(50));
    pool.ensure_reaper::<DevPollRuntime>();
    let k = key_https("origin.example.com:443");

    let mut conn = make_h2_conn().await;
    conn.sans = Box::from(vec!["origin.example.com".into(), "cdn.example.com".into()]);
    conn.remote_addr = Some(std::net::SocketAddr::from(([10, 0, 0, 1], 443)));
    pool.checkin(k, conn);

    // Wait for idle timeout + reaper cycle
    tokio::time::sleep(Duration::from_millis(150)).await;

    // SAN index should be cleaned up, so coalesced lookup should fail
    let ip: IpAddr = [10, 0, 0, 1].into();
    let result = pool.checkout_coalesced(
        "cdn.example.com",
        std::net::SocketAddr::new(ip, 443),
        &ProxyRoute::DIRECT,
    );
    assert!(
        result.is_none(),
        "reaper should have cleaned expired connections and SAN index"
    );
}

#[cfg(feature = "rustls")]
#[tokio::test(start_paused = true)]
async fn reaper_removes_retired_certificate_names_from_a_live_key() {
    let pool = ConnectionPool::<BoxBodySend>::for_runtime::<DevPollRuntime>()
        .with_max_idle_per_host(2)
        .with_idle_timeout(Duration::from_secs(10))
        .without_reaper();
    let key = key_https("origin.example:443");
    let addr = "127.0.0.1:443".parse().unwrap();
    for generation in 0..24 {
        if generation == 23 {
            tokio::time::advance(Duration::from_secs(5)).await;
        }
        let unique = format!("cert-{generation}.example");
        let cert = aioduct_test_server::tls::generate_self_signed(&[
            "origin.example",
            "shared.example",
            &unique,
        ]);
        let mut conn = make_h2_conn().await;
        conn.remote_addr = Some(addr);
        conn.sans = crate::tls::extract_sans_from_der(cert.cert_der.as_ref());
        pool.checkin(key.clone(), conn);
        assert!(pool.inner.lock().unwrap().san_index.len() <= 4);
    }
    let mut retired = Vec::new();
    {
        let mut inner = pool.inner.lock().unwrap();
        assert_eq!(inner.physical.lock().cached[&key].len(), 2);
        ConnectionPool::prune_expired(&mut inner, &pool.inner.counters, &mut retired);
        assert_eq!(inner.san_index.len(), 4);
        assert_eq!(inner.san_index["origin.example"][&key], 2);
        assert_eq!(inner.san_index["shared.example"][&key], 2);
        assert_eq!(inner.san_index["cert-22.example"][&key], 1);
        assert_eq!(inner.san_index["cert-23.example"][&key], 1);
        assert!(retired.is_empty());
    }
    tokio::time::advance(Duration::from_secs(5)).await;
    {
        let mut inner = pool.inner.lock().unwrap();
        ConnectionPool::prune_expired(&mut inner, &pool.inner.counters, &mut retired);
        assert!(!inner.san_index.contains_key("cert-22.example"));
        assert_eq!(inner.san_index["shared.example"][&key], 1);
    }
    assert_eq!(retired.len(), 1);
    for entry in retired {
        entry.dispose();
    }
    let shared = || pool.checkout_coalesced("shared.example", addr, &ProxyRoute::DIRECT);
    assert_eq!(shared().unwrap().key.as_ref(), Some(&key));
    let other = key_https("other.example:443");
    let mut sibling = make_h2_conn().await;
    sibling.sans = Box::from(["shared.example".to_owned()]);
    sibling.remote_addr = Some(addr);
    pool.checkin(other.clone(), sibling);
    pool.evict(&key);
    assert_eq!(
        pool.inner.lock().unwrap().san_index["shared.example"].len(),
        1
    );
    assert_eq!(shared().unwrap().key.as_ref(), Some(&other));
    assert!(
        pool.checkout_coalesced("cert-0.example", addr, &ProxyRoute::DIRECT)
            .is_none()
    );
    pool.evict(&other);
    assert!(pool.inner.lock().unwrap().san_index.is_empty());
}

#[tokio::test]
async fn reaper_retains_live_connections() {
    let pool = ConnectionPool::<BoxBodySend>::for_runtime::<DevPollRuntime>()
        .with_max_idle_per_host(4)
        .with_idle_timeout(Duration::from_secs(10));
    pool.ensure_reaper::<DevPollRuntime>();
    let k = key("example.com:80");

    let conn = make_h1_conn().await;
    pool.checkin(k.clone(), conn);

    // Sleep less than the idle timeout but enough for reaper to fire
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Connection should still be available
    let result = pool.checkout(&k);
    assert!(
        result.is_some(),
        "reaper should retain connections that haven't expired"
    );
}

#[tokio::test]
async fn h2_becoming_idle_records_the_capacity_eviction_once() {
    let pool = ConnectionPool::for_runtime::<DevPollRuntime>()
        .without_reaper()
        .with_max_idle_per_host(1);
    let key = key_https("example.test");
    let mut permits = Vec::new();
    for _ in 0..2 {
        let mut conn = make_h2_conn().await;
        tokio::spawn(pool.track_exchanges(&key, &mut conn, true));
        permits.push(conn.take_active_stream_permit().unwrap());
        pool.checkin(key.clone(), conn);
    }
    assert_eq!(
        pool.inner.lock().unwrap().physical.lock().cached[&key].len(),
        2
    );
    assert_eq!(pool.snapshot().capacity_evictions, 0);
    drop(permits);
    tokio::time::timeout(Duration::from_secs(2), async {
        while pool.inner.lock().unwrap().physical.lock().cached[&key].len() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let stats = pool.snapshot();
    assert_eq!(stats.capacity_evictions, 1);
    assert_eq!(stats.idle_timeout_evictions, 0);
    assert_eq!(stats.max_lifetime_evictions, 0);
    assert_eq!(stats.checkout_not_ready_evictions, 0);
}

#[tokio::test]
async fn h2_rearms_reaper_when_becoming_idle_after_sweep_during_active_exchange() {
    let pool = ConnectionPool::for_runtime::<DevPollRuntime>()
        .with_max_idle_per_host(4)
        .with_idle_timeout(Duration::from_millis(80));
    pool.ensure_reaper::<DevPollRuntime>();
    let key = key_https("rearm.example");
    let mut conn = make_h2_conn().await;
    tokio::spawn(pool.track_exchanges(&key, &mut conn, true));
    let first = conn.take_active_stream_permit().unwrap();
    pool.checkin(key.clone(), conn);

    // Let first exchange finish so track_exchanges arms next_expiry and clears reconcile_on_idle.
    drop(first);
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Checkout a second exchange and hold it across a reaper sweep so prune_expired sees live > 0
    // and resets next_expiry = None while re-arming reconcile_on_idle.
    let second = pool.checkout(&key).expect("reusable H2 connection");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        pool.inner.lock().unwrap().physical.lock().cached[&key].len(),
        1,
        "busy H2 connection must survive reaper sweep"
    );

    // Dropping the active exchange must wake track_exchanges and re-arm the reaper.
    drop(second);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !pool.inner.lock().unwrap().physical.lock().cached.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("reaper must evict H2 connection after it returns to idle following a busy sweep");
    assert_eq!(pool.snapshot().idle_timeout_evictions, 1);
}
