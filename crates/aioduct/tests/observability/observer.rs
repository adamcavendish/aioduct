#![cfg(feature = "tokio")]

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;
use aioduct_test_server::h1::h1_server;
use aioduct_test_server::h2::h2_server_with;
use aioduct_test_support::observation::TestObserver;
use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;

#[tokio::test]
async fn pool_stats_report_hit_miss_and_inventory() {
    let (addr, _counter) = h1_server().await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .build()
        .unwrap();
    let url = format!("http://{addr}/");

    let initial = client.pool_stats();
    assert_eq!(initial.checkout_hits, 0);
    assert_eq!(initial.checkout_misses, 0);
    assert_eq!(initial.connections, 0);
    assert_eq!(initial.waiters, 0);
    assert_eq!(initial.reusable_connections, 0);
    assert_eq!(initial.in_flight_requests, 0);

    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "hello aioduct");

    let after_first = client.pool_stats();
    assert_eq!(after_first.checkout_misses, 1);
    assert_eq!(after_first.checkout_hits, 0);
    assert_eq!(after_first.connections, 1);
    assert_eq!(after_first.draining_connections, 0);
    assert_eq!(after_first.reusable_connections, 1);
    assert_eq!(after_first.in_flight_requests, 0);
    assert_eq!(after_first.hosts.len(), 1);
    assert_eq!(after_first.hosts[0].scheme, "http");
    assert_eq!(after_first.hosts[0].authority, addr.to_string());
    assert_eq!(after_first.hosts[0].route, "direct");
    assert_eq!(after_first.hosts[0].reusable_connections, 1);
    assert_eq!(after_first.hosts[0].in_flight_requests, 0);

    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "hello aioduct");

    let after_second = client.pool_stats();
    assert_eq!(after_second.checkout_misses, 1);
    assert_eq!(after_second.checkout_hits, 1);
    assert_eq!(after_second.reusable_connections, 1);
    assert_eq!(after_second.in_flight_requests, 0);
}

#[tokio::test]
async fn observer_fires_connection_metrics_on_checkin() {
    let (addr, _counter) = h1_server().await;
    let obs = TestObserver::default();

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .observer(obs.clone())
        .pool_idle_timeout(Duration::from_secs(60))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let _ = resp.bytes().await.unwrap();

    let conn_events = obs.conn_events.lock().unwrap();
    assert!(
        !conn_events.is_empty(),
        "observer should receive connection metrics events on checkin, got: {conn_events:?}"
    );
    assert!(
        conn_events
            .iter()
            .any(|e| e.contains("PoolEligibilityChanged")),
        "expected PoolEligibilityChanged connection event, got: {conn_events:?}"
    );
}

#[tokio::test]
async fn observer_fires_connection_metrics_on_h2_multiplex_clone() {
    let (addr, _counter) = h2_server_with(|_req| async {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("h2 metrics"))))
    })
    .await;

    let obs = TestObserver::default();

    let client = Arc::new(
        HttpEngine::<TokioRuntime, TcpConnector>::builder()
            .pool_idle_timeout(Duration::from_secs(60))
            .observer(obs.clone())
            .build()
            .unwrap(),
    );

    let resp = client
        .get(&format!("http://{addr}/first"))
        .unwrap()
        .h2c_prior_knowledge()
        .send()
        .await
        .unwrap();
    let _ = resp.bytes().await.unwrap();

    let resp = client
        .get(&format!("http://{addr}/second"))
        .unwrap()
        .h2c_prior_knowledge()
        .send()
        .await
        .unwrap();
    let _ = resp.bytes().await.unwrap();

    let conn_events = obs.conn_events.lock().unwrap();
    assert!(
        !conn_events.is_empty(),
        "observer should receive connection metrics for H2 multiplex"
    );
}
