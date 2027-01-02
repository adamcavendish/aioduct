//! Tests that genuinely require Tokio-specific runtime features:
//! - multi-threaded work-stealing H1 driver check-in race (`multi_thread`, 2 workers)
//! - Tokio paused virtual clock (`tokio::time::pause` / `advance`) for cold H2 setup bursts

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

use super::common::GatedConnector;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_multi_thread_sequential_get_and_head_reuse_single_connection() {
    let (addr, counter) = aioduct_test_server::h1::h1_server().await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .pool_max_idle_connections_per_key(1)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("http://{addr}/");

    for _ in 0..50 {
        let resp = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(resp.status(), 200);
        let _ = resp.text().await.unwrap();
    }

    for _ in 0..50 {
        let resp = client.head(&url).unwrap().send().await.unwrap();
        assert_eq!(resp.status(), 200);
        assert!(resp.bytes().await.unwrap().is_empty());
    }

    assert_eq!(
        counter.connections(),
        1,
        "multi-threaded sequential GET and HEAD requests must deterministically reuse 1 H1 connection"
    );
}

#[tokio::test]
async fn cold_h2_burst_shares_setup_without_an_implicit_timeout() {
    let run = async |expand: bool| {
        let (addr, counter) = aioduct_test_server::h2::h2_server().await;
        let (open, gate) = tokio::sync::watch::channel(false);
        let calls = Arc::new(AtomicU32::new(0));
        let mut builder =
            HttpEngine::<TokioRuntime, _>::builder_with_connector(
                GatedConnector::<TcpConnector>::new(calls.clone(), gate),
            );
        if expand {
            builder = builder.pool_http2_expand_to(4);
        }
        let client = builder.build().unwrap();
        let mut requests = tokio::task::JoinSet::new();
        for i in 0..100 {
            let client = client.clone();
            requests.spawn(async move {
                let request = client
                    .get(&format!("http://{addr}/{i}"))
                    .unwrap()
                    .h2c_prior_knowledge();
                request.send().await.unwrap().bytes().await.unwrap()
            });
        }
        while client.pool_stats().waiters != 99 {
            tokio::task::yield_now().await;
        }
        // Cross the previous 200 x 5 ms escape while the connector is blocked.
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(1400)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(client.pool_stats().waiters, 99);
        tokio::time::resume();
        open.send(true).unwrap();
        while let Some(response) = requests.join_next().await {
            response.unwrap();
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!((counter.connections(), counter.requests()), (1, 100));
        assert_eq!(client.pool_stats().waiters, 0);
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        run(false).await;
        run(true).await;
    })
    .await
    .expect("cold H2 burst did not finish on the shared connection");
}
