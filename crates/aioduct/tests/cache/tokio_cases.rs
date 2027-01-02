use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

use aioduct_test_server::h1::h1_server_with;

#[tokio::test]
async fn tokio_cache_expiration_and_age_follow_paused_tokio_clock() {
    let hits = Arc::new(AtomicU32::new(0));
    let hits_srv = hits.clone();
    let (addr, _counter) = h1_server_with(move |req| {
        let hits = hits_srv.clone();
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(Response::builder()
                    .status(200)
                    .header("cache-control", "max-age=60")
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::from("cached-on-tokio-clock")))
                    .unwrap())
            } else {
                let inm = req
                    .headers()
                    .get("if-none-match")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                assert_eq!(inm, "\"v1\"");
                Ok(Response::builder()
                    .status(304)
                    .header("cache-control", "max-age=60")
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::new()))
                    .unwrap())
            }
        }
    })
    .await;

    let cache = aioduct::HttpCache::for_runtime();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .build()
        .unwrap();
    let url = format!("http://{addr}/paused-clock");

    // 1. Populate cache on TokioRuntime's clock.
    let first = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(first.text().await.unwrap(), "cached-on-tokio-clock");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Advance Tokio's paused clock by 25s: entry stays fresh with Age >= 25.
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(25)).await;
    let second = client.get(&url).unwrap().send().await.unwrap();
    let age_secs: u64 = second.headers()["age"].to_str().unwrap().parse().unwrap();
    assert!(
        (25..=27).contains(&age_secs),
        "expected Age ~25s from paused Tokio clock, got {age_secs}s"
    );
    assert_eq!(second.text().await.unwrap(), "cached-on-tokio-clock");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. Advance past max-age=60 (total 65s) and resume for network revalidation.
    tokio::time::advance(std::time::Duration::from_secs(40)).await;
    tokio::time::resume();
    let third = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(third.status(), http::StatusCode::OK);
    assert_eq!(third.text().await.unwrap(), "cached-on-tokio-clock");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[test]
fn tokio_paused_runtime_keeps_system_cache_isolated_from_virtual_clock_advances() {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();

    let sys_hits = Arc::new(AtomicU32::new(0));
    let rt_hits = Arc::new(AtomicU32::new(0));

    let addr = server_rt.block_on({
        let sys_hits = sys_hits.clone();
        let rt_hits = rt_hits.clone();
        async move {
            let (addr, _counter) = h1_server_with(move |req| {
                let sys_hits = sys_hits.clone();
                let rt_hits = rt_hits.clone();
                async move {
                    match req.uri().path() {
                        "/sys" => {
                            let n = sys_hits.fetch_add(1, Ordering::SeqCst);
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(200)
                                    .header("cache-control", "max-age=60")
                                    .body(Full::new(Bytes::from(format!("sys-body-{n}"))))
                                    .unwrap(),
                            )
                        }
                        "/rt" => {
                            let n = rt_hits.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                Ok(Response::builder()
                                    .status(200)
                                    .header("cache-control", "max-age=60")
                                    .header("etag", "\"rt-v1\"")
                                    .body(Full::new(Bytes::from("rt-body")))
                                    .unwrap())
                            } else {
                                assert_eq!(
                                    req.headers()
                                        .get("if-none-match")
                                        .and_then(|v| v.to_str().ok()),
                                    Some("\"rt-v1\"")
                                );
                                Ok(Response::builder()
                                    .status(304)
                                    .header("cache-control", "max-age=60")
                                    .header("etag", "\"rt-v1\"")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap())
                            }
                        }
                        other => panic!("unexpected path: {other}"),
                    }
                }
            })
            .await;
            addr
        }
    });

    let rt1 = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let rt2 = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let system_cache = aioduct::HttpCache::new();
    let sys_client1 = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .system_cache(system_cache.clone())
        .build()
        .unwrap();
    let sys_client2 = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .system_cache(system_cache)
        .build()
        .unwrap();
    let rt_client1 = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .with_default_cache()
        .build()
        .unwrap();

    let sys_url = format!("http://{addr}/sys");
    let rt_url = format!("http://{addr}/rt");

    rt1.block_on(async {
        assert_eq!(
            sys_client1
                .get(&sys_url)
                .unwrap()
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "sys-body-0"
        );
        assert_eq!(
            rt_client1
                .get(&rt_url)
                .unwrap()
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "rt-body"
        );

        // Pause and jump Tokio time far past max-age=60:
        // - `system_cache` stays fresh on OS monotonic time (Age < 5s)
        // - `rt_client1`'s runtime-bound cache expires and revalidates via 304
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(1000)).await;

        let sys_hit = sys_client1.get(&sys_url).unwrap().send().await.unwrap();
        let sys_age: u64 = sys_hit.headers()["age"].to_str().unwrap().parse().unwrap();
        assert!(
            sys_age < 5,
            "SystemClock cache must ignore paused Tokio advance, got Age={sys_age}s"
        );
        assert_eq!(sys_hit.text().await.unwrap(), "sys-body-0");
        assert_eq!(sys_hits.load(Ordering::SeqCst), 1);

        tokio::time::resume();
        let rt_reval = rt_client1.get(&rt_url).unwrap().send().await.unwrap();
        assert_eq!(rt_reval.text().await.unwrap(), "rt-body");
        assert_eq!(rt_hits.load(Ordering::SeqCst), 2);
    });

    // Dropping rt1 leaves `system_cache` completely usable on rt2 without revalidation.
    drop(sys_client1);
    drop(rt_client1);
    drop(rt1);

    rt2.block_on(async {
        let sys_hit = sys_client2.get(&sys_url).unwrap().send().await.unwrap();
        assert!(sys_hit.headers().contains_key("age"));
        assert_eq!(sys_hit.text().await.unwrap(), "sys-body-0");
        assert_eq!(sys_hits.load(Ordering::SeqCst), 1);
    });

    drop(sys_client2);
    drop(rt2);
    drop(server_rt);
}

#[test]
fn tokio_multithread_and_other_runtimes_share_http_cache_on_system_monotonic_clock() {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();

    let mt_hits = Arc::new(AtomicU32::new(0));
    let smol_hits = Arc::new(AtomicU32::new(0));
    let compio_hits = Arc::new(AtomicU32::new(0));
    let blocking_hits = Arc::new(AtomicU32::new(0));
    let addr = server_rt.block_on({
        let mt_hits = mt_hits.clone();
        let smol_hits = smol_hits.clone();
        let compio_hits = compio_hits.clone();
        let blocking_hits = blocking_hits.clone();
        async move {
            let (addr, _counter) = h1_server_with(move |req| {
                let mt_hits = mt_hits.clone();
                let smol_hits = smol_hits.clone();
                let compio_hits = compio_hits.clone();
                let blocking_hits = blocking_hits.clone();
                async move {
                    let body = match req.uri().path() {
                        "/mt-shared" => {
                            mt_hits.fetch_add(1, Ordering::SeqCst);
                            "from-mt-tokio"
                        }
                        "/smol-shared" => {
                            smol_hits.fetch_add(1, Ordering::SeqCst);
                            "from-smol"
                        }
                        "/compio-shared" => {
                            compio_hits.fetch_add(1, Ordering::SeqCst);
                            "from-compio"
                        }
                        "/blocking-shared" => {
                            blocking_hits.fetch_add(1, Ordering::SeqCst);
                            "from-blocking-tokio"
                        }
                        other => panic!("unexpected path: {other}"),
                    };
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(200)
                            .header("cache-control", "max-age=3600")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                }
            })
            .await;
            addr
        }
    });

    let mt1 = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let mt2 = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();

    let cache = aioduct::HttpCache::new();
    let client1 = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .system_cache(cache.clone())
        .build()
        .unwrap();
    let client2 = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .system_cache(cache.clone())
        .build()
        .unwrap();
    let mt_url = format!("http://{addr}/mt-shared");

    mt1.block_on(async {
        let resp = client1.get(&mt_url).unwrap().send().await.unwrap();
        assert_eq!(resp.text().await.unwrap(), "from-mt-tokio");
    });
    assert_eq!(mt_hits.load(Ordering::SeqCst), 1);

    // Even after mt1 is dropped, multi-thread entries live on SystemClock
    // and serve Fresh cache hits on mt2 (and SmolRuntime / CompioRuntime /
    // BlockingTokioClient when enabled).
    drop(client1);
    drop(mt1);

    mt2.block_on(async {
        let resp = client2.get(&mt_url).unwrap().send().await.unwrap();
        assert!(resp.headers().contains_key("age"));
        assert_eq!(resp.text().await.unwrap(), "from-mt-tokio");
    });
    assert_eq!(
        mt_hits.load(Ordering::SeqCst),
        1,
        "second multi-thread Tokio runtime must get a fresh hit without revalidation"
    );

    #[cfg(feature = "smol")]
    {
        let smol_client = aioduct::SmolClient::builder()
            .system_cache(cache.clone())
            .build()
            .unwrap();
        let smol_url = format!("http://{addr}/smol-shared");
        smol::block_on(async {
            let hit = smol_client.get(&mt_url).unwrap().send().await.unwrap();
            assert!(hit.headers().contains_key("age"));
            assert_eq!(hit.text().await.unwrap(), "from-mt-tokio");

            // Reverse direction: write on SmolRuntime, read fresh on mt2 Tokio.
            let stored = smol_client.get(&smol_url).unwrap().send().await.unwrap();
            assert_eq!(stored.text().await.unwrap(), "from-smol");
        });
        assert_eq!(mt_hits.load(Ordering::SeqCst), 1);
        assert_eq!(smol_hits.load(Ordering::SeqCst), 1);

        mt2.block_on(async {
            let hit = client2.get(&smol_url).unwrap().send().await.unwrap();
            assert!(hit.headers().contains_key("age"));
            assert_eq!(hit.text().await.unwrap(), "from-smol");
        });
        assert_eq!(
            smol_hits.load(Ordering::SeqCst),
            1,
            "multi-thread Tokio must get a fresh hit on SmolRuntime entry"
        );
    }
    #[cfg(not(feature = "smol"))]
    let _ = &smol_hits;

    #[cfg(feature = "compio")]
    {
        use aioduct::runtime::RuntimeCompletion as _;

        let compio_client = aioduct::CompioClient::builder()
            .system_cache(cache.clone())
            .build()
            .unwrap();
        let compio_url = format!("http://{addr}/compio-shared");
        aioduct::runtime::CompioRuntime::block_on(async {
            let hit = compio_client.get(&mt_url).unwrap().send().await.unwrap();
            assert!(hit.headers().contains_key("age"));
            assert_eq!(hit.text().await.unwrap(), "from-mt-tokio");

            // Reverse direction: write on CompioRuntime, read fresh on mt2 Tokio.
            let stored = compio_client
                .get(&compio_url)
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(stored.text().await.unwrap(), "from-compio");
        })
        .unwrap();
        assert_eq!(mt_hits.load(Ordering::SeqCst), 1);
        assert_eq!(compio_hits.load(Ordering::SeqCst), 1);

        mt2.block_on(async {
            let hit = client2.get(&compio_url).unwrap().send().await.unwrap();
            assert!(hit.headers().contains_key("age"));
            assert_eq!(hit.text().await.unwrap(), "from-compio");
        });
        assert_eq!(
            compio_hits.load(Ordering::SeqCst),
            1,
            "multi-thread Tokio must get a fresh hit on CompioRuntime entry"
        );
    }
    #[cfg(not(feature = "compio"))]
    let _ = &compio_hits;

    #[cfg(feature = "blocking")]
    {
        let blocking_url = format!("http://{addr}/blocking-shared");
        let blocking1 = aioduct::BlockingTokioClient::new(
            aioduct::TokioClient::builder()
                .system_cache(cache.clone())
                .build()
                .unwrap(),
        )
        .unwrap();
        let blocking2 = aioduct::BlockingTokioClient::new(
            aioduct::TokioClient::builder()
                .system_cache(cache.clone())
                .build()
                .unwrap(),
        )
        .unwrap();

        // Separate BlockingTokioClient instances share SystemClock entries
        // without thrashing, and also reuse entries written by multi-thread Tokio.
        let b1_write = blocking1.get(&blocking_url).unwrap().send().unwrap();
        assert_eq!(b1_write.text().unwrap(), "from-blocking-tokio");
        assert_eq!(blocking_hits.load(Ordering::SeqCst), 1);

        let b2_hit = blocking2.get(&blocking_url).unwrap().send().unwrap();
        assert!(b2_hit.headers().contains_key("age"));
        assert_eq!(b2_hit.text().unwrap(), "from-blocking-tokio");
        assert_eq!(
            blocking_hits.load(Ordering::SeqCst),
            1,
            "second BlockingTokioClient instance must hit first instance's cached entry"
        );

        let b2_mt_hit = blocking2.get(&mt_url).unwrap().send().unwrap();
        assert!(b2_mt_hit.headers().contains_key("age"));
        assert_eq!(b2_mt_hit.text().unwrap(), "from-mt-tokio");
        assert_eq!(mt_hits.load(Ordering::SeqCst), 1);

        // Dropping the writing BlockingTokioClient must NOT orphan its entries.
        drop(blocking1);
        mt2.block_on(async {
            let hit = client2.get(&blocking_url).unwrap().send().await.unwrap();
            assert!(hit.headers().contains_key("age"));
            assert_eq!(hit.text().await.unwrap(), "from-blocking-tokio");
        });
        assert_eq!(
            blocking_hits.load(Ordering::SeqCst),
            1,
            "multi-thread Tokio must hit dropped BlockingTokioClient's cached entry"
        );
    }
    #[cfg(not(feature = "blocking"))]
    let _ = (&blocking_hits, &cache);

    drop(client2);
    drop(mt2);
    drop(server_rt);
}
