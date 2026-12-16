use std::future::poll_fn;
use std::pin::pin;
use std::time::{Duration, Instant};

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;
use http_body::Body;
use tokio::time::timeout;

fn client() -> HttpEngine<TokioRuntime, TcpConnector> {
    HttpEngine::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

#[tokio::test]
async fn h1_concurrent_50_requests() {
    let (addr, _counter) = aioduct_test_server::h1::h1_server().await;
    let client = client();
    let url = format!("http://{addr}/");

    let mut handles = Vec::new();
    for _ in 0..50 {
        let client = client.clone();
        let url = url.clone();
        handles.push(tokio::spawn(async move {
            let resp = client.get(&url).unwrap().send().await.unwrap();
            assert_eq!(resp.status(), 200);
            let _ = resp.text().await.unwrap();
        }));
    }

    let mut failures = 0;
    for h in handles {
        if h.await.is_err() {
            failures += 1;
        }
    }

    assert_eq!(failures, 0, "all 50 concurrent GETs should succeed");
}

#[tokio::test]
async fn h2_concurrent_100_requests() {
    let (addr, counter) = aioduct_test_server::h2::h2_server().await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let url = format!("http://{addr}/");

    let mut handles = Vec::new();
    for _ in 0..100 {
        let client = client.clone();
        let url = url.clone();
        handles.push(tokio::spawn(async move {
            let resp = client
                .get(&url)
                .unwrap()
                .h2c_prior_knowledge()
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let _ = resp.text().await.unwrap();
        }));
    }

    let mut failures = 0;
    for h in handles {
        if h.await.is_err() {
            failures += 1;
        }
    }

    assert_eq!(failures, 0, "all 100 concurrent H2 GETs should succeed");
    assert_eq!(counter.requests(), 100);
}

#[tokio::test]
async fn h1_pool_saturation_and_recovery() {
    let (addr, _counter) = aioduct_test_server::h1::h1_server().await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_max_idle_connections_per_key(2)
        .pool_idle_timeout(Duration::from_secs(60))
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let url = format!("http://{addr}/");

    let mut handles = Vec::new();
    for _ in 0..10 {
        let client = client.clone();
        let url = url.clone();
        handles.push(tokio::spawn(async move {
            let resp = client.get(&url).unwrap().send().await.unwrap();
            assert_eq!(resp.status(), 200);
            let _ = resp.text().await.unwrap();
        }));
    }

    let mut failures = 0;
    for h in handles {
        if h.await.is_err() {
            failures += 1;
        }
    }

    assert_eq!(
        failures, 0,
        "pool_max_idle(2) with 10 concurrent should still succeed"
    );
}

#[tokio::test]
async fn mixed_methods_under_load() {
    let (addr, _) = aioduct_test_server::h1::h1_echo_server().await;
    let client = client();
    let url = format!("http://{addr}/");

    let mut handles = Vec::new();

    for _ in 0..50 {
        let client = client.clone();
        let url = url.clone();
        handles.push(tokio::spawn(async move {
            let resp = client.get(&url).unwrap().send().await.unwrap();
            assert_eq!(resp.status(), 200);
            let _ = resp.text().await.unwrap();
        }));
    }

    for _ in 0..25 {
        let client = client.clone();
        let url = url.clone();
        handles.push(tokio::spawn(async move {
            let resp = client
                .post(&url)
                .unwrap()
                .body("data")
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let _ = resp.text().await.unwrap();
        }));
    }

    for _ in 0..25 {
        let client = client.clone();
        let url = url.clone();
        handles.push(tokio::spawn(async move {
            let resp = client.put(&url).unwrap().body("data").send().await.unwrap();
            assert_eq!(resp.status(), 200);
            let _ = resp.text().await.unwrap();
        }));
    }

    let mut failures = 0;
    for h in handles {
        if h.await.is_err() {
            failures += 1;
        }
    }

    assert_eq!(
        failures, 0,
        "50 GETs + 25 POSTs + 25 PUTs concurrent should all succeed"
    );
}

#[tokio::test]
async fn h1_large_body_concurrent() {
    let body_size = 64 * 1024;
    let (addr, _) = aioduct_test_server::h1::h1_large_body_server(body_size).await;
    let client = client();
    let url = format!("http://{addr}/");

    let mut handles = Vec::new();
    for _ in 0..20 {
        let client = client.clone();
        let url = url.clone();
        handles.push(tokio::spawn(async move {
            let resp = client.get(&url).unwrap().send().await.unwrap();
            assert_eq!(resp.status(), 200);
            let body = resp.bytes().await.unwrap();
            assert_eq!(body.len(), body_size);
        }));
    }

    let mut failures = 0;
    for h in handles {
        if h.await.is_err() {
            failures += 1;
        }
    }

    assert_eq!(
        failures, 0,
        "20 concurrent 64KB body reads should all succeed"
    );
}

#[tokio::test]
async fn bandwidth_limiter_should_not_busy_loop() {
    // The first full bucket covers 4 KiB. The last KiB needs a refill,
    // even when the entire response arrives in a single frame.
    let (addr, _) = aioduct_test_server::h1::h1_large_body_server(5 * 1024).await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .max_download_speed(4 * 1024)
        .build()
        .unwrap();
    let response = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    let read = async move {
        let mut body = pin!(response.into_body());
        let mut bytes = Vec::new();
        let mut polls = 0;
        while let Some(frame) = poll_fn(|cx| {
            polls += 1;
            assert!(polls <= 64, "too many frame polls while throttled");
            body.as_mut().poll_frame(cx)
        })
        .await
        {
            bytes.extend_from_slice(&frame.unwrap().into_data().unwrap());
        }
        bytes
    };
    let started = Instant::now();
    let bytes = timeout(Duration::from_secs(2), read)
        .await
        .expect("limited download must finish after refill");
    assert!(
        started.elapsed() >= Duration::from_millis(150),
        "download bypassed throttling"
    );
    assert_eq!(bytes, [b'x'; 5 * 1024]);
}

#[tokio::test]
async fn concurrent_downloads_share_one_bandwidth_limit() {
    // Each response fits by itself. Together they need another 250 ms of credit.
    let (addr, _) = aioduct_test_server::h1::h1_large_body_server(5 * 1024).await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .max_download_speed(8 * 1024)
        .build()
        .unwrap();
    let url = format!("http://{addr}/");
    let get = async || client.get(&url).unwrap().send().await.unwrap();
    let (a, b) = tokio::join!(get(), get());
    let started = Instant::now();
    let (a, b) = timeout(Duration::from_secs(2), async {
        tokio::try_join!(a.bytes(), b.bytes())
    })
    .await
    .expect("both downloads must finish")
    .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert_eq!(a.as_ref(), &[b'x'; 5 * 1024]);
    assert_eq!(b.as_ref(), &[b'x'; 5 * 1024]);
}
