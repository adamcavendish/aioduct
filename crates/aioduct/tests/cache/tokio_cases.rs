use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use tokio::net::TcpListener;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

use aioduct_test_server::h1::h1_server_with;

#[cfg(feature = "gzip")]
#[tokio::test]
async fn test_cacheable_gzip_response_is_decompressed_before_return_and_cache_hit() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(b"cached gzip").unwrap();
    let compressed = Bytes::from(encoder.finish().unwrap());

    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();
    let compressed_clone = compressed.clone();

    let (addr, _counter) = h1_server_with(move |_req| {
        let attempt = attempt_clone.clone();
        let compressed = compressed_clone.clone();
        async move {
            attempt.fetch_add(1, Ordering::SeqCst);
            Ok::<_, Infallible>(
                Response::builder()
                    .header("cache-control", "max-age=3600")
                    .header("content-encoding", "gzip")
                    .header("content-length", compressed.len().to_string())
                    .body(Full::new(compressed))
                    .unwrap(),
            )
        }
    })
    .await;

    let cache = aioduct::HttpCache::new();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .build()
        .unwrap();
    let url = format!("http://{addr}/gzip-cache");

    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert!(
        !resp.headers().contains_key("content-encoding"),
        "cacheable gzip response should expose decoded response headers"
    );
    assert_eq!(resp.text().await.unwrap(), "cached gzip");
    assert_eq!(attempt.load(Ordering::SeqCst), 1);

    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert!(
        !resp.headers().contains_key("content-encoding"),
        "cached gzip response should expose decoded response headers"
    );
    assert_eq!(resp.text().await.unwrap(), "cached gzip");
    assert_eq!(
        attempt.load(Ordering::SeqCst),
        1,
        "fresh cache hit must not contact the server again"
    );
}
#[tokio::test]
async fn configured_retry_preserves_cache_entry_for_304_revalidation() {
    let attempts = Arc::new(AtomicU32::new(0));
    let server_attempts = attempts.clone();
    let (addr, _counter) = h1_server_with(move |request| {
        let attempts = server_attempts.clone();
        async move {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            Ok::<_, Infallible>(match attempt {
                0 => Response::builder()
                    .header("cache-control", "max-age=0, must-revalidate")
                    .header("etag", "\"retry-v1\"")
                    .body(Full::new(Bytes::from_static(b"cached across retry")))
                    .unwrap(),
                1 => {
                    assert_eq!(request.headers()["if-none-match"], "\"retry-v1\"");
                    Response::builder()
                        .status(429)
                        .header("retry-after", "0")
                        .body(Full::new(Bytes::new()))
                        .unwrap()
                }
                _ => {
                    assert_eq!(request.headers()["if-none-match"], "\"retry-v1\"");
                    Response::builder()
                        .status(304)
                        .header("etag", "\"retry-v1\"")
                        .body(Full::new(Bytes::new()))
                        .unwrap()
                }
            })
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(aioduct::HttpCache::new())
        .build()
        .unwrap();
    let url = format!("http://{addr}/retry-revalidation");

    assert_eq!(
        client
            .get(&url)
            .unwrap()
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "cached across retry"
    );
    let response = client
        .get(&url)
        .unwrap()
        .retry(
            aioduct::RetryConfig::default()
                .max_retries(1)
                .initial_backoff(std::time::Duration::ZERO),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "cached across retry");
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn configured_retry_preserves_stale_if_error_for_transport_failure() {
    let (origin_addr, _counter) = h1_server_with(|_request| async move {
        Ok::<_, Infallible>(
            Response::builder()
                .header("cache-control", "max-age=0, stale-if-error=3600")
                .header("etag", "\"transport-v1\"")
                .body(Full::new(Bytes::from_static(b"stale after retry failure")))
                .unwrap(),
        )
    })
    .await;
    let retry_server_hits = Arc::new(AtomicU32::new(0));
    let retry_server_hits_clone = retry_server_hits.clone();
    let (retry_addr, _counter) = h1_server_with(move |request| {
        let hits = retry_server_hits_clone.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            assert_eq!(request.headers()["if-none-match"], "\"transport-v1\"");
            Ok::<_, Infallible>(
                Response::builder()
                    .status(429)
                    .header("retry-after", "0")
                    .header("connection", "close")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        }
    })
    .await;
    let dead_addr = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        addr
    };

    let cache = aioduct::HttpCache::new();
    let populate_client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache.clone())
        .resolver(move |_request: aioduct::ResolveRequest| async move { Ok(vec![origin_addr]) })
        .build()
        .unwrap();
    let url = format!(
        "http://cache-retry.test:{}/retry-stale-if-error#cache-fragment",
        origin_addr.port()
    );
    assert_eq!(
        populate_client
            .get(&url)
            .unwrap()
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "stale after retry failure"
    );
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let resolutions = Arc::new(AtomicU32::new(0));
    let resolver_calls = resolutions.clone();
    let retry_client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .resolver(move |_request: aioduct::ResolveRequest| {
            let attempt = resolver_calls.fetch_add(1, Ordering::SeqCst);
            let addr = if attempt == 0 { retry_addr } else { dead_addr };
            async move { Ok(vec![addr]) }
        })
        .build()
        .unwrap();
    let response = retry_client
        .get(&url)
        .unwrap()
        .retry(
            aioduct::RetryConfig::default()
                .max_retries(1)
                .initial_backoff(std::time::Duration::ZERO),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.fragment(), Some("cache-fragment"));
    assert_eq!(response.text().await.unwrap(), "stale after retry failure");
    assert_eq!(retry_server_hits.load(Ordering::SeqCst), 1);
    assert!(resolutions.load(Ordering::SeqCst) >= 2);
}

#[tokio::test]
async fn cache_last_modified_revalidation() {
    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _counter) = h1_server_with(move |req| {
        let attempt = attempt_clone.clone();
        async move {
            let n = attempt.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok::<_, Infallible>(
                    Response::builder()
                        .header("cache-control", "max-age=0, must-revalidate")
                        .header("last-modified", "Sun, 06 Nov 1994 08:49:37 GMT")
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::from("original")))
                        .unwrap(),
                )
            } else {
                let ims = req
                    .headers()
                    .get("if-modified-since")
                    .map(|v| v.to_str().unwrap().to_owned())
                    .unwrap_or_default();
                if ims.contains("Sun, 06 Nov 1994 08:49:37 GMT") {
                    Ok(Response::builder()
                        .status(304)
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::new()))
                        .unwrap())
                } else {
                    Ok(Response::new(Full::new(Bytes::from("new data"))))
                }
            }
        }
    })
    .await;

    let cache = aioduct::HttpCache::new();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/lm-reval"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "original");

    let resp = client
        .get(&format!("http://{addr}/lm-reval"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "original");
    assert_eq!(attempt.load(Ordering::SeqCst), 2);
}
#[tokio::test]
async fn cache_stale_if_error_expired() {
    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _counter) = h1_server_with(move |req| {
        let attempt = attempt_clone.clone();
        async move {
            let n = attempt.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok::<_, Infallible>(
                    Response::builder()
                        .header("cache-control", "max-age=0, stale-if-error=1")
                        .header("age", "5")
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::from("cached")))
                        .unwrap(),
                )
            } else {
                let has_inm = req.headers().contains_key("if-none-match");
                assert!(has_inm, "revalidation should send If-None-Match");
                Ok(Response::builder()
                    .status(500)
                    .body(Full::new(Bytes::from("server error")))
                    .unwrap())
            }
        }
    })
    .await;

    let cache = aioduct::HttpCache::new();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/sie-expired"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "cached");

    // Stored response already has Age: 5 (> max-age=0 + stale-if-error=1).
    let resp = client
        .get(&format!("http://{addr}/sie-expired"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        http::StatusCode::INTERNAL_SERVER_ERROR,
        "500 should be returned when stale-if-error window has expired"
    );
    assert_eq!(attempt.load(Ordering::SeqCst), 2);
}
#[tokio::test]
async fn cache_stale_if_error_non_5xx_is_not_served() {
    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _counter) = h1_server_with(move |req| {
        let attempt = attempt_clone.clone();
        async move {
            let n = attempt.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok::<_, Infallible>(
                    Response::builder()
                        .header("cache-control", "max-age=0, stale-if-error=60")
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::from("cached")))
                        .unwrap(),
                )
            } else {
                let has_inm = req.headers().contains_key("if-none-match");
                assert!(has_inm, "revalidation should send If-None-Match");
                Ok(Response::builder()
                    .status(404)
                    .body(Full::new(Bytes::from("not found")))
                    .unwrap())
            }
        }
    })
    .await;

    let cache = aioduct::HttpCache::new();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/sie-non-5xx"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "cached");

    let resp = client
        .get(&format!("http://{addr}/sie-non-5xx"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        http::StatusCode::NOT_FOUND,
        "stale-if-error should only apply to 5xx, not 404"
    );
    assert_eq!(attempt.load(Ordering::SeqCst), 2);
}
#[tokio::test]
async fn test_cache_stale_if_error_serves_stale_on_5xx() {
    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _counter) = h1_server_with(move |req| {
        let attempt = attempt_clone.clone();
        async move {
            let n = attempt.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok::<_, Infallible>(
                    Response::builder()
                        .header("cache-control", "max-age=0, stale-if-error=3600")
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::from("cached")))
                        .unwrap(),
                )
            } else {
                let has_inm = req.headers().contains_key("if-none-match");
                assert!(has_inm, "revalidation should send If-None-Match");
                Ok(Response::builder()
                    .status(500)
                    .body(Full::new(Bytes::from("server error")))
                    .unwrap())
            }
        }
    })
    .await;

    let cache = aioduct::HttpCache::new();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/sie"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "cached");

    let resp = client
        .get(&format!("http://{addr}/sie"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "cached");
    assert_eq!(attempt.load(Ordering::SeqCst), 2);
}
#[tokio::test]
async fn test_cache_stale_if_error_serves_stale_on_connection_error() {
    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _counter) = h1_server_with(move |_req| {
        let attempt = attempt_clone.clone();
        async move {
            attempt.fetch_add(1, Ordering::SeqCst);
            Ok::<_, Infallible>(
                Response::builder()
                    .header("cache-control", "max-age=0, stale-if-error=3600")
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::from("cached")))
                    .unwrap(),
            )
        }
    })
    .await;

    let cache = aioduct::HttpCache::new();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache.clone())
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/sie"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "cached");

    // Build a new client pointing at a dead port but using the same cache
    let dead_port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    };
    let client2 = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .resolver(move |_request: aioduct::ResolveRequest| {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], dead_port));
            async move { Ok(vec![addr]) }
        })
        .build()
        .unwrap();

    let resp = client2
        .get(&format!("http://{addr}/sie"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "cached");
}
#[tokio::test]
async fn test_cache_stale_if_error_not_applied_without_directive() {
    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _counter) = h1_server_with(move |_req| {
        let attempt = attempt_clone.clone();
        async move {
            let n = attempt.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok::<_, Infallible>(
                    Response::builder()
                        .header("cache-control", "max-age=0")
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::from("cached")))
                        .unwrap(),
                )
            } else {
                Ok(Response::builder()
                    .status(500)
                    .body(Full::new(Bytes::from("server error")))
                    .unwrap())
            }
        }
    })
    .await;

    let cache = aioduct::HttpCache::new();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/no-sie"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "cached");

    let resp = client
        .get(&format!("http://{addr}/no-sie"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
}
#[tokio::test]
async fn test_custom_cache_store_with_client() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingStore {
        inner: aioduct::InMemoryCacheStore,
        get_count: Arc<AtomicUsize>,
        put_count: Arc<AtomicUsize>,
    }

    impl aioduct::CacheStore for CountingStore {
        fn get(&self, method: &http::Method, uri: &http::Uri) -> Vec<aioduct::CacheEntry> {
            self.get_count.fetch_add(1, Ordering::Relaxed);
            self.inner.get(method, uri)
        }

        fn put(&self, method: &http::Method, uri: &http::Uri, entry: aioduct::CacheEntry) {
            self.put_count.fetch_add(1, Ordering::Relaxed);
            self.inner.put(method, uri, entry);
        }

        fn remove(&self, method: &http::Method, uri: &http::Uri) {
            self.inner.remove(method, uri);
        }

        fn clear(&self) {
            self.inner.clear();
        }

        fn len(&self) -> usize {
            self.inner.len()
        }
    }

    let get_count = Arc::new(AtomicUsize::new(0));
    let put_count = Arc::new(AtomicUsize::new(0));
    let store = CountingStore {
        inner: aioduct::InMemoryCacheStore::new(256),
        get_count: get_count.clone(),
        put_count: put_count.clone(),
    };
    let cache = aioduct::HttpCache::with_store(store);

    let (addr, _counter) = h1_server_with(|_req| async {
        Ok::<_, Infallible>(
            Response::builder()
                .header("cache-control", "max-age=3600")
                .body(Full::new(Bytes::from("custom-cached")))
                .unwrap(),
        )
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/custom"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "custom-cached");
    assert_eq!(put_count.load(Ordering::Relaxed), 1, "first request stores");

    let resp = client
        .get(&format!("http://{addr}/custom"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "custom-cached");
    assert!(
        get_count.load(Ordering::Relaxed) >= 2,
        "second request should hit store.get"
    );
    assert_eq!(
        put_count.load(Ordering::Relaxed),
        1,
        "second request should not store again"
    );
}
#[tokio::test]
async fn test_custom_cache_store_shared_across_cloned_clients() {
    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _counter) = h1_server_with(move |_req| {
        let attempt = attempt_clone.clone();
        async move {
            attempt.fetch_add(1, Ordering::SeqCst);
            Ok::<_, Infallible>(
                Response::builder()
                    .header("cache-control", "max-age=3600")
                    .body(Full::new(Bytes::from("shared")))
                    .unwrap(),
            )
        }
    })
    .await;

    let cache = aioduct::HttpCache::with_store(aioduct::InMemoryCacheStore::new(64));
    let client1 = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache.clone())
        .build()
        .unwrap();
    let client2 = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .build()
        .unwrap();

    let resp = client1
        .get(&format!("http://{addr}/shared"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "shared");
    assert_eq!(attempt.load(Ordering::SeqCst), 1);

    // client2 uses the same cache store — should get cache hit
    let resp = client2
        .get(&format!("http://{addr}/shared"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "shared");
    assert_eq!(
        attempt.load(Ordering::SeqCst),
        1,
        "second client should use shared cache"
    );
}

// ── Bug-Finding Tests ─────────────────────────────────────────────────

// BUG: cache.rs completely ignores the Vary header. Two requests with different
// Accept-Encoding values should produce different cache entries, but they don't.
#[tokio::test]
async fn cache_should_respect_vary_header() {
    use std::time::Duration;

    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _) = h1_server_with(move |req| {
        let attempt = attempt_clone.clone();
        async move {
            let n = attempt.fetch_add(1, Ordering::SeqCst);
            let accept = req
                .headers()
                .get("accept-encoding")
                .map(|v| v.to_str().unwrap_or("").to_string())
                .unwrap_or_else(|| "none".to_string());

            let body = format!("request={n} accept={accept}");
            Ok::<_, Infallible>(
                Response::builder()
                    .header("cache-control", "max-age=3600")
                    .header("vary", "Accept-Encoding")
                    .body(Full::new(Bytes::from(body)))
                    .unwrap(),
            )
        }
    })
    .await;

    let cache = aioduct::cache::HttpCache::new();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // First request: Accept-Encoding: gzip
    let resp = client
        .get(&format!("http://{addr}/resource"))
        .unwrap()
        .header(
            http::header::ACCEPT_ENCODING,
            http::header::HeaderValue::from_static("gzip"),
        )
        .send()
        .await
        .unwrap();
    let body1 = resp.text().await.unwrap();
    assert!(
        body1.contains("request=0"),
        "first request should hit server"
    );
    assert!(body1.contains("accept=gzip"), "server sees gzip");

    // Second request: Accept-Encoding: br (different value)
    // With Vary: Accept-Encoding, this should be a cache MISS and hit the server.
    let resp = client
        .get(&format!("http://{addr}/resource"))
        .unwrap()
        .header(
            http::header::ACCEPT_ENCODING,
            http::header::HeaderValue::from_static("br"),
        )
        .send()
        .await
        .unwrap();
    let body2 = resp.text().await.unwrap();

    assert!(
        body2.contains("accept=br"),
        "BUG: cache.rs ignores the Vary header entirely. \
         Second request with Accept-Encoding: br got a cached response intended for gzip. \
         Got: {body2}"
    );
}

// #106: 304 revalidation should store cookies from the 304 response
#[tokio::test]
async fn cache_304_revalidation_stores_cookies() {
    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _counter) = h1_server_with(move |req| {
        let attempt = attempt_clone.clone();
        async move {
            let n = attempt.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok::<_, Infallible>(
                    Response::builder()
                        .header("cache-control", "max-age=0, must-revalidate")
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::from("original")))
                        .unwrap(),
                )
            } else if n == 1 {
                let inm = req
                    .headers()
                    .get("if-none-match")
                    .map(|v| v.to_str().unwrap().to_owned())
                    .unwrap_or_default();
                if inm.contains("\"v1\"") {
                    Ok(Response::builder()
                        .status(304)
                        .header("etag", "\"v1\"")
                        .header("set-cookie", "from304=yes; Path=/")
                        .body(Full::new(Bytes::new()))
                        .unwrap())
                } else {
                    Ok(Response::new(Full::new(Bytes::from("unexpected"))))
                }
            } else {
                let cookie = req
                    .headers()
                    .get("cookie")
                    .map(|v| v.to_str().unwrap().to_owned());
                let body = format!("cookie={}", cookie.unwrap_or_else(|| "none".into()));
                Ok(Response::new(Full::new(Bytes::from(body))))
            }
        }
    })
    .await;

    let cache = aioduct::HttpCache::new();
    let jar = aioduct::CookieJar::new();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .cookie_jar(jar)
        .build()
        .unwrap();

    let url = format!("http://{addr}/resource");

    // Populate cache
    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "original");

    // Revalidation: server returns 304 with Set-Cookie
    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "original");

    // Third request: cookie from 304 should be sent
    let resp = client.get(&url).unwrap().send().await.unwrap();
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("from304=yes"),
        "cookie set during 304 revalidation should be stored and sent, got: {body}"
    );
}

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

    let cache = aioduct::HttpCache::new();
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
fn tokio_two_paused_runtimes_sharing_http_cache_do_not_conflate_clocks_and_destroyed_runtime_falls_back()
 {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();

    let val_hits = Arc::new(AtomicU32::new(0));
    let noval_hits = Arc::new(AtomicU32::new(0));
    let dval_hits = Arc::new(AtomicU32::new(0));
    let dlm_hits = Arc::new(AtomicU32::new(0));
    let dnoval_hits = Arc::new(AtomicU32::new(0));
    let fail_val_with_503 = Arc::new(AtomicBool::new(false));
    let fail_dval_with_503 = Arc::new(AtomicBool::new(false));

    let addr = server_rt.block_on({
        let val_hits = val_hits.clone();
        let noval_hits = noval_hits.clone();
        let dval_hits = dval_hits.clone();
        let dlm_hits = dlm_hits.clone();
        let dnoval_hits = dnoval_hits.clone();
        let fail_val_with_503 = fail_val_with_503.clone();
        let fail_dval_with_503 = fail_dval_with_503.clone();
        async move {
            let (addr, _counter) = h1_server_with(move |req| {
                let val_hits = val_hits.clone();
                let noval_hits = noval_hits.clone();
                let dval_hits = dval_hits.clone();
                let dlm_hits = dlm_hits.clone();
                let dnoval_hits = dnoval_hits.clone();
                let fail_val_with_503 = fail_val_with_503.clone();
                let fail_dval_with_503 = fail_dval_with_503.clone();
                async move {
                    let inm = req
                        .headers()
                        .get("if-none-match")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let ims = req
                        .headers()
                        .get("if-modified-since")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    match req.uri().path() {
                        "/val" => {
                            let n = val_hits.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(200)
                                        .header("cache-control", "max-age=60, stale-if-error=300")
                                        .header("etag", "\"v1\"")
                                        .body(Full::new(Bytes::from("val-from-rt1")))
                                        .unwrap(),
                                )
                            } else {
                                assert_eq!(
                                    inm.as_deref(),
                                    Some("\"v1\""),
                                    "cross-runtime lookup with ETag must send If-None-Match"
                                );
                                if fail_val_with_503.load(Ordering::SeqCst) {
                                    Ok(Response::builder()
                                        .status(503)
                                        .body(Full::new(Bytes::from("origin-down")))
                                        .unwrap())
                                } else {
                                    Ok(Response::builder()
                                        .status(304)
                                        .header("cache-control", "max-age=60")
                                        .header("etag", "\"v1\"")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap())
                                }
                            }
                        }
                        "/noval" => {
                            let n = noval_hits.fetch_add(1, Ordering::SeqCst);
                            assert!(
                                inm.is_none() && ims.is_none(),
                                "entry without validators must dispatch unconditionally"
                            );
                            Ok(Response::builder()
                                .status(200)
                                .header("cache-control", "max-age=60, stale-if-error=300")
                                .body(Full::new(Bytes::from(format!("noval-hit-{n}"))))
                                .unwrap())
                        }
                        "/destroyed-val" => {
                            let n = dval_hits.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                Ok(Response::builder()
                                    .status(200)
                                    .header("cache-control", "max-age=60, stale-if-error=300")
                                    .header("etag", "\"d1\"")
                                    .body(Full::new(Bytes::from("destroyed-val-body")))
                                    .unwrap())
                            } else {
                                assert_eq!(
                                    inm.as_deref(),
                                    Some("\"d1\""),
                                    "destroyed-runtime entry with ETag must revalidate"
                                );
                                if fail_dval_with_503.load(Ordering::SeqCst) {
                                    Ok(Response::builder()
                                        .status(503)
                                        .body(Full::new(Bytes::from("destroyed-origin-down")))
                                        .unwrap())
                                } else {
                                    Ok(Response::builder()
                                        .status(304)
                                        .header("cache-control", "max-age=60")
                                        .header("etag", "\"d1\"")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap())
                                }
                            }
                        }
                        "/destroyed-lm" => {
                            let n = dlm_hits.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                Ok(Response::builder()
                                    .status(200)
                                    .header("cache-control", "max-age=60, stale-if-error=300")
                                    .header("last-modified", "Wed, 01 Jan 2025 00:00:00 GMT")
                                    .body(Full::new(Bytes::from("destroyed-lm-body")))
                                    .unwrap())
                            } else {
                                assert!(inm.is_none());
                                assert_eq!(
                                    ims.as_deref(),
                                    Some("Wed, 01 Jan 2025 00:00:00 GMT"),
                                    "destroyed-runtime entry with Last-Modified must send If-Modified-Since"
                                );
                                Ok(Response::builder()
                                    .status(304)
                                    .header("cache-control", "max-age=60")
                                    .header("last-modified", "Wed, 01 Jan 2025 00:00:00 GMT")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap())
                            }
                        }
                        "/destroyed-noval" => {
                            let n = dnoval_hits.fetch_add(1, Ordering::SeqCst);
                            assert!(inm.is_none() && ims.is_none());
                            Ok(Response::builder()
                                .status(200)
                                .header("cache-control", "max-age=60, stale-if-error=300")
                                .body(Full::new(Bytes::from(format!("destroyed-noval-{n}"))))
                                .unwrap())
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

    let cache = aioduct::HttpCache::new();
    let client1 = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache.clone())
        .build()
        .unwrap();
    let client2 = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache)
        .build()
        .unwrap();

    let val_url = format!("http://{addr}/val");
    let noval_url = format!("http://{addr}/noval");
    let dval_url = format!("http://{addr}/destroyed-val");
    let dlm_url = format!("http://{addr}/destroyed-lm");
    let dnoval_url = format!("http://{addr}/destroyed-noval");

    // 1. Populate all five entries on rt1, then pause and advance rt1 by 25s.
    //    (Network I/O runs while unpaused so Tokio's paused-clock auto-advance
    //    does not fast-forward while waiting on the external server thread.)
    let rt1_setup_secs = rt1.block_on(async {
        let setup_start = tokio::time::Instant::now();
        assert_eq!(
            client1
                .get(&val_url)
                .unwrap()
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "val-from-rt1"
        );
        assert_eq!(
            client1
                .get(&noval_url)
                .unwrap()
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "noval-hit-0"
        );
        assert_eq!(
            client1
                .get(&dval_url)
                .unwrap()
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "destroyed-val-body"
        );
        assert_eq!(
            client1
                .get(&dlm_url)
                .unwrap()
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "destroyed-lm-body"
        );
        assert_eq!(
            client1
                .get(&dnoval_url)
                .unwrap()
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "destroyed-noval-0"
        );

        tokio::time::pause();
        let setup_secs = setup_start.elapsed().as_secs();
        tokio::time::advance(Duration::from_secs(25)).await;
        let hit = client1.get(&val_url).unwrap().send().await.unwrap();
        let age: u64 = hit.headers()["age"].to_str().unwrap().parse().unwrap();
        assert!(
            (25..=25 + setup_secs + 2).contains(&age),
            "expected Age within 25..={}s on rt1, got {age}s",
            25 + setup_secs + 2
        );
        assert_eq!(hit.text().await.unwrap(), "val-from-rt1");
        assert_eq!(val_hits.load(Ordering::SeqCst), 1);
        setup_secs
    });

    // 2. Advance rt2 far ahead (+1000s): rt2 must NOT conflate its clock with
    //    rt1's clock or mutate rt1's cache ownership.
    rt2.block_on(async {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(1000)).await;
        tokio::time::resume();

        // With ETag + stale-if-error=300 and origin returning 503: rt2 sends
        // If-None-Match and must NOT serve unverified stale-if-error.
        fail_val_with_503.store(true, Ordering::SeqCst);
        let resp_503 = client2.get(&val_url).unwrap().send().await.unwrap();
        assert_eq!(resp_503.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp_503.text().await.unwrap(), "origin-down");
        assert_eq!(val_hits.load(Ordering::SeqCst), 2);
    });

    // rt1's untouched /noval and failed-on-rt2 /val entries are both still
    // fresh on rt1 at Age ~25s (neither clock nor stored entries mutated by rt2).
    rt1.block_on(async {
        let hit_noval = client1.get(&noval_url).unwrap().send().await.unwrap();
        let age_noval: u64 = hit_noval.headers()["age"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            (25..=25 + rt1_setup_secs + 2).contains(&age_noval),
            "expected untouched /noval Age within 25..={}s on rt1, got {age_noval}s",
            25 + rt1_setup_secs + 2
        );
        assert_eq!(hit_noval.text().await.unwrap(), "noval-hit-0");
        assert_eq!(noval_hits.load(Ordering::SeqCst), 1);

        let hit_val = client1.get(&val_url).unwrap().send().await.unwrap();
        let age_val: u64 = hit_val.headers()["age"].to_str().unwrap().parse().unwrap();
        assert!(
            (25..=25 + rt1_setup_secs + 2).contains(&age_val),
            "expected /val Age within 25..={}s on rt1 after rt2's 503, got {age_val}s",
            25 + rt1_setup_secs + 2
        );
        assert_eq!(hit_val.text().await.unwrap(), "val-from-rt1");
        assert_eq!(val_hits.load(Ordering::SeqCst), 2);
    });

    // Now let rt2 read /noval (Miss -> fetches noval-hit-1) and revalidate /val via 304.
    rt2.block_on(async {
        let miss = client2.get(&noval_url).unwrap().send().await.unwrap();
        assert_eq!(miss.text().await.unwrap(), "noval-hit-1");
        assert_eq!(noval_hits.load(Ordering::SeqCst), 2);

        fail_val_with_503.store(false, Ordering::SeqCst);
        let reval_start = tokio::time::Instant::now();
        let reval = client2.get(&val_url).unwrap().send().await.unwrap();
        assert_eq!(reval.status(), http::StatusCode::OK);
        assert_eq!(reval.text().await.unwrap(), "val-from-rt1");
        assert_eq!(val_hits.load(Ordering::SeqCst), 3);

        // After 304 revalidation on rt2, /val ages cleanly on rt2's paused clock.
        tokio::time::pause();
        let reval_secs = reval_start.elapsed().as_secs();
        tokio::time::advance(Duration::from_secs(10)).await;
        let hit_rt2 = client2.get(&val_url).unwrap().send().await.unwrap();
        let age: u64 = hit_rt2.headers()["age"].to_str().unwrap().parse().unwrap();
        assert!(
            (10..=10 + reval_secs + 2).contains(&age),
            "expected Age within 10..={}s on rt2 after 304 re-anchor, got {age}s",
            10 + reval_secs + 2
        );
        assert_eq!(hit_rt2.text().await.unwrap(), "val-from-rt1");
        assert_eq!(val_hits.load(Ordering::SeqCst), 3);
        tokio::time::resume();
    });

    // 3. Destroy rt1 completely: untouched entries written by rt1 must disable
    //    stale-if-error, cleanly revalidate when ETag or Last-Modified exist
    //    (re-anchoring onto rt2 for subsequent fresh hits), or miss otherwise.
    drop(client1);
    drop(rt1);

    rt2.block_on(async {
        // Destroyed rt1 + ETag + stale-if-error=300: 503 must NOT serve stale.
        fail_dval_with_503.store(true, Ordering::SeqCst);
        let dval_503 = client2.get(&dval_url).unwrap().send().await.unwrap();
        assert_eq!(dval_503.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(dval_503.text().await.unwrap(), "destroyed-origin-down");
        assert_eq!(dval_hits.load(Ordering::SeqCst), 2);

        // Matching 304 re-anchors /destroyed-val onto rt2, so a follow-up hits Fresh.
        fail_dval_with_503.store(false, Ordering::SeqCst);
        let dval = client2.get(&dval_url).unwrap().send().await.unwrap();
        assert_eq!(dval.status(), http::StatusCode::OK);
        assert_eq!(dval.text().await.unwrap(), "destroyed-val-body");
        assert_eq!(dval_hits.load(Ordering::SeqCst), 3);

        let dval_fresh = client2.get(&dval_url).unwrap().send().await.unwrap();
        assert_eq!(dval_fresh.status(), http::StatusCode::OK);
        assert!(dval_fresh.headers().contains_key("age"));
        assert_eq!(dval_fresh.text().await.unwrap(), "destroyed-val-body");
        assert_eq!(
            dval_hits.load(Ordering::SeqCst),
            3,
            "follow-up request after 304 re-anchor on rt2 must be a fresh hit"
        );

        // Destroyed rt1 + Last-Modified: sends If-Modified-Since, revalidates via 304,
        // and follow-up hits Fresh on rt2.
        let dlm = client2.get(&dlm_url).unwrap().send().await.unwrap();
        assert_eq!(dlm.status(), http::StatusCode::OK);
        assert_eq!(dlm.text().await.unwrap(), "destroyed-lm-body");
        assert_eq!(dlm_hits.load(Ordering::SeqCst), 2);

        let dlm_fresh = client2.get(&dlm_url).unwrap().send().await.unwrap();
        assert_eq!(dlm_fresh.status(), http::StatusCode::OK);
        assert!(dlm_fresh.headers().contains_key("age"));
        assert_eq!(dlm_fresh.text().await.unwrap(), "destroyed-lm-body");
        assert_eq!(dlm_hits.load(Ordering::SeqCst), 2);

        let dnoval = client2.get(&dnoval_url).unwrap().send().await.unwrap();
        assert_eq!(dnoval.text().await.unwrap(), "destroyed-noval-1");
        assert_eq!(dnoval_hits.load(Ordering::SeqCst), 2);
    });

    drop(client2);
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
        .cache(cache.clone())
        .build()
        .unwrap();
    let client2 = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .cache(cache.clone())
        .build()
        .unwrap();
    let mt_url = format!("http://{addr}/mt-shared");

    mt1.block_on(async {
        let resp = client1.get(&mt_url).unwrap().send().await.unwrap();
        assert_eq!(resp.text().await.unwrap(), "from-mt-tokio");
    });
    assert_eq!(mt_hits.load(Ordering::SeqCst), 1);

    // Even after mt1 is dropped, multi-thread entries live on SystemMonotonic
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
            .cache(cache.clone())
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
            .cache(cache.clone())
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
                .cache(cache.clone())
                .build()
                .unwrap(),
        )
        .unwrap();
        let blocking2 = aioduct::BlockingTokioClient::new(
            aioduct::TokioClient::builder()
                .cache(cache.clone())
                .build()
                .unwrap(),
        )
        .unwrap();

        // Separate BlockingTokioClient instances share SystemMonotonic entries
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
