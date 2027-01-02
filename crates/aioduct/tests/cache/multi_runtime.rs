use std::net::TcpListener as StdTcpListener;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::{ResponseExt, RetryConfig, RuntimeCompletion};
use aioduct_test_server::h1::H1Server;
use bytes::Bytes;
use http::header::{
    ACCEPT_LANGUAGE, AGE, CACHE_CONTROL, CONTENT_LANGUAGE, CONTENT_LENGTH, ETAG, HeaderName,
    HeaderValue, IF_NONE_MATCH, RETRY_AFTER, VARY,
};
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Full};

const X_CACHED: HeaderName = HeaderName::from_static("x-cached");
const X_VERSION: HeaderName = HeaderName::from_static("x-version");
const X_REVALIDATED: HeaderName = HeaderName::from_static("x-revalidated");

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedCacheRequest {
    method: Method,
    path: String,
    if_none_match: Option<String>,
    accept_language: Option<String>,
    body: Bytes,
}

struct CacheOrigin {
    server: H1Server,
    requests: Arc<Mutex<Vec<RecordedCacheRequest>>>,
}

impl CacheOrigin {
    fn spawn(
        responder: impl Fn(usize, &RecordedCacheRequest) -> Response<Full<Bytes>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let responder = Arc::new(responder);
        let server = H1Server::spawn(move |req| {
            let recorded = recorded.clone();
            let responder = responder.clone();
            async move {
                let (parts, body) = req.into_parts();
                let bytes = body.collect().await.unwrap().to_bytes();
                let entry = RecordedCacheRequest {
                    method: parts.method,
                    path: parts.uri.path().to_owned(),
                    if_none_match: parts
                        .headers
                        .get(IF_NONE_MATCH)
                        .map(|v| v.to_str().unwrap().to_owned()),
                    accept_language: parts
                        .headers
                        .get(ACCEPT_LANGUAGE)
                        .map(|v| v.to_str().unwrap().to_owned()),
                    body: bytes,
                };
                let index = {
                    let mut guard = recorded.lock().unwrap();
                    let idx = guard.len();
                    guard.push(entry.clone());
                    idx
                };
                Ok(responder(index, &entry))
            }
        });
        Self { server, requests }
    }

    fn spawn_max_age_resource() -> Self {
        Self::spawn(|index, _req| {
            Response::builder()
                .status(StatusCode::OK)
                .header(CACHE_CONTROL, "max-age=3600")
                .body(Full::new(Bytes::from(format!("cached-v{index}"))))
                .unwrap()
        })
    }

    fn spawn_no_store_resource() -> Self {
        Self::spawn(|index, _req| {
            Response::builder()
                .status(StatusCode::OK)
                .header(CACHE_CONTROL, "no-store")
                .body(Full::new(Bytes::from(format!("fresh-v{index}"))))
                .unwrap()
        })
    }

    fn spawn_etag_revalidation_resource() -> Self {
        Self::spawn(|index, req| {
            if index == 0 {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CACHE_CONTROL, "max-age=0, must-revalidate")
                    .header(ETAG, "\"v1\"")
                    .header(X_CACHED, "yes")
                    .header(X_VERSION, "1")
                    .header(CONTENT_LANGUAGE, "en")
                    .body(Full::new(Bytes::from_static(b"revalidated-body")))
                    .unwrap()
            } else if req.if_none_match.as_deref() == Some("\"v1\"") {
                Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(ETAG, "\"v1\"")
                    .header(CACHE_CONTROL, "max-age=3600")
                    .header(X_VERSION, "2")
                    .header(X_REVALIDATED, "yes")
                    .header(CONTENT_LANGUAGE, "en-US")
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"unexpected-full-body")))
                    .unwrap()
            }
        })
    }

    fn spawn_vary_accept_language_resource() -> Self {
        Self::spawn(|index, req| {
            let lang = req.accept_language.as_deref().unwrap_or("none");
            Response::builder()
                .status(StatusCode::OK)
                .header(CACHE_CONTROL, "max-age=3600")
                .header(VARY, "Accept-Language")
                .body(Full::new(Bytes::from(format!("hit={index};lang={lang}"))))
                .unwrap()
        })
    }

    fn spawn_invalidation_resource() -> Self {
        Self::spawn(|index, req| {
            if req.method == Method::POST {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"mutated")))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CACHE_CONTROL, "max-age=3600")
                    .body(Full::new(Bytes::from(format!("get-v{index}"))))
                    .unwrap()
            }
        })
    }

    fn spawn_stale_if_error_5xx_resource() -> Self {
        Self::spawn(|index, _req| {
            if index == 0 {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CACHE_CONTROL, "max-age=0, stale-if-error=3600")
                    .header(ETAG, "\"v1\"")
                    .body(Full::new(Bytes::from_static(b"fresh-stale-data")))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::from_static(b"server error")))
                    .unwrap()
            }
        })
    }

    fn spawn_stale_if_error_ok_resource() -> Self {
        Self::spawn(|_index, _req| {
            Response::builder()
                .status(StatusCode::OK)
                .header(CACHE_CONTROL, "max-age=0, stale-if-error=3600")
                .header(ETAG, "\"v1\"")
                .body(Full::new(Bytes::from_static(b"cached-before-shutdown")))
                .unwrap()
        })
    }

    fn spawn_retry_revalidation_resource() -> Self {
        Self::spawn(|index, req| match index {
            0 => Response::builder()
                .status(StatusCode::OK)
                .header(CACHE_CONTROL, "max-age=0, must-revalidate")
                .header(ETAG, "\"retry-v1\"")
                .body(Full::new(Bytes::from_static(b"retry-cached")))
                .unwrap(),
            1 => {
                assert_eq!(req.if_none_match.as_deref(), Some("\"retry-v1\""));
                Response::builder()
                    .status(StatusCode::TOO_MANY_REQUESTS)
                    .header(RETRY_AFTER, "0")
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
            _ => {
                assert_eq!(req.if_none_match.as_deref(), Some("\"retry-v1\""));
                Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
        })
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.server.addr)
    }

    fn requests(&self) -> Vec<RecordedCacheRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn assert_single_get_hit(&self, expected_path: &str) {
        let recorded = self.requests();
        assert_eq!(recorded.len(), 1, "second GET should be served from cache");
        assert_eq!(recorded[0].method, Method::GET);
        assert_eq!(recorded[0].path, expected_path);
    }

    fn assert_two_origin_hits(&self) {
        let recorded = self.requests();
        assert_eq!(
            recorded.len(),
            2,
            "no-store response must always hit origin"
        );
    }

    fn assert_revalidated_with_if_none_match(&self, expected_etag: &str) {
        let recorded = self.requests();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].if_none_match, None);
        assert_eq!(recorded[1].if_none_match.as_deref(), Some(expected_etag));
    }

    fn assert_vary_requests(&self, first_lang: &str, second_lang: &str) {
        let recorded = self.requests();
        assert_eq!(
            recorded.len(),
            2,
            "each Vary variant should hit origin once and serve subsequent hits from cache"
        );
        assert_eq!(recorded[0].accept_language.as_deref(), Some(first_lang));
        assert_eq!(recorded[1].accept_language.as_deref(), Some(second_lang));
    }

    fn assert_post_invalidation_sequence(&self, expected_post_body: &'static [u8]) {
        let recorded = self.requests();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[0].method, Method::GET);
        assert_eq!(recorded[1].method, Method::POST);
        assert_eq!(recorded[1].body, Bytes::from_static(expected_post_body));
        assert_eq!(recorded[2].method, Method::GET);
    }
}

async fn assert_ok_body(response: impl ResponseExt, expected_body: &str) {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), expected_body);
}

async fn assert_cached_ok_body(response: impl ResponseExt, expected_body: &str) {
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers().contains_key(AGE),
        "cached response should include Age header"
    );
    assert_eq!(response.text().await.unwrap(), expected_body);
}

async fn assert_etag_response(
    response: impl ResponseExt,
    expected_etag: &'static str,
    expected_body: &str,
    revalidated: bool,
) {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(ETAG),
        Some(&HeaderValue::from_static(expected_etag))
    );
    assert_eq!(
        response.headers().get(&X_CACHED),
        Some(&HeaderValue::from_static("yes"))
    );
    if revalidated {
        assert!(
            response.headers().contains_key(AGE),
            "revalidated response should include Age header"
        );
        assert_eq!(
            response.headers().get(&X_VERSION),
            Some(&HeaderValue::from_static("2"))
        );
        assert_eq!(
            response.headers().get(&X_REVALIDATED),
            Some(&HeaderValue::from_static("yes"))
        );
        assert_eq!(
            response.headers().get(CONTENT_LANGUAGE),
            Some(&HeaderValue::from_static("en-US"))
        );
        assert_ne!(
            response.headers().get(CONTENT_LENGTH),
            Some(&HeaderValue::from_static("0")),
            "304 must not overwrite stored Content-Length with 0"
        );
    } else {
        assert_eq!(
            response.headers().get(&X_VERSION),
            Some(&HeaderValue::from_static("1"))
        );
        assert_eq!(
            response.headers().get(CONTENT_LANGUAGE),
            Some(&HeaderValue::from_static("en"))
        );
    }
    assert_eq!(response.text().await.unwrap(), expected_body);
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! cache_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;
                use http::header::{ACCEPT_ENCODING, ACCEPT_LANGUAGE, HeaderValue};

                use super::super::super::{
                    Arc, AtomicU32, AtomicUsize, Bytes, CacheOrigin, Duration, Full, H1Server,
                    Ordering, Response, RetryConfig, RuntimeCompletion, StatusCode, StdTcpListener,
                    assert_cached_ok_body, assert_etag_response, assert_ok_body,
                };

                #[test]
                fn max_age_serves_fresh_hit_from_cache() {
                    $runtime::block_on(async {
                        let origin = CacheOrigin::spawn_max_age_resource();
                        let client = Client::builder().with_default_cache().build().unwrap();
                        let url = origin.url("/resource");

                        let first = client.get(&url).unwrap().send().await.unwrap();
                        assert_ok_body(first, "cached-v0").await;

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        assert_cached_ok_body(second, "cached-v0").await;

                        origin.assert_single_get_hit("/resource");
                    })
                    .unwrap();
                }

                #[test]
                fn no_store_bypasses_cache() {
                    $runtime::block_on(async {
                        let origin = CacheOrigin::spawn_no_store_resource();
                        let client = Client::builder().with_default_cache().build().unwrap();
                        let url = origin.url("/secret");

                        let first = client.get(&url).unwrap().send().await.unwrap();
                        assert_ok_body(first, "fresh-v0").await;

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        assert_ok_body(second, "fresh-v1").await;

                        origin.assert_two_origin_hits();
                    })
                    .unwrap();
                }

                //= references/rfc/rfc9111.txt#section-4.2.4
                //= reason=Verifies end-to-end across runtimes that a stale must-revalidate response is revalidated via 304 rather than served stale.
                //# A cache MUST NOT generate a stale response if it is prohibited by an
                //# explicit in-protocol directive (e.g., by a no-cache response
                //# directive, a must-revalidate response directive, or an applicable
                //# s-maxage or proxy-revalidate response directive; see Section 5.2.2).
                #[test]
                fn etag_revalidation_304_reuses_cached_body() {
                    $runtime::block_on(async {
                        let origin = CacheOrigin::spawn_etag_revalidation_resource();
                        let client = Client::builder().with_default_cache().build().unwrap();
                        let url = origin.url("/revalidate");

                        let first = client.get(&url).unwrap().send().await.unwrap();
                        assert_etag_response(first, "\"v1\"", "revalidated-body", false).await;

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        assert_etag_response(second, "\"v1\"", "revalidated-body", true).await;

                        // Third GET must hit the freshened cache entry directly (max-age=3600 from 304).
                        let third = client.get(&url).unwrap().send().await.unwrap();
                        assert_etag_response(third, "\"v1\"", "revalidated-body", true).await;

                        origin.assert_revalidated_with_if_none_match("\"v1\"");
                    })
                    .unwrap();
                }

                #[test]
                fn vary_header_segregates_cached_entries() {
                    $runtime::block_on(async {
                        let origin = CacheOrigin::spawn_vary_accept_language_resource();
                        let client = Client::builder().with_default_cache().build().unwrap();
                        let url = origin.url("/localized");

                        let en_first = client
                            .get(&url)
                            .unwrap()
                            .header(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US"))
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(en_first, "hit=0;lang=en-US").await;

                        let fr_first = client
                            .get(&url)
                            .unwrap()
                            .header(ACCEPT_LANGUAGE, HeaderValue::from_static("fr-FR"))
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(fr_first, "hit=1;lang=fr-FR").await;

                        let en_second = client
                            .get(&url)
                            .unwrap()
                            .header(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US"))
                            .send()
                            .await
                            .unwrap();
                        assert_cached_ok_body(en_second, "hit=0;lang=en-US").await;

                        let fr_second = client
                            .get(&url)
                            .unwrap()
                            .header(ACCEPT_LANGUAGE, HeaderValue::from_static("fr-FR"))
                            .send()
                            .await
                            .unwrap();
                        assert_cached_ok_body(fr_second, "hit=1;lang=fr-FR").await;

                        origin.assert_vary_requests("en-US", "fr-FR");
                    })
                    .unwrap();
                }

                #[test]
                fn unsafe_post_invalidates_cached_get() {
                    $runtime::block_on(async {
                        let origin = CacheOrigin::spawn_invalidation_resource();
                        let client = Client::builder().with_default_cache().build().unwrap();
                        let url = origin.url("/item");

                        let first_get = client.get(&url).unwrap().send().await.unwrap();
                        assert_ok_body(first_get, "get-v0").await;

                        let cached_get = client.get(&url).unwrap().send().await.unwrap();
                        assert_cached_ok_body(cached_get, "get-v0").await;

                        let post_resp = client
                            .post(&url)
                            .unwrap()
                            .body("mutate")
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(post_resp, "mutated").await;

                        let after_post_get = client.get(&url).unwrap().send().await.unwrap();
                        assert_ok_body(after_post_get, "get-v2").await;

                        origin.assert_post_invalidation_sequence(b"mutate");
                    })
                    .unwrap();
                }

                #[test]
                fn stale_if_error_serves_cached_response_on_5xx() {
                    $runtime::block_on(async {
                        let origin = CacheOrigin::spawn_stale_if_error_5xx_resource();
                        let client = Client::builder().with_default_cache().build().unwrap();
                        let url = origin.url("/stale-5xx");

                        let first = client.get(&url).unwrap().send().await.unwrap();
                        assert_ok_body(first, "fresh-stale-data").await;

                        $runtime::sleep(Duration::from_millis(10)).await;

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        assert_ok_body(second, "fresh-stale-data").await;
                        assert_eq!(origin.requests().len(), 2);
                    })
                    .unwrap();
                }

                #[test]
                fn stale_if_error_serves_cached_response_on_network_error() {
                    $runtime::block_on(async {
                        let origin = CacheOrigin::spawn_stale_if_error_ok_resource();
                        let url = origin.url("/stale-net");
                        let client = Client::builder()
                            .with_default_cache()
                            .no_connection_reuse()
                            .timeout(Duration::from_millis(500))
                            .build()
                            .unwrap();

                        let first = client.get(&url).unwrap().send().await.unwrap();
                        assert_ok_body(first, "cached-before-shutdown").await;

                        // Shut down the origin completely so the next attempt hits a connect error.
                        drop(origin);
                        $runtime::sleep(Duration::from_millis(10)).await;

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        assert_ok_body(second, "cached-before-shutdown").await;
                    })
                    .unwrap();
                }

                #[test]
                fn configured_retry_preserves_cache_revalidation_state() {
                    $runtime::block_on(async {
                        let origin = CacheOrigin::spawn_retry_revalidation_resource();
                        let client = Client::builder()
                            .with_default_cache()
                            .retry(
                                RetryConfig::default()
                                    .max_retries(1)
                                    .initial_backoff(Duration::ZERO),
                            )
                            .build()
                            .unwrap();
                        let url = origin.url("/retry-revalidation");

                        let first = client.get(&url).unwrap().send().await.unwrap();
                        assert_ok_body(first, "retry-cached").await;

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        assert_ok_body(second, "retry-cached").await;

                        assert_eq!(origin.requests().len(), 3);
                    })
                    .unwrap();
                }

                #[test]
                fn configured_retry_preserves_stale_if_error_for_transport_failure() {
                    let origin = H1Server::spawn(|_request| async move {
                        Ok(Response::builder()
                            .header("cache-control", "max-age=0, stale-if-error=3600")
                            .header("etag", "\"transport-v1\"")
                            .body(Full::new(Bytes::from_static(b"stale after retry failure")))
                            .unwrap())
                    });
                    let origin_addr = origin.addr;

                    let retry_server_hits = Arc::new(AtomicU32::new(0));
                    let retry_server_hits_srv = Arc::clone(&retry_server_hits);
                    let retry_origin = H1Server::spawn(move |request| {
                        let hits = Arc::clone(&retry_server_hits_srv);
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            assert_eq!(request.headers()["if-none-match"], "\"transport-v1\"");
                            Ok(Response::builder()
                                .status(429)
                                .header("retry-after", "0")
                                .header("connection", "close")
                                .body(Full::new(Bytes::new()))
                                .unwrap())
                        }
                    });
                    let retry_addr = retry_origin.addr;

                    let dead_addr = {
                        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
                        let addr = listener.local_addr().unwrap();
                        drop(listener);
                        addr
                    };

                    $runtime::block_on(async {
                        let cache = aioduct::HttpCache::for_runtime();
                        let populate_client = Client::builder()
                            .cache(cache.clone())
                            .resolver(move |_request: aioduct::ResolveRequest| async move {
                                Ok(vec![origin_addr])
                            })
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
                        $runtime::sleep(Duration::from_millis(10)).await;

                        let resolutions = Arc::new(AtomicU32::new(0));
                        let resolver_calls = Arc::clone(&resolutions);
                        let retry_client = Client::builder()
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
                                RetryConfig::default()
                                    .max_retries(1)
                                    .initial_backoff(Duration::ZERO),
                            )
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.fragment(), Some("cache-fragment"));
                        assert_eq!(response.text().await.unwrap(), "stale after retry failure");
                        assert_eq!(retry_server_hits.load(Ordering::SeqCst), 1);
                        assert!(resolutions.load(Ordering::SeqCst) >= 2);
                    })
                    .unwrap();
                }

                #[test]
                fn last_modified_revalidation() {
                    let attempt = Arc::new(AtomicU32::new(0));
                    let attempt_srv = Arc::clone(&attempt);
                    let server = H1Server::spawn(move |req| {
                        let attempt = Arc::clone(&attempt_srv);
                        async move {
                            let n = attempt.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                Ok(Response::builder()
                                    .header("cache-control", "max-age=0, must-revalidate")
                                    .header("last-modified", "Sun, 06 Nov 1994 08:49:37 GMT")
                                    .header("etag", "\"v1\"")
                                    .body(Full::new(Bytes::from("original")))
                                    .unwrap())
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
                    });
                    let url = format!("http://{}/lm-reval", server.addr);

                    $runtime::block_on(async {
                        let cache = aioduct::HttpCache::for_runtime();
                        let client = Client::builder().cache(cache).build().unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.text().await.unwrap(), "original");

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.text().await.unwrap(), "original");
                        assert_eq!(attempt.load(Ordering::SeqCst), 2);
                    })
                    .unwrap();
                }

                #[test]
                fn stale_if_error_expired() {
                    let attempt = Arc::new(AtomicU32::new(0));
                    let attempt_srv = Arc::clone(&attempt);
                    let server = H1Server::spawn(move |req| {
                        let attempt = Arc::clone(&attempt_srv);
                        async move {
                            let n = attempt.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                Ok(Response::builder()
                                    .header("cache-control", "max-age=0, stale-if-error=1")
                                    .header("age", "5")
                                    .header("etag", "\"v1\"")
                                    .body(Full::new(Bytes::from("cached")))
                                    .unwrap())
                            } else {
                                assert!(
                                    req.headers().contains_key("if-none-match"),
                                    "revalidation should send If-None-Match"
                                );
                                Ok(Response::builder()
                                    .status(500)
                                    .body(Full::new(Bytes::from("server error")))
                                    .unwrap())
                            }
                        }
                    });
                    let url = format!("http://{}/sie-expired", server.addr);

                    $runtime::block_on(async {
                        let cache = aioduct::HttpCache::for_runtime();
                        let client = Client::builder().cache(cache).build().unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.text().await.unwrap(), "cached");

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(
                            resp.status(),
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "500 should be returned when stale-if-error window has expired"
                        );
                        assert_eq!(attempt.load(Ordering::SeqCst), 2);
                    })
                    .unwrap();
                }

                #[test]
                fn stale_if_error_non_5xx_is_not_served() {
                    let attempt = Arc::new(AtomicU32::new(0));
                    let attempt_srv = Arc::clone(&attempt);
                    let server = H1Server::spawn(move |req| {
                        let attempt = Arc::clone(&attempt_srv);
                        async move {
                            let n = attempt.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                Ok(Response::builder()
                                    .header("cache-control", "max-age=0, stale-if-error=60")
                                    .header("etag", "\"v1\"")
                                    .body(Full::new(Bytes::from("cached")))
                                    .unwrap())
                            } else {
                                assert!(
                                    req.headers().contains_key("if-none-match"),
                                    "revalidation should send If-None-Match"
                                );
                                Ok(Response::builder()
                                    .status(404)
                                    .body(Full::new(Bytes::from("not found")))
                                    .unwrap())
                            }
                        }
                    });
                    let url = format!("http://{}/sie-non-5xx", server.addr);

                    $runtime::block_on(async {
                        let cache = aioduct::HttpCache::for_runtime();
                        let client = Client::builder().cache(cache).build().unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.text().await.unwrap(), "cached");

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(
                            resp.status(),
                            StatusCode::NOT_FOUND,
                            "stale-if-error should only apply to 5xx, not 404"
                        );
                        assert_eq!(attempt.load(Ordering::SeqCst), 2);
                    })
                    .unwrap();
                }

                #[test]
                fn stale_if_error_not_applied_without_directive() {
                    let attempt = Arc::new(AtomicU32::new(0));
                    let attempt_srv = Arc::clone(&attempt);
                    let server = H1Server::spawn(move |_req| {
                        let attempt = Arc::clone(&attempt_srv);
                        async move {
                            let n = attempt.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                Ok(Response::builder()
                                    .header("cache-control", "max-age=0")
                                    .header("etag", "\"v1\"")
                                    .body(Full::new(Bytes::from("cached")))
                                    .unwrap())
                            } else {
                                Ok(Response::builder()
                                    .status(500)
                                    .body(Full::new(Bytes::from("server error")))
                                    .unwrap())
                            }
                        }
                    });
                    let url = format!("http://{}/no-sie", server.addr);

                    $runtime::block_on(async {
                        let cache = aioduct::HttpCache::for_runtime();
                        let client = Client::builder().cache(cache).build().unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.text().await.unwrap(), "cached");

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
                    })
                    .unwrap();
                }

                #[test]
                fn custom_cache_store_with_client() {
                    struct CountingStore {
                        inner: aioduct::InMemoryCacheStore,
                        get_count: Arc<AtomicUsize>,
                        put_count: Arc<AtomicUsize>,
                    }

                    impl aioduct::CacheStore for CountingStore {
                        fn get(
                            &self,
                            method: &http::Method,
                            uri: &http::Uri,
                        ) -> Vec<aioduct::CacheEntry> {
                            self.get_count.fetch_add(1, Ordering::Relaxed);
                            self.inner.get(method, uri)
                        }

                        fn put(
                            &self,
                            method: &http::Method,
                            uri: &http::Uri,
                            entry: aioduct::CacheEntry,
                        ) {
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

                    let server = H1Server::spawn(|_req| async {
                        Ok(Response::builder()
                            .header("cache-control", "max-age=3600")
                            .body(Full::new(Bytes::from("custom-cached")))
                            .unwrap())
                    });
                    let url = format!("http://{}/custom", server.addr);

                    $runtime::block_on(async {
                        let get_count = Arc::new(AtomicUsize::new(0));
                        let put_count = Arc::new(AtomicUsize::new(0));
                        let store = CountingStore {
                            inner: aioduct::InMemoryCacheStore::new(256),
                            get_count: Arc::clone(&get_count),
                            put_count: Arc::clone(&put_count),
                        };
                        let cache = aioduct::HttpCache::builder()
                            .store(store)
                            .build_for_runtime();
                        let client = Client::builder().cache(cache).build().unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.text().await.unwrap(), "custom-cached");
                        assert_eq!(put_count.load(Ordering::Relaxed), 1, "first request stores");

                        let resp = client.get(&url).unwrap().send().await.unwrap();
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
                    })
                    .unwrap();
                }

                #[test]
                fn custom_cache_store_shared_across_clients() {
                    let attempt = Arc::new(AtomicU32::new(0));
                    let attempt_srv = Arc::clone(&attempt);
                    let server = H1Server::spawn(move |_req| {
                        let attempt = Arc::clone(&attempt_srv);
                        async move {
                            attempt.fetch_add(1, Ordering::SeqCst);
                            Ok(Response::builder()
                                .header("cache-control", "max-age=3600")
                                .body(Full::new(Bytes::from("shared")))
                                .unwrap())
                        }
                    });
                    let url = format!("http://{}/shared", server.addr);

                    $runtime::block_on(async {
                        let cache = aioduct::HttpCache::builder()
                            .store(aioduct::InMemoryCacheStore::new(64))
                            .build_for_runtime();
                        let client1 = Client::builder().cache(cache.clone()).build().unwrap();
                        let client2 = Client::builder().cache(cache).build().unwrap();

                        let resp = client1.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.text().await.unwrap(), "shared");
                        assert_eq!(attempt.load(Ordering::SeqCst), 1);

                        let resp = client2.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.text().await.unwrap(), "shared");
                        assert_eq!(
                            attempt.load(Ordering::SeqCst),
                            1,
                            "second client should use shared cache"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn vary_accept_encoding_segregates_cached_entries() {
                    let attempt = Arc::new(AtomicU32::new(0));
                    let attempt_srv = Arc::clone(&attempt);
                    let server = H1Server::spawn(move |req| {
                        let attempt = Arc::clone(&attempt_srv);
                        async move {
                            let n = attempt.fetch_add(1, Ordering::SeqCst);
                            let accept = req
                                .headers()
                                .get("accept-encoding")
                                .map(|v| v.to_str().unwrap_or("").to_string())
                                .unwrap_or_else(|| "none".to_string());
                            let body = format!("request={n} accept={accept}");
                            Ok(Response::builder()
                                .header("cache-control", "max-age=3600")
                                .header("vary", "Accept-Encoding")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap())
                        }
                    });
                    let url = format!("http://{}/resource", server.addr);

                    $runtime::block_on(async {
                        let cache = aioduct::cache::HttpCache::for_runtime();
                        let client = Client::builder()
                            .cache(cache)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&url)
                            .unwrap()
                            .header(ACCEPT_ENCODING, HeaderValue::from_static("gzip"))
                            .send()
                            .await
                            .unwrap();
                        let body1 = resp.text().await.unwrap();
                        assert!(body1.contains("request=0"));
                        assert!(body1.contains("accept=gzip"));

                        let resp = client
                            .get(&url)
                            .unwrap()
                            .header(ACCEPT_ENCODING, HeaderValue::from_static("br"))
                            .send()
                            .await
                            .unwrap();
                        let body2 = resp.text().await.unwrap();
                        assert!(
                            body2.contains("accept=br"),
                            "Vary: Accept-Encoding must segregate cache entries, got: {body2}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn revalidation_304_stores_cookies() {
                    let attempt = Arc::new(AtomicU32::new(0));
                    let attempt_srv = Arc::clone(&attempt);
                    let server = H1Server::spawn(move |req| {
                        let attempt = Arc::clone(&attempt_srv);
                        async move {
                            let n = attempt.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                Ok(Response::builder()
                                    .header("cache-control", "max-age=0, must-revalidate")
                                    .header("etag", "\"v1\"")
                                    .body(Full::new(Bytes::from("original")))
                                    .unwrap())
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
                                let body =
                                    format!("cookie={}", cookie.unwrap_or_else(|| "none".into()));
                                Ok(Response::new(Full::new(Bytes::from(body))))
                            }
                        }
                    });
                    let url = format!("http://{}/resource", server.addr);

                    $runtime::block_on(async {
                        let cache = aioduct::HttpCache::for_runtime();
                        let jar = aioduct::CookieJar::new();
                        let client = Client::builder()
                            .cache(cache)
                            .cookie_jar(jar)
                            .build()
                            .unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.text().await.unwrap(), "original");

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.text().await.unwrap(), "original");

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        let body = resp.text().await.unwrap();
                        assert!(
                            body.contains("from304=yes"),
                            "cookie set during 304 revalidation should be stored and sent, got: {body}"
                        );
                    })
                    .unwrap();
                }
            }

            #[cfg(feature = "gzip")]
            mod gzip {
                use std::io::Write;

                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;
                use flate2::Compression;
                use flate2::write::GzEncoder;

                use super::super::super::{
                    Arc, AtomicU32, Bytes, Full, H1Server, Ordering, Response, RuntimeCompletion,
                };

                #[test]
                fn cacheable_gzip_response_decompressed_before_return_and_cache_hit() {
                    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
                    encoder.write_all(b"cached gzip").unwrap();
                    let compressed = Bytes::from(encoder.finish().unwrap());

                    let attempt = Arc::new(AtomicU32::new(0));
                    let attempt_srv = Arc::clone(&attempt);
                    let compressed_srv = compressed.clone();
                    let server = H1Server::spawn(move |_req| {
                        let attempt = Arc::clone(&attempt_srv);
                        let compressed = compressed_srv.clone();
                        async move {
                            attempt.fetch_add(1, Ordering::SeqCst);
                            Ok(Response::builder()
                                .header("cache-control", "max-age=3600")
                                .header("content-encoding", "gzip")
                                .header("content-length", compressed.len().to_string())
                                .body(Full::new(compressed))
                                .unwrap())
                        }
                    });
                    let url = format!("http://{}/gzip-cache", server.addr);

                    $runtime::block_on(async {
                        let cache = aioduct::HttpCache::for_runtime();
                        let client = Client::builder().cache(cache).build().unwrap();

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
                            "cacheable gzip response should expose decoded response headers"
                        );
                        assert_eq!(resp.text().await.unwrap(), "cached gzip");
                        assert_eq!(
                            attempt.load(Ordering::SeqCst),
                            1,
                            "fresh cache hit must not contact the server again"
                        );
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    cache_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    cache_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    cache_contract!(compio, CompioRuntime, CompioClient);
}
