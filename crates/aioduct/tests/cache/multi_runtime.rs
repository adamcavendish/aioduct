use std::sync::{Arc, Mutex};

use aioduct::{HttpCache, ResponseExt, RuntimeCompletion};
use aioduct_test_server::h1::H1Server;
use bytes::Bytes;
use http::header::{
    ACCEPT_LANGUAGE, AGE, CACHE_CONTROL, CONTENT_LANGUAGE, CONTENT_LENGTH, ETAG, HeaderName,
    HeaderValue, IF_NONE_MATCH, VARY,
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

#[cfg(any(feature = "tokio", feature = "smol"))]
macro_rules! send_cache_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;
                use http::header::{ACCEPT_LANGUAGE, HeaderValue};

                use super::super::super::{
                    CacheOrigin, HttpCache, RuntimeCompletion, assert_cached_ok_body,
                    assert_etag_response, assert_ok_body,
                };

                #[test]
                fn max_age_serves_fresh_hit_from_cache() {
                    $runtime::block_on(async {
                        let origin = CacheOrigin::spawn_max_age_resource();
                        let client = Client::builder().cache(HttpCache::new()).build().unwrap();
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
                        let client = Client::builder().cache(HttpCache::new()).build().unwrap();
                        let url = origin.url("/secret");

                        let first = client.get(&url).unwrap().send().await.unwrap();
                        assert_ok_body(first, "fresh-v0").await;

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        assert_ok_body(second, "fresh-v1").await;

                        origin.assert_two_origin_hits();
                    })
                    .unwrap();
                }

                #[test]
                fn etag_revalidation_304_reuses_cached_body() {
                    $runtime::block_on(async {
                        let origin = CacheOrigin::spawn_etag_revalidation_resource();
                        let client = Client::builder().cache(HttpCache::new()).build().unwrap();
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
                        let client = Client::builder().cache(HttpCache::new()).build().unwrap();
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
                        let client = Client::builder().cache(HttpCache::new()).build().unwrap();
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
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    send_cache_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    send_cache_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    mod compio {
        mod core {
            use aioduct::CompioClient as Client;
            use aioduct::runtime::CompioRuntime;
            use http::header::{ACCEPT_LANGUAGE, HeaderValue};

            use super::super::super::{
                CacheOrigin, HttpCache, RuntimeCompletion, assert_cached_ok_body,
                assert_etag_response, assert_ok_body,
            };

            #[test]
            fn max_age_serves_fresh_hit_from_cache() {
                CompioRuntime::block_on(async {
                    let origin = CacheOrigin::spawn_max_age_resource();
                    let client = Client::builder()
                        .cache(HttpCache::new())
                        .build_local()
                        .unwrap();
                    let url = origin.url("/resource");

                    let first = client.get_local(&url).unwrap().send().await.unwrap();
                    assert_ok_body(first, "cached-v0").await;

                    let second = client.get_local(&url).unwrap().send().await.unwrap();
                    assert_cached_ok_body(second, "cached-v0").await;

                    origin.assert_single_get_hit("/resource");
                })
                .unwrap();
            }

            #[test]
            fn no_store_bypasses_cache() {
                CompioRuntime::block_on(async {
                    let origin = CacheOrigin::spawn_no_store_resource();
                    let client = Client::builder()
                        .cache(HttpCache::new())
                        .build_local()
                        .unwrap();
                    let url = origin.url("/secret");

                    let first = client.get_local(&url).unwrap().send().await.unwrap();
                    assert_ok_body(first, "fresh-v0").await;

                    let second = client.get_local(&url).unwrap().send().await.unwrap();
                    assert_ok_body(second, "fresh-v1").await;

                    origin.assert_two_origin_hits();
                })
                .unwrap();
            }

            #[test]
            fn etag_revalidation_304_reuses_cached_body() {
                CompioRuntime::block_on(async {
                    let origin = CacheOrigin::spawn_etag_revalidation_resource();
                    let client = Client::builder()
                        .cache(HttpCache::new())
                        .build_local()
                        .unwrap();
                    let url = origin.url("/revalidate");

                    let first = client.get_local(&url).unwrap().send().await.unwrap();
                    assert_etag_response(first, "\"v1\"", "revalidated-body", false).await;

                    let second = client.get_local(&url).unwrap().send().await.unwrap();
                    assert_etag_response(second, "\"v1\"", "revalidated-body", true).await;

                    // Third GET must hit the freshened cache entry directly (max-age=3600 from 304).
                    let third = client.get_local(&url).unwrap().send().await.unwrap();
                    assert_etag_response(third, "\"v1\"", "revalidated-body", true).await;

                    origin.assert_revalidated_with_if_none_match("\"v1\"");
                })
                .unwrap();
            }

            #[test]
            fn vary_header_segregates_cached_entries() {
                CompioRuntime::block_on(async {
                    let origin = CacheOrigin::spawn_vary_accept_language_resource();
                    let client = Client::builder()
                        .cache(HttpCache::new())
                        .build_local()
                        .unwrap();
                    let url = origin.url("/localized");

                    let en_first = client
                        .get_local(&url)
                        .unwrap()
                        .header(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US"))
                        .send()
                        .await
                        .unwrap();
                    assert_ok_body(en_first, "hit=0;lang=en-US").await;

                    let fr_first = client
                        .get_local(&url)
                        .unwrap()
                        .header(ACCEPT_LANGUAGE, HeaderValue::from_static("fr-FR"))
                        .send()
                        .await
                        .unwrap();
                    assert_ok_body(fr_first, "hit=1;lang=fr-FR").await;

                    let en_second = client
                        .get_local(&url)
                        .unwrap()
                        .header(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US"))
                        .send()
                        .await
                        .unwrap();
                    assert_cached_ok_body(en_second, "hit=0;lang=en-US").await;

                    let fr_second = client
                        .get_local(&url)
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
                CompioRuntime::block_on(async {
                    let origin = CacheOrigin::spawn_invalidation_resource();
                    let client = Client::builder()
                        .cache(HttpCache::new())
                        .build_local()
                        .unwrap();
                    let url = origin.url("/item");

                    let first_get = client.get_local(&url).unwrap().send().await.unwrap();
                    assert_ok_body(first_get, "get-v0").await;

                    let cached_get = client.get_local(&url).unwrap().send().await.unwrap();
                    assert_cached_ok_body(cached_get, "get-v0").await;

                    let post_resp = client
                        .post_local(&url)
                        .unwrap()
                        .body("mutate")
                        .send()
                        .await
                        .unwrap();
                    assert_ok_body(post_resp, "mutated").await;

                    let after_post_get = client.get_local(&url).unwrap().send().await.unwrap();
                    assert_ok_body(after_post_get, "get-v2").await;

                    origin.assert_post_invalidation_sequence(b"mutate");
                })
                .unwrap();
            }
        }
    }
}
