use super::*;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CACHE_CONTROL, ETAG, EXPIRES, LAST_MODIFIED};
use http::{HeaderMap, Method, StatusCode, Uri};

use crate::error::AioductError;

mod expires_freshness;
mod helpers;
mod rfc9111_semantics;
mod store_behavior;
mod vary;

#[test]
fn test_cache_store_and_fresh_lookup() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/test".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    let body = Bytes::from("hello");

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &body,
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Fresh(resp) => {
            assert_eq!(resp.status, StatusCode::OK);
            assert_eq!(resp.body, Bytes::from("hello"));
        }
        _ => panic!("expected fresh cache hit"),
    }
}

//= references/rfc/rfc9111.txt#section-5.2.2.5
//= type=test
//# The no-store response directive indicates that a cache MUST NOT store
//# any part of either the immediate request or the response and MUST NOT
//# use the response to satisfy any other request.
#[test]
fn test_cache_no_store() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/secret".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "no-store".parse().unwrap());
    let body = Bytes::from("secret");

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &body,
        &HeaderMap::new(),
    );
    assert!(cache.is_empty());
}

#[test]
fn test_cache_stale_with_etag() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/data".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=0".parse().unwrap());
    headers.insert(ETAG, "\"abc123\"".parse().unwrap());
    let body = Bytes::from("data");

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &body,
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Stale { validators, .. } => {
            assert_eq!(validators.etag.as_deref(), Some("\"abc123\""));
        }
        _ => panic!("expected stale cache hit with validators"),
    }
}

#[test]
fn test_cache_post_not_cached() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/api".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    let body = Bytes::from("result");

    cache.store(
        &Method::POST,
        &uri,
        StatusCode::OK,
        &headers,
        &body,
        &HeaderMap::new(),
    );
    assert!(cache.is_empty());
}

#[test]
fn test_cache_invalidation_on_post() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    let body = Bytes::from("data");

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &body,
        &HeaderMap::new(),
    );
    assert_eq!(cache.len(), 1);

    cache.invalidate(&Method::POST, &uri, StatusCode::OK, &HeaderMap::new());
    assert!(cache.is_empty());
}

#[test]
fn test_max_entries_eviction() {
    let cache = HttpCache::builder()
        .in_memory_config(CacheConfig { max_entries: 2 })
        .build();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());

    for i in 0..3 {
        let uri: Uri = format!("http://example.com/{i}").parse().unwrap();
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::from("x"),
            &HeaderMap::new(),
        );
    }

    assert_eq!(cache.len(), 2);
}

#[test]
fn test_cache_clear() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("x"),
        &HeaderMap::new(),
    );
    assert!(!cache.is_empty());
    cache.clear();
    assert!(cache.is_empty());
}

#[test]
fn test_cache_config_default() {
    let config = CacheConfig::default();
    assert_eq!(config.max_entries, 256);
}

//= references/rfc/rfc9111.txt#section-5.2.2.7
//= type=test
//# The unqualified private response directive indicates that a shared
//# cache MUST NOT store the response (i.e., the response is intended for
//# a single user).
#[test]
fn test_cache_private_not_stored() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/private".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "private, max-age=60".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("x"),
        &HeaderMap::new(),
    );
    assert!(cache.is_empty());
}

//= references/rfc/rfc9111.txt#section-4.2.4
//= type=test
//= reason=Contrast case: must-revalidate still allows reusing a response while it is fresh.
//# A cache MUST NOT generate a stale response if it is prohibited by an
//# explicit in-protocol directive (e.g., by a no-cache response
//# directive, a must-revalidate response directive, or an applicable
//# s-maxage or proxy-revalidate response directive; see Section 5.2.2).
#[test]
fn must_revalidate_allows_fresh_reuse() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/reval".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        "max-age=3600, must-revalidate".parse().unwrap(),
    );
    headers.insert(ETAG, "\"v1\"".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("x"),
        &HeaderMap::new(),
    );

    assert!(matches!(
        cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
        CacheLookup::Fresh(_)
    ));
}

//= references/rfc/rfc9111.txt#section-5.2.2.4
//= type=test
//# The no-cache response directive, in its unqualified form (without an
//# argument), indicates that the response MUST NOT be used to satisfy
//# any other request without forwarding it for validation and receiving
//# a successful response; see Section 4.3.
#[test]
fn test_cache_no_cache_forces_revalidation() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/nc".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "no-cache".parse().unwrap());
    headers.insert(ETAG, "\"v2\"".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("x"),
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Stale { .. } => {}
        _ => panic!("expected stale due to no-cache"),
    }
}

//= references/rfc/rfc9111.txt#section-5.2.3
//= type=test
//= reason=Unrecognized extension directives like immutable are ignored without breaking freshness.
//# A cache MUST ignore unrecognized
//# cache directives.
#[test]
fn test_cache_immutable() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/immut".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600, immutable".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("x"),
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Fresh(_) => {}
        _ => panic!("expected fresh for immutable entry"),
    }
}

//= references/rfc/rfc5861.txt#section-3
//= type=test
//# When present in an HTTP response, the stale-while-revalidate Cache-
//# Control extension indicates that caches MAY serve the response in
//# which it appears after it becomes stale, up to the indicated number
//# of seconds.
#[test]
fn test_cache_stale_while_revalidate() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/swr".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        "max-age=0, stale-while-revalidate=3600".parse().unwrap(),
    );
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("stale-ok"),
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Fresh(resp) => {
            assert_eq!(resp.body, Bytes::from("stale-ok"));
        }
        _ => panic!("expected fresh via stale-while-revalidate"),
    }
}

#[test]
fn test_cache_stale_if_error_propagated() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/sie".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        "max-age=0, stale-if-error=600".parse().unwrap(),
    );
    headers.insert(ETAG, "\"sie\"".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("x"),
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Stale { stale_if_error, .. } => {
            assert_eq!(stale_if_error, Some(Duration::from_secs(600)));
        }
        _ => panic!("expected stale with stale_if_error"),
    }
}

#[test]
fn test_cache_head_method() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/head".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    cache.store(
        &Method::HEAD,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::new(),
        &HeaderMap::new(),
    );
    assert_eq!(cache.len(), 1);
}

#[test]
fn test_cache_invalidation_on_delete() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("x"),
        &HeaderMap::new(),
    );
    assert_eq!(cache.len(), 1);
    cache.invalidate(
        &Method::DELETE,
        &uri,
        StatusCode::NO_CONTENT,
        &HeaderMap::new(),
    );
    assert!(cache.is_empty());
}

#[test]
fn test_cache_get_does_not_invalidate() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/safe".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("x"),
        &HeaderMap::new(),
    );
    cache.invalidate(&Method::GET, &uri, StatusCode::OK, &HeaderMap::new());
    assert_eq!(cache.len(), 1);
}

#[test]
fn test_cache_s_maxage() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/smaxage".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "s-maxage=3600".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("x"),
        &HeaderMap::new(),
    );
    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Fresh(_) => {}
        _ => panic!("expected fresh from s-maxage"),
    }
}

#[test]
fn test_validators_apply_to_request() {
    let validators = Validators {
        etag: Some("\"abc\"".to_string()),
        last_modified: Some("Sun, 06 Nov 1994 08:49:37 GMT".to_string()),
    };
    let mut headers = HeaderMap::new();
    validators.apply_to_request(&mut headers);
    assert!(headers.contains_key(IF_NONE_MATCH));
    assert!(headers.contains_key(IF_MODIFIED_SINCE));
}

#[test]
fn test_cache_lookup_post_is_miss() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/".parse().unwrap();
    match cache.lookup(&Method::POST, &uri, &HeaderMap::new()) {
        CacheLookup::Miss => {}
        _ => panic!("expected miss for POST"),
    }
}

#[test]
fn test_cache_debug() {
    let cache = HttpCache::new();
    let dbg = format!("{cache:?}");
    assert!(dbg.contains("HttpCache"));
}

#[test]
fn test_cache_default() {
    let cache: HttpCache = Default::default();
    assert!(cache.is_empty());
}

#[test]
fn test_cache_expires_based_freshness() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/expires".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(EXPIRES, "Thu, 01 Jan 2099 00:00:00 GMT".parse().unwrap());
    let body = Bytes::from("expires-fresh");

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &body,
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Fresh(resp) => {
            assert_eq!(resp.body, Bytes::from("expires-fresh"));
        }
        _ => panic!("expected fresh from Expires header"),
    }
}

#[test]
fn test_cache_expires_based_staleness_with_etag() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/stale-expires".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(EXPIRES, "Thu, 01 Jan 2020 00:00:00 GMT".parse().unwrap());
    headers.insert(ETAG, "\"exp-v1\"".parse().unwrap());
    let body = Bytes::from("expired");

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &body,
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Stale { validators, .. } => {
            assert_eq!(validators.etag.as_deref(), Some("\"exp-v1\""));
        }
        _ => panic!("expected stale due to expired Expires header"),
    }
}

#[test]
fn test_cache_stale_without_validators_is_miss() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/no-validators".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=0".parse().unwrap());
    let body = Bytes::from("no validators");

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &body,
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Miss => {}
        _ => panic!("expected miss for stale entry without validators"),
    }
}

#[test]
fn cache_max_age_zero_without_validators_is_miss() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/max-age-zero-no-validators"
        .parse()
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=0".parse().unwrap());
    // No ETag or Last-Modified — no validators

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("should not be retrievable"),
        &HeaderMap::new(),
    );

    // Immediate lookup — max-age=0 means stale right away, no validators → Miss
    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Miss => {}
        CacheLookup::Fresh(_) => panic!("expected Miss, got Fresh"),
        CacheLookup::Stale { .. } => panic!("expected Miss, got Stale"),
    }
}

//= references/rfc/rfc8246.txt#section-2
//= type=test
//# The immutable extension only applies during the freshness lifetime of
//# the stored response.  Stale responses SHOULD be revalidated as they
//# normally would be in the absence of the immutable extension.
//= references/rfc/rfc8246.txt#section-2
//= type=test
//# The immutable extension takes no arguments.  If any arguments are
//# present, they have no meaning and MUST be ignored.  Multiple
//# instances of the immutable extension are equivalent to one instance.
//# The presence of an immutable Cache-Control extension in a request has
//# no effect.
#[test]
fn cache_immutable_arguments_duplicates_request_and_stale_revalidation() {
    let cache = HttpCache::new();
    let fresh_uri: Uri = "http://example.com/immut-args".parse().unwrap();
    let mut fresh_headers = HeaderMap::new();
    fresh_headers.insert(
        CACHE_CONTROL,
        "max-age=3600, immutable=ignored, immutable"
            .parse()
            .unwrap(),
    );
    cache.store(
        &Method::GET,
        &fresh_uri,
        StatusCode::OK,
        &fresh_headers,
        &Bytes::from("fresh-immut"),
        &HeaderMap::new(),
    );

    // Presence of `immutable` in request Cache-Control has no effect.
    let mut req_headers = HeaderMap::new();
    req_headers.insert(CACHE_CONTROL, "immutable".parse().unwrap());
    match cache.lookup(&Method::GET, &fresh_uri, &req_headers) {
        CacheLookup::Fresh(resp) => assert_eq!(resp.body, Bytes::from("fresh-immut")),
        _ => panic!("expected fresh hit with request Cache-Control: immutable"),
    }

    // Stale `immutable` entry still enters normal revalidation path.
    let stale_uri: Uri = "http://example.com/immut-stale".parse().unwrap();
    let mut stale_headers = HeaderMap::new();
    stale_headers.insert(CACHE_CONTROL, "max-age=0, immutable".parse().unwrap());
    stale_headers.insert(ETAG, "\"immut-v1\"".parse().unwrap());
    cache.store(
        &Method::GET,
        &stale_uri,
        StatusCode::OK,
        &stale_headers,
        &Bytes::from("stale-immut"),
        &HeaderMap::new(),
    );
    assert!(matches!(
        cache.lookup(&Method::GET, &stale_uri, &HeaderMap::new()),
        CacheLookup::Stale { .. }
    ));
}

#[test]
fn test_cache_immutable_with_must_revalidate() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/immut-mr".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        "max-age=3600, immutable, must-revalidate".parse().unwrap(),
    );
    let body = Bytes::from("immut");

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &body,
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Fresh(resp) => {
            assert_eq!(resp.body, Bytes::from("immut"));
        }
        _ => panic!("expected fresh for immutable+must_revalidate entry"),
    }
}

#[test]
fn test_httpdate_parse_december() {
    let result = httpdate_parse("Sun, 25 Dec 2022 12:00:00 GMT");
    assert!(result.is_some());
}

#[test]
fn test_httpdate_parse_all_months() {
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    for m in &months {
        let date = format!("Mon, 15 {m} 2023 10:30:00 GMT");
        assert!(httpdate_parse(&date).is_some(), "month {m} should parse");
    }
}

#[test]
fn test_httpdate_leap_year() {
    let result = httpdate_parse("Mon, 01 Mar 2024 00:00:00 GMT");
    assert!(result.is_some());
}

#[test]
fn test_cache_config_debug() {
    let config = CacheConfig::default();
    let dbg = format!("{config:?}");
    assert!(dbg.contains("CacheConfig"));
}

#[test]
fn test_cached_response_into_http_response() {
    let cached = CachedResponse {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: Bytes::from("resp"),
        age: Duration::from_secs(42),
        captured_at: MonoTime::ZERO,
        staleness: Duration::ZERO,
    };
    let resp = cached.into_http_response_with_at(MonoTime::ZERO, |body| body);
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(AGE).unwrap().to_str().unwrap(), "42");
}

#[test]
fn test_validators_apply_only_etag() {
    let validators = Validators {
        etag: Some("\"only-etag\"".to_string()),
        last_modified: None,
    };
    let mut headers = HeaderMap::new();
    validators.apply_to_request(&mut headers);
    assert!(headers.contains_key(IF_NONE_MATCH));
    assert!(!headers.contains_key(IF_MODIFIED_SINCE));
}

#[test]
fn test_validators_apply_only_last_modified() {
    let validators = Validators {
        etag: None,
        last_modified: Some("Sun, 06 Nov 1994 08:49:37 GMT".to_string()),
    };
    let mut headers = HeaderMap::new();
    validators.apply_to_request(&mut headers);
    assert!(!headers.contains_key(IF_NONE_MATCH));
    assert!(headers.contains_key(IF_MODIFIED_SINCE));
}

#[test]
fn test_is_response_cacheable_with_expires() {
    let mut headers = HeaderMap::new();
    headers.insert(EXPIRES, "Thu, 01 Jan 2099 00:00:00 GMT".parse().unwrap());
    assert!(is_response_cacheable(StatusCode::OK, &headers));
}

#[test]
fn test_non_cacheable_status_not_stored() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/500".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::INTERNAL_SERVER_ERROR,
        &headers,
        &Bytes::from("err"),
        &HeaderMap::new(),
    );
    assert!(cache.is_empty());
}

#[test]
fn test_staleness_with_expired_expires_header() {
    // Test the staleness path when expires is in the past (lines 59-67)
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/past-expires".parse().unwrap();
    let mut headers = HeaderMap::new();
    // Expires in the past (year 2020) + etag for validators
    headers.insert(EXPIRES, "Thu, 01 Jan 2020 00:00:00 GMT".parse().unwrap());
    headers.insert(ETAG, "\"expired-v1\"".parse().unwrap());

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("old data"),
        &HeaderMap::new(),
    );

    // Should be stale because expires is in the past
    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Stale { cached, .. } => {
            assert_eq!(cached.body, Bytes::from("old data"));
        }
        CacheLookup::Fresh(_) => panic!("past expires should not be fresh"),
        CacheLookup::Miss => panic!("should find the entry (has validators)"),
    }
}

#[test]
fn test_staleness_with_max_age_zero() {
    // max-age=0 means immediately stale (covers lines 54-56)
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/immediate-stale".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=0".parse().unwrap());
    headers.insert(ETAG, "\"v1\"".parse().unwrap());

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("stale immediately"),
        &HeaderMap::new(),
    );

    // Give it a tiny bit of time to become "stale"
    std::thread::sleep(std::time::Duration::from_millis(1));

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Stale { cached, .. } => {
            assert_eq!(cached.body, Bytes::from("stale immediately"));
        }
        CacheLookup::Fresh(_) => panic!("max-age=0 should be stale immediately"),
        CacheLookup::Miss => panic!("should find the entry (has etag)"),
    }
}

#[test]
fn test_staleness_with_future_expires_is_fresh() {
    // When expires is in the future, the entry is fresh (line 42 returns true)
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/future-expires".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(EXPIRES, "Thu, 01 Jan 2099 00:00:00 GMT".parse().unwrap());

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("future data"),
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Fresh(entry) => {
            assert_eq!(entry.body, Bytes::from("future data"));
        }
        _ => panic!("future expires should be fresh"),
    }
}

#[test]
fn test_staleness_via_expires_with_swr_serves_fresh() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/exp-swr-staleness".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(EXPIRES, "Thu, 01 Jan 2020 00:00:00 GMT".parse().unwrap());
    headers.insert(
        CACHE_CONTROL,
        "stale-while-revalidate=999999999".parse().unwrap(),
    );

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("swr via expires"),
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Fresh(entry) => {
            assert_eq!(entry.body, Bytes::from("swr via expires"));
        }
        _ => panic!("swr with past expires should still serve as fresh"),
    }
}

#[test]
fn test_cacheable_status_codes() {
    let cacheable = [200, 203, 204, 300, 301, 308, 404, 405, 410, 414, 501];
    for code in cacheable {
        assert!(
            is_cacheable_status(StatusCode::from_u16(code).unwrap()),
            "status {code} should be cacheable"
        );
    }
    let not_cacheable = [201, 202, 206, 302, 303, 307, 400, 401, 403, 500, 502, 503];
    for code in not_cacheable {
        assert!(
            !is_cacheable_status(StatusCode::from_u16(code).unwrap()),
            "status {code} should not be cacheable"
        );
    }
}

#[test]
fn test_cache_last_modified_validator() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/lm".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=0".parse().unwrap());
    headers.insert(
        LAST_MODIFIED,
        "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap(),
    );

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("modified"),
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Stale { validators, .. } => {
            assert_eq!(
                validators.last_modified.as_deref(),
                Some("Sun, 06 Nov 1994 08:49:37 GMT")
            );
            assert!(validators.etag.is_none());
        }
        _ => panic!("expected stale with last_modified validator"),
    }
}

#[test]
fn malformed_cache_control_disables_storage() {
    let mut headers = HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_bytes(b"max-age=3600, \xff\xfe").unwrap(),
    );
    assert!(parse_cache_control(&headers).no_store);
}

#[test]
fn expires_lifetime_accounts_for_upstream_age() {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::DATE,
        "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap(),
    );
    headers.insert(EXPIRES, "Sun, 06 Nov 1994 08:50:37 GMT".parse().unwrap());
    headers.insert(AGE, 65u64.into());
    let now = httpdate_parse("Sun, 06 Nov 1994 08:49:47 GMT").unwrap();
    let (age, lifetime) = cache_timing(&headers, None, now);
    assert_eq!(age, Duration::from_secs(65));
    assert_eq!(lifetime, Some(Duration::from_secs(60)));
    headers.remove(AGE);
    assert_eq!(cache_timing(&headers, None, now).0, Duration::from_secs(10));
}

#[test]
fn stale_if_error_without_freshness_limit_does_not_reset_age() {
    let cache = HttpCache::new();
    let uri = "https://example.com/".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "stale-if-error=30".parse().unwrap());
    headers.insert(ETAG, r#""v1""#.parse().unwrap());
    headers.insert(AGE, 60u64.into());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::new(),
        &HeaderMap::new(),
    );
    let CacheLookup::Stale { cached, .. } = cache.lookup(&Method::GET, &uri, &HeaderMap::new())
    else {
        panic!("expected a stale entry");
    };
    assert!(!cached.within_stale_window_at(Duration::from_secs(30), cache.now()));
}

#[test]
#[cfg(not(target_arch = "wasm32"))]
fn test_poisoned_lock_get_returns_none() {
    // Poison the mutex by panicking inside a lock scope
    let store = std::sync::Arc::new(InMemoryCacheStore::new(256));
    let store_clone = store.clone();
    let _ = std::thread::spawn(move || {
        let _lock = store_clone.inner.lock().unwrap();
        panic!("intentional panic to poison mutex");
    })
    .join();

    // Now the mutex is poisoned
    let uri: Uri = "http://example.com/poisoned".parse().unwrap();
    // get should return empty on poisoned lock
    assert!(store.get(&Method::GET, &uri).is_empty());
}

#[test]
#[cfg(not(target_arch = "wasm32"))]
fn test_poisoned_lock_put_is_noop() {
    let store = std::sync::Arc::new(InMemoryCacheStore::new(256));
    let store_clone = store.clone();
    let _ = std::thread::spawn(move || {
        let _lock = store_clone.inner.lock().unwrap();
        panic!("intentional panic to poison mutex");
    })
    .join();

    let uri: Uri = "http://example.com/poisoned-put".parse().unwrap();
    let entry = CacheEntry {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: Bytes::from("data"),
        received_at: MonoTime::ZERO,
        response_date: UnixTime::from_secs(1_700_000_000),
        max_age: Some(Duration::from_secs(60)),
        etag: None,
        last_modified: None,
        no_cache: false,
        initial_age: Duration::ZERO,
        stale_while_revalidate: None,
        stale_if_error: None,
        request_vary_headers: Vec::new(),
    };
    // put should silently return on poisoned lock
    store.put(&Method::GET, &uri, entry);
    // len should return 0 on poisoned lock
    assert_eq!(store.len(), 0);
}

#[test]
#[cfg(not(target_arch = "wasm32"))]
fn test_poisoned_lock_remove_is_noop() {
    let store = std::sync::Arc::new(InMemoryCacheStore::new(256));
    let store_clone = store.clone();
    let _ = std::thread::spawn(move || {
        let _lock = store_clone.inner.lock().unwrap();
        panic!("intentional panic to poison mutex");
    })
    .join();

    let uri: Uri = "http://example.com/poisoned-rm".parse().unwrap();
    // remove should silently return on poisoned lock
    store.remove(&Method::GET, &uri);
}

#[test]
#[cfg(not(target_arch = "wasm32"))]
fn test_poisoned_lock_clear_is_noop() {
    let store = std::sync::Arc::new(InMemoryCacheStore::new(256));
    let store_clone = store.clone();
    let _ = std::thread::spawn(move || {
        let _lock = store_clone.inner.lock().unwrap();
        panic!("intentional panic to poison mutex");
    })
    .join();

    // clear should silently return on poisoned lock
    store.clear();
    // is_empty via len should return 0 (default on poisoned lock)
    assert!(store.is_empty());
}

#[test]
fn test_cache_no_header_returns_default_directives() {
    // When there is no Cache-Control header at all, parse_cache_control
    // returns default directives (covers line 506-507)
    let headers = HeaderMap::new();
    let directives = parse_cache_control(&headers);
    assert!(directives.max_age.is_none());
    assert!(!directives.no_store);
    assert!(!directives.no_cache);
    assert!(!directives.private);
    assert!(!directives.must_revalidate);
}

//= references/rfc/rfc9111.txt#section-5.2.2.10
//= type=test
//# The s-maxage response directive indicates that, for a shared cache,
//# the maximum age specified by this directive overrides the maximum age
//# specified by either the max-age directive or the Expires header
//# field.
#[test]
fn test_s_maxage_takes_precedence_over_max_age() {
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "s-maxage=3600, max-age=60".parse().unwrap());
    let directives = parse_cache_control(&headers);
    assert_eq!(directives.max_age, Some(Duration::from_secs(3600)));
}

//= references/rfc/rfc9111.txt#section-5.2.2.10
//= type=test
//# The s-maxage response directive indicates that, for a shared cache,
//# the maximum age specified by this directive overrides the maximum age
//# specified by either the max-age directive or the Expires header
//# field.
#[test]
fn test_s_maxage_precedence_reverse_order() {
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=60, s-maxage=3600".parse().unwrap());
    let directives = parse_cache_control(&headers);
    assert_eq!(directives.max_age, Some(Duration::from_secs(3600)));
}

//= references/rfc/rfc9111.txt#section-5.2.2.4
//= type=test
//# The no-cache response directive, in its unqualified form (without an
//# argument), indicates that the response MUST NOT be used to satisfy
//# any other request without forwarding it for validation and receiving
//# a successful response; see Section 4.3.
#[test]
fn test_no_cache_without_validators_not_stored() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/nc-no-val".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "no-cache, max-age=3600".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("x"),
        &HeaderMap::new(),
    );
    assert!(
        cache.is_empty(),
        "no-cache without validators should not be stored"
    );
}

#[test]
fn test_no_cache_with_etag_is_stored() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/nc-etag".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "no-cache".parse().unwrap());
    headers.insert(ETAG, "\"v1\"".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("x"),
        &HeaderMap::new(),
    );
    assert_eq!(
        cache.len(),
        1,
        "no-cache with etag validator should be stored"
    );
}

//= references/rfc/rfc9111.txt#section-5.2.3
//= type=test
//# A cache MUST ignore unrecognized
//# cache directives.
//
//= references/rfc/rfc9111.txt#section-5.2.2.5
//= type=test
//# The no-store response directive indicates that a cache MUST NOT store
//# any part of either the immediate request or the response and MUST NOT
//# use the response to satisfy any other request.
#[test]
fn cache_control_combines_lines_and_respects_quoted_pairs() {
    let mut headers = HeaderMap::new();
    headers.append(
        CACHE_CONTROL,
        r#"ext="a\", no-store, b", max-age="60""#.parse().unwrap(),
    );
    let parsed = parse_cache_control(&headers);
    assert!(!parsed.no_store);
    assert_eq!(parsed.max_age, Some(Duration::from_secs(60)));
    headers.append(CACHE_CONTROL, "no-store".parse().unwrap());
    assert!(!is_response_cacheable(StatusCode::OK, &headers));
}

//= references/rfc/rfc9111.txt#section-5.2.2.5
//= type=test
//# The no-store response directive indicates that a cache MUST NOT store
//# any part of either the immediate request or the response and MUST NOT
//# use the response to satisfy any other request.
//
//= references/rfc/rfc9111.txt#section-5.2.2.7
//= type=test
//# The unqualified private response directive indicates that a shared
//# cache MUST NOT store the response (i.e., the response is intended for
//# a single user).
//
//= references/rfc/rfc9111.txt#section-5.2.2.4
//= type=test
//# The no-cache response directive, in its unqualified form (without an
//# argument), indicates that the response MUST NOT be used to satisfy
//# any other request without forwarding it for validation and receiving
//# a successful response; see Section 4.3.
#[test]
fn cache_respects_restrictions_across_field_lines() {
    let uri = "http://example.com/".parse().unwrap();
    for (control, stored) in [
        ("no-store", false),
        (r#"private="X-User, X-Id""#, false),
        ("no-cache", true),
        (r#"no-cache="X-User""#, true),
    ] {
        let cache = HttpCache::new();
        let mut headers = HeaderMap::new();
        headers.append(CACHE_CONTROL, "max-age=60, immutable".parse().unwrap());
        headers.append(CACHE_CONTROL, control.parse().unwrap());
        headers.insert(ETAG, "\"v1\"".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::new(),
            &HeaderMap::new(),
        );
        assert_eq!(!cache.is_empty(), stored, "{control}");
        assert!(
            !matches!(
                cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
                CacheLookup::Fresh(_)
            ),
            "{control}"
        );
    }
}

#[test]
fn cache_capacity_applies_to_new_variants_only() {
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=60".parse().unwrap());
    for capacity in [0, 2] {
        let cache = HttpCache::builder()
            .in_memory_config(CacheConfig {
                max_entries: capacity,
            })
            .build();
        for path in ["first", "second", "second"] {
            let uri = format!("http://example.com/{path}").parse().unwrap();
            cache.store(
                &Method::GET,
                &uri,
                StatusCode::OK,
                &headers,
                &Bytes::new(),
                &HeaderMap::new(),
            );
        }
        assert_eq!(cache.len(), capacity);
    }
}

#[test]
fn cache_age_is_preserved_and_replaced_once() {
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=60".parse().unwrap());
    let uri = "https://example.com/".parse().unwrap();
    for age in [30u64, 61] {
        let cache = HttpCache::new();
        headers.insert(AGE, age.into());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::new(),
            &HeaderMap::new(),
        );
        match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
            CacheLookup::Fresh(cached) if age == 30 => {
                let response = cached.into_http_response_with_at(cache.now(), |body| body);
                assert_eq!(response.headers().get_all(AGE).iter().count(), 1);
                assert!(
                    response.headers()[AGE]
                        .to_str()
                        .unwrap()
                        .parse::<u64>()
                        .unwrap()
                        >= 30
                );
            }
            CacheLookup::Miss if age == 61 => {}
            _ => panic!("incorrect cache lookup for Age {age}"),
        }
    }
}

#[test]
fn cache_dates_handle_pre_epoch_and_invalid_days() {
    assert!(httpdate_parse("Wed, 31 Dec 1969 23:59:59 GMT").unwrap() < UnixTime::UNIX_EPOCH);
    assert!(httpdate_parse("Sun, 00 Mar 2020 00:00:00 GMT").is_none());
}

//= references/rfc/rfc9111.txt#section-4.2.4
//= type=test
//# A cache MUST NOT generate a stale response if it is prohibited by an
//# explicit in-protocol directive (e.g., by a no-cache response
//# directive, a must-revalidate response directive, or an applicable
//# s-maxage or proxy-revalidate response directive; see Section 5.2.2).
#[test]
fn stale_reuse_obeys_revalidation_directives_and_time_since_expiry() {
    let uri = "https://example.com/".parse().unwrap();
    for restriction in [
        "must-revalidate",
        "proxy-revalidate",
        "s-maxage=60",
        "no-cache",
        "",
    ] {
        let cache = HttpCache::new();
        let mut headers = HeaderMap::new();
        headers.insert(
            CACHE_CONTROL,
            format!("max-age=60, stale-if-error=10, {restriction}")
                .parse()
                .unwrap(),
        );
        headers.insert(AGE, 62u64.into());
        headers.insert(ETAG, "\"v1\"".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::new(),
            &HeaderMap::new(),
        );
        let CacheLookup::Stale {
            cached,
            stale_if_error,
            ..
        } = cache.lookup(&Method::GET, &uri, &HeaderMap::new())
        else {
            panic!("expected validation for {restriction}");
        };
        assert_eq!(stale_if_error.is_some(), restriction.is_empty());
        assert!(!cached.within_stale_window_at(Duration::from_secs(1), cache.now()));
        assert!(cached.within_stale_window_at(Duration::from_secs(10), cache.now()));
        headers.append(CACHE_CONTROL, "stale-while-revalidate=10".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::new(),
            &HeaderMap::new(),
        );
        assert_eq!(
            matches!(
                cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
                CacheLookup::Fresh(_)
            ),
            restriction.is_empty()
        );
    }
}

#[test]
fn range_and_no_store_requests_do_not_populate_the_cache() {
    let cache = HttpCache::new();
    let uri = "https://example.com/".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=60".parse().unwrap());
    let mut range = HeaderMap::new();
    range.insert(RANGE, "bytes=0-9".parse().unwrap());
    let mut no_store = HeaderMap::new();
    no_store.insert(CACHE_CONTROL, "no-store".parse().unwrap());
    let empty = HeaderMap::new();
    for request in [&range, &no_store] {
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::new(),
            request,
        );
        assert!(cache.is_empty());
    }
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::PARTIAL_CONTENT,
        &headers,
        &Bytes::new(),
        &empty,
    );
    assert!(cache.is_empty());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::new(),
        &empty,
    );
    assert!(matches!(
        cache.lookup(&Method::GET, &uri, &range),
        CacheLookup::Miss
    ));
    let mut refresh = HeaderMap::new();
    refresh.insert(CACHE_CONTROL, "no-cache".parse().unwrap());
    assert!(matches!(
        cache.lookup(&Method::GET, &uri, &refresh),
        CacheLookup::Miss
    ));
}

#[test]
fn stale_if_error_preserves_capability_errors_for_every_origin() {
    for url in ["https://example.com/", "http://127.0.0.1/"] {
        let error = AioductError::Unsupported("unsupported route".into());
        assert!(!allows_stale_on_error(&error));
        assert!(!allows_stale_on_error(
            &error.with_url(url.parse().unwrap())
        ));
    }
}

#[test]
fn stale_if_error_rejects_local_config_and_allows_network_sub_enum_errors() {
    use crate::proxy::{ProxyError, ProxyProtocol, Socks5ReplyCode};
    use crate::tls::TlsError;
    use crate::{HttpProtocolError, PeerOrigin, QuicConnectErrorKind};

    let url: Uri = "https://example.com/resource".parse().unwrap();

    for non_origin in [
        AioductError::Tls(TlsError::BackendUnavailable),
        AioductError::Tls(TlsError::ConnectorNotConfigured),
        AioductError::Tls(TlsError::InvalidConfig {
            message: "bad config".to_owned(),
        }),
        AioductError::Proxy(ProxyError::EmptyChain),
        AioductError::Proxy(ProxyError::Internal {
            message: "state bug",
        }),
        AioductError::HttpProtocol(HttpProtocolError::RequestBody {
            message: "body failed".to_owned(),
        }),
        AioductError::HttpProtocol(HttpProtocolError::BodyWriteAborted {
            message: "aborted".to_owned(),
        }),
        AioductError::HttpProtocol(HttpProtocolError::UpgradeUnavailable {
            message: "no upgrade".to_owned(),
        }),
        AioductError::HttpProtocol(HttpProtocolError::Http2Reset {
            origin: PeerOrigin::Local,
            reason_code: HttpProtocolError::H2_CANCEL,
            message: "local cancel".to_owned(),
        }),
        AioductError::InvalidConfig {
            field: "http2.max_frame_size",
            message: "out of range".to_owned(),
        },
        AioductError::ZeroLimit {
            field: "http2.keep_alive_timeout",
        },
        AioductError::HttpProtocol(HttpProtocolError::QuicConnect {
            kind: QuicConnectErrorKind::InvalidServerName,
            message: "bad sni".to_owned(),
        }),
        AioductError::InvalidMethod("BAD".to_owned()),
        AioductError::BodyEncode {
            kind: crate::BodyEncodeKind::Json,
            message: "encode failed".to_owned(),
        },
        AioductError::BodyStream {
            message: "upload failed".to_owned(),
        },
        AioductError::ChunkDownload(crate::ChunkDownloadError::UnexpectedMultipartByteRanges),
        AioductError::Entropy {
            os_code: Some(38),
            message: "entropy unavailable".to_owned(),
        },
        AioductError::Internal {
            message: "invariant",
        },
    ] {
        assert!(
            !allows_stale_on_error(&non_origin),
            "must not mask non-origin error with stale cache: {non_origin:?}"
        );
        let wrapped = non_origin.with_url(url.clone());
        assert!(
            !allows_stale_on_error(&wrapped),
            "must not mask Context-wrapped non-origin error: {wrapped:?}"
        );
    }

    #[cfg(all(feature = "wasmtime", not(target_arch = "wasm32")))]
    {
        let host_err =
            AioductError::WasiHost(crate::wasmtime::WasiHostError::RequestBodyLimitExceeded {
                limit: 1024,
            });
        assert!(!allows_stale_on_error(&host_err));
        assert!(!allows_stale_on_error(&host_err.with_url(url.clone())));
    }

    #[cfg(feature = "wasi-p2")]
    {
        for non_origin_wasi in [
            crate::WasiError::ConfigurationError,
            crate::WasiError::RequestOptionUnsupported {
                option: crate::WasiRequestOption::ConnectTimeout,
            },
            crate::WasiError::ResourceHandle {
                operation: crate::WasiResourceOperation::TakeOutgoingBody,
            },
            crate::WasiError::RequestDenied,
            crate::WasiError::RequestLengthRequired,
            crate::WasiError::RequestBodySizeExceeded {
                limit_bytes: Some(10),
            },
        ] {
            let err = AioductError::Wasi(non_origin_wasi);
            assert!(!allows_stale_on_error(&err));
            assert!(!allows_stale_on_error(&err.with_url(url.clone())));
        }
        let origin_wasi = AioductError::Wasi(crate::WasiError::DestinationUnavailable);
        assert!(allows_stale_on_error(&origin_wasi));
        assert!(allows_stale_on_error(&origin_wasi.with_url(url.clone())));
    }

    for origin_failure in [
        AioductError::Tls(TlsError::UnexpectedEof),
        AioductError::Tls(TlsError::Certificate {
            message: "expired".to_owned(),
        }),
        AioductError::Proxy(ProxyError::Io {
            protocol: ProxyProtocol::Http,
            kind: std::io::ErrorKind::ConnectionRefused,
            os_code: None,
            message: "refused".to_owned(),
        }),
        AioductError::Proxy(ProxyError::Socks5Rejected {
            code: Socks5ReplyCode::HostUnreachable,
        }),
        AioductError::HttpProtocol(HttpProtocolError::ConnectionClosed {
            message: "closed".to_owned(),
        }),
        AioductError::HttpProtocol(HttpProtocolError::Http2Reset {
            origin: PeerOrigin::Remote,
            reason_code: HttpProtocolError::H2_REFUSED_STREAM,
            message: "refused".to_owned(),
        }),
        AioductError::BodyDecode {
            kind: crate::BodyDecodeKind::Decompress {
                encoding: crate::DecompressEncoding::Gzip,
                io_kind: std::io::ErrorKind::InvalidData,
            },
            message: "corrupt gzip".to_owned(),
        },
    ] {
        assert!(
            allows_stale_on_error(&origin_failure),
            "expected stale-if-error allowed for {origin_failure:?}"
        );
        let wrapped = origin_failure.with_url(url.clone());
        assert!(allows_stale_on_error(&wrapped));
    }
}

//= references/rfc/rfc9111.txt#section-1.2.2
//= type=test
//# If a cache receives a delta-seconds value
//# greater than the greatest integer it can represent, or if any of its
//# subsequent calculations overflows, the cache MUST consider the value
//# to be 2147483648 (2^31) or the greatest positive integer it can
//# conveniently represent.
#[test]
fn delta_seconds_overflow_and_age_arithmetic_saturate_safely() {
    const OVERFLOW_DELTA: &str = "99999999999999999999999999";
    let max_secs = Duration::from_secs(u64::MAX);

    // Overflowing delta-seconds values saturate to u64::MAX seconds in Cache-Control directives.
    let mut cc_headers = HeaderMap::new();
    cc_headers.insert(
        CACHE_CONTROL,
        format!(
            "max-age={OVERFLOW_DELTA}, stale-while-revalidate={OVERFLOW_DELTA}, stale-if-error={OVERFLOW_DELTA}"
        )
        .parse()
        .unwrap(),
    );
    let directives = parse_cache_control(&cc_headers);
    assert_eq!(directives.max_age, Some(max_secs));
    assert_eq!(directives.stale_while_revalidate, Some(max_secs));
    assert_eq!(directives.stale_if_error, Some(max_secs));

    let mut s_maxage_headers = HeaderMap::new();
    s_maxage_headers.insert(
        CACHE_CONTROL,
        format!("s-maxage={OVERFLOW_DELTA}").parse().unwrap(),
    );
    assert_eq!(
        parse_cache_control(&s_maxage_headers).max_age,
        Some(max_secs)
    );

    // Overflowing Age header saturates to u64::MAX seconds in cache_timing.
    let now = httpdate_parse("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();
    let mut age_headers = HeaderMap::new();
    age_headers.insert(AGE, OVERFLOW_DELTA.parse().unwrap());
    let (age, lifetime) = cache_timing(&age_headers, Some(max_secs), now);
    assert_eq!(age, max_secs);
    assert_eq!(lifetime, Some(max_secs));

    // End-to-end store + lookup with overflowing max-age stays fresh without overflow.
    let cache = HttpCache::new();
    let fresh_uri: Uri = "http://example.com/overflow-fresh".parse().unwrap();
    let mut fresh_headers = HeaderMap::new();
    fresh_headers.insert(
        CACHE_CONTROL,
        format!("max-age={OVERFLOW_DELTA}").parse().unwrap(),
    );
    cache.store(
        &Method::GET,
        &fresh_uri,
        StatusCode::OK,
        &fresh_headers,
        &Bytes::from("fresh"),
        &HeaderMap::new(),
    );
    match cache.lookup(&Method::GET, &fresh_uri, &HeaderMap::new()) {
        CacheLookup::Fresh(resp) => {
            assert_eq!(resp.body, Bytes::from("fresh"));
        }
        _ => panic!("expected fresh entry for overflowing max-age"),
    }

    // End-to-end store + lookup with overflowing Age + max-age saturates without panic or wrap.
    let stale_uri: Uri = "http://example.com/overflow-age".parse().unwrap();
    let mut overflow_age_headers = HeaderMap::new();
    overflow_age_headers.insert(
        CACHE_CONTROL,
        format!("max-age={OVERFLOW_DELTA}").parse().unwrap(),
    );
    overflow_age_headers.insert(AGE, OVERFLOW_DELTA.parse().unwrap());
    overflow_age_headers.insert(ETAG, "\"overflow\"".parse().unwrap());
    cache.store(
        &Method::GET,
        &stale_uri,
        StatusCode::OK,
        &overflow_age_headers,
        &Bytes::from("aged"),
        &HeaderMap::new(),
    );
    match cache.lookup(&Method::GET, &stale_uri, &HeaderMap::new()) {
        CacheLookup::Stale { cached, .. } => {
            let response = cached.into_http_response_with_at(cache.now(), |body| body);
            assert_eq!(
                response.headers()[AGE].to_str().unwrap(),
                u64::MAX.to_string()
            );
        }
        _ => panic!("expected stale entry when overflowing Age saturates to max-age"),
    }

    // Direct store entry at Duration::MAX verifies Age + elapsed saturates without panic or wrap.
    let store = InMemoryCacheStore::new(16);
    let max_uri: Uri = "http://example.com/duration-max-age".parse().unwrap();
    store.put(
        &Method::GET,
        &max_uri,
        CacheEntry {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Bytes::from("max-age"),
            received_at: MonoTime::ZERO,
            response_date: UnixTime::from_secs(1_700_000_000),
            max_age: Some(max_secs),
            etag: Some("\"max\"".to_owned()),
            last_modified: None,
            no_cache: false,
            initial_age: Duration::MAX,
            stale_while_revalidate: None,
            stale_if_error: None,
            request_vary_headers: Vec::new(),
        },
    );
    let custom_cache = HttpCache::with_store_and_clock(
        store,
        MonoClock::from_mono_fn(|| MonoTime::ZERO.plus(Duration::from_secs(5))),
    );
    match custom_cache.lookup(&Method::GET, &max_uri, &HeaderMap::new()) {
        CacheLookup::Stale { cached, .. } => {
            assert_eq!(cached.age, Duration::MAX);
            assert!(cached.within_stale_window_at(Duration::MAX, custom_cache.now()));
            let response = cached.into_http_response_with_at(custom_cache.now(), |body| body);
            assert_eq!(
                response.headers()[AGE].to_str().unwrap(),
                u64::MAX.to_string()
            );
        }
        _ => panic!("expected stale entry for Duration::MAX initial_age"),
    }
}

//= references/rfc/rfc9111.txt#section-5.2.2.10
//= type=test
//# The s-maxage response directive indicates that, for a shared cache,
//# the maximum age specified by this directive overrides the maximum age
//# specified by either the max-age directive or the Expires header
//# field.
#[test]
fn s_maxage_overrides_conflicting_expires_shorter_and_longer() {
    let now = httpdate_parse("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();

    // Shorter Expires (10s) overridden by longer s-maxage (3600s).
    let mut shorter_expires_headers = HeaderMap::new();
    shorter_expires_headers.insert(
        http::header::DATE,
        "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap(),
    );
    shorter_expires_headers.insert(EXPIRES, "Sun, 06 Nov 1994 08:49:47 GMT".parse().unwrap());
    shorter_expires_headers.insert(CACHE_CONTROL, "s-maxage=3600".parse().unwrap());
    let directives = parse_cache_control(&shorter_expires_headers);
    let (_, lifetime) = cache_timing(&shorter_expires_headers, directives.max_age, now);
    assert_eq!(lifetime, Some(Duration::from_secs(3600)));

    // Longer Expires (3600s) overridden by shorter s-maxage (30s).
    let mut longer_expires_headers = HeaderMap::new();
    longer_expires_headers.insert(
        http::header::DATE,
        "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap(),
    );
    longer_expires_headers.insert(EXPIRES, "Sun, 06 Nov 1994 09:49:37 GMT".parse().unwrap());
    longer_expires_headers.insert(CACHE_CONTROL, "s-maxage=30".parse().unwrap());
    let directives = parse_cache_control(&longer_expires_headers);
    let (_, lifetime) = cache_timing(&longer_expires_headers, directives.max_age, now);
    assert_eq!(lifetime, Some(Duration::from_secs(30)));

    // End-to-end: past Expires overridden by positive s-maxage -> Fresh.
    let cache = HttpCache::new();
    let fresh_uri: Uri = "http://example.com/s-maxage-beats-past-expires"
        .parse()
        .unwrap();
    let mut past_expires = HeaderMap::new();
    past_expires.insert(CACHE_CONTROL, "s-maxage=3600".parse().unwrap());
    past_expires.insert(EXPIRES, "Thu, 01 Jan 2020 00:00:00 GMT".parse().unwrap());
    cache.store(
        &Method::GET,
        &fresh_uri,
        StatusCode::OK,
        &past_expires,
        &Bytes::from("fresh-via-s-maxage"),
        &HeaderMap::new(),
    );
    match cache.lookup(&Method::GET, &fresh_uri, &HeaderMap::new()) {
        CacheLookup::Fresh(resp) => {
            assert_eq!(resp.body, Bytes::from("fresh-via-s-maxage"));
        }
        _ => panic!("expected fresh when s-maxage overrides past Expires"),
    }

    // End-to-end: far-future Expires overridden by s-maxage=0 -> Stale (with validator).
    let stale_uri: Uri = "http://example.com/s-maxage-beats-future-expires"
        .parse()
        .unwrap();
    let mut future_expires = HeaderMap::new();
    future_expires.insert(CACHE_CONTROL, "s-maxage=0".parse().unwrap());
    future_expires.insert(EXPIRES, "Thu, 01 Jan 2099 00:00:00 GMT".parse().unwrap());
    future_expires.insert(ETAG, "\"s-maxage-zero\"".parse().unwrap());
    cache.store(
        &Method::GET,
        &stale_uri,
        StatusCode::OK,
        &future_expires,
        &Bytes::from("stale-via-s-maxage"),
        &HeaderMap::new(),
    );
    match cache.lookup(&Method::GET, &stale_uri, &HeaderMap::new()) {
        CacheLookup::Stale { validators, .. } => {
            assert_eq!(validators.etag.as_deref(), Some("\"s-maxage-zero\""));
        }
        _ => panic!("expected stale when s-maxage=0 overrides future Expires"),
    }
}

//= references/rfc/rfc9111.txt#section-5.3
//= type=test
//# A cache recipient MUST interpret invalid date formats, especially the
//# value "0", as representing a time in the past (i.e., "already
//# expired").
#[test]
fn invalid_expires_formats_are_treated_as_already_expired() {
    let now = httpdate_parse("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();

    for (idx, invalid_expires) in ["0", "-1", "not-a-date"].into_iter().enumerate() {
        let mut headers = HeaderMap::new();
        headers.insert(EXPIRES, invalid_expires.parse().unwrap());

        // cache_timing returns no positive freshness lifetime for invalid Expires values.
        let (age, lifetime) = cache_timing(&headers, None, now);
        assert_eq!(age, Duration::ZERO, "unexpected age for {invalid_expires}");
        assert_eq!(
            lifetime, None,
            "invalid Expires {invalid_expires:?} must not produce a freshness lifetime"
        );

        // End-to-end without validators: treated as already expired -> Miss (never Fresh).
        let cache = HttpCache::new();
        let uri: Uri = format!("http://example.com/invalid-expires-{idx}")
            .parse()
            .unwrap();
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::from("expired"),
            &HeaderMap::new(),
        );
        assert!(
            matches!(
                cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
                CacheLookup::Miss
            ),
            "invalid Expires {invalid_expires:?} without validators must not serve Fresh"
        );

        // End-to-end with validator: treated as already expired -> Stale requiring revalidation.
        headers.insert(ETAG, format!("\"inv-{idx}\"").parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::from("expired-with-etag"),
            &HeaderMap::new(),
        );
        match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
            CacheLookup::Stale { validators, .. } => {
                assert_eq!(validators.etag, Some(format!("\"inv-{idx}\"")));
            }
            _ => panic!(
                "invalid Expires {invalid_expires:?} with ETag must be Stale (already expired)"
            ),
        }
    }
}

//= references/rfc/rfc9111.txt#section-5.3
//= type=test
//# If a response includes a Cache-Control header field with the max-age
//# directive (Section 5.2.2.1), a recipient MUST ignore the Expires
//# header field.  Likewise, if a response includes the s-maxage
//# directive (Section 5.2.2.10), a shared cache recipient MUST ignore
//# the Expires header field.
#[test]
fn max_age_and_s_maxage_ignore_conflicting_expires_header() {
    let now = httpdate_parse("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();

    for directive in ["max-age", "s-maxage"] {
        // Positive max-age / s-maxage ignores invalid ("0") and past Expires headers.
        for expired in ["0", "Thu, 01 Jan 2020 00:00:00 GMT"] {
            let mut headers = HeaderMap::new();
            headers.insert(CACHE_CONTROL, format!("{directive}=3600").parse().unwrap());
            headers.insert(EXPIRES, expired.parse().unwrap());

            let parsed = parse_cache_control(&headers);
            let (_, lifetime) = cache_timing(&headers, parsed.max_age, now);
            assert_eq!(
                lifetime,
                Some(Duration::from_secs(3600)),
                "{directive}=3600 must ignore Expires: {expired}"
            );

            let cache = HttpCache::new();
            let uri: Uri = "http://example.com/cc-ignores-past-expires"
                .parse()
                .unwrap();
            cache.store(
                &Method::GET,
                &uri,
                StatusCode::OK,
                &headers,
                &Bytes::from("fresh-body"),
                &HeaderMap::new(),
            );
            match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
                CacheLookup::Fresh(resp) => {
                    assert_eq!(resp.body, Bytes::from("fresh-body"));
                }
                _ => panic!("expected Fresh when {directive}=3600 overrides Expires: {expired}"),
            }
        }

        // Zero max-age / s-maxage ignores a far-future Expires header.
        let mut headers = HeaderMap::new();
        headers.insert(CACHE_CONTROL, format!("{directive}=0").parse().unwrap());
        headers.insert(EXPIRES, "Thu, 01 Jan 2099 00:00:00 GMT".parse().unwrap());

        let parsed = parse_cache_control(&headers);
        let (_, lifetime) = cache_timing(&headers, parsed.max_age, now);
        assert_eq!(
            lifetime,
            Some(Duration::ZERO),
            "{directive}=0 must ignore far-future Expires"
        );

        let cache = HttpCache::new();
        let uri: Uri = "http://example.com/cc-zero-ignores-future-expires"
            .parse()
            .unwrap();
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::from("stale-no-validator"),
            &HeaderMap::new(),
        );
        assert!(
            matches!(
                cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
                CacheLookup::Miss
            ),
            "{directive}=0 without validators must ignore future Expires and return Miss"
        );

        headers.insert(ETAG, "\"zero\"".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::from("stale-with-validator"),
            &HeaderMap::new(),
        );
        match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
            CacheLookup::Stale { validators, .. } => {
                assert_eq!(validators.etag.as_deref(), Some("\"zero\""));
            }
            _ => panic!("{directive}=0 with ETag must ignore future Expires and return Stale"),
        }
    }
}

//= references/rfc/rfc9111.txt#section-3.1
//= type=test
//# Header fields that are specific to the proxy that a cache uses
//# when forwarding a request MUST NOT be stored, unless the cache
//# incorporates the identity of the proxy into the cache key.
//# Effectively, this is limited to Proxy-Authenticate (Section 11.7.1
//# of [HTTP]), Proxy-Authentication-Info (Section 11.7.3 of [HTTP]),
//# and Proxy-Authorization (Section 11.7.2 of [HTTP]).
#[test]
fn store_strips_hop_by_hop_connection_nominated_and_proxy_headers() {
    use http::header::{
        CONNECTION, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRAILER, TRANSFER_ENCODING,
        UPGRADE,
    };

    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/sanitized".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    headers.insert(CONNECTION, "keep-alive, x-hop-custom".parse().unwrap());
    headers.insert("keep-alive", "timeout=5".parse().unwrap());
    headers.insert("x-hop-custom", "drop-me".parse().unwrap());
    headers.insert("proxy-connection", "keep-alive".parse().unwrap());
    headers.insert(TRANSFER_ENCODING, "chunked".parse().unwrap());
    headers.insert(UPGRADE, "h2c".parse().unwrap());
    headers.insert(TE, "trailers".parse().unwrap());
    headers.insert(TRAILER, "x-trailer".parse().unwrap());
    headers.insert(PROXY_AUTHENTICATE, "Basic realm=\"proxy\"".parse().unwrap());
    headers.insert(
        "proxy-authentication-info",
        "nextnonce=\"abc\"".parse().unwrap(),
    );
    headers.insert(PROXY_AUTHORIZATION, "Basic dXNlcjpwYXNz".parse().unwrap());
    headers.insert("x-unrecognized-keep", "preserved".parse().unwrap());

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from_static(b"payload"),
        &HeaderMap::new(),
    );

    let CacheLookup::Fresh(cached) = cache.lookup(&Method::GET, &uri, &HeaderMap::new()) else {
        panic!("expected fresh cache entry");
    };
    for forbidden in [
        "connection",
        "keep-alive",
        "x-hop-custom",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
        "trailer",
        "proxy-authenticate",
        "proxy-authentication-info",
        "proxy-authorization",
    ] {
        assert!(
            !cached.headers.contains_key(forbidden),
            "header `{forbidden}` must not be stored"
        );
    }
    assert_eq!(
        cached.headers.get("x-unrecognized-keep").unwrap(),
        "preserved"
    );
}

//= references/rfc/rfc9111.txt#section-3.2
//= type=test
//# When doing so, the cache MUST add each header field in the provided
//# response to the stored response, replacing field values that are
//# already present, with the following exceptions:
//
//= references/rfc/rfc9111.txt#section-4.3.4
//= type=test
//# For each stored response identified, the cache MUST update its header
//# fields with the header fields provided in the 304 (Not Modified)
//# response, as per Section 3.2.
#[test]
fn revalidate_304_merges_headers_freshens_store_and_enforces_exclusions() {
    use http::header::{
        CONNECTION, CONTENT_ENCODING, CONTENT_LANGUAGE, CONTENT_LENGTH, CONTENT_LOCATION,
        CONTENT_RANGE, DATE, PROXY_AUTHENTICATE,
    };

    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/freshen".parse().unwrap();
    let mut stored_headers = HeaderMap::new();
    stored_headers.insert(CACHE_CONTROL, "max-age=0, must-revalidate".parse().unwrap());
    stored_headers.insert(ETAG, "\"v1\"".parse().unwrap());
    stored_headers.insert(CONTENT_LENGTH, "16".parse().unwrap());
    stored_headers.insert(CONTENT_LANGUAGE, "en".parse().unwrap());
    stored_headers.insert(CONTENT_LOCATION, "/old".parse().unwrap());
    stored_headers.insert(AGE, "90".parse().unwrap());
    stored_headers.insert(DATE, "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap());
    stored_headers.append("x-multi", "old-1".parse().unwrap());
    stored_headers.append("x-multi", "old-2".parse().unwrap());
    stored_headers.insert("x-keep", "unchanged".parse().unwrap());

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &stored_headers,
        &Bytes::from_static(b"revalidated-body"),
        &HeaderMap::new(),
    );

    let CacheLookup::Stale { cached, .. } = cache.lookup(&Method::GET, &uri, &HeaderMap::new())
    else {
        panic!("expected stale entry before revalidation");
    };

    let mut not_modified = HeaderMap::new();
    not_modified.insert(ETAG, "\"v1\"".parse().unwrap());
    not_modified.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    not_modified.insert(CONTENT_LANGUAGE, "en-US".parse().unwrap());
    not_modified.insert(CONTENT_LOCATION, "/new".parse().unwrap());
    not_modified.insert("x-added", "from-304".parse().unwrap());
    not_modified.append("x-multi", "new-1".parse().unwrap());
    not_modified.append("x-multi", "new-2".parse().unwrap());
    // Must be excluded from update per RFC 9111 §3.1 and §3.2.
    not_modified.insert(CONTENT_LENGTH, "0".parse().unwrap());
    not_modified.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
    not_modified.insert(CONTENT_RANGE, "bytes 0-15/16".parse().unwrap());
    not_modified.insert(CONNECTION, "x-304-hop".parse().unwrap());
    not_modified.insert("x-304-hop", "drop".parse().unwrap());
    not_modified.insert(PROXY_AUTHENTICATE, "Basic realm=\"p\"".parse().unwrap());

    let updated = cache.revalidate(&Method::GET, &uri, cached, &not_modified, &HeaderMap::new());
    let resp = updated.into_http_response_with_at(cache.now(), |body| body);

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[CACHE_CONTROL], "max-age=3600");
    assert_eq!(resp.headers()[CONTENT_LANGUAGE], "en-US");
    assert_eq!(resp.headers()[CONTENT_LOCATION], "/new");
    assert_eq!(resp.headers()["x-added"], "from-304");
    assert_eq!(resp.headers()["x-keep"], "unchanged");
    let multi: Vec<&str> = resp
        .headers()
        .get_all("x-multi")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(multi, vec!["new-1", "new-2"]);

    // Excluded headers must not overwrite or leak into the stored entry.
    assert_eq!(resp.headers()[CONTENT_LENGTH], "16");
    assert!(!resp.headers().contains_key(CONTENT_ENCODING));
    assert!(!resp.headers().contains_key(CONTENT_RANGE));
    assert!(!resp.headers().contains_key(CONNECTION));
    assert!(!resp.headers().contains_key("x-304-hop"));
    assert!(!resp.headers().contains_key(PROXY_AUTHENTICATE));

    // Stale Age (90) and old Date (1994) must not bleed into the freshened entry.
    let age_secs: u64 = resp.headers()[AGE].to_str().unwrap().parse().unwrap();
    assert!(
        age_secs < 5,
        "freshened entry should reset Age instead of inheriting stale 90s/1994 Date, got {age_secs}"
    );

    // Subsequent lookup must now be Fresh directly from the updated CacheStore.
    let CacheLookup::Fresh(fresh) = cache.lookup(&Method::GET, &uri, &HeaderMap::new()) else {
        panic!("expected freshened entry to be Fresh on subsequent lookup");
    };
    assert_eq!(fresh.headers[CONTENT_LANGUAGE], "en-US");
    assert_eq!(fresh.headers["x-added"], "from-304");
    assert_eq!(fresh.headers[CONTENT_LENGTH], "16");
}

//= references/rfc/rfc9111.txt#section-4.3.4
//= type=test
//# If the new response contains one or more "strong validators" (see
//# Section 8.8.1 of [HTTP]), then each of those strong validators
//# identifies a selected representation for update.  All the stored
//# responses in the initial set with one of those same strong
//# validators are identified for update.  If none of the initial set
//# contains at least one of the same strong validators, then the
//# cache MUST NOT use the new response to update any stored
//# responses.
#[test]
fn revalidate_304_enforces_validator_matching_rules() {
    let uri: Uri = "http://example.com/validators".parse().unwrap();

    // 1. Mismatched strong ETag must not update stored entry.
    {
        let cache = HttpCache::new();
        let mut stored = HeaderMap::new();
        stored.insert(CACHE_CONTROL, "max-age=0, must-revalidate".parse().unwrap());
        stored.insert(ETAG, "\"v1\"".parse().unwrap());
        stored.insert("x-ver", "1".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &stored,
            &Bytes::from_static(b"body"),
            &HeaderMap::new(),
        );
        let CacheLookup::Stale { cached, .. } = cache.lookup(&Method::GET, &uri, &HeaderMap::new())
        else {
            panic!("expected stale");
        };
        let mut mismatch = HeaderMap::new();
        mismatch.insert(ETAG, "\"v2\"".parse().unwrap());
        mismatch.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
        mismatch.insert("x-ver", "2".parse().unwrap());

        let returned = cache.revalidate(&Method::GET, &uri, cached, &mismatch, &HeaderMap::new());
        assert_eq!(returned.headers["x-ver"], "1");
        let CacheLookup::Stale { cached: after, .. } =
            cache.lookup(&Method::GET, &uri, &HeaderMap::new())
        else {
            panic!("mismatched strong ETag must not freshen stored entry");
        };
        assert_eq!(after.headers["x-ver"], "1");
    }

    // 2. Strong 304 ETag must not match a weak stored ETag (RFC 9110 §8.8.3.2).
    {
        let cache = HttpCache::new();
        let mut stored = HeaderMap::new();
        stored.insert(CACHE_CONTROL, "max-age=0".parse().unwrap());
        stored.insert(ETAG, "W/\"v1\"".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &stored,
            &Bytes::from_static(b"body"),
            &HeaderMap::new(),
        );
        let CacheLookup::Stale { cached, .. } = cache.lookup(&Method::GET, &uri, &HeaderMap::new())
        else {
            panic!("expected stale");
        };
        let mut strong_304 = HeaderMap::new();
        strong_304.insert(ETAG, "\"v1\"".parse().unwrap());
        strong_304.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());

        let _ = cache.revalidate(&Method::GET, &uri, cached, &strong_304, &HeaderMap::new());
        assert!(
            matches!(
                cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
                CacheLookup::Stale { .. }
            ),
            "strong 304 ETag must not freshen a weak stored ETag"
        );
    }

    // 3. Matching weak ETag and matching Last-Modified both freshen the stored entry.
    {
        let cache = HttpCache::new();
        let mut stored = HeaderMap::new();
        stored.insert(CACHE_CONTROL, "max-age=0".parse().unwrap());
        stored.insert(ETAG, "\"v1\"".parse().unwrap());
        stored.insert(
            LAST_MODIFIED,
            "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap(),
        );
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &stored,
            &Bytes::from_static(b"body"),
            &HeaderMap::new(),
        );
        let CacheLookup::Stale { cached, .. } = cache.lookup(&Method::GET, &uri, &HeaderMap::new())
        else {
            panic!("expected stale");
        };
        let mut weak_304 = HeaderMap::new();
        weak_304.insert(ETAG, "W/\"v1\"".parse().unwrap());
        weak_304.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
        let _ = cache.revalidate(&Method::GET, &uri, cached, &weak_304, &HeaderMap::new());
        assert!(matches!(
            cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
            CacheLookup::Fresh(_)
        ));
    }

    {
        let cache = HttpCache::new();
        let mut stored = HeaderMap::new();
        stored.insert(CACHE_CONTROL, "max-age=0".parse().unwrap());
        stored.insert(
            LAST_MODIFIED,
            "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap(),
        );
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &stored,
            &Bytes::from_static(b"body"),
            &HeaderMap::new(),
        );
        let CacheLookup::Stale { cached, .. } = cache.lookup(&Method::GET, &uri, &HeaderMap::new())
        else {
            panic!("expected stale");
        };
        let mut lm_304 = HeaderMap::new();
        lm_304.insert(
            LAST_MODIFIED,
            "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap(),
        );
        lm_304.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
        let _ = cache.revalidate(&Method::GET, &uri, cached, &lm_304, &HeaderMap::new());
        assert!(matches!(
            cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
            CacheLookup::Fresh(_)
        ));
    }

    // 4. Validator-less 304 must not freshen a stored entry that carries a validator.
    {
        let cache = HttpCache::new();
        let mut stored = HeaderMap::new();
        stored.insert(CACHE_CONTROL, "max-age=0".parse().unwrap());
        stored.insert(ETAG, "\"v1\"".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &stored,
            &Bytes::from_static(b"body"),
            &HeaderMap::new(),
        );
        let CacheLookup::Stale { cached, .. } = cache.lookup(&Method::GET, &uri, &HeaderMap::new())
        else {
            panic!("expected stale");
        };
        let mut bare_304 = HeaderMap::new();
        bare_304.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
        let _ = cache.revalidate(&Method::GET, &uri, cached, &bare_304, &HeaderMap::new());
        assert!(
            matches!(
                cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
                CacheLookup::Stale { .. }
            ),
            "validator-less 304 must not freshen a validator-bearing stored entry"
        );
    }
}

#[test]
fn revalidate_304_evicts_entry_when_updated_to_no_store_or_private() {
    let uri: Uri = "http://example.com/evict".parse().unwrap();
    for directive in ["no-store", "private"] {
        let cache = HttpCache::new();
        let mut stored = HeaderMap::new();
        stored.insert(CACHE_CONTROL, "max-age=0".parse().unwrap());
        stored.insert(ETAG, "\"v1\"".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &stored,
            &Bytes::from_static(b"secret"),
            &HeaderMap::new(),
        );
        let CacheLookup::Stale { cached, .. } = cache.lookup(&Method::GET, &uri, &HeaderMap::new())
        else {
            panic!("expected stale");
        };
        let mut not_modified = HeaderMap::new();
        not_modified.insert(ETAG, "\"v1\"".parse().unwrap());
        not_modified.insert(CACHE_CONTROL, directive.parse().unwrap());

        let returned =
            cache.revalidate(&Method::GET, &uri, cached, &not_modified, &HeaderMap::new());
        assert_eq!(returned.headers[CACHE_CONTROL], directive);
        assert!(
            matches!(
                cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
                CacheLookup::Miss
            ),
            "304 with `{directive}` must evict the stored entry"
        );
    }
}

#[test]
fn into_http_response_overwrites_stale_age_header() {
    let mut headers = HeaderMap::new();
    headers.insert(AGE, "10".parse().unwrap());
    let cached = CachedResponse {
        status: StatusCode::OK,
        headers,
        body: Bytes::from_static(b"ok"),
        age: Duration::from_secs(42),
        captured_at: MonoTime::ZERO,
        staleness: Duration::ZERO,
    };
    let resp = cached.into_http_response_with_at(MonoTime::ZERO, |body| body);
    assert_eq!(resp.headers().get_all(AGE).iter().count(), 1);
    assert_eq!(resp.headers()[AGE], "42");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn into_http_response_send_and_local_modes_preserve_body_and_age() {
    use http_body_util::BodyExt;

    crate::runtime::fake::block_on(async {
        let make_cached = || CachedResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"cached body"),
            age: Duration::from_secs(7),
            captured_at: MonoTime::ZERO,
            staleness: Duration::ZERO,
        };

        let send_resp =
            make_cached().into_http_response_at::<crate::mode::SendMode>(MonoTime::ZERO);
        assert_eq!(send_resp.status(), StatusCode::OK);
        assert_eq!(send_resp.headers()[AGE], "7");
        let send_bytes = send_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&send_bytes[..], b"cached body");

        let local_resp =
            make_cached().into_http_response_at::<crate::mode::LocalMode>(MonoTime::ZERO);
        assert_eq!(local_resp.status(), StatusCode::OK);
        assert_eq!(local_resp.headers()[AGE], "7");
        let local_bytes = local_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&local_bytes[..], b"cached body");
    });
}

#[test]
fn cache_builder_config_store_and_debug() {
    let default_builder = HttpCacheBuilder::default();
    assert!(format!("{default_builder:?}").contains("in_memory_config"));
    let default_cache = default_builder.build();
    assert!(default_cache.is_system_clock());
    assert!(default_cache.is_empty());

    let builder = HttpCache::builder()
        .store(InMemoryCacheStore::new(8))
        .in_memory_config(CacheConfig { max_entries: 1 });
    assert!(format!("{builder:?}").contains("in_memory_config"));
    let cache = builder.build();
    assert!(cache.is_system_clock());
    assert!(cache.is_empty());
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=60".parse().unwrap());
    cache.store(
        &Method::GET,
        &"http://example.com/a".parse().unwrap(),
        StatusCode::OK,
        &headers,
        &Bytes::from_static(b"a"),
        &HeaderMap::new(),
    );
    cache.store(
        &Method::GET,
        &"http://example.com/b".parse().unwrap(),
        StatusCode::OK,
        &headers,
        &Bytes::from_static(b"b"),
        &HeaderMap::new(),
    );
    assert_eq!(
        cache.len(),
        1,
        "in_memory_config(max_entries: 1) must replace prior store"
    );

    let custom_builder = HttpCache::builder()
        .in_memory_config(CacheConfig { max_entries: 0 })
        .store(InMemoryCacheStore::new(8));
    assert!(format!("{custom_builder:?}").contains("<custom>"));
    let custom_cache = custom_builder.build();
    assert!(custom_cache.is_system_clock());
    custom_cache.store(
        &Method::GET,
        &"http://example.com/c".parse().unwrap(),
        StatusCode::OK,
        &headers,
        &Bytes::from_static(b"c"),
        &HeaderMap::new(),
    );
    assert_eq!(
        custom_cache.len(),
        1,
        "store(...) must replace prior in_memory_config(max_entries: 0)"
    );

    #[cfg(not(target_arch = "wasm32"))]
    {
        use crate::runtime::fake::FakeRuntime;

        let rt_cache = HttpCache::builder()
            .in_memory_config(CacheConfig { max_entries: 4 })
            .build_for_runtime::<FakeRuntime>();
        assert!(!rt_cache.is_system_clock());
        assert!(rt_cache.is_empty());
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn virtual_clock_controls_freshness_stale_windows_age_and_response_delay() {
    use crate::runtime::fake::FakeRuntime;

    // Constructing outside `FakeRuntime::enter` must not call `FakeRuntime::now()`.
    let runtime_cache = HttpCache::for_runtime::<FakeRuntime>();
    let system_cache = HttpCache::new();
    assert!(!runtime_cache.is_system_clock());
    assert!(system_cache.is_system_clock());

    FakeRuntime::enter(|rt| {
        // 1. System-clock cache entries stay on the process-global OS monotonic
        //    clock and are unaffected by `FakeRuntime` virtual advances.
        let wall_uri: Uri = "http://example.com/wall-stored".parse().unwrap();
        let mut wall_headers = HeaderMap::new();
        wall_headers.insert(CACHE_CONTROL, "max-age=60".parse().unwrap());
        system_cache.store(
            &Method::GET,
            &wall_uri,
            StatusCode::OK,
            &wall_headers,
            &Bytes::from_static(b"wall-stored"),
            &HeaderMap::new(),
        );

        rt.advance(Duration::from_secs(600));
        let system_clone = system_cache.clone();
        for handle in [&system_cache, &system_clone] {
            let CacheLookup::Fresh(wall_hit) =
                handle.lookup(&Method::GET, &wall_uri, &HeaderMap::new())
            else {
                panic!("SystemClock cache entry must remain fresh during FakeRuntime advance");
            };
            let wall_age: u64 = wall_hit
                .into_http_response_with_at(handle.now(), |b| b)
                .headers()[AGE]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!(
                wall_age < 5,
                "SystemClock entry age must reflect OS monotonic time, got {wall_age}s"
            );
        }

        // 2. Runtime-bound cache entries age strictly on `FakeRuntime`'s
        //    monotonic clock across clones, SWR, stale-if-error, and `Age`.
        let client_clone = runtime_cache.clone();
        let uri: Uri = "http://example.com/fake-stored".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            CACHE_CONTROL,
            "max-age=60, stale-while-revalidate=20, stale-if-error=30"
                .parse()
                .unwrap(),
        );
        headers.insert(ETAG, "\"v1\"".parse().unwrap());
        let t0 = runtime_cache.now();
        runtime_cache.store_at(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::from_static(b"fake-stored"),
            &HeaderMap::new(),
            CacheReceipt {
                request_at: t0,
                received_at: t0,
                received_wall: rt.unix_time(),
            },
        );

        rt.advance(Duration::from_secs(58));
        for handle in [&runtime_cache, &client_clone] {
            let CacheLookup::Fresh(cached) = handle.lookup(&Method::GET, &uri, &HeaderMap::new())
            else {
                panic!("expected fresh hit at 58s");
            };
            let resp = cached.into_http_response_with_at(handle.now(), |body| body);
            assert_eq!(resp.headers()[AGE], "58");
        }

        // At 75s: past max-age=60, still inside 20s stale-while-revalidate (15s <= 20s).
        //= references/rfc/rfc5861.txt#section-3
        //= type=test
        //# If delta-seconds passes without the cached entity being revalidated,
        //# it SHOULD NOT continue to be served stale, absent other information.
        rt.advance(Duration::from_secs(17));
        let CacheLookup::Fresh(swr_hit) =
            runtime_cache.lookup(&Method::GET, &uri, &HeaderMap::new())
        else {
            panic!("expected stale-while-revalidate hit at 75s");
        };
        assert_eq!(
            swr_hit
                .into_http_response_with_at(runtime_cache.now(), |b| b)
                .headers()[AGE],
            "75"
        );

        // At 85s: past SWR (25s stale > 20s), returns Stale with 30s stale-if-error.
        rt.advance(Duration::from_secs(10));
        let CacheLookup::Stale {
            cached,
            stale_if_error,
            ..
        } = runtime_cache.lookup(&Method::GET, &uri, &HeaderMap::new())
        else {
            panic!("expected stale entry at 85s");
        };
        let sie_window = stale_if_error.expect("stale-if-error duration");
        assert_eq!(sie_window, Duration::from_secs(30));

        // `within_stale_window_at` and `into_http_response_with_at` advance on FakeRuntime.
        //= references/rfc/rfc5861.txt#section-4
        //= type=test
        //# Its value indicates the upper limit to staleness; when the cached
        //# response is more stale than the indicated amount, the cached response
        //# SHOULD NOT be used to satisfy the request, absent other information.
        rt.advance(Duration::from_secs(4));
        assert!(cached.within_stale_window_at(sie_window, runtime_cache.now()));
        rt.advance(Duration::from_secs(2));
        assert!(!cached.within_stale_window_at(sie_window, runtime_cache.now()));
        let aged_resp = cached.into_http_response_with_at(runtime_cache.now(), |body| body);
        assert_eq!(aged_resp.headers()[AGE], "91");

        // 3. `response_delay` in `store_at` and `revalidate_at` measures virtual
        //    elapsed time on the cache's monotonic clock, and body-collection
        //    time after `received_at` / `received_wall` counts as resident time
        //    rather than inflating `response_delay` or shrinking `Expires`.
        let delay_uri: Uri = "http://example.com/response-delay".parse().unwrap();
        let req_start = runtime_cache.now();
        rt.advance(Duration::from_secs(7));
        let received_at = runtime_cache.now();
        // Align virtual wall clock with `2025-01-01T00:00:00Z` at header
        // receipt so advancing 4s moves `rt.unix_time()` to `00:00:04Z` on
        // both native and Miri.
        let fixed_received_wall = httpdate_parse("Wed, 01 Jan 2025 00:00:00 GMT").unwrap();
        rt.set_system_time(
            fixed_received_wall
                .to_system_time()
                .expect("2025 wall time"),
        );
        let received_wall = rt.unix_time();
        assert_eq!(received_wall, fixed_received_wall);
        // Simulate 4s spent collecting the body before `store_at` runs.
        rt.advance(Duration::from_secs(4));
        let mut delay_headers = HeaderMap::new();
        delay_headers.insert(CACHE_CONTROL, "max-age=20".parse().unwrap());
        delay_headers.insert(ETAG, "\"v2\"".parse().unwrap());
        runtime_cache.store_at(
            &Method::GET,
            &delay_uri,
            StatusCode::OK,
            &delay_headers,
            &Bytes::from_static(b"delayed"),
            &HeaderMap::new(),
            CacheReceipt {
                request_at: req_start,
                received_at,
                received_wall,
            },
        );
        let stored_entries = runtime_cache.inner.backend.get(&Method::GET, &delay_uri);
        assert_eq!(stored_entries.len(), 1);
        assert_eq!(
            stored_entries[0].initial_age,
            Duration::from_secs(7),
            "initial_age must equal header-receipt response_delay (7s), not body-end (11s)"
        );
        assert_eq!(
            stored_entries[0].received_at, received_at,
            "stored received_at must anchor at header receipt, not body completion"
        );

        let CacheLookup::Fresh(hit) =
            runtime_cache.lookup(&Method::GET, &delay_uri, &HeaderMap::new())
        else {
            panic!("expected fresh hit with response_delay(7s) + resident_time(4s) = 11s");
        };
        assert_eq!(
            hit.into_http_response_with_at(runtime_cache.now(), |b| b)
                .headers()[AGE],
            "11"
        );

        // Expires-only (no Date, no Cache-Control): sampling at header receipt
        // yields freshness_lifetime = (Expires - received_wall) = 13s,
        // initial_age = 7s, resident_time = 4s -> total Age = 11s < 13s (FRESH).
        // Sampling at body-end (`rt.unix_time() == 00:00:04Z`) would yield
        // freshness = 9s and initial_age = 11s (STALE).
        let expires_uri: Uri = "http://example.com/expires-only-receipt".parse().unwrap();
        let mut expires_headers = HeaderMap::new();
        expires_headers.insert(EXPIRES, "Wed, 01 Jan 2025 00:00:13 GMT".parse().unwrap());
        runtime_cache.store_at(
            &Method::GET,
            &expires_uri,
            StatusCode::OK,
            &expires_headers,
            &Bytes::from_static(b"expires-body"),
            &HeaderMap::new(),
            CacheReceipt {
                request_at: req_start,
                received_at,
                received_wall,
            },
        );
        let stored_expires = runtime_cache.inner.backend.get(&Method::GET, &expires_uri);
        assert_eq!(stored_expires.len(), 1);
        assert_eq!(stored_expires[0].max_age, Some(Duration::from_secs(13)));
        assert_eq!(stored_expires[0].initial_age, Duration::from_secs(7));
        assert_eq!(stored_expires[0].received_at, received_at);

        let CacheLookup::Fresh(expires_hit) =
            runtime_cache.lookup(&Method::GET, &expires_uri, &HeaderMap::new())
        else {
            panic!("Expires-only entry must be Fresh when anchored at header receipt");
        };
        assert_eq!(
            expires_hit
                .into_http_response_with_at(runtime_cache.now(), |b| b)
                .headers()[AGE],
            "11"
        );
        // Exact expiry boundary for Expires-only entry: +1s -> Age 12 (Fresh), +1s -> Age 13 (Miss).
        rt.advance(Duration::from_secs(1));
        let CacheLookup::Fresh(expires_hit_12) =
            runtime_cache.lookup(&Method::GET, &expires_uri, &HeaderMap::new())
        else {
            panic!("Expires-only entry must still be Fresh at Age 12 < 13");
        };
        assert_eq!(
            expires_hit_12
                .into_http_response_with_at(runtime_cache.now(), |b| b)
                .headers()[AGE],
            "12"
        );
        rt.advance(Duration::from_secs(1));
        assert!(matches!(
            runtime_cache.lookup(&Method::GET, &expires_uri, &HeaderMap::new()),
            CacheLookup::Miss
        ));

        // 2s have already elapsed since `delay_uri` was at Age 11 -> now at Age 13.
        rt.advance(Duration::from_secs(6));
        assert!(matches!(
            runtime_cache.lookup(&Method::GET, &delay_uri, &HeaderMap::new()),
            CacheLookup::Fresh(_)
        ));
        rt.advance(Duration::from_secs(1));
        let CacheLookup::Stale { cached, .. } =
            runtime_cache.lookup(&Method::GET, &delay_uri, &HeaderMap::new())
        else {
            panic!("expected stale entry once response_delay + resident_time reaches 20s");
        };

        // Mismatched 304 leaves cached entry intact and continues aging on the
        // single monotonic timeline.
        let reval_start = runtime_cache.now();
        rt.advance(Duration::from_secs(3));
        let mut wrong_304 = HeaderMap::new();
        wrong_304.insert(ETAG, "\"different\"".parse().unwrap());
        let unchanged = runtime_cache.revalidate_at(
            &Method::GET,
            &delay_uri,
            cached.clone(),
            &wrong_304,
            &HeaderMap::new(),
            CacheReceipt {
                request_at: reval_start,
                received_at: runtime_cache.now(),
                received_wall: rt.unix_time(),
            },
        );
        assert_eq!(
            unchanged
                .into_http_response_with_at(runtime_cache.now(), |b| b)
                .headers()[AGE],
            "23"
        );

        // Matching 304 refreshes the entry on the same timeline.
        let reval_start = runtime_cache.now();
        rt.advance(Duration::from_secs(4));
        let mut not_modified = HeaderMap::new();
        not_modified.insert(CACHE_CONTROL, "max-age=30".parse().unwrap());
        not_modified.insert(ETAG, "\"v2\"".parse().unwrap());
        let updated = runtime_cache.revalidate_at(
            &Method::GET,
            &delay_uri,
            cached,
            &not_modified,
            &HeaderMap::new(),
            CacheReceipt {
                request_at: reval_start,
                received_at: runtime_cache.now(),
                received_wall: rt.unix_time(),
            },
        );
        rt.advance(Duration::from_secs(5));
        let updated_resp = updated.into_http_response_with_at(runtime_cache.now(), |body| body);
        assert_eq!(updated_resp.headers()[AGE], "9");
    });
}

#[test]
fn equal_date_multi_variant_tie_breaks_by_smaller_resident_time() {
    use std::cell::Cell;

    use http::header::{ACCEPT_ENCODING, ACCEPT_LANGUAGE};

    thread_local! {
        static TIE_NOW: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
    }
    TIE_NOW.with(|c| c.set(MonoTime::ZERO));

    let store = InMemoryCacheStore::new(16);
    let uri: Uri = "http://example.com/multi-res-tie".parse().unwrap();
    let d_same = UnixTime::from_secs(1_735_689_600);

    let make_vary_entry = |vary_hdr: &'static str,
                           vary_pairs: Vec<(HeaderName, Vec<HeaderValue>)>,
                           body: &'static [u8],
                           received_at: MonoTime| {
        let mut headers = HeaderMap::new();
        headers.insert(VARY, vary_hdr.parse().unwrap());
        headers.insert(CACHE_CONTROL, "max-age=60".parse().unwrap());
        CacheEntry {
            status: StatusCode::OK,
            headers,
            body: Bytes::from_static(body),
            received_at,
            response_date: d_same,
            max_age: Some(Duration::from_secs(60)),
            etag: None,
            last_modified: None,
            no_cache: false,
            initial_age: Duration::ZERO,
            stale_while_revalidate: None,
            stale_if_error: None,
            request_vary_headers: vary_pairs,
        }
    };

    // Put the more recently received entry at idx=0 and the older entry at idx=1
    // to prove equal-Date tie-breaking compares resident time rather than Vec order.
    store.put(
        &Method::GET,
        &uri,
        make_vary_entry(
            "Accept-Encoding",
            vec![(ACCEPT_ENCODING, vec!["gzip".parse().unwrap()])],
            b"fresher-at-0",
            MonoTime::ZERO.plus(Duration::from_secs(15)),
        ),
    );
    store.put(
        &Method::GET,
        &uri,
        make_vary_entry(
            "Accept-Encoding, Accept-Language",
            vec![
                (ACCEPT_ENCODING, vec!["gzip".parse().unwrap()]),
                (ACCEPT_LANGUAGE, vec!["en".parse().unwrap()]),
            ],
            b"older-at-1",
            MonoTime::ZERO,
        ),
    );

    TIE_NOW.with(|c| c.set(MonoTime::ZERO.plus(Duration::from_secs(20))));
    let cache =
        HttpCache::with_store_and_clock(store, MonoClock::from_mono_fn(|| TIE_NOW.with(Cell::get)));

    let mut req = HeaderMap::new();
    req.insert(ACCEPT_ENCODING, "gzip".parse().unwrap());
    req.insert(ACCEPT_LANGUAGE, "en".parse().unwrap());

    let CacheLookup::Fresh(hit) = cache.lookup(&Method::GET, &uri, &req) else {
        panic!("expected fresh hit");
    };
    assert_eq!(hit.body, Bytes::from_static(b"fresher-at-0"));
    assert_eq!(
        hit.into_http_response_with_at(cache.now(), |b| b).headers()[AGE],
        "5"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn cache_date_and_expires_use_explicit_wall_time_while_resident_time_stays_monotonic() {
    use http::header::DATE;

    use crate::runtime::fake::FakeRuntime;

    FakeRuntime::enter(|rt| {
        let cache = HttpCache::for_runtime::<FakeRuntime>();

        // 2025-01-01T00:00:10Z (10 seconds after Date header below).
        let base_wall = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_689_610);
        rt.set_system_time(base_wall);

        let uri: Uri = "http://example.com/wall-clock-expires".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(DATE, "Wed, 01 Jan 2025 00:00:00 GMT".parse().unwrap());
        headers.insert(EXPIRES, "Wed, 01 Jan 2025 00:01:00 GMT".parse().unwrap());
        headers.insert(ETAG, "\"wall-v1\"".parse().unwrap());

        let t0 = cache.now();
        cache.store_at(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::from_static(b"wall-body"),
            &HeaderMap::new(),
            CacheReceipt {
                request_at: t0,
                received_at: t0,
                received_wall: rt.unix_time(),
            },
        );

        // Initial apparent_age = 10s, freshness_lifetime = 60s -> fresh with Age: 10.
        let CacheLookup::Fresh(hit) = cache.lookup(&Method::GET, &uri, &HeaderMap::new()) else {
            panic!("expected fresh hit from Date/Expires");
        };
        assert_eq!(
            hit.into_http_response_with_at(cache.now(), |b| b).headers()[AGE],
            "10"
        );

        // Jumping wall clock forward by 1 hour does NOT prematurely expire the
        // cached entry because resident_time advances on the monotonic clock.
        rt.advance_system_time(Duration::from_secs(3600));
        assert!(matches!(
            cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
            CacheLookup::Fresh(_)
        ));

        // Advancing monotonic time by 50s reaches total age 60s -> Stale.
        rt.advance(Duration::from_secs(50));
        let CacheLookup::Stale { cached, .. } = cache.lookup(&Method::GET, &uri, &HeaderMap::new())
        else {
            panic!("expected stale entry after 50s monotonic resident time");
        };

        // Revalidating at the new wall clock (2025-01-01T01:01:00Z) uses the
        // explicit received_wall to compute apparent_age on the 304 response.
        let mut not_modified = HeaderMap::new();
        not_modified.insert(ETAG, "\"wall-v1\"".parse().unwrap());
        not_modified.insert(DATE, "Wed, 01 Jan 2025 01:00:55 GMT".parse().unwrap());
        not_modified.insert(EXPIRES, "Wed, 01 Jan 2025 01:02:55 GMT".parse().unwrap());
        let reval_t = cache.now();
        let updated = cache.revalidate_at(
            &Method::GET,
            &uri,
            cached,
            &not_modified,
            &HeaderMap::new(),
            CacheReceipt {
                request_at: reval_t,
                received_at: reval_t,
                received_wall: rt.unix_time(),
            },
        );
        // 01:01:00 - 01:00:55 = 5s initial age (wall clock was 00:00:10 + 3600 + 50 = 01:01:00).
        assert_eq!(
            updated
                .into_http_response_with_at(cache.now(), |b| b)
                .headers()[AGE],
            "5"
        );
    });
}

#[cfg(all(not(target_arch = "wasm32"), not(miri), feature = "tokio"))]
#[test]
fn for_runtime_tokio_cache_advances_under_paused_clock() {
    use crate::runtime::TokioRuntime;

    let cache = HttpCache::for_runtime::<TokioRuntime>();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();

    rt.block_on(async {
        let uri: Uri = "http://example.com/tokio-paused".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(CACHE_CONTROL, "max-age=30".parse().unwrap());
        headers.insert(ETAG, "\"tok-v1\"".parse().unwrap());
        let now = cache.now();
        cache.store_at(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::from_static(b"paused"),
            &HeaderMap::new(),
            CacheReceipt {
                request_at: now,
                received_at: now,
                received_wall: UnixTime::from_secs(1_700_000_000),
            },
        );

        tokio::time::advance(Duration::from_secs(29)).await;
        let CacheLookup::Fresh(hit) = cache.lookup(&Method::GET, &uri, &HeaderMap::new()) else {
            panic!("expected fresh hit at 29s");
        };
        assert_eq!(
            hit.into_http_response_with_at(cache.now(), |b| b).headers()[AGE],
            "29"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
            CacheLookup::Stale { .. }
        ));
    });
}

#[test]
fn resolve_same_origin_invalidation_uri_rejects_control_chars_and_accepts_ows() {
    let base: Uri = "https://origin.example/items/1".parse().unwrap();

    for bad in [
        "/items/2\r\nX-Injected: 1",
        "/items/\t2",
        "/items/2\n",
        "/items/2\r",
        "/items/2\0",
        "/items/2\x7f",
        "\r\n/items/2",
        "https://ori\tgin.example/items/2",
    ] {
        assert!(
            resolve_same_origin_invalidation_uri(&base, bad).is_none(),
            "expected None for control-character reference {bad:?}"
        );
    }

    for valid in [
        " /items/2 ",
        "\t/items/2\t",
        " \thttps://origin.example/items/2\t ",
    ] {
        assert_eq!(
            resolve_same_origin_invalidation_uri(&base, valid),
            Some("https://origin.example/items/2".parse().unwrap()),
            "expected OWS-trimmed same-origin reference to resolve: {valid:?}"
        );
    }
}
