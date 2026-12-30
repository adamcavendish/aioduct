#![no_main]

use aioduct::__fuzz::cache_policy::{
    FuzzCacheLookup, FuzzHttpCache, can_store_request, can_store_response, has_conditional_headers,
    is_cacheable_method, is_cacheable_status, is_response_cacheable, is_unsafe_method,
    merge_revalidation_headers, resolve_same_origin_invalidation_uri, same_origin,
    vary_contains_star,
};
use arbitrary::Unstructured;
use bytes::Bytes;
use http::header::{
    ACCEPT, ACCEPT_ENCODING, ACCEPT_LANGUAGE, AUTHORIZATION, CACHE_CONTROL, CONNECTION,
    CONTENT_LOCATION, COOKIE, ETAG, EXPIRES, HOST, HeaderName, HeaderValue, IF_MATCH,
    IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, LOCATION, PROXY_AUTHORIZATION, RANGE,
    TRANSFER_ENCODING, VARY,
};
use http::{HeaderMap, Method, StatusCode, Uri};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;

const BASE_URIS: &[&str] = &[
    "http://example.com/a/b",
    "http://example.com:80/a/c",
    "http://example.com/items/1",
    "https://example.com/a/b",
    "https://example.com:443/a/c",
    "http://other.example/a/b",
    "http://[::1]:8080/x/y",
];

const METHODS: &[Method] = &[
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::DELETE,
    Method::PATCH,
    Method::OPTIONS,
    Method::TRACE,
];

const STATUSES: &[StatusCode] = &[
    StatusCode::OK,
    StatusCode::CREATED,
    StatusCode::NO_CONTENT,
    StatusCode::PARTIAL_CONTENT,
    StatusCode::MOVED_PERMANENTLY,
    StatusCode::FOUND,
    StatusCode::NOT_MODIFIED,
    StatusCode::PERMANENT_REDIRECT,
    StatusCode::BAD_REQUEST,
    StatusCode::NOT_FOUND,
    StatusCode::GONE,
    StatusCode::INTERNAL_SERVER_ERROR,
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_uri_and_vary(data);
    fuzz_structured_cache_machine(data);
});

fn fuzz_raw_uri_and_vary(data: &[u8]) {
    if let Ok(raw_ref) = std::str::from_utf8(data) {
        for base_str in BASE_URIS {
            let base: Uri = base_str.parse().expect("valid static base URI");
            if let Some(target) = resolve_same_origin_invalidation_uri(&base, raw_ref) {
                assert!(
                    same_origin(&base, &target),
                    "resolved invalidation URI {target} must share origin with {base}"
                );
                assert!(same_origin(&target, &base), "same_origin must be symmetric");
                assert!(
                    matches!(target.scheme_str(), Some("http" | "https")),
                    "invalidation URI must use http or https"
                );
                assert!(
                    !target.to_string().contains('#'),
                    "invalidation URI must strip fragment"
                );
            }
        }
    }

    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_bytes(data) {
        headers.append(VARY, val);
    }
    let has_star = vary_contains_star(&headers);
    if has_star {
        assert!(
            !is_response_cacheable(StatusCode::OK, &headers),
            "Vary: * response must never be cacheable"
        );
        assert!(
            !can_store_response(StatusCode::OK, &headers, &HeaderMap::new()),
            "Vary: * response must never be storable"
        );
    }

    // Non-UTF-8 Vary must conservatively fail closed as Vary: *.
    let mut non_utf8_vary = HeaderMap::new();
    non_utf8_vary.insert(
        VARY,
        HeaderValue::from_bytes(b"Accept-Encoding, \x80\xff").expect("valid HeaderValue"),
    );
    assert!(vary_contains_star(&non_utf8_vary));
    assert!(!is_response_cacheable(StatusCode::OK, &non_utf8_vary));
}

fn fuzz_structured_cache_machine(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let cache = FuzzHttpCache::with_capacity(16);

    let Ok(steps) = u.int_in_range(1..=20usize) else {
        return;
    };

    for _ in 0..steps {
        let Ok(op) = u.int_in_range(0..=6u8) else {
            break;
        };
        let Ok(uri_idx) = u.int_in_range(0..=BASE_URIS.len() - 1) else {
            break;
        };
        let uri: Uri = BASE_URIS[uri_idx].parse().expect("valid static URI");

        match op {
            0 => {
                // Store a response and check storage/auth/Vary invariants.
                let Ok(m_idx) = u.int_in_range(0..=METHODS.len() - 1) else {
                    break;
                };
                let method = &METHODS[m_idx];
                let Ok(s_idx) = u.int_in_range(0..=STATUSES.len() - 1) else {
                    break;
                };
                let status = STATUSES[s_idx];
                let Some(req_headers) = build_request_headers(&mut u) else {
                    break;
                };
                let Some(resp_headers) = build_response_headers(&mut u) else {
                    break;
                };
                let Ok(body_len) = u.int_in_range(0..=32usize) else {
                    break;
                };
                let Ok(body_bytes) = u.bytes(body_len) else {
                    break;
                };
                let body = Bytes::copy_from_slice(body_bytes);

                let auth_present = req_headers.contains_key(AUTHORIZATION);
                let can_store_resp = can_store_response(status, &resp_headers, &req_headers);
                if vary_contains_star(&resp_headers) || !is_cacheable_status(status) {
                    assert!(!can_store_resp);
                }
                if auth_present {
                    let cc = resp_headers
                        .get_all(CACHE_CONTROL)
                        .iter()
                        .filter_map(|v| v.to_str().ok())
                        .collect::<Vec<_>>()
                        .join(",")
                        .to_ascii_lowercase();
                    let allows_auth = cc.contains("public")
                        || cc.contains("must-revalidate")
                        || cc.contains("s-maxage");
                    if !allows_auth {
                        assert!(
                            !can_store_resp,
                            "authenticated request stored without public/must-revalidate/s-maxage"
                        );
                    }
                }

                cache.store(method, &uri, status, &resp_headers, &body, &req_headers);

                // If stored response had Vary: *, lookup on same URI+request must miss.
                if vary_contains_star(&resp_headers) {
                    let probe = cache.lookup(method, &uri, &HeaderMap::new());
                    if let FuzzCacheLookup::Fresh(hit)
                    | FuzzCacheLookup::Stale { cached: hit, .. } = probe
                    {
                        assert!(
                            !vary_contains_star(hit.headers()),
                            "lookup must never return a Vary: * entry"
                        );
                    }
                }
            }
            1 => {
                // Lookup and verify RFC 9111 §4 / §4.3.2 bypass invariants.
                let Ok(m_idx) = u.int_in_range(0..=METHODS.len() - 1) else {
                    break;
                };
                let method = &METHODS[m_idx];
                let Some(req_headers) = build_request_headers(&mut u) else {
                    break;
                };
                let must_miss = !is_cacheable_method(method)
                    || req_headers.contains_key(RANGE)
                    || has_conditional_headers(&req_headers);
                let result = cache.lookup(method, &uri, &req_headers);
                if must_miss {
                    assert!(
                        matches!(result, FuzzCacheLookup::Miss),
                        "unsafe/Range/conditional request must bypass cache"
                    );
                }
                if let FuzzCacheLookup::Stale {
                    validators, cached, ..
                } = result
                {
                    let mut cond = HeaderMap::new();
                    validators.apply_to_request(&mut cond);
                    if validators.etag().is_some() {
                        assert!(cond.contains_key(IF_NONE_MATCH));
                    }
                    if validators.last_modified().is_some() {
                        assert!(cond.contains_key(IF_MODIFIED_SINCE));
                    }
                    // Exercise 304 revalidation with arbitrary 304 headers.
                    if let Some(mut not_mod) = build_response_headers(&mut u) {
                        not_mod.insert(CONNECTION, HeaderValue::from_static("close"));
                        not_mod.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
                        not_mod.insert(
                            PROXY_AUTHORIZATION,
                            HeaderValue::from_static("Basic dGVzdA=="),
                        );
                        let merged = merge_revalidation_headers(cached.headers(), &not_mod);
                        assert!(!merged.contains_key(CONNECTION));
                        assert!(!merged.contains_key(TRANSFER_ENCODING));
                        assert!(!merged.contains_key(PROXY_AUTHORIZATION));
                        let updated =
                            cache.revalidate(method, &uri, cached, &not_mod, &req_headers);
                        assert!(!updated.headers().contains_key(CONNECTION));
                        assert!(!updated.headers().contains_key(TRANSFER_ENCODING));
                        assert!(!updated.headers().contains_key(PROXY_AUTHORIZATION));
                    }
                }
            }
            2 => {
                // Unsafe method invalidation + same-origin Location/Content-Location.
                let Ok(m_idx) = u.int_in_range(0..=METHODS.len() - 1) else {
                    break;
                };
                let method = &METHODS[m_idx];
                let Ok(s_idx) = u.int_in_range(0..=STATUSES.len() - 1) else {
                    break;
                };
                let status = STATUSES[s_idx];
                // Keep the probe outside BASE_URIS: a matching Vary variant can
                // otherwise take precedence over the freshly stored response.
                const CROSS_ORIGIN: &str = "http://probe.example/a/b";
                let cross_uri = Uri::from_static(CROSS_ORIGIN);
                assert!(!same_origin(&uri, &cross_uri));
                let mut inv_headers = HeaderMap::new();
                if let Ok(loc_choice) = u.int_in_range(0..=5u8) {
                    let loc = match loc_choice {
                        0 => "/a/c",
                        1 => "http://example.com:80/items/1#frag",
                        2 => CROSS_ORIGIN,
                        3 => "https://example.com/a/b",
                        4 => "../items/1",
                        _ => "http://other.example/a/b",
                    };
                    inv_headers.insert(LOCATION, HeaderValue::from_static(loc));
                }
                let content_location = match u.int_in_range(0..=2u8) {
                    Ok(1) => Some("/a/b"),
                    Ok(2) => Some(CROSS_ORIGIN),
                    _ => None,
                };
                if let Some(loc) = content_location {
                    inv_headers.insert(CONTENT_LOCATION, HeaderValue::from_static(loc));
                }

                let mut fresh_resp = HeaderMap::new();
                fresh_resp.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=600"));
                cache.store(
                    &Method::GET,
                    &cross_uri,
                    StatusCode::OK,
                    &fresh_resp,
                    &Bytes::from_static(b"cross"),
                    &HeaderMap::new(),
                );

                cache.invalidate(method, &uri, status, &inv_headers);

                if is_unsafe_method(method) && (status.is_success() || status.is_redirection()) {
                    assert!(
                        matches!(
                            cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
                            FuzzCacheLookup::Miss
                        ),
                        "unsafe {method} {status} must invalidate target GET entry"
                    );
                    assert!(
                        matches!(
                            cache.lookup(&Method::HEAD, &uri, &HeaderMap::new()),
                            FuzzCacheLookup::Miss
                        ),
                        "unsafe {method} {status} must invalidate target HEAD entry"
                    );
                }

                // Cross-origin entry must survive invalidation.
                assert!(
                    matches!(
                        cache.lookup(&Method::GET, &cross_uri, &HeaderMap::new()),
                        FuzzCacheLookup::Fresh(hit) if hit.body().as_ref() == b"cross"
                    ),
                    "invalidation on {uri} must never evict cross-origin {cross_uri}"
                );
            }
            3 => {
                // RFC 9111 §4.1 Vary normalization equivalence check (comma OWS & absent vs empty).
                let vary_uri: Uri = "http://example.com/vary-check".parse().expect("uri");
                let mut store_resp = HeaderMap::new();
                store_resp.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=600"));
                store_resp.insert(VARY, HeaderValue::from_static("Accept-Encoding, Cookie"));

                let mut store_req = HeaderMap::new();
                store_req.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, br"));
                store_req.append(COOKIE, HeaderValue::from_static("a=1"));
                store_req.append(COOKIE, HeaderValue::from_static("b=2"));

                cache.store(
                    &Method::GET,
                    &vary_uri,
                    StatusCode::OK,
                    &store_resp,
                    &Bytes::from_static(b"varied"),
                    &store_req,
                );

                // Equivalent OWS around commas in Accept-Encoding + joined Cookie must match.
                let mut equiv_req = HeaderMap::new();
                equiv_req.insert(ACCEPT_ENCODING, HeaderValue::from_static(" gzip ,  br\t"));
                equiv_req.insert(COOKIE, HeaderValue::from_static("a=1; b=2"));
                assert!(matches!(
                    cache.lookup(&Method::GET, &vary_uri, &equiv_req),
                    FuzzCacheLookup::Fresh(_)
                ));

                // Absent Accept-Encoding must NOT match stored non-absent header.
                let mut absent_req = HeaderMap::new();
                absent_req.insert(COOKIE, HeaderValue::from_static("a=1; b=2"));
                assert!(matches!(
                    cache.lookup(&Method::GET, &vary_uri, &absent_req),
                    FuzzCacheLookup::Miss
                ));

                // Empty Accept-Encoding must NOT match absent or "gzip, br".
                let mut empty_req = HeaderMap::new();
                empty_req.insert(ACCEPT_ENCODING, HeaderValue::from_static(""));
                empty_req.insert(COOKIE, HeaderValue::from_static("a=1; b=2"));
                assert!(matches!(
                    cache.lookup(&Method::GET, &vary_uri, &empty_req),
                    FuzzCacheLookup::Miss
                ));
            }
            4 => {
                // Verify unresolved Host under Vary: Host never yields a false hit.
                let host_uri: Uri = "http://example.com/vary-host".parse().expect("uri");
                let mut store_resp = HeaderMap::new();
                store_resp.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=600"));
                store_resp.insert(VARY, HeaderValue::from_static("Host"));
                cache.store(
                    &Method::GET,
                    &host_uri,
                    StatusCode::OK,
                    &store_resp,
                    &Bytes::from_static(b"host-v"),
                    &HeaderMap::new(),
                );
                assert!(matches!(
                    cache.lookup(&Method::GET, &host_uri, &HeaderMap::new()),
                    FuzzCacheLookup::Miss
                ));
            }
            5 => {
                // Exercise monotonic time advancement across freshness,
                // stale-while-revalidate, stale-if-error, response_delay, and
                // 304 revalidation on the cache's single MonoClock timeline.
                let timed_uri: Uri = "http://timed-cache.example/entry".parse().expect("uri");
                let has_etag = u.arbitrary::<bool>().unwrap_or(true);
                let delay_secs = u.int_in_range(0..=15u64).unwrap_or(0);
                let advance_secs = u.int_in_range(0..=120u64).unwrap_or(0);
                let mut timed_resp = HeaderMap::new();
                timed_resp.insert(
                    CACHE_CONTROL,
                    HeaderValue::from_static(
                        "max-age=30, stale-while-revalidate=15, stale-if-error=45",
                    ),
                );
                if has_etag {
                    timed_resp.insert(ETAG, HeaderValue::from_static("\"timed-v1\""));
                }
                cache.store_with_delay(
                    &Method::GET,
                    &timed_uri,
                    StatusCode::OK,
                    &timed_resp,
                    &Bytes::from_static(b"timed-body"),
                    &HeaderMap::new(),
                    std::time::Duration::from_secs(delay_secs),
                );
                cache.advance(std::time::Duration::from_secs(advance_secs));
                let total_age = delay_secs.saturating_add(advance_secs);
                match cache.lookup(&Method::GET, &timed_uri, &HeaderMap::new()) {
                    FuzzCacheLookup::Fresh(hit) => {
                        assert!(
                            total_age <= 45,
                            "Fresh/SWR hit must not exceed max-age(30) + swr(15), age={total_age}"
                        );
                        assert_eq!(hit.age_secs(), Some(total_age));
                    }
                    FuzzCacheLookup::Stale {
                        cached,
                        stale_if_error,
                        ..
                    } => {
                        assert!(
                            total_age > 45,
                            "Stale hit expected only past max-age(30) + swr(15), age={total_age}"
                        );
                        let sie = stale_if_error.expect("stale-if-error preserved");
                        assert_eq!(
                            cached.within_stale_window(sie),
                            total_age.saturating_sub(30) <= 45
                        );
                        assert_eq!(cached.age_secs(), Some(total_age));
                        if has_etag {
                            let mut wrong_304 = HeaderMap::new();
                            wrong_304.insert(ETAG, HeaderValue::from_static("\"timed-wrong\""));
                            wrong_304.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
                            let untouched = cache.revalidate(
                                &Method::GET,
                                &timed_uri,
                                cached,
                                &wrong_304,
                                &HeaderMap::new(),
                            );
                            assert_eq!(
                                untouched.age_secs(),
                                Some(total_age),
                                "mismatched-ETag 304 must preserve stale entry and age"
                            );
                            let FuzzCacheLookup::Stale {
                                cached: still_stale,
                                ..
                            } = cache.lookup(&Method::GET, &timed_uri, &HeaderMap::new())
                            else {
                                panic!("mismatched-ETag 304 must leave stored entry stale");
                            };

                            let reval_delay_secs = u.int_in_range(0..=5u64).unwrap_or(0);
                            let mut ok_304 = HeaderMap::new();
                            ok_304.insert(ETAG, HeaderValue::from_static("\"timed-v1\""));
                            ok_304.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
                            let updated = cache.revalidate_with_delay(
                                &Method::GET,
                                &timed_uri,
                                still_stale,
                                &ok_304,
                                &HeaderMap::new(),
                                std::time::Duration::from_secs(reval_delay_secs),
                            );
                            assert_eq!(updated.age_secs(), Some(reval_delay_secs));
                            assert!(matches!(
                                cache.lookup(&Method::GET, &timed_uri, &HeaderMap::new()),
                                FuzzCacheLookup::Fresh(_)
                            ));
                        }
                    }
                    FuzzCacheLookup::Miss => {
                        panic!("entry with stale-if-error=45 must never vanish into Miss");
                    }
                }
            }
            _ => {
                let len = cache.len();
                assert_eq!(cache.is_empty(), len == 0);
                assert!(!can_store_request(&Method::POST, &HeaderMap::new()));
            }
        }
    }
}

fn build_request_headers(u: &mut Unstructured<'_>) -> Option<HeaderMap> {
    let mut headers = HeaderMap::new();
    let count = u.int_in_range(0..=5usize).ok()?;
    for _ in 0..count {
        let kind = u.int_in_range(0..=9u8).ok()?;
        match kind {
            0 => {
                headers.append(ACCEPT_ENCODING, HeaderValue::from_static("gzip, br"));
            }
            1 => {
                headers.append(ACCEPT_ENCODING, HeaderValue::from_static("gzip ,  br"));
            }
            2 => {
                headers.append(
                    ACCEPT,
                    HeaderValue::from_static("text/html, */*;q=\"0.8, 1\""),
                );
            }
            3 => {
                headers.append(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US, en;q=0.9"));
            }
            4 => {
                headers.append(COOKIE, HeaderValue::from_static("s=1"));
            }
            5 => {
                headers.insert(HOST, HeaderValue::from_static("example.com"));
            }
            6 => {
                headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer tok"));
            }
            7 => {
                headers.insert(RANGE, HeaderValue::from_static("bytes=0-10"));
            }
            8 => {
                headers.insert(IF_MATCH, HeaderValue::from_static("\"v1\""));
            }
            _ => {
                let cc = match u.int_in_range(0..=2u8).ok()? {
                    0 => "no-cache",
                    1 => "no-store",
                    _ => "max-age=60",
                };
                headers.append(CACHE_CONTROL, HeaderValue::from_static(cc));
            }
        }
    }
    Some(headers)
}

fn build_response_headers(u: &mut Unstructured<'_>) -> Option<HeaderMap> {
    let mut headers = HeaderMap::new();
    let count = u.int_in_range(0..=5usize).ok()?;
    for _ in 0..count {
        let kind = u.int_in_range(0..=8u8).ok()?;
        match kind {
            0 => {
                let cc = match u.int_in_range(0..=8u8).ok()? {
                    0 => "max-age=300",
                    1 => "max-age=0",
                    2 => "no-cache",
                    3 => "no-store",
                    4 => "private, max-age=60",
                    5 => "public, max-age=60",
                    6 => "must-revalidate, max-age=60",
                    7 => "s-maxage=120",
                    _ => "max-age=0, stale-while-revalidate=60, stale-if-error=60",
                };
                headers.append(CACHE_CONTROL, HeaderValue::from_static(cc));
            }
            1 => {
                let vary = match u.int_in_range(0..=5u8).ok()? {
                    0 => "Accept-Encoding",
                    1 => "Accept-Encoding, Accept-Language",
                    2 => "Cookie",
                    3 => "Host",
                    4 => "*",
                    _ => "Accept, *",
                };
                headers.append(VARY, HeaderValue::from_static(vary));
            }
            2 => {
                headers.insert(ETAG, HeaderValue::from_static("\"v1\""));
            }
            3 => {
                headers.insert(
                    LAST_MODIFIED,
                    HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
                );
            }
            4 => {
                headers.insert(
                    EXPIRES,
                    HeaderValue::from_static("Tue, 01 Jan 2030 00:00:00 GMT"),
                );
            }
            5 => {
                headers.insert(
                    HeaderName::from_static("x-cache-tag"),
                    HeaderValue::from_static("tag-a"),
                );
            }
            6 => {
                headers.insert(ETAG, HeaderValue::from_static("W/\"v2\""));
            }
            7 => {
                headers.insert(EXPIRES, HeaderValue::from_static("0"));
            }
            _ => {
                let len = u.int_in_range(0..=24usize).ok()?;
                let raw = u.bytes(len).ok()?;
                if let Ok(val) = HeaderValue::from_bytes(raw) {
                    headers.append(VARY, val);
                }
            }
        }
    }
    Some(headers)
}
