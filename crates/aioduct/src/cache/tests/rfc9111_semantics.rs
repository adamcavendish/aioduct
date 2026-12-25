use super::*;

use http::header::{
    ACCEPT, ACCEPT_ENCODING, ACCEPT_LANGUAGE, AUTHORIZATION, CONTENT_LOCATION, COOKIE, DATE,
    IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, IF_UNMODIFIED_SINCE, LOCATION,
};

//= references/rfc/rfc9111.txt#section-3
//= type=test
//# *  the request method is understood by the cache;
//
//= references/rfc/rfc9111.txt#section-3
//= type=test
//# *  the response status code is final (see Section 15 of [HTTP]);
//
//= references/rfc/rfc9111.txt#section-3.3
//= type=test
//# However, a cache MUST NOT
//# store incomplete or partial-content responses if it does not support
//# the Range and Content-Range header fields or if it does not
//# understand the range units used in those fields.
#[test]
fn store_requires_understood_method_final_status_and_rejects_partial_content() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());

    // Non-understood / unsafe methods are never stored.
    let custom_method = Method::from_bytes(b"PROPFIND").unwrap();
    for method in [
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::PATCH,
        Method::OPTIONS,
        custom_method,
    ] {
        cache.store(
            &method,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::from_static(b"body"),
            &HeaderMap::new(),
        );
        assert!(cache.is_empty(), "method {method} must not be stored");
    }

    // Non-final (1xx), 206 Partial Content, and 304 Not Modified responses are never stored.
    for status in [
        StatusCode::CONTINUE,
        StatusCode::SWITCHING_PROTOCOLS,
        StatusCode::EARLY_HINTS,
        StatusCode::PARTIAL_CONTENT,
        StatusCode::NOT_MODIFIED,
    ] {
        cache.store(
            &Method::GET,
            &uri,
            status,
            &headers,
            &Bytes::from_static(b"body"),
            &HeaderMap::new(),
        );
        assert!(cache.is_empty(), "status {status} must not be stored");
    }

    // Range requests are never stored as complete representations.
    let mut range_req = HeaderMap::new();
    range_req.insert(RANGE, "bytes=0-3".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from_static(b"body"),
        &range_req,
    );
    assert!(cache.is_empty(), "Range request must not populate cache");

    // Understood method (GET) + final cacheable status (200) stores cleanly.
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from_static(b"body"),
        &HeaderMap::new(),
    );
    assert_eq!(cache.len(), 1);
}

//= references/rfc/rfc9111.txt#section-3.1
//= type=test
//# Caches MUST include all received response header fields -- including
//# unrecognized ones -- when storing a response; this assures that new
//# HTTP header fields can be successfully deployed.
#[test]
fn store_preserves_unrecognized_response_headers() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/custom-headers".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    headers.insert("x-future-extension", "alpha".parse().unwrap());
    headers.append("x-multi-custom", "one".parse().unwrap());
    headers.append("x-multi-custom", "two".parse().unwrap());

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from_static(b"ok"),
        &HeaderMap::new(),
    );

    let CacheLookup::Fresh(cached) = cache.lookup(&Method::GET, &uri, &HeaderMap::new()) else {
        panic!("expected fresh cache entry");
    };
    assert_eq!(cached.headers["x-future-extension"], "alpha");
    let values: Vec<&str> = cached
        .headers
        .get_all("x-multi-custom")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(values, vec!["one", "two"]);
}

//= references/rfc/rfc9111.txt#section-5.2.1.5
//= type=test
//# The no-store request directive indicates that a cache MUST NOT store
//# any part of either this request or any response to it.
#[test]
fn request_no_store_prevents_storage_without_evicting_existing_entry() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/req-no-store".parse().unwrap();
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());

    let mut no_store_req = HeaderMap::new();
    no_store_req.insert(CACHE_CONTROL, "no-store".parse().unwrap());

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &resp_headers,
        &Bytes::from_static(b"sensitive"),
        &no_store_req,
    );
    assert!(cache.is_empty());

    // Populate normally, then verify a subsequent no-store request misses without evicting it.
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &resp_headers,
        &Bytes::from_static(b"public-body"),
        &HeaderMap::new(),
    );
    assert!(matches!(
        cache.lookup(&Method::GET, &uri, &no_store_req),
        CacheLookup::Miss
    ));
    let CacheLookup::Fresh(cached) = cache.lookup(&Method::GET, &uri, &HeaderMap::new()) else {
        panic!("existing entry should remain stored after a no-store request");
    };
    assert_eq!(cached.body, Bytes::from_static(b"public-body"));
}

//= references/rfc/rfc9111.txt#section-3.5
//= type=test
//# A shared cache MUST NOT use a cached response to a request with an
//# Authorization header field (Section 11.6.2 of [HTTP]) to satisfy any
//# subsequent request unless the response contains a Cache-Control field
//# with a response directive (Section 5.2.2) that allows it to be stored
//# by a shared cache, and the cache conforms to the requirements of that
//# directive for that response.
#[test]
fn shared_cache_authorization_storage_requires_explicit_directive() {
    let uri: Uri = "http://example.com/account".parse().unwrap();
    let mut auth_req = HeaderMap::new();
    auth_req.insert(AUTHORIZATION, "Bearer secret-token".parse().unwrap());

    // Directives that do NOT allow shared caching of authenticated responses.
    for control in [
        "max-age=3600",
        "proxy-revalidate, max-age=3600",
        "s-maxage=invalid, max-age=3600",
        "public, private, max-age=3600",
        "public, no-store, max-age=3600",
        "must-revalidate, private, max-age=3600",
    ] {
        let cache = HttpCache::new();
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(CACHE_CONTROL, control.parse().unwrap());
        assert!(
            !can_store_response(StatusCode::OK, &resp_headers, &auth_req),
            "can_store_response must reject Authorization + `{control}`"
        );
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &resp_headers,
            &Bytes::from_static(b"secret"),
            &auth_req,
        );
        assert!(
            cache.is_empty(),
            "shared cache must not store Authorization response with `{control}`"
        );
    }

    // Directives explicitly allowed by RFC 9111 §3.5: public, must-revalidate, s-maxage.
    for control in [
        "public, max-age=3600",
        "must-revalidate, max-age=3600",
        "s-maxage=3600",
    ] {
        let cache = HttpCache::new();
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(CACHE_CONTROL, control.parse().unwrap());
        assert!(
            can_store_response(StatusCode::OK, &resp_headers, &auth_req),
            "can_store_response should allow Authorization + `{control}`"
        );
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &resp_headers,
            &Bytes::from_static(b"shared-ok"),
            &auth_req,
        );
        match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
            CacheLookup::Fresh(resp) => assert_eq!(resp.body, Bytes::from_static(b"shared-ok")),
            _ => panic!("expected fresh hit for Authorization + `{control}`"),
        }
    }

    // Confirm must-revalidate and s-maxage still prohibit stale reuse after expiry.
    for control in [
        "must-revalidate, max-age=0, stale-if-error=600, stale-while-revalidate=600",
        "s-maxage=0, stale-if-error=600, stale-while-revalidate=600",
    ] {
        let cache = HttpCache::new();
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(CACHE_CONTROL, control.parse().unwrap());
        resp_headers.insert(ETAG, "\"auth-v1\"".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &resp_headers,
            &Bytes::from_static(b"must-reval"),
            &auth_req,
        );
        match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
            CacheLookup::Stale { stale_if_error, .. } => {
                assert_eq!(
                    stale_if_error, None,
                    "`{control}` must still prohibit stale fallback"
                );
            }
            _ => panic!("expected Stale requiring validation for `{control}`"),
        }
    }
}

//= references/rfc/rfc9111.txt#section-4
//= type=test
//# A cache MUST write through requests with methods that are unsafe
//# (Section 9.2.1 of [HTTP]) to the origin server; i.e., a cache is not
//# allowed to generate a reply to such a request before having forwarded
//# the request and having received a corresponding response.
#[test]
fn unsafe_methods_write_through_without_serving_cached_entry() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/write-through".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from_static(b"cached"),
        &HeaderMap::new(),
    );

    let custom_unsafe = Method::from_bytes(b"PURGE").unwrap();
    for method in [
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::PATCH,
        custom_unsafe,
    ] {
        assert!(
            matches!(
                cache.lookup(&method, &uri, &HeaderMap::new()),
                CacheLookup::Miss
            ),
            "unsafe method {method} must write through (CacheLookup::Miss)"
        );
    }
}

//= references/rfc/rfc9111.txt#section-4
//= type=test
//# When a stored response is used to satisfy a request without
//# validation, a cache MUST generate an Age header field (Section 5.1),
//# replacing any present in the response with a value equal to the
//# stored response's current_age; see Section 4.2.3.
//
//= references/rfc/rfc9111.txt#section-4.2.3
//= type=test
//# resident_time = now - response_time;
//# current_age = corrected_initial_age + resident_time;
#[test]
fn cached_response_generates_and_replaces_age_header_with_current_age() {
    let store = InMemoryCacheStore::new(16);
    let uri: Uri = "http://example.com/aged".parse().unwrap();
    let mut stored_headers = HeaderMap::new();
    stored_headers.append(AGE, "5".parse().unwrap());
    stored_headers.append(AGE, "9".parse().unwrap());

    let stored_at = Instant::now()
        .checked_sub(Duration::from_secs(7))
        .unwrap_or_else(Instant::now);
    let expected_resident = stored_at.elapsed().as_secs();

    store.put(
        &Method::GET,
        &uri,
        CacheEntry {
            status: StatusCode::OK,
            headers: stored_headers,
            body: Bytes::from_static(b"aged-body"),
            stored_at,
            clock: EntryClock::system_monotonic(),
            response_date: UnixTime::from_secs(1_700_000_000),
            max_age: Some(Duration::from_secs(3600)),
            etag: None,
            last_modified: None,
            no_cache: false,
            initial_age: Duration::from_secs(12),
            stale_while_revalidate: None,
            stale_if_error: None,
            request_vary_headers: Vec::new(),
        },
    );

    let cache = HttpCache::with_store(store);
    let CacheLookup::Fresh(cached) = cache.lookup(&Method::GET, &uri, &HeaderMap::new()) else {
        panic!("expected fresh cache hit");
    };
    let resp = cached.into_http_response_with(|body| body);
    assert_eq!(resp.headers().get_all(AGE).iter().count(), 1);
    let age_secs: u64 = resp.headers()[AGE].to_str().unwrap().parse().unwrap();
    assert!(
        age_secs >= 12 + expected_resident,
        "expected current_age >= initial_age (12) + resident_time ({expected_resident}), got {age_secs}"
    );
}

//= references/rfc/rfc9111.txt#section-4
//= type=test
//# When more than one suitable response is stored, a cache MUST use the
//# most recent one (as determined by the Date header field).
//
//= references/rfc/rfc9111.txt#section-4.1
//= type=test
//# When a cache has multiple stored responses
//# for a target URI and one or more omits the Vary header field, the
//# cache SHOULD choose the most recent (see Section 4.2.3) stored
//# response with a valid Vary field value.
#[test]
fn lookup_selects_most_recent_matching_response_by_date_and_prefers_vary() {
    let uri: Uri = "http://example.com/multi-match".parse().unwrap();

    // 1. Multiple matching Vary variants: choose the most recent by Date header.
    {
        let cache = HttpCache::new();
        let mut req = HeaderMap::new();
        req.insert(ACCEPT_ENCODING, "gzip".parse().unwrap());
        req.insert(ACCEPT_LANGUAGE, "en".parse().unwrap());

        let mut older_headers = HeaderMap::new();
        older_headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
        older_headers.insert(VARY, "Accept-Encoding".parse().unwrap());
        older_headers.insert(DATE, "Mon, 01 Jan 2024 00:00:00 GMT".parse().unwrap());
        // Keep older entry fresh despite historical Date by storing directly with controlled response_date.
        let older_date = httpdate_parse("Mon, 01 Jan 2024 00:00:00 GMT").unwrap();
        let newer_date = httpdate_parse("Mon, 01 Jan 2024 02:00:00 GMT").unwrap();
        let now = Instant::now();

        let store = InMemoryCacheStore::new(16);
        // Put newer first and older second to prove selection uses Date, not Vec order.
        store.put(
            &Method::GET,
            &uri,
            CacheEntry {
                status: StatusCode::OK,
                headers: {
                    let mut h = HeaderMap::new();
                    h.insert(VARY, "Accept-Encoding, Accept-Language".parse().unwrap());
                    h.insert(DATE, "Mon, 01 Jan 2024 02:00:00 GMT".parse().unwrap());
                    h
                },
                body: Bytes::from_static(b"newer-by-date"),
                stored_at: now,
                clock: EntryClock::system_monotonic(),
                response_date: newer_date,
                max_age: Some(Duration::from_secs(3600)),
                etag: None,
                last_modified: None,
                no_cache: false,
                initial_age: Duration::ZERO,
                stale_while_revalidate: None,
                stale_if_error: None,
                request_vary_headers: vec![
                    (ACCEPT_ENCODING, vec!["gzip".parse().unwrap()]),
                    (ACCEPT_LANGUAGE, vec!["en".parse().unwrap()]),
                ],
            },
        );
        store.put(
            &Method::GET,
            &uri,
            CacheEntry {
                status: StatusCode::OK,
                headers: older_headers,
                body: Bytes::from_static(b"older-by-date"),
                stored_at: now,
                clock: EntryClock::system_monotonic(),
                response_date: older_date,
                max_age: Some(Duration::from_secs(3600)),
                etag: None,
                last_modified: None,
                no_cache: false,
                initial_age: Duration::ZERO,
                stale_while_revalidate: None,
                stale_if_error: None,
                request_vary_headers: vec![(ACCEPT_ENCODING, vec!["gzip".parse().unwrap()])],
            },
        );

        let cache_with_store = HttpCache::with_store(store);
        let CacheLookup::Fresh(resp) = cache_with_store.lookup(&Method::GET, &uri, &req) else {
            panic!("expected fresh match");
        };
        assert_eq!(resp.body, Bytes::from_static(b"newer-by-date"));
        drop(cache);
    }

    // 2. When one stored response omits Vary and another has a matching Vary, prefer the valid Vary response.
    {
        let cache = HttpCache::new();
        let mut default_headers = HeaderMap::new();
        default_headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &default_headers,
            &Bytes::from_static(b"no-vary-default"),
            &HeaderMap::new(),
        );

        let mut vary_headers = HeaderMap::new();
        vary_headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
        vary_headers.insert(VARY, "Accept-Language".parse().unwrap());
        let mut en_req = HeaderMap::new();
        en_req.insert(ACCEPT_LANGUAGE, "en-US".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &vary_headers,
            &Bytes::from_static(b"vary-en-us"),
            &en_req,
        );

        let CacheLookup::Fresh(resp) = cache.lookup(&Method::GET, &uri, &en_req) else {
            panic!("expected fresh hit");
        };
        assert_eq!(resp.body, Bytes::from_static(b"vary-en-us"));
    }
}

//= references/rfc/rfc9111.txt#section-4.1
//= type=test
//# When a cache receives a request that can be satisfied by a stored
//# response and that stored response contains a Vary header field
//# (Section 12.5.5 of [HTTP]), the cache MUST NOT use that stored
//# response without revalidation unless all the presented request header
//# fields nominated by that Vary field value match those fields in the
//# original request (i.e., the request that caused the cached response
//# to be stored).
//
//= references/rfc/rfc9111.txt#section-4.1
//= type=test
//# If (after any normalization that might take place) a header field is
//# absent from a request, it can only match another request if it is
//# also absent there.
#[test]
fn vary_normalizes_multiple_lines_ows_case_insensitive_names_and_absent_vs_empty() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/vary-norm".parse().unwrap();

    // Case-insensitive Vary field names deduplicate across multiple Vary lines.
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    resp_headers.append(VARY, "ACCEPT-ENCODING".parse().unwrap());
    resp_headers.append(VARY, "accept-encoding, Cookie, X-Custom".parse().unwrap());

    // Store with two Accept-Encoding lines, two Cookie lines, OWS, and absent X-Custom.
    let mut req1 = HeaderMap::new();
    req1.append(ACCEPT_ENCODING, " gzip ".parse().unwrap());
    req1.append(ACCEPT_ENCODING, "\tbr\t".parse().unwrap());
    req1.append(COOKIE, "a=1".parse().unwrap());
    req1.append(COOKIE, "b=2".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &resp_headers,
        &Bytes::from_static(b"normalized-hit"),
        &req1,
    );

    // Lookup with combined comma-list Accept-Encoding (varying OWS), combined Cookie, absent X-Custom -> Fresh.
    let mut req2 = HeaderMap::new();
    req2.insert(ACCEPT_ENCODING, "gzip,br".parse().unwrap());
    req2.insert(COOKIE, "a=1; b=2".parse().unwrap());
    match cache.lookup(&Method::GET, &uri, &req2) {
        CacheLookup::Fresh(resp) => assert_eq!(resp.body, Bytes::from_static(b"normalized-hit")),
        _ => panic!("equivalent normalized Vary headers must hit cache"),
    }

    // Re-storing an equivalent normalized key replaces the existing variant without duplicating.
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &resp_headers,
        &Bytes::from_static(b"normalized-replaced"),
        &req2,
    );
    assert_eq!(cache.len(), 1);
    match cache.lookup(&Method::GET, &uri, &req1) {
        CacheLookup::Fresh(resp) => {
            assert_eq!(resp.body, Bytes::from_static(b"normalized-replaced"));
        }
        _ => panic!("expected replaced normalized variant"),
    }

    // Absent X-Custom MUST NOT match a present empty X-Custom header ("").
    let mut req_empty_header = req2.clone();
    req_empty_header.insert("x-custom", "".parse().unwrap());
    assert!(
        matches!(
            cache.lookup(&Method::GET, &uri, &req_empty_header),
            CacheLookup::Miss
        ),
        "absent Vary field must not match a present empty header field"
    );

    // Quoted comma whitespace inside Accept parameter is preserved rather than collapsed.
    let accept_uri: Uri = "http://example.com/vary-accept-quoted".parse().unwrap();
    let mut accept_resp = HeaderMap::new();
    accept_resp.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    accept_resp.insert(VARY, "Accept".parse().unwrap());
    let mut accept_req1 = HeaderMap::new();
    accept_req1.insert(
        ACCEPT,
        r#"text/html; p="a,  b", application/json"#.parse().unwrap(),
    );
    cache.store(
        &Method::GET,
        &accept_uri,
        StatusCode::OK,
        &accept_resp,
        &Bytes::from_static(b"quoted"),
        &accept_req1,
    );
    let mut accept_req_diff_quote = HeaderMap::new();
    accept_req_diff_quote.insert(
        ACCEPT,
        r#"text/html; p="a, b", application/json"#.parse().unwrap(),
    );
    assert!(matches!(
        cache.lookup(&Method::GET, &accept_uri, &accept_req_diff_quote),
        CacheLookup::Miss
    ));
}

//= references/rfc/rfc9111.txt#section-4.1
//= type=test
//# A stored response with a Vary header field value containing a member
//# "*" always fails to match.
#[test]
fn vary_star_is_rejected_on_store_and_fails_match_in_custom_store() {
    let uri: Uri = "http://example.com/vary-star-member".parse().unwrap();

    for vary_value in ["*", "Accept-Encoding, *", " * , Accept-Language"] {
        let cache = HttpCache::new();
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
        resp_headers.insert(VARY, vary_value.parse().unwrap());
        assert!(!is_response_cacheable(StatusCode::OK, &resp_headers));
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &resp_headers,
            &Bytes::from_static(b"never"),
            &HeaderMap::new(),
        );
        assert!(cache.is_empty(), "Vary: {vary_value} must not be stored");
    }

    // Even if a custom store returns a pre-populated entry carrying Vary: *, lookup MUST miss.
    let store = InMemoryCacheStore::new(16);
    let mut headers = HeaderMap::new();
    headers.insert(VARY, "Accept-Encoding, *".parse().unwrap());
    store.put(
        &Method::GET,
        &uri,
        CacheEntry {
            status: StatusCode::OK,
            headers,
            body: Bytes::from_static(b"star-stored"),
            stored_at: Instant::now(),
            clock: EntryClock::system_monotonic(),
            response_date: UnixTime::from_secs(1_700_000_000),
            max_age: Some(Duration::from_secs(3600)),
            etag: None,
            last_modified: None,
            no_cache: false,
            initial_age: Duration::ZERO,
            stale_while_revalidate: None,
            stale_if_error: None,
            request_vary_headers: Vec::new(),
        },
    );
    let cache = HttpCache::with_store(store);
    assert!(matches!(
        cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
        CacheLookup::Miss
    ));
}

//= references/rfc/rfc9111.txt#section-4.2
//= type=test
//# response_is_fresh = (freshness_lifetime > current_age)
//
//= references/rfc/rfc9111.txt#section-4.2
//= type=test
//# A cache recipient MUST NOT allow local time zones to influence the
//# calculation or comparison of an age or expiration time.
//
//= references/rfc/rfc9111.txt#section-4.2.1
//= type=test
//# *  If the Expires response header field (Section 5.3) is present, use
//#    its value minus the value of the Date response header field (using
//#    the time the message was received if it is not present, as per
//#    Section 6.6.1 of [HTTP]), or
//
//= references/rfc/rfc9111.txt#section-4.2.2
//= type=test
//# A cache MUST NOT use heuristics to determine freshness when an
//# explicit expiration time is present in the stored response.
#[test]
fn freshness_strict_inequality_expires_minus_date_and_no_heuristics() {
    let now = httpdate_parse("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();

    // Exact boundary: freshness_lifetime == current_age is STALE (strict `>`), < is FRESH.
    let entry = CacheEntry {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: Bytes::new(),
        stored_at: Instant::now(),
        clock: EntryClock::system_monotonic(),
        response_date: now,
        max_age: Some(Duration::from_secs(60)),
        etag: None,
        last_modified: None,
        no_cache: false,
        initial_age: Duration::ZERO,
        stale_while_revalidate: None,
        stale_if_error: None,
        request_vary_headers: Vec::new(),
    };
    assert!(entry.staleness(Duration::from_secs(59)).is_none());
    assert_eq!(
        entry.staleness(Duration::from_secs(60)),
        Some(Duration::ZERO)
    );
    assert_eq!(
        entry.staleness(Duration::from_secs(61)),
        Some(Duration::from_secs(1))
    );

    // Expires - Date uses UTC Date header (cancelling clock skew) and falls back to receipt time when Date is absent.
    let mut with_date = HeaderMap::new();
    with_date.insert(DATE, "Sun, 06 Nov 1994 09:00:00 GMT".parse().unwrap());
    with_date.insert(EXPIRES, "Sun, 06 Nov 1994 09:02:00 GMT".parse().unwrap());
    let (age, lifetime) = cache_timing(&with_date, None, now);
    assert_eq!(age, Duration::ZERO);
    assert_eq!(lifetime, Some(Duration::from_secs(120)));

    let mut without_date = HeaderMap::new();
    without_date.insert(EXPIRES, "Sun, 06 Nov 1994 08:50:37 GMT".parse().unwrap());
    let (age, lifetime) = cache_timing(&without_date, None, now);
    assert_eq!(age, Duration::ZERO);
    assert_eq!(lifetime, Some(Duration::from_secs(60)));

    // Non-GMT timezone abbreviation (e.g. EST/UTC) is rejected rather than interpreted via local timezone.
    let mut bad_tz = HeaderMap::new();
    bad_tz.insert(EXPIRES, "Sun, 06 Nov 1994 08:50:37 EST".parse().unwrap());
    assert_eq!(cache_timing(&bad_tz, None, now).1, None);

    // Explicit expiration (Expires == Date -> 0s) MUST NOT be overridden by Last-Modified heuristics.
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/no-heuristic-override".parse().unwrap();
    let mut explicit_expired = HeaderMap::new();
    explicit_expired.insert(DATE, "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap());
    explicit_expired.insert(EXPIRES, "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap());
    explicit_expired.insert(
        LAST_MODIFIED,
        "Mon, 01 Jan 1990 00:00:00 GMT".parse().unwrap(),
    );
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &explicit_expired,
        &Bytes::from_static(b"expired"),
        &HeaderMap::new(),
    );
    assert!(matches!(
        cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
        CacheLookup::Stale { .. }
    ));
}

//= references/rfc/rfc9111.txt#section-4.2.3
//= type=test
//# apparent_age = max(0, response_time - date_value);
//
//= references/rfc/rfc9111.txt#section-4.2.3
//= type=test
//# A cache MUST
//# interpret this value relative to the time the request was
//# initiated, not the time that the response was received.
#[test]
fn age_calculation_accounts_for_apparent_age_and_request_response_delay() {
    let now = httpdate_parse("Sun, 06 Nov 1994 08:49:47 GMT").unwrap();

    // 1. apparent_age = max(0, response_time - date_value): positive vs negative (clamped to 0).
    let mut past_date = HeaderMap::new();
    past_date.insert(DATE, "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap());
    let (age, _) = cache_timing_with_receipt(&past_date, &past_date, None, now, Duration::ZERO);
    assert_eq!(age, Duration::from_secs(10));

    let mut future_date = HeaderMap::new();
    future_date.insert(DATE, "Sun, 06 Nov 1994 08:55:00 GMT".parse().unwrap());
    let (age, _) = cache_timing_with_receipt(&future_date, &future_date, None, now, Duration::ZERO);
    assert_eq!(age, Duration::ZERO);

    // 2. corrected_age_value = age_value + response_delay; corrected_initial_age = max(apparent_age, corrected_age_value).
    let mut with_age = HeaderMap::new();
    with_age.insert(DATE, "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap());
    with_age.insert(AGE, "8".parse().unwrap());
    let (age, _) =
        cache_timing_with_receipt(&with_age, &with_age, None, now, Duration::from_secs(5));
    assert_eq!(
        age,
        Duration::from_secs(13),
        "corrected_age_value (8 + 5) must beat apparent_age (10)"
    );

    // 3. End-to-end store_with_request_time accounts for response_delay so an entry
    // whose age_value + response_delay >= max-age is immediately stale.
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/slow-response".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=20".parse().unwrap());
    headers.insert(AGE, "15".parse().unwrap());
    headers.insert(ETAG, "\"delay-v1\"".parse().unwrap());
    let request_time = Instant::now()
        .checked_sub(Duration::from_secs(6))
        .unwrap_or_else(Instant::now);
    if request_time.elapsed() >= Duration::from_secs(6) {
        cache.store_with_request_time(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::from_static(b"delayed"),
            &HeaderMap::new(),
            request_time,
            UnixTime::from_secs(1_700_000_000),
        );
        assert!(
            matches!(
                cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
                CacheLookup::Stale { .. }
            ),
            "Age(15) + response_delay(>=6) >= max-age(20) must be Stale"
        );
    }
}

//= references/rfc/rfc9111.txt#section-5.1
//= type=test
//# Although it is defined as a singleton header field, a cache
//# encountering a message with a list-based Age field value SHOULD use
//# the first member of the field value, discarding subsequent ones.
//
//= references/rfc/rfc9111.txt#section-5.1
//= type=test
//# If the field value (after discarding additional members, as per
//# above) is invalid (e.g., it contains something other than a non-
//# negative integer), a cache SHOULD ignore the field.
#[test]
fn age_header_uses_first_list_member_and_ignores_invalid_values() {
    let now = httpdate_parse("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();

    // List-based Age uses first member, discarding subsequent ones.
    let mut list_age = HeaderMap::new();
    list_age.insert(AGE, " 25 , 900".parse().unwrap());
    assert_eq!(
        cache_timing(&list_age, None, now).0,
        Duration::from_secs(25)
    );

    // Multiple Age header lines use the first line's value.
    let mut multi_age = HeaderMap::new();
    multi_age.append(AGE, "\t42\t".parse().unwrap());
    multi_age.append(AGE, "999".parse().unwrap());
    assert_eq!(
        cache_timing(&multi_age, None, now).0,
        Duration::from_secs(42)
    );

    // Invalid first member values are ignored (treated as 0).
    for invalid in ["-5", "abc", "12.5", ", 30", "", "30s"] {
        let mut bad_age = HeaderMap::new();
        bad_age.insert(AGE, invalid.parse().unwrap());
        assert_eq!(
            cache_timing(&bad_age, None, now).0,
            Duration::ZERO,
            "invalid Age `{invalid}` should be ignored"
        );
    }
}

//= references/rfc/rfc9111.txt#section-4.3.1
//= type=test
//# *  MUST send the relevant entity tags (using If-Match, If-None-Match,
//#    or If-Range) if the entity tags were provided in the stored
//#    response(s) being validated.
//
//= references/rfc/rfc9111.txt#section-4.3.1
//= type=test
//# *  SHOULD send the Last-Modified value (using If-Modified-Since) if
//#    the request is not for a subrange, a single stored response is
//#    being validated, and that response contains a Last-Modified value.
//
//= references/rfc/rfc9111.txt#section-4.3.2
//= type=test
//# A cache MUST NOT evaluate conditional header fields that only apply
//# to an origin server, occur in a request with semantics that cannot be
//# satisfied with a cached response, or occur in a request with a target
//# resource for which it has no stored responses; such preconditions are
//# likely intended for some other (inbound) server.
#[test]
fn validation_sends_etag_and_last_modified_and_preserves_user_preconditions() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/conditional".parse().unwrap();
    let mut stored_headers = HeaderMap::new();
    stored_headers.insert(CACHE_CONTROL, "max-age=0".parse().unwrap());
    stored_headers.insert(ETAG, " \"etag-1\" ".parse().unwrap());
    stored_headers.insert(
        LAST_MODIFIED,
        "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap(),
    );
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &stored_headers,
        &Bytes::from_static(b"body"),
        &HeaderMap::new(),
    );

    // Unconditional lookup produces Stale with both validators, which populate both headers.
    let CacheLookup::Stale { validators, .. } = cache.lookup(&Method::GET, &uri, &HeaderMap::new())
    else {
        panic!("expected stale entry with validators");
    };
    let mut out_headers = HeaderMap::new();
    validators.apply_to_request(&mut out_headers);
    assert_eq!(out_headers[IF_NONE_MATCH], "\"etag-1\"");
    assert_eq!(
        out_headers[IF_MODIFIED_SINCE],
        "Sun, 06 Nov 1994 08:49:37 GMT"
    );

    // apply_to_request MUST NOT overwrite user-supplied conditional headers.
    let mut user_headers = HeaderMap::new();
    user_headers.insert(IF_NONE_MATCH, "\"user-etag\"".parse().unwrap());
    user_headers.insert(
        IF_MODIFIED_SINCE,
        "Mon, 01 Jan 2024 00:00:00 GMT".parse().unwrap(),
    );
    validators.apply_to_request(&mut user_headers);
    assert_eq!(user_headers[IF_NONE_MATCH], "\"user-etag\"");
    assert_eq!(
        user_headers[IF_MODIFIED_SINCE],
        "Mon, 01 Jan 2024 00:00:00 GMT"
    );

    // Store a fresh entry and verify caller-supplied conditional preconditions bypass cache lookup.
    let fresh_uri: Uri = "http://example.com/fresh-conditional".parse().unwrap();
    let mut fresh_headers = HeaderMap::new();
    fresh_headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    fresh_headers.insert(ETAG, "\"fresh-v1\"".parse().unwrap());
    cache.store(
        &Method::GET,
        &fresh_uri,
        StatusCode::OK,
        &fresh_headers,
        &Bytes::from_static(b"fresh"),
        &HeaderMap::new(),
    );
    for (name, val) in [
        (IF_MATCH, "\"fresh-v1\""),
        (IF_UNMODIFIED_SINCE, "Sun, 06 Nov 1994 08:49:37 GMT"),
        (IF_NONE_MATCH, "\"fresh-v1\""),
        (IF_MODIFIED_SINCE, "Sun, 06 Nov 1994 08:49:37 GMT"),
        (IF_RANGE, "\"fresh-v1\""),
    ] {
        let mut cond_req = HeaderMap::new();
        cond_req.insert(name.clone(), val.parse().unwrap());
        assert!(
            matches!(
                cache.lookup(&Method::GET, &fresh_uri, &cond_req),
                CacheLookup::Miss
            ),
            "request with caller-supplied {name} must bypass cache and forward to origin"
        );
    }

    // Empty/OWS-only ETag with no-cache is not treated as a usable validator.
    let empty_val_uri: Uri = "http://example.com/empty-etag".parse().unwrap();
    let mut empty_etag = HeaderMap::new();
    empty_etag.insert(CACHE_CONTROL, "no-cache".parse().unwrap());
    empty_etag.insert(ETAG, "   ".parse().unwrap());
    cache.store(
        &Method::GET,
        &empty_val_uri,
        StatusCode::OK,
        &empty_etag,
        &Bytes::from_static(b"no-val"),
        &HeaderMap::new(),
    );
    assert!(matches!(
        cache.lookup(&Method::GET, &empty_val_uri, &HeaderMap::new()),
        CacheLookup::Miss
    ));
}

//= references/rfc/rfc9111.txt#section-4.4
//= type=test
//# A cache MUST invalidate the target URI (Section 7.1 of [HTTP]) when
//# it receives a non-error status code in response to an unsafe request
//# method (including methods whose safety is unknown).
//
//= references/rfc/rfc9111.txt#section-4.4
//= type=test
//# However, a cache MUST NOT trigger an
//# invalidation under these conditions if the origin (Section 4.3.1 of
//# [HTTP]) of the URI to be invalidated differs from that of the target
//# URI (Section 7.1 of [HTTP]).
#[test]
fn invalidation_triggers_on_non_error_unsafe_responses_and_respects_origin_boundary() {
    let target: Uri = "http://example.com/items".parse().unwrap();
    let same_origin_loc: Uri = "http://example.com/items/1".parse().unwrap();
    let same_origin_cloc: Uri = "http://example.com/items/latest".parse().unwrap();
    let diff_host: Uri = "http://other.example.com/items/1".parse().unwrap();
    let diff_scheme: Uri = "https://example.com/items/1".parse().unwrap();
    let diff_port: Uri = "http://example.com:8080/items/1".parse().unwrap();

    let mut fresh_headers = HeaderMap::new();
    fresh_headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());

    let populate = |cache: &HttpCache| {
        for uri in [
            &target,
            &same_origin_loc,
            &same_origin_cloc,
            &diff_host,
            &diff_scheme,
            &diff_port,
        ] {
            cache.store(
                &Method::GET,
                uri,
                StatusCode::OK,
                &fresh_headers,
                &Bytes::from_static(b"cached"),
                &HeaderMap::new(),
            );
            cache.store(
                &Method::HEAD,
                uri,
                StatusCode::OK,
                &fresh_headers,
                &Bytes::new(),
                &HeaderMap::new(),
            );
        }
    };

    // 1. Error responses (4xx, 5xx) and informational (1xx) MUST NOT invalidate.
    let cache = HttpCache::new();
    populate(&cache);
    let mut loc_headers = HeaderMap::new();
    loc_headers.insert(LOCATION, "/items/1".parse().unwrap());
    for status in [
        StatusCode::CONTINUE,
        StatusCode::BAD_REQUEST,
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::METHOD_NOT_ALLOWED,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        cache.invalidate(&Method::POST, &target, status, &loc_headers);
        assert!(
            matches!(
                cache.lookup(&Method::GET, &target, &HeaderMap::new()),
                CacheLookup::Fresh(_)
            ),
            "status {status} must not invalidate target URI"
        );
        assert!(
            matches!(
                cache.lookup(&Method::GET, &same_origin_loc, &HeaderMap::new()),
                CacheLookup::Fresh(_)
            ),
            "status {status} must not invalidate Location URI"
        );
    }

    // 2. Non-error (2xx/3xx) response to unsafe method (including unknown method) invalidates
    //    target URI plus same-origin Location & Content-Location, NEVER cross-origin URIs.
    let mut mixed_headers = HeaderMap::new();
    mixed_headers.append(LOCATION, "/items/1#section".parse().unwrap());
    mixed_headers.append(
        LOCATION,
        "http://other.example.com/items/1".parse().unwrap(),
    );
    mixed_headers.append(LOCATION, "https://example.com/items/1".parse().unwrap());
    mixed_headers.append(LOCATION, "http://example.com:8080/items/1".parse().unwrap());
    mixed_headers.append(
        CONTENT_LOCATION,
        "http://example.com/items/latest".parse().unwrap(),
    );
    mixed_headers.append(
        CONTENT_LOCATION,
        "//other.example.com/items/1".parse().unwrap(),
    );

    let unknown_method = Method::from_bytes(b"PURGE").unwrap();
    for (method, status) in [
        (Method::POST, StatusCode::CREATED),
        (Method::PUT, StatusCode::SEE_OTHER),
        (unknown_method, StatusCode::OK),
    ] {
        let cache = HttpCache::new();
        populate(&cache);
        cache.invalidate(&method, &target, status, &mixed_headers);

        // Target and same-origin Location/Content-Location MUST be invalidated (both GET and HEAD).
        for invalidated_uri in [&target, &same_origin_loc, &same_origin_cloc] {
            assert!(
                matches!(
                    cache.lookup(&Method::GET, invalidated_uri, &HeaderMap::new()),
                    CacheLookup::Miss
                ),
                "{method} {status} must invalidate GET {invalidated_uri}"
            );
            assert!(
                matches!(
                    cache.lookup(&Method::HEAD, invalidated_uri, &HeaderMap::new()),
                    CacheLookup::Miss
                ),
                "{method} {status} must invalidate HEAD {invalidated_uri}"
            );
        }

        // Cross-origin URIs (different host, scheme, or port) MUST NOT be invalidated.
        for preserved_uri in [&diff_host, &diff_scheme, &diff_port] {
            assert!(
                matches!(
                    cache.lookup(&Method::GET, preserved_uri, &HeaderMap::new()),
                    CacheLookup::Fresh(_)
                ),
                "{method} {status} must NOT invalidate cross-origin {preserved_uri}"
            );
        }
    }
}
