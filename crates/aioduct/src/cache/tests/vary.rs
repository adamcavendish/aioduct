use super::*;

#[test]
fn test_vary_matching_same_headers_hit() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/vary".parse().unwrap();
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    resp_headers.insert(http::header::VARY, "Accept-Encoding".parse().unwrap());

    let mut req_headers = HeaderMap::new();
    req_headers.insert(http::header::ACCEPT_ENCODING, "gzip".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &resp_headers,
        &Bytes::from("gzip-data"),
        &req_headers,
    );

    match cache.lookup(&Method::GET, &uri, &req_headers) {
        CacheLookup::Fresh(resp) => {
            assert_eq!(resp.body, Bytes::from("gzip-data"));
        }
        _ => panic!("same Vary headers should cache-hit"),
    }
}

#[test]
fn test_vary_matching_different_headers_miss() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/vary-miss".parse().unwrap();
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    resp_headers.insert(http::header::VARY, "Accept-Encoding".parse().unwrap());

    let mut stored_req = HeaderMap::new();
    stored_req.insert(http::header::ACCEPT_ENCODING, "gzip".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &resp_headers,
        &Bytes::from("gzip-data"),
        &stored_req,
    );

    let mut different_req = HeaderMap::new();
    different_req.insert(http::header::ACCEPT_ENCODING, "br".parse().unwrap());
    match cache.lookup(&Method::GET, &uri, &different_req) {
        CacheLookup::Miss => {}
        _ => panic!("different Vary header value should be a cache miss"),
    }
}

/// BUG(#136): Multiple Vary variants for the same URL should coexist in cache.
#[test]
fn test_vary_multiple_variants_stored() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    resp_headers.insert(http::header::VARY, "Accept-Encoding".parse().unwrap());

    // Store gzip variant
    let mut gzip_req = HeaderMap::new();
    gzip_req.insert(http::header::ACCEPT_ENCODING, "gzip".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &resp_headers,
        &Bytes::from("gzip-body"),
        &gzip_req,
    );

    // Store br variant — should NOT overwrite gzip variant
    let mut br_req = HeaderMap::new();
    br_req.insert(http::header::ACCEPT_ENCODING, "br".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &resp_headers,
        &Bytes::from("br-body"),
        &br_req,
    );

    // Both variants should be retrievable
    match cache.lookup(&Method::GET, &uri, &gzip_req) {
        CacheLookup::Fresh(resp) => {
            assert_eq!(
                resp.body,
                Bytes::from("gzip-body"),
                "gzip variant should still be cached"
            );
        }
        _ => panic!("gzip variant was overwritten by br variant"),
    }

    match cache.lookup(&Method::GET, &uri, &br_req) {
        CacheLookup::Fresh(resp) => {
            assert_eq!(resp.body, Bytes::from("br-body"));
        }
        _ => panic!("br variant should be cached"),
    }
}

#[test]
fn test_vary_star_always_misses() {
    let cache = HttpCache::new();
    let uri: Uri = "http://example.com/vary-star".parse().unwrap();
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    resp_headers.insert(http::header::VARY, "*".parse().unwrap());

    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &resp_headers,
        &Bytes::from("star"),
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Miss => {}
        _ => panic!("Vary: * should always miss"),
    }
}

#[test]
fn unresolved_host_cannot_use_existing_fresh_or_stale_variants() {
    for control in [
        "max-age=3600",
        "max-age=0, stale-if-error=600",
        "max-age=0, stale-while-revalidate=600",
    ] {
        let cache = HttpCache::new();
        let uri: Uri = "https://example.com/".parse().unwrap();
        let mut response_headers = HeaderMap::new();
        response_headers.insert(CACHE_CONTROL, control.parse().unwrap());
        response_headers.insert(http::header::VARY, "Host".parse().unwrap());
        response_headers.insert(http::header::ETAG, "\"variant\"".parse().unwrap());
        let mut request_headers = HeaderMap::new();
        request_headers.insert(http::header::HOST, "example.com".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &response_headers,
            &Bytes::from_static(b"host-present"),
            &request_headers,
        );

        // Model a previously stored pre-transport snapshot that incorrectly
        // recorded the automatic H1 Host as absent.
        let mut entry = cache.inner.backend.get(&Method::GET, &uri).pop().unwrap();
        cache.clear();
        entry.request_vary_headers = vec![(http::header::HOST, Vec::new())];
        cache.inner.backend.put(&Method::GET, &uri, entry);
        assert!(matches!(
            cache.lookup(&Method::GET, &uri, &HeaderMap::new()),
            CacheLookup::Miss
        ));
    }
}

#[test]
fn vary_matches_every_field_line_as_bytes() {
    let cache = HttpCache::new();
    let uri = "https://example.com/".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=60".parse().unwrap());
    headers.insert(http::header::VARY, "x-tag".parse().unwrap());
    let mut request = HeaderMap::new();
    request.append("x-tag", "first".parse().unwrap());
    request.append("x-tag", http::HeaderValue::from_bytes(b"\x80").unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::new(),
        &request,
    );
    assert!(matches!(
        cache.lookup(&Method::GET, &uri, &request),
        CacheLookup::Fresh(_)
    ));
    request.insert("x-tag", "first".parse().unwrap());
    assert!(matches!(
        cache.lookup(&Method::GET, &uri, &request),
        CacheLookup::Miss
    ));
    request.append("x-tag", http::HeaderValue::from_bytes(b"\x81").unwrap());
    assert!(matches!(
        cache.lookup(&Method::GET, &uri, &request),
        CacheLookup::Miss
    ));
}
