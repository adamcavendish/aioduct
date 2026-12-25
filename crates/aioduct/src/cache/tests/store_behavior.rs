use super::*;

#[test]
fn test_custom_store() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingStore {
        inner: InMemoryCacheStore,
        put_count: Arc<AtomicUsize>,
    }

    impl CacheStore for CountingStore {
        fn get(&self, method: &Method, uri: &Uri) -> Vec<CacheEntry> {
            self.inner.get(method, uri)
        }

        fn put(&self, method: &Method, uri: &Uri, entry: CacheEntry) {
            self.put_count.fetch_add(1, Ordering::Relaxed);
            self.inner.put(method, uri, entry);
        }

        fn remove(&self, method: &Method, uri: &Uri) {
            self.inner.remove(method, uri);
        }

        fn clear(&self) {
            self.inner.clear();
        }

        fn len(&self) -> usize {
            self.inner.len()
        }
    }

    let put_count = Arc::new(AtomicUsize::new(0));
    let store = CountingStore {
        inner: InMemoryCacheStore::new(256),
        put_count: put_count.clone(),
    };
    let cache = HttpCache::with_store(store);

    let uri: Uri = "http://example.com/custom".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("custom"),
        &HeaderMap::new(),
    );

    assert_eq!(cache.len(), 1);
    assert_eq!(put_count.load(Ordering::Relaxed), 1);

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Fresh(resp) => {
            assert_eq!(resp.body, Bytes::from("custom"));
        }
        _ => panic!("expected fresh hit from custom store"),
    }
}

#[test]
fn test_in_memory_store_debug() {
    let store = InMemoryCacheStore::new(256);
    let dbg = format!("{store:?}");
    assert!(dbg.contains("InMemoryCacheStore"));
}

#[test]
fn test_in_memory_store_get_put_remove() {
    let store = InMemoryCacheStore::new(256);
    let uri: Uri = "http://example.com/a".parse().unwrap();

    assert!(store.get(&Method::GET, &uri).is_empty());
    assert!(store.is_empty());

    let entry = CacheEntry {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: Bytes::from("body"),
        stored_at: Instant::now(),
        clock: EntryClock::system_monotonic(),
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
    store.put(&Method::GET, &uri, entry);
    assert_eq!(store.len(), 1);
    assert!(!store.is_empty());

    let got = store.get(&Method::GET, &uri);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].body, Bytes::from("body"));

    store.remove(&Method::GET, &uri);
    assert!(store.get(&Method::GET, &uri).is_empty());
    assert_eq!(store.len(), 0);
}

#[test]
fn test_in_memory_store_clear() {
    let store = InMemoryCacheStore::new(256);
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=60".parse().unwrap());

    let cache = HttpCache::with_store(store);
    for i in 0..5 {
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
    assert_eq!(cache.len(), 5);
    cache.clear();
    assert!(cache.is_empty());
}

#[test]
fn test_in_memory_store_eviction_oldest() {
    let store = InMemoryCacheStore::new(2);

    let entry = |body: &str| CacheEntry {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: Bytes::from(body.to_owned()),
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
    };

    let uri_a: Uri = "http://example.com/a".parse().unwrap();
    let uri_b: Uri = "http://example.com/b".parse().unwrap();
    let uri_c: Uri = "http://example.com/c".parse().unwrap();

    store.put(&Method::GET, &uri_a, entry("a"));
    store.put(&Method::GET, &uri_b, entry("b"));
    assert_eq!(store.len(), 2);

    store.put(&Method::GET, &uri_c, entry("c"));
    assert_eq!(store.len(), 2);
    assert!(
        store.get(&Method::GET, &uri_a).is_empty(),
        "oldest entry (a) should be evicted"
    );
    assert!(!store.get(&Method::GET, &uri_b).is_empty());
    assert!(!store.get(&Method::GET, &uri_c).is_empty());
}

#[test]
fn test_in_memory_store_put_existing_key_no_eviction() {
    let store = InMemoryCacheStore::new(2);

    let entry = |body: &str| CacheEntry {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: Bytes::from(body.to_owned()),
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
    };

    let uri_a: Uri = "http://example.com/a".parse().unwrap();
    let uri_b: Uri = "http://example.com/b".parse().unwrap();

    store.put(&Method::GET, &uri_a, entry("a1"));
    store.put(&Method::GET, &uri_b, entry("b1"));

    store.put(&Method::GET, &uri_a, entry("a2"));
    assert_eq!(store.len(), 2);
    let got = store.get(&Method::GET, &uri_a);
    assert_eq!(got[0].body, Bytes::from("a2"));
}

#[test]
fn test_in_memory_store_separate_method_keys() {
    let store = InMemoryCacheStore::new(256);

    let entry = CacheEntry {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: Bytes::from("get-body"),
        stored_at: Instant::now(),
        clock: EntryClock::system_monotonic(),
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
    let head_entry = CacheEntry {
        body: Bytes::from("head-body"),
        ..entry.clone()
    };

    let uri: Uri = "http://example.com/x".parse().unwrap();
    store.put(&Method::GET, &uri, entry);
    store.put(&Method::HEAD, &uri, head_entry);
    assert_eq!(store.len(), 2);

    let get_val = store.get(&Method::GET, &uri);
    assert_eq!(get_val[0].body, Bytes::from("get-body"));
    let head_val = store.get(&Method::HEAD, &uri);
    assert_eq!(head_val[0].body, Bytes::from("head-body"));

    store.remove(&Method::GET, &uri);
    assert!(store.get(&Method::GET, &uri).is_empty());
    assert!(!store.get(&Method::HEAD, &uri).is_empty());
}

#[test]
fn test_custom_store_invalidate_calls_remove() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TrackingStore {
        inner: InMemoryCacheStore,
        remove_count: Arc<AtomicUsize>,
    }

    impl CacheStore for TrackingStore {
        fn get(&self, method: &Method, uri: &Uri) -> Vec<CacheEntry> {
            self.inner.get(method, uri)
        }

        fn put(&self, method: &Method, uri: &Uri, entry: CacheEntry) {
            self.inner.put(method, uri, entry);
        }

        fn remove(&self, method: &Method, uri: &Uri) {
            self.remove_count.fetch_add(1, Ordering::Relaxed);
            self.inner.remove(method, uri);
        }

        fn clear(&self) {
            self.inner.clear();
        }

        fn len(&self) -> usize {
            self.inner.len()
        }
    }

    let remove_count = Arc::new(AtomicUsize::new(0));
    let store = TrackingStore {
        inner: InMemoryCacheStore::new(256),
        remove_count: remove_count.clone(),
    };
    let cache = HttpCache::with_store(store);

    let uri: Uri = "http://example.com/res".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("data"),
        &HeaderMap::new(),
    );

    cache.invalidate(&Method::POST, &uri, StatusCode::OK, &HeaderMap::new());
    assert_eq!(
        remove_count.load(Ordering::Relaxed),
        2,
        "invalidate should call remove for GET and HEAD"
    );
}

#[test]
fn test_custom_store_clear_and_len() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FlagStore {
        inner: InMemoryCacheStore,
        cleared: Arc<AtomicBool>,
    }

    impl CacheStore for FlagStore {
        fn get(&self, method: &Method, uri: &Uri) -> Vec<CacheEntry> {
            self.inner.get(method, uri)
        }

        fn put(&self, method: &Method, uri: &Uri, entry: CacheEntry) {
            self.inner.put(method, uri, entry);
        }

        fn remove(&self, method: &Method, uri: &Uri) {
            self.inner.remove(method, uri);
        }

        fn clear(&self) {
            self.cleared.store(true, Ordering::Relaxed);
            self.inner.clear();
        }

        fn len(&self) -> usize {
            self.inner.len()
        }
    }

    let cleared = Arc::new(AtomicBool::new(false));
    let store = FlagStore {
        inner: InMemoryCacheStore::new(256),
        cleared: cleared.clone(),
    };
    let cache = HttpCache::with_store(store);

    let uri: Uri = "http://example.com/f".parse().unwrap();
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
    assert!(!cache.is_empty());

    cache.clear();
    assert!(cleared.load(Ordering::Relaxed));
    assert!(cache.is_empty());
}

#[test]
fn test_with_store_fresh_lookup_through_policy() {
    let store = InMemoryCacheStore::new(256);
    let cache = HttpCache::with_store(store);

    let uri: Uri = "http://example.com/ws".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("ws-data"),
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Fresh(resp) => {
            assert_eq!(resp.status, StatusCode::OK);
            assert_eq!(resp.body, Bytes::from("ws-data"));
        }
        _ => panic!("expected fresh hit via with_store"),
    }
}

#[test]
fn test_with_store_stale_revalidation() {
    let store = InMemoryCacheStore::new(256);
    let cache = HttpCache::with_store(store);

    let uri: Uri = "http://example.com/stale".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=0".parse().unwrap());
    headers.insert(ETAG, "\"custom-v1\"".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("old"),
        &HeaderMap::new(),
    );

    match cache.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Stale { validators, .. } => {
            assert_eq!(validators.etag.as_deref(), Some("\"custom-v1\""));
        }
        _ => panic!("expected stale with validators via custom store"),
    }
}

//= references/rfc/rfc9111.txt#section-5.2.2.5
//= type=test
//# The no-store response directive indicates that a cache MUST NOT store
//# any part of either the immediate request or the response and MUST NOT
//# use the response to satisfy any other request.
#[test]
fn test_with_store_no_store_directive_skips_put() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingStore {
        inner: InMemoryCacheStore,
        put_count: Arc<AtomicUsize>,
    }

    impl CacheStore for CountingStore {
        fn get(&self, method: &Method, uri: &Uri) -> Vec<CacheEntry> {
            self.inner.get(method, uri)
        }

        fn put(&self, method: &Method, uri: &Uri, entry: CacheEntry) {
            self.put_count.fetch_add(1, Ordering::Relaxed);
            self.inner.put(method, uri, entry);
        }

        fn remove(&self, method: &Method, uri: &Uri) {
            self.inner.remove(method, uri);
        }

        fn clear(&self) {
            self.inner.clear();
        }

        fn len(&self) -> usize {
            self.inner.len()
        }
    }

    let put_count = Arc::new(AtomicUsize::new(0));
    let store = CountingStore {
        inner: InMemoryCacheStore::new(256),
        put_count: put_count.clone(),
    };
    let cache = HttpCache::with_store(store);

    let uri: Uri = "http://example.com/ns".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "no-store".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("secret"),
        &HeaderMap::new(),
    );

    assert_eq!(put_count.load(Ordering::Relaxed), 0);
    assert!(cache.is_empty());
}

#[test]
fn test_with_store_clone_shares_backend() {
    let cache = HttpCache::with_store(InMemoryCacheStore::new(256));
    let cache2 = cache.clone();

    let uri: Uri = "http://example.com/shared".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
    cache.store(
        &Method::GET,
        &uri,
        StatusCode::OK,
        &headers,
        &Bytes::from("shared"),
        &HeaderMap::new(),
    );

    assert_eq!(cache2.len(), 1);
    match cache2.lookup(&Method::GET, &uri, &HeaderMap::new()) {
        CacheLookup::Fresh(resp) => {
            assert_eq!(resp.body, Bytes::from("shared"));
        }
        _ => panic!("cloned cache should see entries from original"),
    }
}

#[test]
fn test_in_memory_store_eviction_uses_insertion_order_across_clocks() {
    let store = InMemoryCacheStore::new(2);
    let base = Instant::now();
    let far_future = base + Duration::from_secs(10_000);

    let make_entry = |body: &str, stored_at: Instant, vary: Option<&str>| CacheEntry {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: Bytes::from(body.to_owned()),
        stored_at,
        clock: EntryClock::system_monotonic(),
        response_date: UnixTime::from_secs(1_700_000_000),
        max_age: Some(Duration::from_secs(3600)),
        etag: None,
        last_modified: None,
        no_cache: false,
        initial_age: Duration::ZERO,
        stale_while_revalidate: None,
        stale_if_error: None,
        request_vary_headers: vary
            .map(|v| vec![(http::header::ACCEPT_ENCODING, vec![v.parse().unwrap()])])
            .unwrap_or_default(),
    };

    let uri_first: Uri = "http://example.com/first-future-clock".parse().unwrap();
    let uri_second: Uri = "http://example.com/second-wall-clock".parse().unwrap();
    let uri_third: Uri = "http://example.com/third".parse().unwrap();

    // First entry has a far-future Instant (as from a virtual clock advanced ahead);
    // second entry has an earlier wall Instant. Eviction must still evict the first
    // inserted entry rather than comparing timestamps across clock domains.
    store.put(
        &Method::GET,
        &uri_first,
        make_entry("first", far_future, None),
    );
    store.put(&Method::GET, &uri_second, make_entry("second", base, None));
    store.put(&Method::GET, &uri_third, make_entry("third", base, None));

    assert_eq!(store.len(), 2);
    assert!(
        store.get(&Method::GET, &uri_first).is_empty(),
        "first inserted entry must be evicted regardless of its cross-clock stored_at"
    );
    assert!(!store.get(&Method::GET, &uri_second).is_empty());
    assert!(!store.get(&Method::GET, &uri_third).is_empty());

    // Multi-variant same-key bucket: overwriting an existing variant moves it
    // to the newest position, and eviction removes the oldest variant while
    // preserving ascending recency order of remaining variants.
    let multi = InMemoryCacheStore::new(3);
    let uri_multi: Uri = "http://example.com/multi-variants".parse().unwrap();
    multi.put(
        &Method::GET,
        &uri_multi,
        make_entry("v-gzip-old", far_future, Some("gzip")),
    );
    multi.put(
        &Method::GET,
        &uri_multi,
        make_entry("v-br", base, Some("br")),
    );
    multi.put(
        &Method::GET,
        &uri_multi,
        make_entry("v-zstd", base, Some("zstd")),
    );
    // Refresh the oldest variant ("gzip") -> order becomes [br, zstd, gzip-new].
    multi.put(
        &Method::GET,
        &uri_multi,
        make_entry("v-gzip-new", far_future, Some("gzip")),
    );
    let bodies_after_refresh: Vec<Bytes> = multi
        .get(&Method::GET, &uri_multi)
        .into_iter()
        .map(|e| e.body)
        .collect();
    assert_eq!(
        bodies_after_refresh,
        vec![
            Bytes::from_static(b"v-br"),
            Bytes::from_static(b"v-zstd"),
            Bytes::from_static(b"v-gzip-new"),
        ]
    );
    // Inserting a 4th variant must evict "br" (now oldest) without inverting
    // the relative order of "zstd" and "gzip-new".
    multi.put(
        &Method::GET,
        &uri_multi,
        make_entry("v-deflate", base, Some("deflate")),
    );
    let bodies_after_evict: Vec<Bytes> = multi
        .get(&Method::GET, &uri_multi)
        .into_iter()
        .map(|e| e.body)
        .collect();
    assert_eq!(
        bodies_after_evict,
        vec![
            Bytes::from_static(b"v-zstd"),
            Bytes::from_static(b"v-gzip-new"),
            Bytes::from_static(b"v-deflate"),
        ]
    );

    multi.clear();
    assert_eq!(multi.len(), 0);
}
