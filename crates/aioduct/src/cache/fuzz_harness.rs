use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, Uri};

use crate::core::time::UnixTime;

const FUZZ_WALL_TIME: UnixTime = UnixTime::from_secs(1_700_000_000);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheDirectives {
    pub max_age: Option<Duration>,
    pub no_store: bool,
    pub no_cache: bool,
    pub private: bool,
    pub must_revalidate: bool,
    pub stale_while_revalidate: Option<Duration>,
    pub stale_if_error: Option<Duration>,
}

pub fn parse_cache_control(headers: &HeaderMap) -> CacheDirectives {
    let parsed = super::headers::parse_cache_control(headers);
    CacheDirectives {
        max_age: parsed.max_age,
        no_store: parsed.no_store,
        no_cache: parsed.no_cache,
        private: parsed.private,
        must_revalidate: parsed.must_revalidate || parsed.proxy_revalidate || parsed.s_maxage,
        stale_while_revalidate: parsed.stale_while_revalidate,
        stale_if_error: parsed.stale_if_error,
    }
}

pub fn is_response_cacheable(status: StatusCode, headers: &HeaderMap) -> bool {
    super::policy::is_response_cacheable(status, headers)
}

pub fn can_store_response(
    status: StatusCode,
    response_headers: &HeaderMap,
    request_headers: &HeaderMap,
) -> bool {
    super::policy::can_store_response(status, response_headers, request_headers)
}

pub fn can_store_request(method: &Method, headers: &HeaderMap) -> bool {
    super::can_store_request(method, headers)
}

pub fn cache_timing(
    headers: &HeaderMap,
    max_age: Option<Duration>,
    now: SystemTime,
) -> (Duration, Option<Duration>) {
    super::headers::cache_timing_with_receipt(
        headers,
        headers,
        max_age,
        UnixTime::from_system_time_saturating(now),
        Duration::ZERO,
    )
}

pub fn sanitize_stored_headers(headers: &HeaderMap) -> HeaderMap {
    super::headers::sanitize_stored_headers(headers)
}

pub fn merge_revalidation_headers(stored: &HeaderMap, not_modified: &HeaderMap) -> HeaderMap {
    super::headers::merge_revalidation_headers(stored, not_modified)
}

pub fn validators_match_for_freshen(stored: &HeaderMap, update: &HeaderMap) -> bool {
    super::headers::validators_match_for_freshen(stored, update)
}

pub fn is_cacheable_method(method: &Method) -> bool {
    super::policy::is_cacheable_method(method)
}

pub fn is_cacheable_status(status: StatusCode) -> bool {
    super::policy::is_cacheable_status(status)
}

pub fn is_unsafe_method(method: &Method) -> bool {
    super::policy::is_unsafe_method(method)
}

pub fn has_conditional_headers(headers: &HeaderMap) -> bool {
    super::policy::has_conditional_headers(headers)
}

pub fn vary_contains_star(headers: &HeaderMap) -> bool {
    super::policy::vary_contains_star(headers)
}

pub fn same_origin(a: &Uri, b: &Uri) -> bool {
    super::policy::same_origin(a, b)
}

pub fn resolve_same_origin_invalidation_uri(base: &Uri, reference: &str) -> Option<Uri> {
    super::policy::resolve_same_origin_invalidation_uri(base, reference)
}

pub struct FuzzCachedResponse {
    inner: super::CachedResponse,
}

impl FuzzCachedResponse {
    pub fn status(&self) -> StatusCode {
        self.inner.status
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.inner.headers
    }

    pub fn body(&self) -> &Bytes {
        &self.inner.body
    }
}

pub struct FuzzValidators {
    inner: super::Validators,
}

impl FuzzValidators {
    pub fn etag(&self) -> Option<&str> {
        self.inner.etag.as_deref()
    }

    pub fn last_modified(&self) -> Option<&str> {
        self.inner.last_modified.as_deref()
    }

    pub fn apply_to_request(&self, headers: &mut HeaderMap) {
        self.inner.apply_to_request(headers);
    }
}

pub enum FuzzCacheLookup {
    Fresh(FuzzCachedResponse),
    Stale {
        validators: FuzzValidators,
        cached: FuzzCachedResponse,
        stale_if_error: Option<Duration>,
    },
    Miss,
}

pub struct FuzzHttpCache {
    inner: super::HttpCache,
}

impl FuzzHttpCache {
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            inner: super::HttpCache::with_config(super::CacheConfig { max_entries }),
        }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn lookup(
        &self,
        method: &Method,
        uri: &Uri,
        request_headers: &HeaderMap,
    ) -> FuzzCacheLookup {
        match self.inner.lookup(method, uri, request_headers) {
            super::CacheLookup::Fresh(cached) => {
                FuzzCacheLookup::Fresh(FuzzCachedResponse { inner: cached })
            }
            super::CacheLookup::Stale {
                validators,
                cached,
                stale_if_error,
            } => FuzzCacheLookup::Stale {
                validators: FuzzValidators { inner: validators },
                cached: FuzzCachedResponse { inner: cached },
                stale_if_error,
            },
            super::CacheLookup::Miss => FuzzCacheLookup::Miss,
        }
    }

    pub fn store(
        &self,
        method: &Method,
        uri: &Uri,
        status: StatusCode,
        headers: &HeaderMap,
        body: &Bytes,
        request_headers: &HeaderMap,
    ) {
        let write_clock = super::capture_system_clock();
        self.inner.store_with_clock(
            method,
            uri,
            status,
            headers,
            body,
            request_headers,
            write_clock.0,
            FUZZ_WALL_TIME,
            write_clock,
        );
    }

    pub fn store_with_unavailable_clock(
        &self,
        method: &Method,
        uri: &Uri,
        status: StatusCode,
        headers: &HeaderMap,
        body: &Bytes,
        request_headers: &HeaderMap,
    ) {
        let now = Instant::now();
        self.inner.store_with_clock(
            method,
            uri,
            status,
            headers,
            body,
            request_headers,
            now,
            FUZZ_WALL_TIME,
            (now, super::EntryClock::unavailable()),
        );
    }

    pub fn revalidate(
        &self,
        method: &Method,
        uri: &Uri,
        cached: FuzzCachedResponse,
        not_modified_headers: &HeaderMap,
        request_headers: &HeaderMap,
    ) -> FuzzCachedResponse {
        let write_clock = super::capture_system_clock();
        FuzzCachedResponse {
            inner: self.inner.revalidate_with_clock(
                method,
                uri,
                cached.inner,
                not_modified_headers,
                request_headers,
                write_clock.0,
                FUZZ_WALL_TIME,
                write_clock,
            ),
        }
    }

    pub fn invalidate(
        &self,
        method: &Method,
        uri: &Uri,
        status: StatusCode,
        response_headers: &HeaderMap,
    ) {
        self.inner.invalidate(method, uri, status, response_headers);
    }
}
