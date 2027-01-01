use std::cell::Cell;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, Uri};

use crate::clock::MonoClock;
use crate::core::time::{MonoTime, UnixTime};

const FUZZ_WALL_TIME: UnixTime = UnixTime::from_secs(1_700_000_000);

thread_local! {
    static FUZZ_MONO_NOW: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
}

fn fuzz_mono_now() -> MonoTime {
    FUZZ_MONO_NOW.with(Cell::get)
}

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

    pub fn within_stale_window(&self, window: Duration) -> bool {
        self.inner.within_stale_window_at(window, fuzz_mono_now())
    }

    pub fn age_secs(&self) -> Option<u64> {
        let resp = self
            .inner
            .clone()
            .into_http_response_with_at(fuzz_mono_now(), |body| body);
        resp.headers()
            .get(http::header::AGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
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
        let _ = self.inner.apply_to_request(headers);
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
        FUZZ_MONO_NOW.with(|cell| cell.set(MonoTime::ZERO));
        Self {
            inner: super::HttpCache::with_clock(
                super::CacheConfig { max_entries },
                MonoClock::from_mono_fn(fuzz_mono_now),
            ),
        }
    }

    pub fn advance(&self, delta: Duration) {
        FUZZ_MONO_NOW.with(|cell| cell.set(cell.get().saturating_add(delta)));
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
        self.store_with_delay(
            method,
            uri,
            status,
            headers,
            body,
            request_headers,
            Duration::ZERO,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_with_delay(
        &self,
        method: &Method,
        uri: &Uri,
        status: StatusCode,
        headers: &HeaderMap,
        body: &Bytes,
        request_headers: &HeaderMap,
        response_delay: Duration,
    ) {
        let request_at = self.inner.now();
        if !response_delay.is_zero() {
            self.advance(response_delay);
        }
        let received_at = self.inner.now();
        self.inner.store_at(
            method,
            uri,
            status,
            headers,
            body,
            request_headers,
            super::CacheReceipt {
                request_at,
                received_at,
                received_wall: FUZZ_WALL_TIME,
            },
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
        self.revalidate_with_delay(
            method,
            uri,
            cached,
            not_modified_headers,
            request_headers,
            Duration::ZERO,
        )
    }

    pub fn revalidate_with_delay(
        &self,
        method: &Method,
        uri: &Uri,
        cached: FuzzCachedResponse,
        not_modified_headers: &HeaderMap,
        request_headers: &HeaderMap,
        response_delay: Duration,
    ) -> FuzzCachedResponse {
        let request_at = self.inner.now();
        self.advance(response_delay);
        let received_at = self.inner.now();
        FuzzCachedResponse {
            inner: self.inner.revalidate_at(
                method,
                uri,
                cached.inner,
                not_modified_headers,
                request_headers,
                super::CacheReceipt {
                    request_at,
                    received_at,
                    received_wall: FUZZ_WALL_TIME,
                },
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
