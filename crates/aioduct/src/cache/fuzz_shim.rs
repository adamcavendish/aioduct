//! Thin internal re-export facade for `parse_cache_control` and `fuzz_cache_policy`.
//!
//! Keeps `cache`'s public surface clean and keeps `HttpCache`, `CachedResponse`,
//! `Validators`, `CacheLookup`, `CacheConfig`, and `CacheReceipt` crate-private.

use std::cell::Cell;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, Uri};

use crate::clock::MonoClock;
use crate::core::time::{MonoTime, UnixTime};

pub use super::headers::{
    merge_revalidation_headers, sanitize_stored_headers, validators_match_for_freshen,
};
pub use super::policy::{
    can_store_response, has_conditional_headers, is_cacheable_method, is_cacheable_status,
    is_response_cacheable, is_unsafe_method, resolve_same_origin_invalidation_uri, same_origin,
    vary_contains_star,
};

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

pub fn can_store_request(method: &Method, headers: &HeaderMap) -> bool {
    super::can_store_request(method, headers)
}

pub fn cache_timing(
    headers: &HeaderMap,
    max_age: Option<Duration>,
    now: SystemTime,
) -> (Duration, Option<Duration>) {
    let wall = UnixTime::from_system_time_saturating(now);
    super::headers::cache_timing_with_receipt(headers, headers, max_age, wall, Duration::ZERO)
}

pub struct FuzzCachedResponse(super::CachedResponse);
impl FuzzCachedResponse {
    pub fn headers(&self) -> &HeaderMap {
        &self.0.headers
    }
    pub fn body(&self) -> &Bytes {
        &self.0.body
    }
    pub fn within_stale_window(&self, window: Duration) -> bool {
        self.0.within_stale_window_at(window, fuzz_mono_now())
    }
    pub fn age_secs(&self) -> Option<u64> {
        let resp = self
            .0
            .clone()
            .into_http_response_with_at(fuzz_mono_now(), |b| b);
        resp.headers()
            .get(http::header::AGE)?
            .to_str()
            .ok()?
            .parse()
            .ok()
    }
}

pub struct FuzzValidators(super::Validators);
impl FuzzValidators {
    pub fn etag(&self) -> Option<&str> {
        self.0.etag.as_deref()
    }
    pub fn last_modified(&self) -> Option<&str> {
        self.0.last_modified.as_deref()
    }
    pub fn apply_to_request(&self, headers: &mut HeaderMap) {
        let _ = self.0.apply_to_request(headers);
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

pub struct FuzzHttpCache(super::HttpCache);
impl FuzzHttpCache {
    pub fn with_capacity(max_entries: usize) -> Self {
        FUZZ_MONO_NOW.with(|c| c.set(MonoTime::ZERO));
        let clock = MonoClock::from_mono_fn(fuzz_mono_now);
        Self(super::HttpCache::with_clock(
            super::CacheConfig { max_entries },
            clock,
        ))
    }
    pub fn advance(&self, delta: Duration) {
        FUZZ_MONO_NOW.with(|c| c.set(c.get().saturating_add(delta)));
    }
    fn receipt(&self, delay: Duration) -> super::CacheReceipt {
        let request_at = self.0.now();
        if !delay.is_zero() {
            self.advance(delay);
        }
        super::CacheReceipt {
            request_at,
            received_at: self.0.now(),
            received_wall: FUZZ_WALL_TIME,
        }
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn lookup(&self, method: &Method, uri: &Uri, req: &HeaderMap) -> FuzzCacheLookup {
        match self.0.lookup(method, uri, req) {
            super::CacheLookup::Fresh(c) => FuzzCacheLookup::Fresh(FuzzCachedResponse(c)),
            super::CacheLookup::Stale {
                validators,
                cached,
                stale_if_error,
            } => FuzzCacheLookup::Stale {
                validators: FuzzValidators(validators),
                cached: FuzzCachedResponse(cached),
                stale_if_error,
            },
            super::CacheLookup::Miss => FuzzCacheLookup::Miss,
        }
    }
    pub fn store(
        &self,
        m: &Method,
        u: &Uri,
        s: StatusCode,
        h: &HeaderMap,
        b: &Bytes,
        r: &HeaderMap,
    ) {
        self.store_with_delay(m, u, s, h, b, r, Duration::ZERO);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn store_with_delay(
        &self,
        method: &Method,
        uri: &Uri,
        status: StatusCode,
        headers: &HeaderMap,
        body: &Bytes,
        req: &HeaderMap,
        delay: Duration,
    ) {
        let receipt = self.receipt(delay);
        self.0
            .store_at(method, uri, status, headers, body, req, receipt);
    }
    pub fn revalidate(
        &self,
        m: &Method,
        u: &Uri,
        c: FuzzCachedResponse,
        nm: &HeaderMap,
        r: &HeaderMap,
    ) -> FuzzCachedResponse {
        self.revalidate_with_delay(m, u, c, nm, r, Duration::ZERO)
    }
    pub fn revalidate_with_delay(
        &self,
        method: &Method,
        uri: &Uri,
        cached: FuzzCachedResponse,
        not_modified: &HeaderMap,
        req: &HeaderMap,
        delay: Duration,
    ) -> FuzzCachedResponse {
        let receipt = self.receipt(delay);
        FuzzCachedResponse(
            self.0
                .revalidate_at(method, uri, cached.0, not_modified, req, receipt),
        )
    }
    pub fn invalidate(&self, method: &Method, uri: &Uri, status: StatusCode, headers: &HeaderMap) {
        self.0.invalidate(method, uri, status, headers);
    }
}
