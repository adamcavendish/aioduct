use std::time::{Duration, SystemTime};

use http::{HeaderMap, Method, StatusCode};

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

pub fn can_store_request(method: &Method, headers: &HeaderMap) -> bool {
    super::can_store_request(method, headers)
}

pub fn cache_timing(
    headers: &HeaderMap,
    max_age: Option<Duration>,
    now: SystemTime,
) -> (Duration, Option<Duration>) {
    super::headers::cache_timing_with_receipt(headers, headers, max_age, now, Duration::ZERO)
}

pub fn sanitize_stored_headers(headers: &HeaderMap) -> HeaderMap {
    super::headers::sanitize_stored_headers(headers)
}

pub fn validators_match_for_freshen(stored: &HeaderMap, update: &HeaderMap) -> bool {
    super::headers::validators_match_for_freshen(stored, update)
}
