use http::header::{ETAG, EXPIRES, HOST, HeaderName, LAST_MODIFIED};
use http::{HeaderMap, Method, StatusCode};

use crate::error::AioductError;

use super::CacheEntry;
use super::headers::parse_cache_control;

// Unsupported capabilities are policy decisions, even without endpoint discovery.
pub(crate) fn allows_stale_on_error(error: &AioductError) -> bool {
    !matches!(error.inner().unwrap_or(error), AioductError::Unsupported(_))
}

pub(crate) fn is_cacheable_method(method: &Method) -> bool {
    *method == Method::GET || *method == Method::HEAD
}

pub(super) fn is_cacheable_status(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        200 | 203 | 204 | 300 | 301 | 308 | 404 | 405 | 410 | 414 | 501
    )
}

pub(super) fn is_unsafe_method(method: &Method) -> bool {
    !matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    )
}

// Cache lookup precedes connection selection. A missing Host in that snapshot
// may still become an automatic Host on HTTP/1, so it is not a known absence.
pub(super) fn unresolved_host(name: &HeaderName, headers: &HeaderMap) -> bool {
    name == HOST && !headers.contains_key(HOST)
}

pub(super) fn vary_matches(entry: &CacheEntry, request_headers: &HeaderMap) -> bool {
    entry.request_vary_headers.iter().all(|(name, stored)| {
        !unresolved_host(name, request_headers) && request_headers.get_all(name).iter().eq(stored)
    })
}

pub(crate) fn is_response_cacheable(status: StatusCode, headers: &HeaderMap) -> bool {
    if !is_cacheable_status(status) {
        return false;
    }
    let directives = parse_cache_control(headers);
    if directives.no_store || directives.private {
        return false;
    }
    directives.max_age.is_some()
        || headers.contains_key(EXPIRES)
        || headers.contains_key(ETAG)
        || headers.contains_key(LAST_MODIFIED)
}
