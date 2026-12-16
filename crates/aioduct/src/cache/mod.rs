use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use http::header::{
    AGE, ETAG, HeaderName, HeaderValue, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, RANGE,
    VARY,
};
use http::{HeaderMap, Method, StatusCode, Uri};

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness;
mod headers;
mod policy;
mod store;

#[cfg(any(not(target_arch = "wasm32"), test))]
pub(crate) use policy::{allows_stale_on_error, is_response_cacheable};
pub use store::{CacheStore, InMemoryCacheStore};

#[cfg(test)]
use crate::http_date::parse_http_date as httpdate_parse;
#[cfg(test)]
use headers::cache_timing;
use headers::{
    cache_timing_with_receipt, merge_revalidation_headers, parse_cache_control,
    sanitize_stored_headers, validators_match_for_freshen,
};
use policy::{is_cacheable_method, is_cacheable_status, is_unsafe_method, vary_matches};

pub(crate) fn can_store_request(method: &Method, headers: &HeaderMap) -> bool {
    is_cacheable_method(method)
        && !headers.contains_key(RANGE)
        && !parse_cache_control(headers).no_store
}

/// A cached HTTP response entry stored by a [`CacheStore`].
#[derive(Clone)]
pub struct CacheEntry {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
    pub(crate) stored_at: Instant,
    pub(crate) max_age: Option<Duration>,
    pub(crate) etag: Option<String>,
    pub(crate) last_modified: Option<String>,
    pub(crate) no_cache: bool,
    pub(crate) initial_age: Duration,
    pub(crate) stale_while_revalidate: Option<Duration>,
    pub(crate) stale_if_error: Option<Duration>,
    pub(crate) request_vary_headers: Vec<(HeaderName, Vec<HeaderValue>)>,
}

impl CacheEntry {
    //= references/rfc/rfc9111.txt#section-5.3
    //# A cache recipient MUST interpret invalid date formats, especially the
    //# value "0", as representing a time in the past (i.e., "already
    //# expired").
    fn staleness(&self, age: Duration) -> Option<Duration> {
        age.checked_sub(self.max_age.unwrap_or_default())
    }

    fn has_validators(&self) -> bool {
        self.etag.is_some() || self.last_modified.is_some()
    }
}

/// Configuration for the HTTP cache.
#[derive(Clone, Debug)]
pub struct CacheConfig {
    /// Maximum number of response variants. Zero disables storage.
    pub max_entries: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self { max_entries: 256 }
    }
}

/// HTTP response cache with pluggable storage.
///
/// Owns cache *policy* (freshness, revalidation, Cache-Control parsing).
/// The *storage* is delegated to a [`CacheStore`] implementation.
///
/// Use [`HttpCache::new`] or [`HttpCache::with_config`] for the default
/// in-memory store, or [`HttpCache::with_store`] for a custom backend.
pub struct HttpCache {
    store: Arc<dyn CacheStore>,
}

impl Clone for HttpCache {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
        }
    }
}

impl std::fmt::Debug for HttpCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpCache").finish()
    }
}

impl HttpCache {
    /// Create a new cache with default settings (256 max entries, in-memory store).
    pub fn new() -> Self {
        Self::with_config(CacheConfig::default())
    }

    /// Create a cache with custom configuration using the default in-memory store.
    pub fn with_config(config: CacheConfig) -> Self {
        Self {
            store: Arc::new(InMemoryCacheStore::new(config.max_entries)),
        }
    }

    /// Create a cache with a custom [`CacheStore`] backend.
    pub fn with_store(store: impl CacheStore) -> Self {
        Self {
            store: Arc::new(store),
        }
    }

    /// Clear all cached entries.
    pub fn clear(&self) {
        self.store.clear();
    }

    /// Number of cached entries.
    pub fn len(&self) -> usize {
        self.store.len()
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    pub(crate) fn lookup(
        &self,
        method: &Method,
        uri: &Uri,
        request_headers: &HeaderMap,
    ) -> CacheLookup {
        if !is_cacheable_method(method) || request_headers.contains_key(RANGE) {
            return CacheLookup::Miss;
        }

        let request = parse_cache_control(request_headers);
        if request.no_cache || request.no_store {
            return CacheLookup::Miss;
        }

        let entries = self.store.get(method, uri);
        if entries.is_empty() {
            return CacheLookup::Miss;
        }

        let entry = entries
            .into_iter()
            .find(|e| vary_matches(e, request_headers));
        let Some(entry) = entry else {
            return CacheLookup::Miss;
        };

        let captured_at = Instant::now();
        //= references/rfc/rfc9111.txt#section-1.2.2
        //# If a cache receives a delta-seconds value
        //# greater than the greatest integer it can represent, or if any of its
        //# subsequent calculations overflows, the cache MUST consider the value
        //# to be 2147483648 (2^31) or the greatest positive integer it can
        //# conveniently represent.
        let age = entry
            .initial_age
            .saturating_add(captured_at.saturating_duration_since(entry.stored_at));
        let staleness = entry.staleness(age);
        //= references/rfc/rfc9111.txt#section-5.2.2.4
        //# The no-cache response directive, in its unqualified form (without an
        //# argument), indicates that the response MUST NOT be used to satisfy
        //# any other request without forwarding it for validation and receiving
        //# a successful response; see Section 4.3.
        let reusable = !entry.no_cache
            && (staleness.is_none()
                || entry
                    .stale_while_revalidate
                    .zip(staleness)
                    .is_some_and(|(window, stale)| stale <= window));
        let stale_if_error = entry.stale_if_error;
        if !reusable && !entry.has_validators() && stale_if_error.is_none() {
            return CacheLookup::Miss;
        }
        let cached = CachedResponse {
            age,
            captured_at,
            staleness: staleness.unwrap_or_default(),
            status: entry.status,
            headers: entry.headers,
            body: entry.body,
        };
        if reusable {
            return CacheLookup::Fresh(cached);
        }
        CacheLookup::Stale {
            validators: Validators {
                etag: entry.etag,
                last_modified: entry.last_modified,
            },
            cached,
            stale_if_error,
        }
    }

    pub(crate) fn store(
        &self,
        method: &Method,
        uri: &Uri,
        status: StatusCode,
        headers: &HeaderMap,
        body: &Bytes,
        request_headers: &HeaderMap,
    ) {
        if !can_store_request(method, request_headers) || !is_cacheable_status(status) {
            return;
        }

        let sanitized_headers = sanitize_stored_headers(headers);
        let Some(entry) = build_cache_entry(
            status,
            sanitized_headers,
            headers,
            body.clone(),
            request_headers,
            Instant::now(),
            SystemTime::now(),
        ) else {
            return;
        };

        self.store.put(method, uri, entry);
    }

    //= references/rfc/rfc9111.txt#section-4.3.4
    //# For each stored response identified, the cache MUST update its header
    //# fields with the header fields provided in the 304 (Not Modified)
    //# response, as per Section 3.2.
    pub(crate) fn revalidate(
        &self,
        method: &Method,
        uri: &Uri,
        cached: CachedResponse,
        not_modified_headers: &HeaderMap,
        request_headers: &HeaderMap,
    ) -> CachedResponse {
        if !validators_match_for_freshen(&cached.headers, not_modified_headers) {
            return cached;
        }

        let merged_headers = merge_revalidation_headers(&cached.headers, not_modified_headers);
        let captured_at = Instant::now();
        let now = SystemTime::now();
        let directives = parse_cache_control(&merged_headers);
        let (initial_age, _max_age) = cache_timing_with_receipt(
            &merged_headers,
            not_modified_headers,
            directives.max_age,
            now,
        );

        let updated = CachedResponse {
            status: cached.status,
            headers: merged_headers.clone(),
            body: cached.body.clone(),
            age: initial_age,
            captured_at,
            staleness: Duration::ZERO,
        };

        if can_store_request(method, request_headers) && is_cacheable_status(cached.status) {
            if let Some(entry) = build_cache_entry(
                cached.status,
                merged_headers,
                not_modified_headers,
                cached.body,
                request_headers,
                captured_at,
                now,
            ) {
                self.store.put(method, uri, entry);
            } else {
                self.store.remove(method, uri);
            }
        }

        updated
    }

    pub(crate) fn invalidate(&self, method: &Method, uri: &Uri) {
        if is_unsafe_method(method) {
            self.store.remove(&Method::GET, uri);
            self.store.remove(&Method::HEAD, uri);
        }
    }
}

impl Default for HttpCache {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) enum CacheLookup {
    Fresh(CachedResponse),
    Stale {
        validators: Validators,
        cached: CachedResponse,
        stale_if_error: Option<Duration>,
    },
    Miss,
}

#[derive(Clone)]
pub(crate) struct CachedResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    age: Duration,
    captured_at: Instant,
    staleness: Duration,
}

pub(crate) struct Validators {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

impl Validators {
    pub fn apply_to_request(&self, headers: &mut HeaderMap) {
        if let Some(ref etag) = self.etag
            && let Ok(val) = etag.parse()
        {
            headers.insert(IF_NONE_MATCH, val);
        }
        if let Some(ref lm) = self.last_modified
            && let Ok(val) = lm.parse()
        {
            headers.insert(IF_MODIFIED_SINCE, val);
        }
    }
}

impl CachedResponse {
    pub(crate) fn within_stale_window(&self, window: Duration) -> bool {
        self.staleness.saturating_add(self.captured_at.elapsed()) <= window
    }

    pub(crate) fn into_http_response_with<B>(
        self,
        make_body: impl FnOnce(Bytes) -> B,
    ) -> http::Response<B> {
        let age = self.age.saturating_add(self.captured_at.elapsed());
        let mut response = http::Response::new(make_body(self.body));
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers;
        response.headers_mut().insert(AGE, age.as_secs().into());
        response
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn into_http_response<M: crate::mode::ExecutionMode>(
        self,
    ) -> http::Response<M::BoxBody> {
        self.into_http_response_with(M::full_body)
    }
}

fn build_cache_entry(
    status: StatusCode,
    stored_headers: HeaderMap,
    receipt_headers: &HeaderMap,
    body: Bytes,
    request_headers: &HeaderMap,
    stored_at: Instant,
    now: SystemTime,
) -> Option<CacheEntry> {
    let directives = parse_cache_control(&stored_headers);

    //= references/rfc/rfc9111.txt#section-5.2.2.5
    //# The no-store response directive indicates that a cache MUST NOT store
    //# any part of either the immediate request or the response and MUST NOT
    //# use the response to satisfy any other request.
    //
    //= references/rfc/rfc9111.txt#section-5.2.2.7
    //# The unqualified private response directive indicates that a shared
    //# cache MUST NOT store the response (i.e., the response is intended for
    //# a single user).
    if directives.no_store || directives.private {
        return None;
    }

    let has_validators =
        stored_headers.contains_key(ETAG) || stored_headers.contains_key(LAST_MODIFIED);
    //= references/rfc/rfc9111.txt#section-5.2.2.4
    //# The no-cache response directive, in its unqualified form (without an
    //# argument), indicates that the response MUST NOT be used to satisfy
    //# any other request without forwarding it for validation and receiving
    //# a successful response; see Section 4.3.
    if directives.no_cache && !has_validators {
        return None;
    }

    let mut names = Vec::new();
    for value in stored_headers.get_all(VARY) {
        let Ok(value) = value.to_str() else {
            return None;
        };
        for field in value
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            let Ok(name) = HeaderName::from_bytes(field.as_bytes()) else {
                return None;
            };
            if name == "*" || policy::unresolved_host(&name, request_headers) {
                return None;
            }
            names.push(name);
        }
    }
    names.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
    names.dedup();
    let request_vary_headers = names
        .into_iter()
        .map(|name| {
            let values = request_headers.get_all(&name).iter().cloned().collect();
            (name, values)
        })
        .collect();

    let (initial_age, max_age) =
        cache_timing_with_receipt(&stored_headers, receipt_headers, directives.max_age, now);
    let etag = stored_headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let last_modified = stored_headers
        .get(LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    Some(CacheEntry {
        status,
        headers: stored_headers,
        body,
        stored_at,
        max_age,
        etag,
        last_modified,
        no_cache: directives.no_cache,
        initial_age,
        stale_while_revalidate: directives.stale_while_revalidate,
        stale_if_error: directives.stale_if_error,
        request_vary_headers,
    })
}

#[cfg(test)]
mod tests;
