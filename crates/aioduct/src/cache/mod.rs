use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{
    AGE, AUTHORIZATION, CONTENT_LOCATION, ETAG, HeaderName, HeaderValue, IF_MODIFIED_SINCE,
    IF_NONE_MATCH, LAST_MODIFIED, LOCATION, RANGE, VARY,
};
use http::{HeaderMap, Method, StatusCode, Uri};

use crate::clock::EntryClock;
#[cfg(all(test, not(target_arch = "wasm32")))]
use crate::clock::capture_runtime_clock;
#[cfg(any(test, feature = "__fuzz"))]
use crate::clock::capture_system_clock;
use crate::core::time::UnixTime;

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness;
pub(crate) mod headers;
mod policy;
mod store;

#[cfg(test)]
pub(crate) use policy::is_response_cacheable;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use policy::is_stale_if_error_status;
#[cfg(any(not(target_arch = "wasm32"), test))]
pub(crate) use policy::{allows_stale_on_error, can_store_response};
pub use store::{CacheStore, InMemoryCacheStore};

#[cfg(test)]
fn httpdate_parse(input: &str) -> Option<UnixTime> {
    crate::http_date::parse_http_date_unix_at(input, UnixTime::from_secs(1_700_000_000))
}
#[cfg(test)]
use headers::cache_timing;
use headers::{
    cache_timing_with_receipt, merge_revalidation_headers, parse_cache_control, response_date_or,
    sanitize_stored_headers, validators_match_for_freshen,
};
use policy::{
    has_conditional_headers, is_cacheable_method, is_cacheable_status, is_unsafe_method,
    resolve_same_origin_invalidation_uri, vary_matches,
};

pub(crate) fn can_store_request(method: &Method, headers: &HeaderMap) -> bool {
    //= references/rfc/rfc9111.txt#section-5.2.1.5
    //# The no-store request directive indicates that a cache MUST NOT store
    //# any part of either this request or any response to it.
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
    pub(crate) clock: EntryClock,
    pub(crate) response_date: UnixTime,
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
    //= references/rfc/rfc9111.txt#section-4.2
    //# response_is_fresh = (freshness_lifetime > current_age)
    //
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
///
/// # Clock ownership
///
/// Each cached entry records the monotonic clock instance that wrote it and
/// ages strictly on that clock without implicitly migrating on read. Clients on
/// multi-thread Tokio, `BlockingTokioClient`, `smol`, and `compio` share the
/// process-global OS monotonic clock and reuse entries across clients and
/// runtimes. Entries written on a `current_thread` Tokio runtime are scoped to
/// that runtime instance so separate paused runtimes never conflate clocks;
/// when a writing clock instance is destroyed or inaccessible, `stale-if-error`
/// fails closed and lookups revalidate if conditional validators exist or miss
/// otherwise.
///
/// Do **not** use `tokio::time::pause()` when sharing an `HttpCache` across
/// multiple clients or runtimes; paused Tokio clocks are only supported for
/// single-client, single-runtime tests.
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
        //= references/rfc/rfc9111.txt#section-4
        //# A cache MUST write through requests with methods that are unsafe
        //# (Section 9.2.1 of [HTTP]) to the origin server; i.e., a cache is not
        //# allowed to generate a reply to such a request before having forwarded
        //# the request and having received a corresponding response.
        //
        //= references/rfc/rfc9111.txt#section-4.3.2
        //# A cache MUST NOT evaluate conditional header fields that only apply
        //# to an origin server, occur in a request with semantics that cannot be
        //# satisfied with a cached response, or occur in a request with a target
        //# resource for which it has no stored responses; such preconditions are
        //# likely intended for some other (inbound) server.
        if !is_cacheable_method(method)
            || request_headers.contains_key(RANGE)
            || has_conditional_headers(request_headers)
        {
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

        //= references/rfc/rfc9111.txt#section-4
        //# When more than one suitable response is stored, a cache MUST use the
        //# most recent one (as determined by the Date header field).
        //
        //= references/rfc/rfc9111.txt#section-4.1
        //# When a cache has multiple stored responses
        //# for a target URI and one or more omits the Vary header field, the
        //# cache SHOULD choose the most recent (see Section 4.2.3) stored
        //# response with a valid Vary field value.
        let selected = entries
            .into_iter()
            .enumerate()
            .filter(|(_, e)| vary_matches(e, request_headers))
            .map(|(idx, entry)| {
                let measured = entry.clock.try_now().map(|now| {
                    let resident_time = now.saturating_duration_since(entry.stored_at);
                    (now, resident_time)
                });
                (idx, entry, measured)
            })
            .max_by(|(idx_a, a, meas_a), (idx_b, b, meas_b)| {
                let has_vary_a = a.headers.contains_key(VARY);
                let has_vary_b = b.headers.contains_key(VARY);
                has_vary_a
                    .cmp(&has_vary_b)
                    .then_with(|| a.response_date.cmp(&b.response_date))
                    .then_with(|| match (meas_a, meas_b) {
                        (Some((_, res_a)), Some((_, res_b))) => res_b.cmp(res_a),
                        (Some(_), None) => std::cmp::Ordering::Greater,
                        (None, Some(_)) => std::cmp::Ordering::Less,
                        (None, None) => std::cmp::Ordering::Equal,
                    })
                    .then_with(|| idx_a.cmp(idx_b))
            });
        let Some((_, entry, measured)) = selected else {
            return CacheLookup::Miss;
        };

        let Some((captured_at, resident_time)) = measured else {
            // The entry's writing clock instance is destroyed or inaccessible,
            // so freshness and stale-* windows cannot be verified. Revalidate
            // if conditional validators exist, otherwise treat as a miss.
            if !entry.has_validators() {
                return CacheLookup::Miss;
            }
            return CacheLookup::Stale {
                validators: Validators {
                    etag: entry.etag,
                    last_modified: entry.last_modified,
                },
                cached: CachedResponse {
                    age: entry.initial_age,
                    captured_at: entry.stored_at,
                    clock: entry.clock,
                    response_date: entry.response_date,
                    staleness: Duration::MAX,
                    status: entry.status,
                    headers: entry.headers,
                    body: entry.body,
                },
                stale_if_error: None,
            };
        };

        //= references/rfc/rfc9111.txt#section-1.2.2
        //# If a cache receives a delta-seconds value
        //# greater than the greatest integer it can represent, or if any of its
        //# subsequent calculations overflows, the cache MUST consider the value
        //# to be 2147483648 (2^31) or the greatest positive integer it can
        //# conveniently represent.
        //
        //= references/rfc/rfc9111.txt#section-4.2.3
        //# resident_time = now - response_time;
        //# current_age = corrected_initial_age + resident_time;
        let age = entry.initial_age.saturating_add(resident_time);
        let staleness = entry.staleness(age);
        //= references/rfc/rfc5861.txt#section-3
        //# When present in an HTTP response, the stale-while-revalidate Cache-
        //# Control extension indicates that caches MAY serve the response in
        //# which it appears after it becomes stale, up to the indicated number
        //# of seconds.
        //
        //= references/rfc/rfc5861.txt#section-3
        //# If delta-seconds passes without the cached entity being revalidated,
        //# it SHOULD NOT continue to be served stale, absent other information.
        //
        //= references/rfc/rfc8246.txt#section-2
        //# The immutable extension only applies during the freshness lifetime of
        //# the stored response.  Stale responses SHOULD be revalidated as they
        //# normally would be in the absence of the immutable extension.
        //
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
            clock: entry.clock,
            response_date: entry.response_date,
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

    #[cfg(test)]
    pub(crate) fn store(
        &self,
        method: &Method,
        uri: &Uri,
        status: StatusCode,
        headers: &HeaderMap,
        body: &Bytes,
        request_headers: &HeaderMap,
    ) {
        let write_clock = capture_system_clock();
        self.store_with_clock(
            method,
            uri,
            status,
            headers,
            body,
            request_headers,
            write_clock.0,
            UnixTime::from_system_time_saturating(std::time::SystemTime::now()),
            write_clock,
        );
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn store_for_runtime<R: crate::runtime::RuntimeCompletion>(
        &self,
        method: &Method,
        uri: &Uri,
        status: StatusCode,
        headers: &HeaderMap,
        body: &Bytes,
        request_headers: &HeaderMap,
        request_time: Instant,
        received_wall: UnixTime,
    ) {
        self.store_with_clock(
            method,
            uri,
            status,
            headers,
            body,
            request_headers,
            request_time,
            received_wall,
            capture_runtime_clock::<R>(),
        );
    }

    #[cfg(any(test, feature = "__fuzz"))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn store_with_request_time(
        &self,
        method: &Method,
        uri: &Uri,
        status: StatusCode,
        headers: &HeaderMap,
        body: &Bytes,
        request_headers: &HeaderMap,
        request_time: Instant,
        received_wall: UnixTime,
    ) {
        self.store_with_clock(
            method,
            uri,
            status,
            headers,
            body,
            request_headers,
            request_time,
            received_wall,
            capture_system_clock(),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn store_with_clock(
        &self,
        method: &Method,
        uri: &Uri,
        status: StatusCode,
        headers: &HeaderMap,
        body: &Bytes,
        request_headers: &HeaderMap,
        request_time: Instant,
        received_wall: UnixTime,
        (stored_at, entry_clock): (Instant, EntryClock),
    ) {
        if !can_store_request(method, request_headers) || !is_cacheable_status(status) {
            return;
        }

        let response_delay = stored_at.saturating_duration_since(request_time);
        let sanitized_headers = sanitize_stored_headers(headers);
        let Some(entry) = build_cache_entry(
            status,
            sanitized_headers,
            headers,
            body.clone(),
            request_headers,
            stored_at,
            entry_clock,
            received_wall,
            response_delay,
        ) else {
            return;
        };

        self.store.put(method, uri, entry);
    }

    #[cfg(test)]
    pub(crate) fn revalidate(
        &self,
        method: &Method,
        uri: &Uri,
        cached: CachedResponse,
        not_modified_headers: &HeaderMap,
        request_headers: &HeaderMap,
    ) -> CachedResponse {
        let write_clock = capture_system_clock();
        self.revalidate_with_clock(
            method,
            uri,
            cached,
            not_modified_headers,
            request_headers,
            write_clock.0,
            UnixTime::from_system_time_saturating(std::time::SystemTime::now()),
            write_clock,
        )
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn revalidate_for_runtime<R: crate::runtime::RuntimeCompletion>(
        &self,
        method: &Method,
        uri: &Uri,
        cached: CachedResponse,
        not_modified_headers: &HeaderMap,
        request_headers: &HeaderMap,
        request_time: Instant,
        received_wall: UnixTime,
    ) -> CachedResponse {
        self.revalidate_with_clock(
            method,
            uri,
            cached,
            not_modified_headers,
            request_headers,
            request_time,
            received_wall,
            capture_runtime_clock::<R>(),
        )
    }

    //= references/rfc/rfc9111.txt#section-4.3.4
    //# For each stored response identified, the cache MUST update its header
    //# fields with the header fields provided in the 304 (Not Modified)
    //# response, as per Section 3.2.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn revalidate_with_clock(
        &self,
        method: &Method,
        uri: &Uri,
        mut cached: CachedResponse,
        not_modified_headers: &HeaderMap,
        request_headers: &HeaderMap,
        request_time: Instant,
        received_wall: UnixTime,
        (captured_at, entry_clock): (Instant, EntryClock),
    ) -> CachedResponse {
        if !validators_match_for_freshen(&cached.headers, not_modified_headers) {
            if cached.clock.try_now().is_none() {
                // The writing clock is unavailable so resident time cannot be
                // measured; fall back to a conservative RFC 9111 §4.2.3
                // apparent-age lower bound anchored on the reading clock
                // without modifying the stored entry.
                cached.age = received_wall
                    .saturating_duration_since(cached.response_date)
                    .max(cached.age);
                cached.captured_at = captured_at;
                cached.clock = entry_clock;
            }
            return cached;
        }

        let merged_headers = merge_revalidation_headers(&cached.headers, not_modified_headers);
        let response_delay = captured_at.saturating_duration_since(request_time);
        let directives = parse_cache_control(&merged_headers);
        let (initial_age, _max_age) = cache_timing_with_receipt(
            &merged_headers,
            not_modified_headers,
            directives.max_age,
            received_wall,
            response_delay,
        );
        let response_date = response_date_or(not_modified_headers, received_wall);

        let updated = CachedResponse {
            status: cached.status,
            headers: merged_headers.clone(),
            body: cached.body.clone(),
            age: initial_age,
            captured_at,
            clock: entry_clock.clone(),
            response_date,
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
                entry_clock,
                received_wall,
                response_delay,
            ) {
                self.store.put(method, uri, entry);
            } else {
                self.store.remove(method, uri);
            }
        }

        updated
    }

    fn remove_uri(&self, uri: &Uri) {
        self.store.remove(&Method::GET, uri);
        self.store.remove(&Method::HEAD, uri);
    }

    //= references/rfc/rfc9111.txt#section-4.4
    //# A cache MUST invalidate the target URI (Section 7.1 of [HTTP]) when
    //# it receives a non-error status code in response to an unsafe request
    //# method (including methods whose safety is unknown).
    pub(crate) fn invalidate(
        &self,
        method: &Method,
        uri: &Uri,
        status: StatusCode,
        response_headers: &HeaderMap,
    ) {
        if !is_unsafe_method(method) || !(status.is_success() || status.is_redirection()) {
            return;
        }

        self.remove_uri(uri);

        let mut invalidated = Vec::new();
        for header in [LOCATION, CONTENT_LOCATION] {
            for value in response_headers.get_all(header) {
                let Ok(raw) = value.to_str() else {
                    continue;
                };
                let Some(target) = resolve_same_origin_invalidation_uri(uri, raw) else {
                    continue;
                };
                if target != *uri && !invalidated.contains(&target) {
                    self.remove_uri(&target);
                    invalidated.push(target);
                }
            }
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
    clock: EntryClock,
    response_date: UnixTime,
    staleness: Duration,
}

pub(crate) struct Validators {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

impl Validators {
    pub fn apply_to_request(&self, headers: &mut HeaderMap) {
        //= references/rfc/rfc9111.txt#section-4.3.1
        //# *  MUST send the relevant entity tags (using If-Match, If-None-Match,
        //#    or If-Range) if the entity tags were provided in the stored
        //#    response(s) being validated.
        if !headers.contains_key(IF_NONE_MATCH)
            && let Some(ref etag) = self.etag
            && let Ok(val) = etag.parse()
        {
            headers.insert(IF_NONE_MATCH, val);
        }
        //= references/rfc/rfc9111.txt#section-4.3.1
        //# *  SHOULD send the Last-Modified value (using If-Modified-Since) if
        //#    the request is not for a subrange, a single stored response is
        //#    being validated, and that response contains a Last-Modified value.
        if !headers.contains_key(IF_MODIFIED_SINCE)
            && let Some(ref lm) = self.last_modified
            && let Ok(val) = lm.parse()
        {
            headers.insert(IF_MODIFIED_SINCE, val);
        }
    }
}

impl CachedResponse {
    pub(crate) fn within_stale_window(&self, window: Duration) -> bool {
        //= references/rfc/rfc5861.txt#section-4
        //# Its value indicates the upper limit to staleness; when the cached
        //# response is more stale than the indicated amount, the cached response
        //# SHOULD NOT be used to satisfy the request, absent other information.
        let Some(now) = self.clock.try_now() else {
            return false;
        };
        let elapsed = now.saturating_duration_since(self.captured_at);
        self.staleness.saturating_add(elapsed) <= window
    }

    //= references/rfc/rfc9111.txt#section-4
    //# When a stored response is used to satisfy a request without
    //# validation, a cache MUST generate an Age header field (Section 5.1),
    //# replacing any present in the response with a value equal to the
    //# stored response's current_age; see Section 4.2.3.
    pub(crate) fn into_http_response_with<B>(
        self,
        make_body: impl FnOnce(Bytes) -> B,
    ) -> http::Response<B> {
        let elapsed = self.clock.try_now().map_or(Duration::ZERO, |now| {
            now.saturating_duration_since(self.captured_at)
        });
        let age = self.age.saturating_add(elapsed);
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

fn extract_validator(headers: &HeaderMap, name: HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim_matches([' ', '\t']))
        .filter(|s| !s.is_empty())
        .map(String::from)
}

#[allow(clippy::too_many_arguments)]
fn build_cache_entry(
    status: StatusCode,
    stored_headers: HeaderMap,
    receipt_headers: &HeaderMap,
    body: Bytes,
    request_headers: &HeaderMap,
    stored_at: Instant,
    clock: EntryClock,
    now: UnixTime,
    response_delay: Duration,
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

    //= references/rfc/rfc9111.txt#section-3.5
    //# A shared cache MUST NOT use a cached response to a request with an
    //# Authorization header field (Section 11.6.2 of [HTTP]) to satisfy any
    //# subsequent request unless the response contains a Cache-Control field
    //# with a response directive (Section 5.2.2) that allows it to be stored
    //# by a shared cache, and the cache conforms to the requirements of that
    //# directive for that response.
    if request_headers.contains_key(AUTHORIZATION)
        && !directives.allows_shared_authenticated_storage()
    {
        return None;
    }

    let etag = extract_validator(&stored_headers, ETAG);
    let last_modified = extract_validator(&stored_headers, LAST_MODIFIED);
    let has_validators = etag.is_some() || last_modified.is_some();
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
            .map(|name| name.trim_matches([' ', '\t']))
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

    let response_date = response_date_or(receipt_headers, now);
    let (initial_age, max_age) = cache_timing_with_receipt(
        &stored_headers,
        receipt_headers,
        directives.max_age,
        now,
        response_delay,
    );
    Some(CacheEntry {
        status,
        headers: stored_headers,
        body,
        stored_at,
        clock,
        response_date,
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
