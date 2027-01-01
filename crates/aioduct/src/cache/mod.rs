use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    AGE, AUTHORIZATION, CONTENT_LOCATION, ETAG, HeaderName, HeaderValue, IF_MODIFIED_SINCE,
    IF_NONE_MATCH, LAST_MODIFIED, LOCATION, RANGE, VARY,
};
use http::{HeaderMap, Method, StatusCode, Uri};

#[cfg(not(target_arch = "wasm32"))]
use crate::clock::AttachedClock;
#[cfg(any(test, feature = "__fuzz"))]
use crate::clock::MonoClock;
use crate::clock::{OnceMonoClock, SystemClock};
use crate::core::time::{MonoTime, UnixTime};
#[cfg(not(target_arch = "wasm32"))]
use crate::runtime::RuntimeCompletion;

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness;
pub(crate) mod headers;
mod policy;
mod store;

pub(crate) use policy::is_cacheable_method;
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
    has_conditional_headers, is_cacheable_status, is_unsafe_method,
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

/// Monotonic and wall-clock receipt timestamps sampled on an [`HttpCache`]'s
/// own monotonic timeline when a request is sent and when response headers are
/// received.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CacheReceipt {
    pub(crate) request_at: MonoTime,
    pub(crate) received_at: MonoTime,
    pub(crate) received_wall: UnixTime,
}

/// A cached HTTP response entry stored by a [`CacheStore`].
#[derive(Clone)]
pub struct CacheEntry {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
    pub(crate) received_at: MonoTime,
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

/// Configuration for the built-in in-memory HTTP cache.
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

enum CacheBackend {
    InMemory(InMemoryCacheStore),
    Custom(Box<dyn CacheStore>),
}

impl CacheBackend {
    fn get(&self, method: &Method, uri: &Uri) -> Vec<CacheEntry> {
        match self {
            Self::InMemory(store) => store.get(method, uri),
            Self::Custom(store) => store.get(method, uri),
        }
    }

    fn put(&self, method: &Method, uri: &Uri, entry: CacheEntry) {
        match self {
            Self::InMemory(store) => store.put(method, uri, entry),
            Self::Custom(store) => store.put(method, uri, entry),
        }
    }

    fn remove(&self, method: &Method, uri: &Uri) {
        match self {
            Self::InMemory(store) => store.remove(method, uri),
            Self::Custom(store) => store.remove(method, uri),
        }
    }

    fn clear(&self) {
        match self {
            Self::InMemory(store) => store.clear(),
            Self::Custom(store) => store.clear(),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::InMemory(store) => store.len(),
            Self::Custom(store) => store.len(),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::InMemory(store) => store.is_empty(),
            Self::Custom(store) => store.is_empty(),
        }
    }
}

enum BuilderBackend {
    InMemory(CacheConfig),
    Custom(Box<dyn CacheStore>),
}

/// Builder for configuring an [`HttpCache`].
///
/// Defaults to an [`InMemoryCacheStore`] sized with [`CacheConfig::default`].
/// Finish with [`build`](Self::build) for a portable [`SystemClock`] cache or
/// `build_for_runtime` (on native targets) for a runtime-clock cache.
#[must_use = "an HttpCacheBuilder does nothing unless you call `.build()` or `.build_for_runtime()`"]
pub struct HttpCacheBuilder {
    backend: BuilderBackend,
}

impl Default for HttpCacheBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for HttpCacheBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.backend {
            BuilderBackend::InMemory(config) => f
                .debug_struct("HttpCacheBuilder")
                .field("in_memory_config", config)
                .finish(),
            BuilderBackend::Custom(_) => f
                .debug_struct("HttpCacheBuilder")
                .field("store", &"<custom>")
                .finish(),
        }
    }
}

impl HttpCacheBuilder {
    /// Start configuring an [`HttpCache`] with [`CacheConfig::default`].
    pub fn new() -> Self {
        Self {
            backend: BuilderBackend::InMemory(CacheConfig::default()),
        }
    }

    /// Select the built-in [`InMemoryCacheStore`] with custom [`CacheConfig`].
    ///
    /// Replaces any previously selected storage backend (including a custom
    /// [`CacheStore`] set with [`store`](Self::store)).
    pub fn in_memory_config(mut self, config: CacheConfig) -> Self {
        self.backend = BuilderBackend::InMemory(config);
        self
    }

    /// Select a custom [`CacheStore`] backend.
    ///
    /// Replaces any previously selected storage backend (including an
    /// in-memory [`CacheConfig`] set with
    /// [`in_memory_config`](Self::in_memory_config)).
    pub fn store(mut self, store: impl CacheStore) -> Self {
        self.backend = BuilderBackend::Custom(Box::new(store));
        self
    }

    fn into_backend(self) -> CacheBackend {
        match self.backend {
            BuilderBackend::InMemory(config) => {
                CacheBackend::InMemory(InMemoryCacheStore::new(config.max_entries))
            }
            BuilderBackend::Custom(store) => CacheBackend::Custom(store),
        }
    }

    /// Build an [`HttpCache`] backed by the process-global OS monotonic clock.
    pub fn build(self) -> HttpCache<SystemClock> {
        HttpCache::from_parts(self.into_backend(), OnceMonoClock::system())
    }

    /// Build an [`HttpCache`] lazily bound to runtime `R`'s monotonic clock.
    ///
    /// Clock anchoring is lazy: `R::now()` is not called until the cache first
    /// samples time, so building succeeds outside an entered runtime context.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn build_for_runtime<R: RuntimeCompletion>(self) -> HttpCache<R> {
        HttpCache::from_parts(self.into_backend(), OnceMonoClock::for_runtime::<R>())
    }
}

struct HttpCacheInner {
    backend: CacheBackend,
    clock: OnceMonoClock,
}

/// HTTP response cache with pluggable storage.
///
/// Owns cache *policy* (freshness, revalidation, Cache-Control parsing) and a
/// single monotonic timeline. The *storage* is delegated to a [`CacheStore`]
/// implementation.
///
/// Use [`HttpCache::new`] or [`HttpCache::builder`] for a portable
/// [`SystemClock`] cache, or `HttpCache::for_runtime` /
/// `HttpCacheBuilder::build_for_runtime` (on native targets) for a
/// runtime-bound cache.
///
/// # Clock Domain
///
/// The type parameter `D` marks which monotonic clock domain owns this cache's
/// timeline:
///
/// - `HttpCache` (default `D = SystemClock`), created with [`HttpCache::new`]
///   or [`HttpCacheBuilder::build`], uses the process-global OS monotonic
///   clock. It can be shared across any combination of clients and runtimes and
///   attached via `HttpEngineBuilder::system_cache`.
/// - `HttpCache<R>`, created with `HttpCache::for_runtime` or
///   `HttpCacheBuilder::build_for_runtime`, lazily anchors to runtime `R`'s
///   monotonic clock so freshness, `Age`, `stale-while-revalidate`, and
///   `stale-if-error` advance under paused/virtual clocks (such as
///   `tokio::time::pause()` or `FakeRuntime`). Attach it to a matching client
///   with `HttpEngineBuilder::cache`, or use
///   `HttpEngineBuilder::with_default_cache` /
///   `HttpEngineBuilder::with_cache_config` /
///   `HttpEngineBuilder::with_cache_store`.
/// - `HttpCache<AttachedClock>` is returned by `HttpEngine::cache` for
///   inspecting or clearing an engine's attached cache without allowing it (or
///   clones of it) to be re-attached to another builder.
///
/// Do **not** share one [`CacheStore`] backend between independent `HttpCache`
/// instances backed by different clocks, and do **not** use
/// `tokio::time::pause()` when sharing a runtime-bound `HttpCache` across
/// multiple Tokio runtimes. Share a cache by cloning the same `HttpCache`
/// handle.
pub struct HttpCache<D = SystemClock> {
    inner: Arc<HttpCacheInner>,
    _clock: PhantomData<fn(D) -> D>,
}

impl<D> Clone for HttpCache<D> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            _clock: PhantomData,
        }
    }
}

impl<D> std::fmt::Debug for HttpCache<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpCache").finish()
    }
}

impl Default for HttpCache<SystemClock> {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpCache<SystemClock> {
    /// Create a new cache with default settings (256 max entries, in-memory
    /// store) backed by the process-global OS monotonic clock.
    pub fn new() -> Self {
        Self::builder().build()
    }

    /// Start configuring an [`HttpCache`] with custom capacity, a custom
    /// [`CacheStore`], or runtime clock binding.
    pub fn builder() -> HttpCacheBuilder {
        HttpCacheBuilder::new()
    }

    /// Create a new cache with default settings lazily bound to runtime `R`'s
    /// monotonic clock.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn for_runtime<R: RuntimeCompletion>() -> HttpCache<R> {
        Self::builder().build_for_runtime::<R>()
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn from_boxed_store_for_runtime<R: RuntimeCompletion>(
        store: Box<dyn CacheStore>,
    ) -> HttpCache<R> {
        HttpCache::from_parts(
            CacheBackend::Custom(store),
            OnceMonoClock::for_runtime::<R>(),
        )
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn with_clock(config: CacheConfig, clock: MonoClock) -> Self {
        Self::from_parts(
            CacheBackend::InMemory(InMemoryCacheStore::new(config.max_entries)),
            OnceMonoClock::fixed(clock),
        )
    }

    #[cfg(test)]
    pub(crate) fn with_store_and_clock(store: impl CacheStore, clock: MonoClock) -> Self {
        Self::from_parts(
            CacheBackend::Custom(Box::new(store)),
            OnceMonoClock::fixed(clock),
        )
    }
}

impl<D> HttpCache<D> {
    fn from_parts(backend: CacheBackend, clock: OnceMonoClock) -> Self {
        Self {
            inner: Arc::new(HttpCacheInner { backend, clock }),
            _clock: PhantomData,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn into_attached(self) -> HttpCache<AttachedClock> {
        HttpCache {
            inner: self.inner,
            _clock: PhantomData,
        }
    }

    #[cfg(test)]
    pub(crate) fn is_system_clock(&self) -> bool {
        self.inner.clock.is_system()
    }

    /// Sample the current monotonic point on this cache's single timeline.
    #[inline]
    pub(crate) fn now(&self) -> MonoTime {
        self.inner.clock.now()
    }

    /// Clear all cached entries.
    pub fn clear(&self) {
        self.inner.backend.clear();
    }

    /// Number of cached entries.
    pub fn len(&self) -> usize {
        self.inner.backend.len()
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.inner.backend.is_empty()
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

        let entries = self.inner.backend.get(method, uri);
        if entries.is_empty() {
            return CacheLookup::Miss;
        }

        let now = self.now();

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
            .max_by(|(idx_a, a), (idx_b, b)| {
                let has_vary_a = a.headers.contains_key(VARY);
                let has_vary_b = b.headers.contains_key(VARY);
                has_vary_a
                    .cmp(&has_vary_b)
                    .then_with(|| a.response_date.cmp(&b.response_date))
                    .then_with(|| a.received_at.cmp(&b.received_at))
                    .then_with(|| idx_a.cmp(idx_b))
            });
        let Some((_, entry)) = selected else {
            return CacheLookup::Miss;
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
        let resident_time = now.saturating_duration_since(entry.received_at);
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
            captured_at: now,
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
        let now = self.now();
        self.store_at(
            method,
            uri,
            status,
            headers,
            body,
            request_headers,
            CacheReceipt {
                request_at: now,
                received_at: now,
                received_wall: UnixTime::from_system_time_saturating(std::time::SystemTime::now()),
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn store_at(
        &self,
        method: &Method,
        uri: &Uri,
        status: StatusCode,
        headers: &HeaderMap,
        body: &Bytes,
        request_headers: &HeaderMap,
        receipt: CacheReceipt,
    ) {
        if !can_store_request(method, request_headers) || !is_cacheable_status(status) {
            return;
        }

        let response_delay = receipt
            .received_at
            .saturating_duration_since(receipt.request_at);
        let sanitized_headers = sanitize_stored_headers(headers);
        let Some(entry) = build_cache_entry(
            status,
            sanitized_headers,
            headers,
            body.clone(),
            request_headers,
            receipt.received_at,
            receipt.received_wall,
            response_delay,
        ) else {
            return;
        };

        self.inner.backend.put(method, uri, entry);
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
        let now = self.now();
        self.revalidate_at(
            method,
            uri,
            cached,
            not_modified_headers,
            request_headers,
            CacheReceipt {
                request_at: now,
                received_at: now,
                received_wall: UnixTime::from_system_time_saturating(std::time::SystemTime::now()),
            },
        )
    }

    //= references/rfc/rfc9111.txt#section-4.3.4
    //# For each stored response identified, the cache MUST update its header
    //# fields with the header fields provided in the 304 (Not Modified)
    //# response, as per Section 3.2.
    pub(crate) fn revalidate_at(
        &self,
        method: &Method,
        uri: &Uri,
        cached: CachedResponse,
        not_modified_headers: &HeaderMap,
        request_headers: &HeaderMap,
        receipt: CacheReceipt,
    ) -> CachedResponse {
        if !validators_match_for_freshen(&cached.headers, not_modified_headers) {
            return cached;
        }

        let merged_headers = merge_revalidation_headers(&cached.headers, not_modified_headers);
        let response_delay = receipt
            .received_at
            .saturating_duration_since(receipt.request_at);
        let directives = parse_cache_control(&merged_headers);
        let (initial_age, _max_age) = cache_timing_with_receipt(
            &merged_headers,
            not_modified_headers,
            directives.max_age,
            receipt.received_wall,
            response_delay,
        );

        let updated = CachedResponse {
            status: cached.status,
            headers: merged_headers.clone(),
            body: cached.body.clone(),
            age: initial_age,
            captured_at: receipt.received_at,
            staleness: Duration::ZERO,
        };

        if can_store_request(method, request_headers) && is_cacheable_status(cached.status) {
            if let Some(entry) = build_cache_entry(
                cached.status,
                merged_headers,
                not_modified_headers,
                cached.body,
                request_headers,
                receipt.received_at,
                receipt.received_wall,
                response_delay,
            ) {
                self.inner.backend.put(method, uri, entry);
            } else {
                self.inner.backend.remove(method, uri);
            }
        }

        updated
    }

    fn remove_uri(&self, uri: &Uri) {
        self.inner.backend.remove(&Method::GET, uri);
        self.inner.backend.remove(&Method::HEAD, uri);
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
    captured_at: MonoTime,
    staleness: Duration,
}

pub(crate) struct Validators {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

/// Tracks which conditional cache-validation headers aioduct inserted so an
/// HSTS scheme upgrade can strip them without touching caller-supplied headers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct AppliedCacheValidators {
    pub(crate) if_none_match: bool,
    pub(crate) if_modified_since: bool,
}

impl AppliedCacheValidators {
    pub(crate) fn remove_from(self, headers: &mut HeaderMap) {
        if self.if_none_match {
            headers.remove(IF_NONE_MATCH);
        }
        if self.if_modified_since {
            headers.remove(IF_MODIFIED_SINCE);
        }
    }
}

impl Validators {
    pub fn apply_to_request(&self, headers: &mut HeaderMap) -> AppliedCacheValidators {
        let mut applied = AppliedCacheValidators::default();
        //= references/rfc/rfc9111.txt#section-4.3.1
        //# *  MUST send the relevant entity tags (using If-Match, If-None-Match,
        //#    or If-Range) if the entity tags were provided in the stored
        //#    response(s) being validated.
        if !headers.contains_key(IF_NONE_MATCH)
            && let Some(ref etag) = self.etag
            && let Ok(val) = etag.parse()
        {
            headers.insert(IF_NONE_MATCH, val);
            applied.if_none_match = true;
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
            applied.if_modified_since = true;
        }
        applied
    }
}

impl CachedResponse {
    pub(crate) fn within_stale_window_at(&self, window: Duration, now: MonoTime) -> bool {
        //= references/rfc/rfc5861.txt#section-4
        //# Its value indicates the upper limit to staleness; when the cached
        //# response is more stale than the indicated amount, the cached response
        //# SHOULD NOT be used to satisfy the request, absent other information.
        let elapsed = now.saturating_duration_since(self.captured_at);
        self.staleness.saturating_add(elapsed) <= window
    }

    //= references/rfc/rfc9111.txt#section-4
    //# When a stored response is used to satisfy a request without
    //# validation, a cache MUST generate an Age header field (Section 5.1),
    //# replacing any present in the response with a value equal to the
    //# stored response's current_age; see Section 4.2.3.
    pub(crate) fn into_http_response_with_at<B>(
        self,
        now: MonoTime,
        make_body: impl FnOnce(Bytes) -> B,
    ) -> http::Response<B> {
        let elapsed = now.saturating_duration_since(self.captured_at);
        let age = self.age.saturating_add(elapsed);
        let mut response = http::Response::new(make_body(self.body));
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers;
        response.headers_mut().insert(AGE, age.as_secs().into());
        response
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn into_http_response_at<M: crate::mode::ExecutionMode>(
        self,
        now: MonoTime,
    ) -> http::Response<M::BoxBody> {
        self.into_http_response_with_at(now, M::full_body)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn into_http_response_at_capture<M: crate::mode::ExecutionMode>(
        self,
    ) -> http::Response<M::BoxBody> {
        let captured_at = self.captured_at;
        self.into_http_response_at::<M>(captured_at)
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
    received_at: MonoTime,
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
        received_at,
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
