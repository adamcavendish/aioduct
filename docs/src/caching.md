# HTTP Caching

aioduct includes an in-memory HTTP cache that respects `Cache-Control` directives, conditional validation with `ETag`/`If-None-Match` and `Last-Modified`/`If-Modified-Since`, and stale content extensions.

## Enabling the Cache

For a client-owned cache bound to the client's runtime clock:

```rust,no_run
use aioduct::TokioClient;

let client = TokioClient::builder()
    .with_default_cache()
    .build()?;
# Ok::<(), aioduct::AioductError>(())
```

To share a runtime-bound cache across clients on the same runtime (type `R` is
inferred from the builder):

```rust,no_run
use aioduct::{HttpCache, TokioClient};

let cache = HttpCache::for_runtime();
let client1 = TokioClient::builder().cache(cache.clone()).build()?;
let client2 = TokioClient::builder().cache(cache).build()?;
# Ok::<(), aioduct::AioductError>(())
```

To share a cache across different runtimes (e.g. Tokio, `smol`, `compio`, or
`BlockingTokioClient`), use a `SystemClock` cache with `.system_cache(...)`:

```rust,no_run
use aioduct::{HttpCache, TokioClient};

let cache = HttpCache::new();
let client = TokioClient::builder()
    .system_cache(cache)
    .build()?;
# Ok::<(), aioduct::AioductError>(())
```

## Cache-Control Directives

The cache reads all `Cache-Control` lines and respects quoted values, including
commas inside quoted strings. It applies the following response directives.

| Directive | Behavior |
|-----------|----------|
| `max-age=N` | Sets the freshness lifetime to N seconds |
| `s-maxage=N` | Overrides `max-age`, permits storing responses to `Authorization` requests, and requires validation once stale |
| `public` | Permits storing responses to `Authorization` requests (unless `private` or `no-store` is also present) |
| `no-cache` | Requires validation on every reuse. The cache skips storage without a validator |
| `no-store`, `private` | Prevent storage |
| `must-revalidate` | Allows fresh hits, permits storing responses to `Authorization` requests, and prohibits stale fallback |
| `proxy-revalidate` | Allows fresh hits and prohibits stale fallback |

The cache applies field-qualified `private` and `no-cache` to the entire response.
On requests, `no-cache` bypasses lookup and `no-store` bypasses both lookup and storage.

Without an explicit age limit, the cache derives the lifetime from `Expires`
relative to `Date` or receipt time. Per RFC 9111 §4.2.3, it computes
`corrected_initial_age` as the larger of the apparent age from `Date` and
`Age + response_delay` (where `response_delay` is measured from the dispatched
HTTP request on the winning connection to response receipt, excluding
rate-limit waits, async signing, Digest auth challenges, prior redirect hops,
pool or dial waits, and failed transport retries), adds resident time spent in
the cache, and replaces `Age` on reuse.

## Immutable Responses (RFC 8246)

A fresh response with `Cache-Control: max-age=31536000, immutable` follows
the usual fresh-hit path. The cache still honors validation requirements.

## Stale Content Extensions (RFC 5861)

Both windows count seconds **past expiry**. A directive requiring validation
takes precedence over either extension.

### stale-while-revalidate

With `Cache-Control: max-age=60, stale-while-revalidate=30`, an entry becomes
stale at age 60 seconds and can be served through age 90 seconds. The client
does not start a background refresh. Once the window closes, the next request
contacts the origin.

### stale-if-error

With `Cache-Control: max-age=60, stale-if-error=3600`, the client first
contacts the origin, sending available validators. A 500, 502, 503, or 504
response or an eligible transport error permits fallback for up to 3600 seconds
after expiry.
The overall request deadline still applies. An `Unsupported` error always
reaches the caller, including for IP literals and clients without load balancing.

## Conditional Validation

Requests that already carry caller-supplied conditional headers (`If-Match`,
`If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`, or `If-Range`)
bypass cache lookup so origin preconditions are forwarded untouched.

When validation is needed, the client sends `If-None-Match` for a stored
`ETag` and `If-Modified-Since` for a stored `Last-Modified` without overwriting
existing caller headers. A matching `304 Not Modified` response updates the
stored response headers, refreshes freshness timing and `Age` per RFC 9111
§4.3.4, and reuses the cached body.

## Vary and Host

The cache compares each request field named by `Vary` after RFC 9111 §4.1
normalization (combining repeated header lines, trimming HTTP OWS, and
normalizing unquoted comma-list whitespace for `Accept`, `Accept-Encoding`, and
`Accept-Language`, while distinguishing absent fields from empty values). A
response with `Vary: *` is never stored or matched. When multiple stored
variants match, the cache selects the most recent suitable response (preferring
entries with a valid `Vary` header and the latest `Date`). A response with
`Vary: Host` is stored and reused only when the request supplies Host before
connection selection. Explicit Host values and Host supplied for automatic
message signing can be matched this way.

When Host is absent at cache lookup, its final value is not yet known: HTTP/1
will add it, while HTTP/2 and HTTP/3 normally omit it. The cache therefore skips
storage and reuse of Host-dependent variants for those requests, including stale
responses and conditional revalidation. Other cacheable responses are unaffected.
This also applies when clients using different protocols share an `HttpCache`.

## Cache Configuration

`CacheConfig` controls the built-in in-memory store capacity:

```rust,no_run
use aioduct::{CacheConfig, HttpCache, TokioClient};

// Client-owned runtime-bound cache with custom capacity
let client = TokioClient::builder()
    .with_cache_config(CacheConfig { max_entries: 512 })
    .build()?;

// Or construct a standalone SystemClock cache via HttpCache::builder()
let cache = HttpCache::builder()
    .in_memory_config(CacheConfig::default())
    .build();
# Ok::<(), aioduct::AioductError>(())
```

| Field | Default | Description |
|--------|---------|-------------|
| `max_entries` | `256` | Maximum number of response variants. Zero disables storage |

## What Gets Cached

Only responses to safe, understood methods (`GET`, `HEAD`) with final cacheable
status codes (200, 203, 204, 300, 301, 308, 404, 405, 410, 414, 501) are
cached. Requests with `Range` or caller-supplied conditional headers bypass the
cache, and the cache never stores `206 Partial Content`.

Because `HttpCache` enforces RFC 9111 shared-cache rules, responses to requests
containing `Authorization` are not stored unless the response explicitly allows
it with `Cache-Control: public`, `must-revalidate`, or a valid `s-maxage` (and
does not specify `private` or `no-store`).

Unsafe methods (`POST`, `PUT`, `DELETE`, `PATCH`, and unknown methods) always
write through to the origin. On a non-error (`2xx` or `3xx`) response, the
cache invalidates the effective request URI along with any same-origin
`Location` and `Content-Location` URIs; cross-origin URIs and `4xx`/`5xx` error
responses do not invalidate stored entries.

## Shared State & Clock Domains

`HttpCache<D>` uses a single internal `Arc`, so cloning shares both storage and
its monotonic timeline:

```rust
# use aioduct::HttpCache;
let cache = HttpCache::new();
let cache2 = cache.clone(); // shares the same data and SystemClock timeline
```

The type parameter `D` makes clock ownership explicit at compile time:

- **`HttpCache` (`D = SystemClock`)**: Created with `HttpCache::new()` or
  `HttpCache::builder().build()`. Uses the process-global OS monotonic clock and
  can be shared freely across Tokio, `BlockingTokioClient`, `smol`, and `compio`
  via `HttpEngineBuilder::system_cache(...)`.
- **`HttpCache<R>`**: Created with `HttpCache::for_runtime()` or
  `HttpCache::builder().build_for_runtime()` (or via builder shortcuts
  `.with_default_cache()`, `.with_cache_config(...)`, `.with_cache_store(...)`).
  Lazily anchors to runtime `R`'s monotonic clock so freshness, `Age`,
  `stale-while-revalidate`, and `stale-if-error` follow virtual/paused clocks
  such as `tokio::time::pause()`. Attach to matching clients with
  `HttpEngineBuilder::cache(...)`.
- **`HttpCache<AttachedClock>`**: Returned by `HttpEngine::cache()` for
  inspecting or clearing an engine's cache without permitting re-attachment
  (even via `.clone()`) to another builder.

Do **not** share a single custom `CacheStore` backend between independent
`HttpCache` instances backed by different clocks (share by cloning one
`HttpCache` handle instead), and do **not** use `tokio::time::pause()` when
sharing a runtime-bound `HttpCache` across multiple Tokio runtimes.

## Custom Cache Store

Implement the `CacheStore` trait to plug in a custom backend (moka, foyer, Redis, etc.):

```rust,no_run
use aioduct::{CacheStore, CacheEntry, HttpCache, TokioClient};
use http::{Method, Uri};

struct MyCacheStore { /* ... */ }

impl CacheStore for MyCacheStore {
    fn get(&self, method: &Method, uri: &Uri) -> Vec<CacheEntry> {
        // Return all variants for this method and URI.
        # Vec::new()
    }
    fn put(&self, method: &Method, uri: &Uri, entry: CacheEntry) {
        // store entry
    }
    fn remove(&self, method: &Method, uri: &Uri) {
        // remove entry
    }
    fn clear(&self) {
        // clear all entries
    }
    fn len(&self) -> usize {
        // return count
        # 0
    }
}

// Client-owned runtime-bound custom store:
let client = TokioClient::builder()
    .with_cache_store(MyCacheStore { /* ... */ })
    .build()?;

// Or shared across clients via HttpCache::builder():
let cache = HttpCache::builder()
    .store(MyCacheStore { /* ... */ })
    .build_for_runtime();
let client = TokioClient::builder()
    .cache(cache)
    .build()?;
# Ok::<(), aioduct::AioductError>(())
```

The built-in `InMemoryCacheStore` is available if you need a reference implementation or want to wrap it with additional behavior (metrics, logging, etc.).
