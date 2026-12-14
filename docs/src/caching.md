# HTTP Caching

aioduct includes an in-memory HTTP cache that respects `Cache-Control` directives, conditional validation with `ETag`/`If-None-Match` and `Last-Modified`/`If-Modified-Since`, and stale content extensions.

## Enabling the Cache

```rust,no_run
use aioduct::{TokioClient, HttpCache};

let cache = HttpCache::new();
let client = TokioClient::builder()
    .cache(cache)
    .build()?;
# Ok::<(), aioduct::AioductError>(())
```

## Cache-Control Directives

The cache reads all `Cache-Control` lines and respects quoted values, including
commas inside quoted strings. It applies the following response directives.

| Directive | Behavior |
|-----------|----------|
| `max-age=N` | Sets the freshness lifetime to N seconds |
| `s-maxage=N` | Overrides `max-age` and requires validation once stale |
| `no-cache` | Requires validation on every reuse. The cache skips storage without a validator |
| `no-store`, `private` | Prevent storage |
| `must-revalidate`, `proxy-revalidate` | Allow fresh hits and prohibit stale fallback |

The cache applies field-qualified `private` and `no-cache` to the entire response.
On requests, `no-cache` bypasses lookup and `no-store` bypasses both lookup and storage.

Without an explicit age limit, the cache derives the lifetime from `Expires`
relative to `Date` or receipt time. It takes the larger of the upstream `Age`
and the apparent age from `Date`, adds time spent in the cache, and replaces
`Age` on reuse.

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
contacts the origin, sending available validators. A 5xx response or an
eligible transport error permits fallback for up to 3600 seconds after expiry.
The overall request deadline still applies. An `Unsupported` error always
reaches the caller, including for IP literals and clients without load balancing.

## Conditional Validation

When validation is needed, the client sends `If-None-Match` for a stored
`ETag` and `If-Modified-Since` for a stored `Last-Modified`. A `304 Not Modified`
response lets that request reuse the cached body. The stored metadata and
freshness lifetime remain unchanged, so a later request may validate again.

## Vary and Host

The cache compares every value of each request field named by `Vary` in
order, including fields listed across multiple `Vary` lines. A response with
`Vary: *` is never stored. A response with `Vary: Host` is stored and
reused only when the request supplies Host before connection selection. Explicit
Host values and Host supplied for automatic message signing can be matched this
way.

When Host is absent at cache lookup, its final value is not yet known: HTTP/1
will add it, while HTTP/2 and HTTP/3 normally omit it. The cache therefore skips
storage and reuse of Host-dependent variants for those requests, including stale
responses and conditional revalidation. Other cacheable responses are unaffected.
This also applies when clients using different protocols share an `HttpCache`.

## Cache Configuration

`CacheConfig` controls cache behavior:

```rust
use aioduct::{CacheConfig, HttpCache};

let cache = HttpCache::with_config(CacheConfig::default());
```

| Field | Default | Description |
|--------|---------|-------------|
| `max_entries` | `256` | Maximum number of response variants. Zero disables storage |

## What Gets Cached

Only responses to safe, idempotent methods (`GET`, `HEAD`) with cacheable status codes (200, 301, etc.) are cached. Requests with `Range` bypass the cache, and the cache never stores `206 Partial Content`. Unsafe methods (`POST`, `PUT`, `DELETE`, `PATCH`) invalidate matching cache entries.

## Shared State

`HttpCache` uses `Arc` internally, so cloning shares state between clients:

```rust
# use aioduct::HttpCache;
let cache = HttpCache::new();
let cache2 = cache.clone(); // shares the same data
```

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

let cache = HttpCache::with_store(MyCacheStore { /* ... */ });
let client = TokioClient::builder()
    .cache(cache)
    .build()?;
# Ok::<(), aioduct::AioductError>(())
```

The built-in `InMemoryCacheStore` is available if you need a reference implementation or want to wrap it with additional behavior (metrics, logging, etc.).
