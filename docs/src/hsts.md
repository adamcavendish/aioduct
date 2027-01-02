# HSTS (HTTP Strict Transport Security)

aioduct supports automatic HTTP-to-HTTPS upgrade via the `Strict-Transport-Security` header (RFC 6797). When a server sends this header over HTTPS, subsequent HTTP requests to that domain are transparently upgraded to HTTPS.

## Enabling HSTS

Enable a client-owned HSTS store bound to the client's runtime clock with
`.with_hsts()`:

```rust,no_run
use aioduct::TokioClient;

let client = TokioClient::builder()
    .tls(aioduct::tls::RustlsConnector::with_webpki_roots())
    .with_hsts()
    .build()?;
# Ok::<(), aioduct::AioductError>(())
```

Or pass an explicit `HstsStore<R>` (shared within one runtime via
`HstsStore::for_runtime()` + `.hsts(...)`) or a cross-runtime
`HstsStore<SystemClock>` (via `HstsStore::new()` + `.system_hsts(...)`):

```rust,no_run
use aioduct::{HstsStore, TokioClient};

let hsts = HstsStore::new();
let client = TokioClient::builder()
    .tls(aioduct::tls::RustlsConnector::with_webpki_roots())
    .system_hsts(hsts)
    .build()?;
# Ok::<(), aioduct::AioductError>(())
```

## How It Works

1. When an HTTPS response contains a `Strict-Transport-Security` header, the domain and its policy are recorded in the store
2. On subsequent requests to the same domain over `http://` — including configured retries and in-attempt Digest `401` replays when HSTS is learned during backoff or challenge draining — the URL is transparently upgraded to `https://` per RFC 6797 §8.3 (`:80` maps to `:443`, other explicit ports are preserved, TLS errors fail closed without downgrading, and cleartext cache/Digest state is discarded before the HTTPS attempt)
3. If the header includes `includeSubDomains`, all subdomains of the host are also upgraded
4. A `max-age=0` directive removes the domain from the store

## Header Format

```text
Strict-Transport-Security: max-age=31536000
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

- `max-age` — how long (in seconds) the browser/client should remember to use HTTPS
- `includeSubDomains` — also apply the policy to all subdomains

The client considers only the first header field. It ignores malformed
policies and duplicate directives, including repeated `max-age`. A malformed
policy leaves the existing entry intact. IP literals (IPv4 and IPv6, including
shorthand, hex/integer, percent-encoded, and fullwidth forms) are excluded from
both storage and upgrade checks per RFC 6797 §8.1.1.

## Subdomain Matching

When `includeSubDomains` is set for `example.com`:

- `http://example.com` → upgraded to `https://example.com`
- `http://api.example.com` → upgraded to `https://api.example.com`
- `http://deep.sub.example.com` → upgraded to `https://deep.sub.example.com`

Without `includeSubDomains`, only the exact domain is upgraded.

Host matching normalizes domains via UTS #46 / IDNA (matching `url::Host` parsing): ASCII case, Unicode/Punycode spellings (e.g. `bücher.example` and `xn--bcher-kva.example`), non-ASCII dot separators (`U+3002`, `U+FF0E`, `U+FF61`), a single trailing dot (`example.com.` and `example.com`), and a single valid `:port` suffix all map to the same canonical entry. Double dots, leading dots, and invalid Punycode are rejected.

## Shared State & Clock Domains

`HstsStore<D>` uses a single internal `Arc`, so cloning shares both entries and
its monotonic timeline:

```rust
# use aioduct::HstsStore;
let store = HstsStore::new();
let store2 = store.clone(); // shares the same data and SystemClock timeline
```

The type parameter `D` makes clock ownership explicit at compile time:

- **`HstsStore` (`D = SystemClock`)**: Created with `HstsStore::new()`. Uses the
  process-global OS monotonic clock and can be shared across Tokio,
  `BlockingTokioClient`, `smol`, `compio`, and standalone callers via
  `HttpEngineBuilder::system_hsts(...)`.
- **`HstsStore<R>`**: Created with `HstsStore::for_runtime()` (or via
  `HttpEngineBuilder::with_hsts()`). Lazily anchors to runtime `R`'s monotonic
  clock so HSTS expiration advances under paused/virtual clocks such as
  `tokio::time::pause()`. Attach to matching clients with
  `HttpEngineBuilder::hsts(...)`.
- **`HstsStore<AttachedClock>`**: Returned by `HttpEngine::hsts()` for
  inspecting, clearing, or recording HSTS entries on an engine's store without
  permitting re-attachment (even via `.clone()`) to another builder.

Do **not** use `tokio::time::pause()` when sharing a runtime-bound `HstsStore`
across multiple Tokio runtimes; paused Tokio clocks are only supported for
single-runtime tests.

## Clearing the Store

```rust
# use aioduct::HstsStore;
let store = HstsStore::new();
// ... use with client ...
store.clear();
```
