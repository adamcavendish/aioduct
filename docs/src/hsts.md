# HSTS (HTTP Strict Transport Security)

aioduct supports automatic HTTP-to-HTTPS upgrade via the `Strict-Transport-Security` header (RFC 6797). When a server sends this header over HTTPS, subsequent HTTP requests to that domain are transparently upgraded to HTTPS.

## Enabling HSTS

Create an `HstsStore` and pass it to the client builder:

```rust,no_run
use aioduct::{TokioClient, HstsStore};

let hsts = HstsStore::new();
let client = TokioClient::builder()
    .tls(aioduct::tls::RustlsConnector::with_webpki_roots())
    .hsts(hsts)
    .build()?;
```

## How It Works

1. When an HTTPS response contains a `Strict-Transport-Security` header, the domain and its policy are recorded in the store
2. On subsequent requests to the same domain over `http://`, the URL is transparently upgraded to `https://`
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
policy leaves the existing entry intact. IP literals (IPv4 and IPv6) are
excluded from both storage and upgrade checks.

## Subdomain Matching

When `includeSubDomains` is set for `example.com`:

- `http://example.com` → upgraded to `https://example.com`
- `http://api.example.com` → upgraded to `https://api.example.com`
- `http://deep.sub.example.com` → upgraded to `https://deep.sub.example.com`

Without `includeSubDomains`, only the exact domain is upgraded.

Host matching is case-insensitive. `HstsStore` also canonicalizes host inputs with a single port suffix, so storing `Example.Com:443` matches later checks for `example.com`, `example.com:80`, and subdomains when `includeSubDomains` is present.

## Shared State

`HstsStore` uses `Arc<Mutex<...>>` internally, so cloning a store shares state between clients:

```rust
# use aioduct::HstsStore;
let store = HstsStore::new();
let store2 = store.clone(); // shares the same data
```

Each stored entry records the monotonic clock instance that wrote it and ages on
that clock without mutating the store when attached to another client:

- Clients on multi-thread Tokio (`RuntimeFlavor::MultiThread`),
  `BlockingTokioClient`, `smol` (`SmolClient` / `BlockingSmolClient`), `compio`
  (`CompioClient` / `BlockingCompioClient`), and standalone
  `store_from_response` calls share the process-global OS monotonic clock.
- Entries written on a `current_thread` Tokio runtime (which may pause time via
  `tokio::time::pause()`) are scoped to that runtime instance. If an entry's
  writing clock instance is destroyed or inaccessible from another context,
  `should_upgrade` fails closed per RFC 6797 by continuing to upgrade to HTTPS
  until overwritten by a newer policy, removed with `max-age=0`, cleared via
  `clear()`, or evicted under the 1024-entry capacity limit (where entries with
  inaccessible clocks are evicted before active live-clock entries).
- Do **not** use `tokio::time::pause()` when sharing an `HstsStore` across
  multiple clients or runtimes; paused Tokio clocks are only supported for
  single-client, single-runtime tests.

## Clearing the Store

```rust
# use aioduct::HstsStore;
let store = HstsStore::new();
// ... use with client ...
store.clear();
```
