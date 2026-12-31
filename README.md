# aioduct

[![Crates.io](https://img.shields.io/crates/v/aioduct.svg)](https://crates.io/crates/aioduct)
[![docs.rs](https://docs.rs/aioduct/badge.svg)](https://docs.rs/aioduct)
[![CI](https://github.com/adamcavendish/aioduct/actions/workflows/ci.yml/badge.svg)](https://github.com/adamcavendish/aioduct/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE-MIT)
[![MSRV: 1.97](https://img.shields.io/badge/MSRV-1.97-brightgreen.svg)](https://blog.rust-lang.org/2026/07/09/Rust-1.97.0/)

Async-native Rust HTTP client built directly on **hyper 1.x** — no hyper-util, no legacy APIs.

[Documentation](https://adamcavendish.github.io/aioduct/) | [API Reference](https://docs.rs/aioduct) | [Crates.io](https://crates.io/crates/aioduct)

## Why aioduct?

- **reqwest** depends on hyper-util's `legacy::Client`, wrapping hyper 0.x-style patterns over hyper 1.x with years of backwards-compatibility baggage.
- **hyper-util** labels its own client as "legacy" — the hyper team acknowledges it's not the long-term answer.
- **hyper 1.x** provides clean connection-level primitives, but no production client uses them directly.

aioduct uses hyper 1.x **the way it was intended** — as a protocol engine you drive yourself, with your own connection pool, TLS, and runtime integration.

## Features

- **No hyper-util, no `h2` crate** — custom IO adapters directly against `hyper::rt` traits for HTTP/1.x, plus a built-in runtime-agnostic Sans-IO HTTP/2 engine (`h2_proto` + `h2_transport`)
- **Multi-runtime** — tokio, smol, and compio (io_uring) via feature flags, plus a WASI Preview 2 guest client
- **rustls TLS** — async handshake with ALPN-based HTTP/1.1 and HTTP/2 negotiation
- **Connection pooling** — keyed by scheme, authority, protocol hint, proxy route, forced transport address, and effective HTTP/3 endpoint, with idle timeout and per-host limits plus `pool_stats()` diagnostics (hit/miss/eviction counters and per-host idle/active inventory)
- **Redirect following** — RFC-compliant handling of 301/302/303/307/308 with sensitive header stripping and content header removal
- **Cookie jar** — automatic cookie storage, domain/path/subdomain matching, Max-Age and Expires expiration, Secure flag enforcement, SameSite (Strict/Lax/None), cookie prefixes (__Host-, __Secure-)
- **Timeouts** — client-level and per-request total, connect, read, and write timeouts, plus per-request timeout bypass
- **Retry** — configurable exponential backoff with retry budgets, Retry-After header support, 429 Too Many Requests retry, and custom retry classification
- **Decompression** — automatic gzip, brotli, zstd, deflate response decompression
- **Proxy** — HTTP CONNECT tunneling, HTTPS proxy, SOCKS4/SOCKS4a, SOCKS5 (local DNS), SOCKS5h (remote DNS), proxy chaining up to 2 hops, URI-embedded credentials, credential resolver, system proxy detection (HTTP_PROXY/HTTPS_PROXY/NO_PROXY)
- **Rate limiting** — token-bucket rate limiter for outgoing requests
- **Caching** — in-memory HTTP cache with immutable responses, stale-while-revalidate, stale-if-error (fallback on 5xx/connection failure); pluggable `CacheStore` trait for custom backends
- **HSTS** — automatic HTTP-to-HTTPS upgrade for Strict-Transport-Security domains
- **SSE** — Server-Sent Events stream parsing for LLM APIs
- **Multipart** — `multipart/form-data` uploads with text fields and file parts
- **Streaming** — chunked downloads and streaming uploads without buffering
- **Chunk download** — parallel HTTP Range requests for large files
- **HTTP upgrade** — WebSocket and other protocol upgrades via HTTP/1.1 101 and HTTP/2 extended CONNECT (RFC 8441)
- **Request forwarding** — proxy/gateway builder via `client.forward(req)` that strips hop-by-hop headers, rewrites URIs, streams bodies, auto-detects WebSocket upgrades, supports H2 extended CONNECT tunneling, per-forward h2c for gRPC upstreams, and adaptive h2c/h1 fallback cached by effective route and endpoint
- **HTTP Message Signatures** — RFC 9421 request/response signing and verification, `Accept-Signature`, `Content-Digest`, trailer components, async signers, and forwarded message signing
- **Wasmtime host adapter** — host-owned WASI HTTP forwarding via `aioduct::wasmtime`, with Tokio, smol, and compio transports plus explicit header policy controls
- **Blocking client** — synchronous wrapper for non-async contexts (`BlockingTokioClient`, `BlockingSmolClient`, `BlockingCompioClient`)
- **Custom & Encrypted DNS** — pluggable resolver via the `Resolve` trait; built-in runtime-agnostic Sans-IO `DnsResolver` (`dns`), DNS-over-HTTPS (`doh`), DNS-over-TLS (`dot`), and client-side DNSSEC validation (`dnssec`) across Tokio, smol, compio, and blocking
- **HTTP/2 tuning** — configurable window sizes, frame size, adaptive window, keepalive PINGs
- **Per-request h2c** — `RequestBuilder` exposes `h2c_prior_knowledge()`, while adaptive h2c probes and caches by effective route and endpoint so one client can mix h1 and h2c targets
- **Connection coalescing** — reuses h2/h3 connections whose TLS certificate SANs cover the target domain (RFC 9113 §9.1.1), matching browser behavior
- **TCP keepalive** — configurable keepalive interval for long-lived connections
- **TCP Fast Open** — reduced connection latency on Linux via TCP_FASTOPEN_CONNECT
- **Local address binding** — bind outgoing connections to a specific local IP
- **JSON** — optional `json` feature for request/response serialization
- **Problem Details** — RFC 9457 `application/problem+json` response parsing (requires `json` feature)
- **Happy Eyeballs** — RFC 6555 connection racing, interleaves IPv6/IPv4 with 250ms stagger
- **Digest auth** — automatic HTTP Digest authentication with 401 retry (RFC 7616, MD5)
- **Bandwidth limiter** — token-bucket byte-rate throttle for download speed limiting
- **Netrc** — explicit `.netrc` loading and client authentication configuration
- **Auth helpers** — bearer token, basic auth
- **Form data** — URL-encoded form bodies
- **Query parameters** — with percent-encoding
- **Default headers** — automatic User-Agent, configurable defaults
- **Observability** — request/connection observers and optional transport tracing diagnostics
- **Tower integration** — use aioduct as a tower `Service`
- **Link headers** — RFC 8288 Link header parsing for pagination and discovery
- **Forwarded header** — RFC 7239 Forwarded header builder and parser
- **Request timings** — typed request and independent connection callbacks via `Observer` (DNS, TCP, TLS, headers, body finish)

## Quick Start

```toml
[dependencies]
aioduct = { version = "0.2.6", features = ["tokio"] }
```

```rust
use aioduct::{TokioClient, StatusCode};

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::new();

    let resp = client.get("http://httpbin.org/get")?
        .send()
        .await?;

    assert_eq!(resp.status(), StatusCode::OK);
    println!("{}", resp.text().await?);
    Ok(())
}
```

## HTTPS

Enable the `rustls` TLS backend plus exactly one rustls crypto provider:

```toml
aioduct = { version = "0.2.6", features = ["tokio", "rustls", "rustls-ring"] }
```

To use rustls with AWS-LC instead of ring, select the AWS-LC provider:

```toml
aioduct = { version = "0.2.6", features = ["tokio", "rustls", "rustls-aws-lc-rs"] }
```

To use the OS certificate store, add `rustls-native-roots` alongside either TLS provider:

```toml
aioduct = { version = "0.2.6", features = ["tokio", "rustls-native-roots", "rustls-aws-lc-rs"] }
```

```rust
use aioduct::TokioClient;

let client = TokioClient::with_rustls();
let resp = client.get("https://httpbin.org/get")?.send().await?;
```

## Feature Flags

| Feature   | Description                             | Stability    |
|-----------|----------------------------------------|--------------|
| `tokio`   | Tokio async runtime                    | Stable       |
| `smol`    | Smol async runtime                     | Stable       |
| `compio`  | Compio runtime (io_uring / IOCP)       | Experimental |
| `wasi-p2` | WASI Preview 2 guest HTTP client       | Experimental |
| `wasmtime` | Host-side Wasmtime WASI HTTP adapter  | Experimental |
| `rustls`  | TLS via rustls; requires exactly one rustls provider | Stable |
| `rustls-ring` | ring crypto provider for rustls | Stable |
| `rustls-aws-lc-rs` | AWS-LC crypto provider for rustls | Stable |
| `rustls-native-roots` | Use OS certificate store with either rustls provider | Stable |
| `json`    | JSON request/response with serde       | Stable       |
| `charset` | Charset decoding via encoding_rs       | Stable       |
| `gzip`    | Gzip response decompression            | Stable       |
| `deflate` | Deflate response decompression         | Stable       |
| `brotli`  | Brotli response decompression          | Stable       |
| `zstd`    | Zstd response decompression            | Stable       |
| `blocking`| Synchronous wrapper for Tokio, smol, or compio clients | Stable |
| `dns`     | Runtime-agnostic Sans-IO DNS resolver (UDP/TCP, all native runtimes) | Stable |
| `dnssec`  | Client-side Sans-IO DNSSEC validation (implies `dns`, requires one crypto provider) | Experimental |
| `doh`     | Runtime-agnostic DNS-over-HTTPS (implies `dns`, `rustls`) | Stable |
| `dot`     | Runtime-agnostic DNS-over-TLS (implies `dns`, `rustls`)   | Stable |
| `tower`   | Tower `Service` and `Layer` integration | Stable      |
| `tracing` | Transport tracing diagnostics         | Stable       |
| `http3`   | HTTP/3 via aioduct's pure Sans-IO `h3_proto` engine and thin QUIC driver over [quinn-proto](https://crates.io/crates/quinn-proto) + [quinn-udp](https://crates.io/crates/quinn-udp); works with `tokio` or `smol`, `rustls`, and one rustls provider | Experimental |

At least one runtime feature must be enabled or compilation will fail. When `rustls` is enabled, choose exactly one of `rustls-ring` or `rustls-aws-lc-rs`. The `native-tls` backend name is reserved for possible future OpenSSL/native TLS support and is not implemented today.

HTTP/3 runs aioduct's in-house, zero-`unsafe` Sans-IO HTTP/3 + QPACK protocol
engine and multi-runtime QUIC async driver directly over `quinn-proto` and
`quinn-udp` with no runtime dependency on the upstream `quinn` or `h3`
crates. Deferred capabilities fail closed until they can be implemented with
complete validation and stream-lifecycle guarantees; see the
[HTTP/3 limitations](https://adamcavendish.github.io/aioduct/http3.html#deferred-protocol-capabilities).

## Examples

Runnable examples are organized by runtime. The dispatch and proxy examples
below exercise complete request paths rather than configuration alone.

| Scenario | Tokio | smol | compio |
| --- | --- | --- | --- |
| Forward a real incoming multipart upload | [`forward-multipart`](examples/tokio/forward-multipart) | [`forward-multipart`](examples/smol/forward-multipart) | [`forward-multipart`](examples/compio/forward-multipart) |
| Use one HTTP, HTTPS, or SOCKS proxy | [`proxy-connect`](examples/tokio/proxy-connect) | [`proxy-connect`](examples/smol/proxy-connect) | [`proxy-connect`](examples/compio/proxy-connect) |
| Route through a two-hop proxy chain | [`proxy-chain`](examples/tokio/proxy-chain) | [`proxy-chain`](examples/smol/proxy-chain) | [`proxy-chain`](examples/compio/proxy-chain) |
| Select proxies by target scheme and `NO_PROXY` | [`proxy-routing`](examples/tokio/proxy-routing) | [`proxy-routing`](examples/smol/proxy-routing) | [`proxy-routing`](examples/compio/proxy-routing) |
| Compare buffered and one-shot retry behavior | [`timeout-and-retry`](examples/tokio/timeout-and-retry) | [`timeout-and-retry`](examples/smol/timeout-and-retry) | [`timeout-and-retry`](examples/compio/timeout-and-retry) |
| Complete native observability reference | [`observability`](examples/tokio/observability) | [`observability`](examples/smol/observability) | [`observability`](examples/compio/observability) |
| Stream an HTTP/3 upload and fail closed | [`http3-streaming-upload`](examples/tokio/http3-streaming-upload) | Not supported | Not supported |

To pre-size a Linux worker's file descriptor table before starting its runtime,
see the [Tokio startup example](examples/tokio/linux-fdtable-warmup/src/main.rs).
Choose the slot count from the worker's highest observed FD during a cold start
or reconnect burst, with room for expected growth. The startup code also applies
to applications using smol or Compio.

### JSON

```rust
// Requires features = ["tokio", "json"]
let resp = client.post("https://api.example.com/users")?
    .json(&serde_json::json!({"name": "Alice"}))?
    .send()
    .await?;

let user: User = resp.json().await?;
```

### Form Data

```rust
let resp = client.post("https://example.com/login")?
    .form(&[("username", "admin"), ("password", "secret")])
    .send()
    .await?;
```

### Authentication

```rust
// Bearer token
let resp = client.get("https://api.example.com/me")?
    .bearer_auth("my-token")
    .send()
    .await?;

// Basic auth
let resp = client.get("https://example.com/protected")?
    .basic_auth("user", Some("pass"))
    .send()
    .await?;
```

### Query Parameters

```rust
let resp = client.get("https://example.com/search")?
    .query(&[("q", "hello world"), ("page", "1")])
    .send()
    .await?;
// GET /search?q=hello%20world&page=1
```

### Client Configuration

```rust
use std::time::Duration;
use aioduct::TokioClient;

let client = TokioClient::builder()
    .timeout(Duration::from_secs(30))
    .max_redirects(5)
    .pool_idle_timeout(Duration::from_secs(90))
    .pool_max_lifetime(Duration::from_secs(600))
    .pool_max_idle_connections_per_key(10)
    .pool_max_in_flight_requests_per_connection(100)
    .tcp_keepalive(Duration::from_secs(60))
    .local_address("192.168.1.100".parse().unwrap())
    .build()?;
```

### Proxy

```rust
use aioduct::{ProxyConfig, TokioClient};

// HTTP CONNECT proxy
let client = TokioClient::builder()
    .proxy(ProxyConfig::http("http://proxy.example.com:8080").unwrap())
    .build()?;

// HTTPS proxy (TLS-wrapped CONNECT)
let client = TokioClient::builder()
    .proxy(ProxyConfig::https("https://proxy.example.com:443").unwrap())
    .build()?;

// SOCKS5 proxy (local DNS — client resolves hostnames)
let client = TokioClient::builder()
    .proxy(ProxyConfig::socks5("socks5://proxy.example.com:1080").unwrap())
    .build()?;

// SOCKS5h proxy (remote DNS — proxy resolves hostnames)
let client = TokioClient::builder()
    .proxy(ProxyConfig::socks5h("socks5h://proxy.example.com:1080").unwrap())
    .build()?;

// SOCKS4/SOCKS4a proxy
let client = TokioClient::builder()
    .proxy(ProxyConfig::socks4("socks4a://proxy.example.com:1080").unwrap())
    .build()?;
```

Proxy URLs can include credentials, which are automatically extracted:

```rust
// Credentials embedded in the URL are parsed automatically
let proxy = ProxyConfig::http("http://user:pass@proxy.example.com:8080").unwrap();
```

For credentials from environment variables, use `EnvCredentialResolver`:

```rust
use aioduct::EnvCredentialResolver;

// Reads AIODUCT_PROXY_USER and AIODUCT_PROXY_PASS
let client = TokioClient::builder()
    .proxy_settings(
        ProxySettings::all(
            ProxyConfig::http("http://proxy:8080").unwrap()
        )
        .proxy_credential_resolver(EnvCredentialResolver),
    )
    .build()?;
```

Proxy chaining routes requests through up to 2 proxies in sequence:

```rust
use aioduct::{ProxyChain, ProxyConfig, TokioClient};

let chain = ProxyChain::new(vec![
    ProxyConfig::socks5("socks5://exit-proxy:1080").unwrap(),
    ProxyConfig::http("http://corporate-proxy:3128").unwrap(),
]);

let client = TokioClient::builder()
    .proxy_chain(chain)
    .build()?;
```

### HTTP/2 Tuning

```rust
use aioduct::Http2Config;
use aioduct::TokioClient;

let client = TokioClient::builder()
    .tls(aioduct::tls::RustlsConnector::with_webpki_roots())
    .http2(
        Http2Config::new()
            .initial_stream_window_size(2 * 1024 * 1024)
            .adaptive_window(true)
            .keep_alive_interval(Some(Duration::from_secs(20)))
            .keep_alive_while_idle(true),
    )
    .build()?;
```

### Smol Runtime

```rust
use aioduct::SmolClient;

smol::block_on(async {
    let client = SmolClient::new();
    let resp = client.get("http://httpbin.org/get")?
        .send()
        .await?;
    println!("{}", resp.text().await?);
    Ok::<_, aioduct::AioductError>(())
});
```

### Request Forwarding (Reverse Proxy)

```rust
use aioduct::{TokioClient, Protocol};
use bytes::Bytes;
use http_body_util::Full;

# async fn example() -> Result<(), aioduct::AioductError> {
let client = TokioClient::new();

// Forward a request to an upstream, stripping a path prefix
let incoming_req = http::Request::builder()
    .method("GET")
    .uri("/api/users?page=2")
    .header("host", "proxy.example")
    .body(Full::new(Bytes::new()))
    .unwrap();

let resp = client
    .forward(incoming_req)
    .upstream("http://backend:8080".parse::<http::Uri>().unwrap())
    .strip_prefix("/api")
    .header(
        http::header::HeaderName::from_static("x-forwarded-for"),
        http::header::HeaderValue::from_static("10.0.0.1"),
    )
    .send()
    .await?;

// WebSocket upgrade forwarding (auto-detected from headers)
let ws_req = http::Request::builder()
    .method("GET")
    .uri("/ws/chat")
    .header("connection", "Upgrade")
    .header("upgrade", "websocket")
    .body(Full::new(Bytes::new()))
    .unwrap();

let resp = client
    .forward(ws_req)
    .upstream("http://ws-backend:9000".parse::<http::Uri>().unwrap())
    .send()
    .await?;

let upstream_io = resp.upgrade().await?;
// Splice with downstream: tokio::io::copy_bidirectional(...)
# Ok(())
# }
```

## CLI Tools

The workspace includes two CLI tools built on aioduct:

### aioduct-aria

An aria2-inspired parallel download tool. Splits large files into segments and downloads them concurrently using HTTP Range requests.

```sh
# Download with 8 segments
aioduct-aria -s 8 https://example.com/large-file.tar.gz

# Resume an interrupted download
aioduct-aria -c https://example.com/large-file.tar.gz
```

### aioduct-curl

A curl-inspired HTTP tool with familiar flags.

```sh
# GET request
aioduct-curl https://httpbin.org/get

# POST with JSON body
aioduct-curl -X POST -d '{"key":"val"}' -H 'Content-Type: application/json' https://httpbin.org/post

# Follow redirects, basic auth, save to file
aioduct-curl -L -u user:pass -o output.html https://example.com
```

Both tools are workspace members (`publish = false`) and serve as real-world integration examples.

## Architecture

```
HttpEngine<R, C, O, SendMode>   ← tokio, smol (R: RuntimePoll, C: ConnectorSend, Send futures)
HttpEngine<R, C, O, LocalMode>  ← compio (R: RuntimeLocal, C: ConnectorLocal, !Send)
  ├── HttpEngineCore<B>       ← shared config (pool, timeouts, netrc, etc.)
  ├── RequestBuilder<'a, R, C, O, M>
  │                           ← fluent APIs (headers, body, auth, query, timeout)
  ├── ConnectionPool          ← keyed by origin, protocol, route, address, H3 endpoint
  ├── TLS (rustls)            ← async handshake, ALPN → h1/h2; quinn-proto for h3
  ├── ConnectorSend / ConnectorLocal  ← pre-resolved socket connection and config
  └── Runtime traits
       ├── RuntimeCompletion  ← base: now, system_time, sleep, sleep_until, and block_on
       ├── RuntimePoll        ← Send spawn (tokio, smol)
       └── RuntimeLocal       ← !Send spawn (compio)

Type aliases:
  TokioClient  = HttpEngine<TokioRuntime, tokio_rt::TcpConnector, NoopObserver, SendMode>
  SmolClient   = HttpEngine<SmolRuntime, smol_rt::TcpConnector, NoopObserver, SendMode>
  CompioClient = HttpEngine<CompioRuntime, compio_rt::TcpConnector, NoopObserver, LocalMode>
```

The runtime handles scheduling. Each native TCP connector receives one
`TransportLifetime` per dial candidate, including bound dials. Forwarding
connectors pass the token to the underlying connector. Socket owners finish
it after releasing the socket and its pending operations, including when a
dial fails before it returns a stream. [Connector contract](docs/src/runtime.md#connectorsend)

```rust
/// Base runtime: execution mode, coherent monotonic clock/timers, UTC wall clock, and synchronous entry.
pub trait RuntimeCompletion: 'static {
    type Mode: ExecutionMode;
    type Sleep: Future<Output = ()>;
    fn now() -> std::time::Instant;
    fn system_time() -> std::time::SystemTime;
    fn sleep(duration: Duration) -> Self::Sleep;
    fn sleep_until(deadline: std::time::Instant) -> Self::Sleep;
    fn block_on<F: Future>(future: F) -> Result<F::Output, aioduct::AioductError>;
}

/// Send-capable runtime: spawn Send futures (Tokio and smol).
pub trait RuntimePoll: RuntimeCompletion<Mode = SendMode, Sleep: Send> + Send + Sync {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F);
}

/// Local runtime: spawn futures that need not be Send (compio).
pub trait RuntimeLocal: RuntimeCompletion {
    fn spawn_local<F: Future<Output = ()> + 'static>(future: F);
}

/// Send connector for a pre-resolved socket address.
pub trait ConnectorSend: Clone + Send + Sync + 'static {
    type Stream: hyper::rt::Read
        + hyper::rt::Write
        + SocketConfig
        + Send
        + Unpin
        + 'static;
    fn connect(
        &self, addr: SocketAddr, lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// Local connector for completion-based runtimes.
pub trait ConnectorLocal: 'static {
    type Stream: hyper::rt::Read
        + hyper::rt::Write
        + SocketConfig
        + Unpin
        + 'static;
    async fn connect(
        &self, addr: SocketAddr, lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream>;
}

/// Pluggable DNS resolution.
pub trait Resolve: Send + Sync + 'static {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan;

    fn resolve_endpoints(&self, _query: EndpointQuery) -> EndpointPlan {
        EndpointPlan::unsupported()
    }
}
```

## Comparison

| | reqwest | aioduct |
|---|---|---|
| hyper | 1.x via hyper-util legacy | 1.x direct |
| hyper-util | Required | Not used |
| Native async runtimes | tokio | tokio / smol / compio |
| TLS | rustls or native-tls | rustls (`native-tls` reserved for future support) |
| HTTP/3 | Experimental | Experimental |
| io_uring | No | Via compio |
| Connection pool | hyper-util legacy | Custom h1/h2/h3 |
| Cookie jar | Yes | Yes |
| SSE streaming | No (manual) | Built-in |
| Rate limiting | No | Built-in |
| HTTP caching | No | Built-in |
| HSTS | No | Built-in |
| Link headers | No | Built-in |
| Problem Details | No | Built-in |
| Connector layers | Via tower | Via tower |
| Happy Eyeballs | No | RFC 6555 |
| Digest auth | No | Built-in |
| Bandwidth limiter | No | Built-in |
| Netrc | No | Built-in |
| Request timings | No | Observer |
| Connection coalescing | No | Built-in (RFC 7540) |
| DNS-over-HTTPS/TLS | No | Built-in |
| HTTP/3 0-RTT | No | Unsupported |
| Request forwarding | No | Built-in |

## Local development

See the [contributing guide](CONTRIBUTING.md) for Rust coding standards and
checks to run before opening a pull request.

Run `just build` to build only the aioduct library with Tokio, smol, compio,
and their blocking wrappers. Use `just build-workspace` to include the CLI,
companion crates, and examples. Run WASI-P2 guest tests separately with
`just test-wasi-p2`.

`just test-all` runs the three native runtimes together with each rustls
provider. It also runs the full Wasmtime suites with smol and compio
separately, with aioduct's Tokio feature disabled. These four configurations
run without keeping a separate incremental cache for each one.
Regular Cargo builds and focused test runs keep their usual incremental settings.

Related integration tests share an executable. To exercise [DNS resolution](crates/aioduct/tests/transport/dns_tests.rs)
on all three native runtimes and their blocking wrappers, run
`cargo nextest run -p aioduct --features tokio,smol,compio,blocking --test transport dns_tests::`.

For a fresh build with limited disk space, `CARGO_PROFILE_TEST_STRIP=symbols just test-all`
also strips test binaries. Leave symbols enabled for readable backtraces.

## MSRV

The minimum supported Rust version is **1.97.0** (edition 2024).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT License ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.
