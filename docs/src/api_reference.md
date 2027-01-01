# API Reference

This page covers the main types and their methods. For full documentation, see `cargo doc --features tokio,rustls,rustls-ring,json`.

## Client Types

aioduct provides ergonomic type aliases for the most common configurations:

| Type Alias     | Expands To                                          | Runtime   |
|----------------|-----------------------------------------------------|-----------|
| `TokioClient`  | `HttpEngine<TokioRuntime, tokio_rt::TcpConnector, NoopObserver, SendMode>` | tokio     |
| `SmolClient`   | `HttpEngine<SmolRuntime, smol_rt::TcpConnector, NoopObserver, SendMode>`   | smol      |
| `CompioClient` | `HttpEngine<CompioRuntime, compio_rt::TcpConnector, NoopObserver, LocalMode>` | compio |

### Construction

```rust,no_run
use aioduct::TokioClient;
use std::time::Duration;

// Default configuration
let client = TokioClient::new();

// With rustls TLS (requires `rustls` and exactly one rustls provider)
let client = TokioClient::with_rustls();

// Custom configuration via builder
let client = TokioClient::builder()
    .timeout(Duration::from_secs(30))
    .connect_timeout(Duration::from_secs(10))
    .max_redirects(5)
    .pool_idle_timeout(Duration::from_secs(90))
    .pool_max_lifetime(Duration::from_secs(600))
    .pool_max_idle_connections_per_key(10)
    .pool_max_connections_per_key(64)
    .pool_max_in_flight_requests_per_connection(100)
    .auto_tune(aioduct::AutoTuneConfig::default())
    .build()?;
```

Tokio, smol, and compio share the same native client builder surface, with
`unix_socket` restricted to `SendMode` builders at compile time. Blocking
clients wrap an already-configured async or local client, so pool, timeout,
TLS, proxy, retry, and HTTP/2 keep-alive settings are preserved by the wrapper.
The [WASI guest](wasi_p2.md) delegates pooling, DNS, proxy routing, and TLS
to the host.

### HTTP Methods

| Method      | Description                    |
|-------------|--------------------------------|
| `get(url)`  | Start a GET request            |
| `head(url)` | Start a HEAD request           |
| `post(url)` | Start a POST request           |
| `put(url)`  | Start a PUT request            |
| `patch(url)`| Start a PATCH request          |
| `delete(url)` | Start a DELETE request       |
| `request(method, url)` | Start a request with any HTTP method |

All methods return `Result<RequestBuilder<'_, R, C, O, M>>` — the URL is parsed immediately and invalid URLs produce an error.

### HttpEngineBuilder Options

`HttpEngineBuilder<R, C, O, M>` is returned by `TokioClient::builder()` / `TokioClient::builder_with_connector(connector)` (and similarly for `SmolClient` in `SendMode` and `CompioClient` in `LocalMode`).

| Method                  | Default      | Description                          |
|-------------------------|-------------|--------------------------------------|
| `base_url(&str)`        | None        | Base URL that relative request URLs resolve against (RFC 3986) |
| `timeout(Duration)`     | None        | Overall request deadline             |
| `connect_timeout(Duration)` | None   | One connection-acquisition deadline across pool coordination, DNS, transport, proxy, TLS, and protocol setup |
| `read_timeout(Duration)` | None      | Timeout between response body chunks |
| `write_timeout(Duration)` | None      | Timeout between request body chunks (upload) |
| `tcp_keepalive(Duration)` | None     | Enable TCP keepalive with given interval |
| `local_address(IpAddr)`   | None     | Bind outgoing connections to a local IP  |
| `address_family(AddressFamily)` | Any | Restrict/prefer IP family (Ipv4Only, Ipv6Only, PreferIpv4, PreferIpv6) for resolved connections |
| `client_side_load_balancing(config)` | Disabled | [Balance direct HTTP/1.1, HTTP/2 and HTTP/3 requests across discovered addresses](runtime.md#endpoint-discovery-and-client-side-load-balancing). Pass `ClientSideLoadBalancingConfig::default()` to opt in. |
| `max_redirects(usize)`  | 10          | Maximum redirect hops (0 = disabled) |
| `referer(bool)`         | false       | Set `Referer` header on redirects    |
| `https_only(bool)`      | false       | Reject non-HTTPS URLs                |
| `https_service_binding(bool)` | true  | Consult RFC 9460 `HTTPS` DNS service-binding records on direct `https://` requests when the configured resolver supports them |
| `pool_idle_timeout(Duration)` | 90s  | Idle connection lifetime             |
| `pool_max_lifetime(Duration)` | None | Maximum connection age before reuse stops |
| `pool_max_idle_connections_per_key(usize)` | 10 | Idle connections per lookup key (0 disables idle retention)      |
| `pool_max_connections_per_key(usize)` | Unlimited | Physical dial candidates and transports per capacity key, including disposal (0 is unlimited) |
| `pool_max_in_flight_requests_per_connection(usize)` | H2 256, H3 1,024 | Positive local exchange budget per connection for both protocols. Zero fails at build time. |
| `pool_http2_expand_to(usize)` | 1 | Maximum eligible HTTP/2 connections per route or per managed address, including the first. Zero returns `AioductError::ZeroLimit` at build time. |
| `pool_connection_wait_timeout(Duration)` | Unset | H2 waits without a separate deadline. Zero fails fast. HTTP/1 and HTTP/3 queue only with a positive wait and a physical cap. |
| `pool_max_waiters(usize)` | 256 | Global bound on queued and assigned tickets awaiting claim |
| `default_headers(HeaderMap)` | User-Agent | Headers applied to every request |
| `no_default_headers()`  | —           | Remove all default headers           |
| `tls(RustlsConnector)`  | None        | Custom rustls configuration, including caller-built ECH configs |
| `danger_accept_invalid_certs()` | —  | Accept any TLS certificate (INSECURE) |
| `no_decompression()`    | —           | Disable automatic response decompression |
| `netrc(Netrc)` | None | Apply explicitly loaded credentials to matching native request hosts |
| `system_proxy()`        | —           | Read proxy from HTTP_PROXY/HTTPS_PROXY/NO_PROXY env vars |
| `proxy_settings(ProxySettings)` | None | Fine-grained HTTP/HTTPS proxy with bypass rules |
| `http2(Http2Config)`    | None   | Configure HTTP/2 parameters (window sizes, keepalive, frame size); validated at `build()` (`InvalidConfig` / `ZeroLimit`) |
| `http3(Http3Mode)`      | `Disabled` | Configure HTTP/3 mode (`Disabled`, `AltSvc`, `Prefer`, `Strict`) (`http3` + `rustls`) |
| `http3_local_port(u16)` | 0 (ephemeral) | Bind the shared HTTP/3 UDP endpoint to a fixed local port (`http3` + `rustls`; fails `build()` if non-zero with a finite `pool_max_connections_per_key`) |
| `http3_config(Http3Config)` | None | Configure HTTP/3 and QUIC transport parameters (including `Http3CongestionControl` and `initial_congestion_window`; validated at `build()`) |
| `h3_zero_rtt(bool)`     | false  | Enable QUIC 0-RTT early data for safe replayable repeat HTTP/3 requests (`http3` + `rustls`) |
| `h3_udp_socket_factory(impl H3UdpSocketFactory)` | None | Supply custom shared/exclusive UDP sockets for HTTP/3 (`http3` + `rustls`; see [HTTP/3](http3.md)) |
| `adaptive_h2c(bool)` | false | [Probe for HTTP/2](request_dispatch.md#adaptive-cleartext-http2) on ordinary cleartext TCP requests, with HTTP/1.1 fallback |
| `h2c_probe_ttl(Duration)` | 5 min | Cache adaptive h2c results for requests and forwards; does not enable probing |
| `connection_coalescing(bool)` | true | Reuse direct HTTP/2 and HTTP/3 connections across HTTPS origins sharing a resolved IP and valid SAN certificate |
| `auto_tune(AutoTuneConfig)` | Off | Use HTTP/1.1 for known request bodies at or above the configured threshold |
| `automatic_content_digest(bool)` | false | Insert SHA-256 `Content-Digest` for buffered native request bodies before automatic signing |
| `message_signature(config, signer)` | None | Sync automatic RFC 9421 request signing for finalized native requests |
| `message_signature_async(config, signer)` | None | Async automatic RFC 9421 request signing (`MessageSignatureAsyncSigner` on `SendMode`, `MessageSignatureLocalAsyncSigner` on `LocalMode`) |
| `retry(RetryConfig)`    | None        | Default retry policy for all requests |
| `cookie_jar(CookieJar)` | None       | Enable automatic cookie management   |
| `rate_limiter(RateLimiter<R>)` / `system_rate_limiter(RateLimiter)` / `max_requests_per_sec(u64)` | None | Token-bucket rate limiter for outgoing requests (runtime-bound or cross-runtime `SystemClock`; `0` fails `build()` with `ZeroLimit`, `> 1_000_000_000` fails with `InvalidConfig`) |
| `bandwidth_limiter(BandwidthLimiter<R>)` / `system_bandwidth_limiter(BandwidthLimiter)` / `max_download_speed(u64)` | None | Token-bucket download bandwidth limiter (runtime-bound or cross-runtime `SystemClock`; zero fails `build()` with `ZeroLimit`) |
| `with_default_cache()` / `with_cache_config(CacheConfig)` / `with_cache_store(impl CacheStore)` / `cache(HttpCache<R>)` / `system_cache(HttpCache)` | None | Enable HTTP response caching (client-owned/shared runtime-bound or cross-runtime `SystemClock`) |
| `with_hsts()` / `hsts(HstsStore<R>)` / `system_hsts(HstsStore)` | None | Enable HSTS HTTP-to-HTTPS upgrade (client-owned/shared runtime-bound or cross-runtime `SystemClock`) |
| `resolver(impl Resolve)` / `dns_resolver(DnsResolver<R>)` / `dns(DnsConfig)` / `dns_from_system()` / `dns_over_https(IpAddr, &str)` / `dns_over_http3(IpAddr, &str)` / `dns_over_tls(IpAddr, &str)` / `dns_over_quic(IpAddr, &str)` | Runtime default | Configure DNS resolution: custom or cross-runtime `DnsResolver<SystemClock>` via `resolver(...)`, shared runtime-bound `DnsResolver<R>` via `dns_resolver(...)`, or client-owned runtime-bound DNS shortcuts (`dns` / `doh` / `doh3` / `dot` / `doq` features) |

Built engines expose borrowed access to configured stores via
`HttpEngine::{cache, hsts, rate_limiter, bandwidth_limiter}` returning
`Option<&Store<AttachedClock>>` (preventing re-attachment to another builder),
alongside crate-root clock-domain markers `SystemClock` and `AttachedClock`,
`HttpCacheBuilder`, and (with `dns`) `DnsResolverBuilder`.

`auto_tune(AutoTuneConfig)` is opt-in and deterministic. A request with an
exact body size at or above `large_body_threshold` (16 MiB by default) uses
HTTP/1.1. Unknown-length
streaming bodies and smaller bodies retain automatic protocol selection,
including adaptive h2c when enabled. Explicit versions and required h2c
take precedence over auto-tuning. The policy does not buffer,
split, retry, or duplicate request bodies. CONNECT and Upgrade requests bypass
this rule. It applies to native request execution; `forward()` and the
WASI guest transport retain their existing protocol behavior. The endpoint must
accept HTTP/1.1: a protocol rejection is returned without an auto-tune fallback.

To change the threshold, use
`AutoTuneConfig::default().large_body_threshold(64 * 1024 * 1024)`.

> `base_url(&str)` and the fallible DNS/TLS helpers (`dns_from_system()`,
> `dns_over_https(...)`, `dns_over_http3(...)`, `dns_over_tls(...)`,
> `dns_over_quic(...)`, and `add_root_certificates_pem_bundle(...)`) return
> `Result` because they validate
> or load configuration eagerly; the other setters return `Self`. When a base URL
> is set, a relative request URL (e.g. `client.get("users")`) resolves against it
> per RFC 3986, while an absolute request URL overrides it.

### Retry Boundaries

Configured retry applies to execution errors and response statuses before the
final response is selected. Once selected, response body reads, decoding, and
library processing errors fail directly; they do not invoke a custom retry
classifier. This also applies to eager cache pre-reading, which can make
`send()` return an error before exposing a response. Without a cache, the same
body failure may instead be returned by a later `bytes()` or stream read.
Returned streaming data is never transparently retried or spliced.

This rule is independent of whether observation is enabled. It removes the
previous eager-cache-only opportunity to retry body failures, while preserving
pre-selection execution/status retry and its replay, retry-count, and budget
limits. Retry remains disabled unless configured.

### Timeout Boundaries

All request and connection timeouts are unset by default. For ordinary H2
requests, use the default single connection. Use `.timeout(Duration::from_secs(30))`
to bound an attempt through `send()`, or `.pool_http2_expand_to(4)` to allow
additional connections when long-lived exchanges fill the local budget.
Neither requires setting a physical cap. See [HTTP/2 configuration](connection_pool.md#choosing-an-http2-policy).

| Timeout | Phase covered | Phase not covered |
|---------|---------------|-------------------|
| `timeout(Duration)` | One request attempt until `send()` returns, including redirects, response headers, and body upload | Retry backoff, later retry attempts, and response body reads after `send()` returns |
| `connect_timeout(Duration)` | Pool coordination, DNS, TCP or QUIC setup, every proxy hop, TLS, protocol setup, and adaptive h2c SETTINGS confirmation even on a pool hit | Sending on a confirmed connection, request upload, response headers after dispatch, and response body reads |
| `pool_connection_wait_timeout(Duration)` | Time queued for a negotiation, exchange, sender or dial slot, including assigned but unclaimed resources | DNS and establishment after claiming a dial |
| `read_timeout(Duration)` | Gaps between response body chunks | Waiting for response headers and request upload |
| `write_timeout(Duration)` | Gaps while uploading request body chunks | Waiting for response headers and response body reads |

A queued request uses the earliest applicable request, connection, pool or
already-running first-byte deadline. Taking over a failed dial preserves the
remaining connection budget. A stalled negotiation can block followers
indefinitely when no deadline applies.

Per-request timeout setters override client defaults. `no_timeout()` disables a
client-level overall request timeout for one request, while phase-specific
timeouts still apply if configured on that request. When retries are enabled,
this timeout applies per attempt; it does not cap total wall-clock time across
backoff sleeps and later attempts. Use `read_timeout()` to bound stalled response
body reads after `send()` returns.

## RequestBuilder

Fluent builder for configuring a single request (`RequestBuilder<'a, R, C, O = NoopObserver, M = SendMode>`), returned by `HttpEngine` methods across both `SendMode` and `LocalMode`. Owned builders returned by `HttpClient::request()` use `OwnedRequestBuilder<R, C, O, M>` and implement `RequestBuilderExt`. Fluent setters that cannot fail immediately record the error and return it from `build()` or `send()`.

### Headers

```rust,no_run
# use aioduct::{TokioClient, HeaderMap};
# let client = TokioClient::new();
// Typed header
use http::header::{HeaderName, HeaderValue, ACCEPT};
let rb = client.get("http://example.com").unwrap()
    .header(ACCEPT, HeaderValue::from_static("application/json"));

// String header (fallible)
let rb = client.get("http://example.com").unwrap()
    .header_str("x-custom", "value").unwrap();

// Bulk headers
let mut headers = HeaderMap::new();
headers.insert("x-a", "1".parse().unwrap());
headers.insert("x-b", "2".parse().unwrap());
let rb = client.get("http://example.com").unwrap()
    .headers(headers);
```

Typed `HeaderValue` metadata is preserved. If a request header value is marked
sensitive with `set_sensitive(true)`, aioduct strips that header on cross-origin
redirects in addition to the built-in `Authorization`, `Cookie`, and
`Proxy-Authorization` stripping.

### Authentication

```rust,no_run
# use aioduct::TokioClient;
# let client = TokioClient::new();
// Bearer token
let rb = client.get("http://example.com").unwrap()
    .bearer_auth("my-token");

// Basic auth
let rb = client.get("http://example.com").unwrap()
    .basic_auth("user", Some("password"));
```

### Body

```rust,no_run
# use aioduct::TokioClient;
# let client = TokioClient::new();
// Raw bytes
let rb = client.post("http://example.com").unwrap()
    .body("raw body content");

// URL-encoded form
let rb = client.post("http://example.com").unwrap()
    .form(&[("username", "admin"), ("password", "secret")]);

// Multipart form-data
// Generated boundaries are RFC 2046-safe and at most 70 bytes.
// let rb = client.post("http://example.com").unwrap()
//     .multipart(aioduct::Multipart::new().text("field", "value"));
//
// Custom boundary (validated, 1-70 RFC 2046 chars) and subtype:
// let form = aioduct::Multipart::new()
//     .with_boundary("WebKitFormBoundaryABC123")?   // Result
//     .subtype("mixed")?                            // multipart/mixed
//     .text("field", "value");

// JSON (requires `json` feature)
// let rb = client.post("http://example.com").unwrap()
//     .json(&my_struct).unwrap();
```

### Query Parameters

```rust,no_run
# use aioduct::TokioClient;
# let client = TokioClient::new();
let rb = client.get("http://example.com/search").unwrap()
    .query(&[("q", "hello world"), ("page", "1")]);
// Sends: GET /search?q=hello%20world&page=1
```

### Other Options

`RequestBuilder::adaptive_h2c(bool)` overrides the client default for the
whole request, including cross-origin redirects and retries. `true` allows
cleartext HTTP/2 probing; `false` disables it without pinning HTTPS to HTTP/1.1.
See [adaptive cleartext HTTP/2](request_dispatch.md#adaptive-cleartext-http2).

```rust,no_run
# use aioduct::TokioClient;
# let client = TokioClient::new();
use std::time::Duration;

let rb = client.get("http://example.com").unwrap()
    .timeout(Duration::from_secs(5))     // per-request timeout
    .connect_timeout(Duration::from_secs(2)) // per-request connection timeout
    .read_timeout(Duration::from_secs(30))   // per-request response read-gap timeout
    .write_timeout(Duration::from_secs(10))  // per-request upload timeout
    .automatic_content_digest(true)          // per-request SHA-256 Content-Digest
    .no_decompression()                      // per-request: skip Accept-Encoding + decoding
    .retry(aioduct::RetryConfig::default())  // per-request retry policy (Send and Local)
    .version(http::Version::HTTP_11);    // force HTTP version

// HTTP/1.1 upgrade (WebSocket)
let rb = client.get("http://example.com/ws").unwrap()
    .upgrade();  // sets Connection: Upgrade, Upgrade: websocket, Sec-WebSocket-Version: 13, OS-entropy Sec-WebSocket-Key, HTTP/1.1 (AioductError::Entropy on OS entropy failure)

// HTTP/2 (RFC 8441) or HTTP/3 (RFC 9220) Extended CONNECT
let rb = client.request(http::Method::CONNECT, "https://example.com/ws").unwrap()
    .protocol("websocket");  // sets :protocol token (requires CONNECT; incompatible with .upgrade())
```

### Inspecting a builder

Read accessors let you inspect a configured request before sending it (e.g. for
logging, signing, or library wrappers). `method_ref()` returns the method,
`url()` the resolved URL, and `headers_ref()` the headers added so far (client
default headers are merged at send time, so they are not reflected here). Call
`build()` to get the full `http::Request` without sending.

```rust,no_run
# use aioduct::TokioClient;
# let client = TokioClient::new();
let rb = client.post("http://example.com/api").unwrap()
    .header(http::header::ACCEPT, http::HeaderValue::from_static("application/json"));
assert_eq!(rb.method_ref(), &http::Method::POST);
assert_eq!(rb.url().to_string(), "http://example.com/api");
assert!(rb.headers_ref().contains_key(http::header::ACCEPT));
```

The builders are `#[must_use]`: a `RequestBuilder` that is never sent or built,
or an `HttpEngineBuilder`
that is never built, produces a compiler warning.

### HTTP Message Signatures

`MessageSignatureConfig` builds RFC 9421 request signature bases and formats the
`Signature-Input` / `Signature` headers from caller-provided signature bytes.
`MessageSignature` parses existing signature fields by label and rebuilds the
request or response signature base for caller-owned verification. The context
helpers support caller-supplied trailer field components with `;tr`.
`MessageSignatureVerificationPolicy` applies request verification policy checks
before invoking caller-owned cryptographic verification. When body bytes are
attached to verification contexts, the policy also verifies covered SHA-256
`Content-Digest` fields before calling the verifier. The helpers are portable and
do not choose a cryptographic algorithm.

```rust,no_run
# use aioduct::{MessageSignatureComponent, MessageSignatureConfig};
# use http::{HeaderMap, Method, Uri};
# fn example() -> Result<(), Box<dyn std::error::Error>> {
let target_uri: Uri = "https://example.com/api".parse()?;
let request_target: Uri = "/api".parse()?;
let headers = HeaderMap::new();

let config = MessageSignatureConfig::new("sig1")?
    .component(MessageSignatureComponent::method())
    .component(MessageSignatureComponent::authority())
    .created(1_618_884_473)
    .key_id("test-key");

let base = config.signature_base(&Method::GET, &target_uri, &request_target, &headers)?;
let signature = sign_with_your_key(base.as_bytes());
let signature_headers = config.headers_from_signature(signature)?;
# Ok(())
# }
# fn sign_with_your_key(_: &[u8]) -> Vec<u8> { vec![1, 2, 3] }
```

Response bases can cover `@status`, response fields, and selected related
request components with `;req`:

```rust,no_run
# use aioduct::{MessageSignatureComponent, MessageSignatureConfig};
# use http::{HeaderMap, Method, StatusCode, Uri};
# fn example() -> Result<(), Box<dyn std::error::Error>> {
let target_uri: Uri = "https://example.com/api".parse()?;
let request_target: Uri = "/api".parse()?;
let request_headers = HeaderMap::new();
let response_headers = HeaderMap::new();

let config = MessageSignatureConfig::new("reqres")?
    .component(MessageSignatureComponent::status())
    .component(MessageSignatureComponent::method().related_request())
    .created(1_618_884_479);

let base = config.request_response_signature_base(
    &Method::POST,
    &target_uri,
    &request_target,
    &request_headers,
    StatusCode::OK,
    &response_headers,
)?;
# let _ = base;
# Ok(())
# }
```

Use `MessageSignatureRequestContext::with_trailers(...)` or
`MessageSignatureResponseContext::with_trailers(...)` with
`signature_base_for_request_context()`, `response_signature_base_for_context()`,
or `request_response_signature_base_for_context()` when a signature covers
caller-supplied trailer fields with `;tr`.

Native clients can also sign each finalized request attempt automatically:

```rust,no_run
# use aioduct::{MessageSignatureComponent, MessageSignatureConfig, TokioClient};
# fn example() -> Result<(), Box<dyn std::error::Error>> {
let config = MessageSignatureConfig::new("sig1")?
    .component(MessageSignatureComponent::method())
    .component(MessageSignatureComponent::authority())
    .key_id("test-key");

let client = TokioClient::builder()
    .message_signature(config, |base: &[u8]| Ok(sign_with_your_key(base)))
    .build()?;
# let _ = client;
# Ok(())
# }
# fn sign_with_your_key(_: &[u8]) -> Vec<u8> { vec![1, 2, 3] }
```

Automatic signing runs after default headers, cookies, cache validators,
digest-auth retry headers, forwarding request rewrites, and framing
cleanup. When configured, it replaces only its configured label in
`Signature-Input` and `Signature` on every native dispatch attempt.

Use `message_signature_async(...)` for send-runtime signers that return `Send`
futures on `SendMode` or `MessageSignatureLocalAsyncSigner` on `LocalMode` whose
future does not need to be `Send`. Async signers receive an owned
`MessageSignatureBase`, so request/header borrows are not held across the signer
await point.

Forward builders can sign the downstream response with
`response_message_signature(...)` or `response_message_signature_async(...)`
(accepting `MessageSignatureAsyncSigner` on `SendMode` or
`MessageSignatureLocalAsyncSigner` on `LocalMode`). Forward response signing runs
after upstream response hop-by-hop cleanup and `on_response`, preserves unrelated
signature labels, replaces its configured label, and uses the inbound request
snapshot for related-request components. Use `downstream_target_uri(...)` when an
origin-form inbound request needs related-request `@scheme`, `@authority`, or
`@target-uri` coverage.

Forward builders can also call `response_content_digest(max_bytes)` to buffer the
downstream response body up to a caller-supplied cap and insert SHA-256
`Content-Digest` before response signing. Existing `Content-Digest` fields are
preserved without buffering, bodyless responses such as `HEAD`, `204`, `205`, and
`304` are skipped, and bodies over the cap fail closed.

Use `automatic_content_digest(true)` on the client builder or a request builder
to insert `Content-Digest: sha-256=:...:` for buffered native request bodies that
do not already have `Content-Digest`. The header is generated after request preparation
and before automatic signing, so signatures covering `content-digest` cover the
generated value. Requests without a configured body are left unchanged. Streaming
bodies are not buffered; provide `Content-Digest`
explicitly for those requests. Use `sha256_content_digest_value(...)` for an
in-memory body, or `sha256_content_digest_value_from_digest(...)` after hashing a
streaming body out-of-band.

`AcceptSignature` parses and formats RFC 9421 `Accept-Signature` negotiation
fields. `AcceptSignatureFulfillment` turns accepted entries into concrete
`MessageSignatureConfig` values after validating the target shape and requested
metadata:

```rust,no_run
# use aioduct::{
#     AcceptSignature, AcceptSignatureEntry, AcceptSignatureFulfillment,
#     MessageSignatureComponent,
# };
# use http::{HeaderMap, StatusCode};
# fn example(mut headers: HeaderMap) -> Result<(), Box<dyn std::error::Error>> {
let accept = AcceptSignature::new().entry(
    AcceptSignatureEntry::new("sig1")?
        .component(MessageSignatureComponent::status())
        .created()
        .key_id("test-key"),
);

let configs = accept.response_signature_configs(
    &AcceptSignatureFulfillment::new()
        .created(1_618_884_500)
        .key_id("test-key"),
)?;
let signature_headers = configs[0].sign_response(
    StatusCode::OK,
    &headers,
    &|base: &[u8]| Ok(sign_with_your_key(base)),
)?;
signature_headers.insert_into(&mut headers)?;
# Ok(())
# }
# fn sign_with_your_key(_: &[u8]) -> Vec<u8> { vec![1, 2, 3] }
```

`AcceptSignature::from_headers()` parses combined field values. The fulfillment
helpers do not choose keys or algorithms and do not automatically decide which
requests to honor; callers still generate timestamps, run cryptography, and
attach `Signature-Input` / `Signature` fields.

For verification, configure a policy, then pass the selected label, rebuilt base,
signature bytes, and metadata to your own verifier:

```rust,no_run
# use aioduct::{
#     MessageSignatureComponent, MessageSignatureVerificationInput,
#     MessageSignatureVerificationPolicy,
# };
# use http::{HeaderMap, Method, Uri};
# fn example(headers: HeaderMap) -> Result<(), Box<dyn std::error::Error>> {
let target_uri: Uri = "https://example.com/api".parse()?;
let request_target: Uri = "/api".parse()?;

let policy = MessageSignatureVerificationPolicy::new()
    .required_component(MessageSignatureComponent::method())
    .accepted_algorithm("ed25519")
    .accepted_key_id("test-key")
    .validation_time(1_618_884_500)
    .max_age(300);

policy.verify_request(
    &headers,
    "sig1",
    &Method::GET,
    &target_uri,
    &request_target,
    &|input: MessageSignatureVerificationInput<'_>| {
        Ok(verify_with_your_key(
            input.signature_base(),
            input.signature(),
            input.params(),
        ))
    },
)?;
# Ok(())
# }
# fn verify_with_your_key(_: &[u8], _: &[u8], _: &aioduct::MessageSignatureParams) -> bool {
#     true
# }
```

If the selected signature covers `content-digest` and you have the body bytes,
use `MessageSignatureRequestContext::new(...).with_body(body)` with
`verify_request_context(...)`. For responses, attach bytes with
`MessageSignatureResponseContext::new(...).with_body(body)`. Mismatched,
malformed, or unsupported digest fields fail before the verifier callback runs;
contexts without body bytes keep the previous signature-only behavior. If the
selected signature covers trailer fields with `;tr`, attach trailer maps with
`with_trailers(...)`; missing trailer maps fail before the verifier callback
runs.

Response verification uses borrowed context values so signatures can cover both
the response and selected related request components:

```rust,no_run
# use aioduct::{
#     MessageSignatureComponent, MessageSignatureRequestContext,
#     MessageSignatureResponseContext, MessageSignatureVerificationInput,
#     MessageSignatureVerificationPolicy,
# };
# use http::{HeaderMap, Method, StatusCode, Uri};
# fn example(request_headers: HeaderMap, response_headers: HeaderMap) -> Result<(), Box<dyn std::error::Error>> {
let target_uri: Uri = "https://example.com/api".parse()?;
let request_target: Uri = "/api".parse()?;
let request = MessageSignatureRequestContext::new(
    &Method::POST,
    &target_uri,
    &request_target,
    &request_headers,
);
let response = MessageSignatureResponseContext::new(StatusCode::OK, &response_headers);

let policy = MessageSignatureVerificationPolicy::new()
    .required_component(MessageSignatureComponent::status())
    .required_component(MessageSignatureComponent::method().related_request())
    .validation_time(1_618_884_500);

policy.verify_request_response(
    request,
    response,
    "sig1",
    &|input: MessageSignatureVerificationInput<'_>| {
        Ok(verify_with_your_key(
            input.signature_base(),
            input.signature(),
            input.params(),
        ))
    },
)?;
# Ok(())
# }
# fn verify_with_your_key(_: &[u8], _: &[u8], _: &aioduct::MessageSignatureParams) -> bool {
#     true
# }
```

If the selected signature includes `created` or `expires`, set
`validation_time()`; otherwise the policy fails closed with
`MissingValidationTime` instead of silently accepting stale metadata.

`MessageSignature::verify_response()` and `verify_request_response()` apply the
same policy to an already parsed signature.

### Sending

```rust,no_run
# use aioduct::TokioClient;
# async fn example() -> Result<(), aioduct::AioductError> {
# let client = TokioClient::new();
let resp = client.get("http://example.com")?.send().await?;
# Ok(())
# }
```

## Error Handling

Every fallible API returns `AioductError`, which is fully value-typed
(`Clone + Debug + PartialEq + Eq`) along with all of its structured payload
types. Structured domain payloads such as `IoError` (I/O kind, optional OS
error code, and message), `TlsError` (TLS handshakes, verification, alerts,
ALPN, config, and strict PEM parsing), `ProxyError` (proxy configuration, HTTP
`CONNECT`, and SOCKS4/SOCKS5 handshakes), `HttpProtocolError` (HTTP/1.1,
HTTP/2, HTTP/3, and QUIC protocol/transport failures), `ChunkDownloadError`
(parallel ranged download framing, `Content-Range`, validators, workers, and
`ChunkSink`), `MessageSignatureError` (RFC 9421), `DnsError` (DNS resolution,
wire, framing, DNSSEC validation via `DnssecValidationKind`, TLS/DoT, DoH via
`DnsHttpKind`, and DoQ / DoH3 via `DnsQuicKind` / `DnsHttpKind` /
`DnsEncryptedProtocol` on native targets with the `dns` / `dnssec` / `dot` /
`doh` / `doh3` / `doq` features), `WasiHostError` (Wasmtime host policy with the `wasmtime` feature),
and `WasiError` (WASI Preview 2 guest-side errors with the `wasi-p2` feature)
are reachable through `AioductError::io()`, `AioductError::tls()`,
`AioductError::proxy()`, `AioductError::http_protocol()`,
`AioductError::chunk_download()`, `AioductError::message_signature()`,
`AioductError::dns()`, `AioductError::wasi_host()`, and `AioductError::wasi()`.
Send-phase failures are wrapped in `AioductError::Context`, which carries the
redacted request URL and, when known, the remote address. `AioductError::url()`
reads the URL and `inner()` returns the wrapped `&AioductError` when you need
to match its variant; classifiers such as `is_timeout()`, `is_connect()`,
`is_tls()`, `is_proxy()`, `is_http_protocol()`, `is_chunk_download()`,
`is_dns()`, `is_status()`, and `status()` see through the context. `source()`
traverses `Context` wrappers, and `root_cause()` returns the deepest
`AioductError` in that chain.

Timeout helpers distinguish the configured phases:

| AioductError | Typical source |
|--------------|------------------|
| `Timeout` | Overall request deadline from `timeout()` |
| `ConnectTimeout` | Connection establishment deadline from `connect_timeout()` |
| `ReadTimeout` | Gap between response body chunks from `read_timeout()` |
| `WriteTimeout` | Gap between request header/body write progress from `write_timeout()` |
| `PoolWaitTimeout` | Connection pool wait from `pool_connection_wait_timeout()` |

### Reading the body of an error response

`error_for_status()` turns a 4xx/5xx into `AioductError::Status(code)` and does not
capture the body, so the error value stays cheap. When you need the error
payload (an API's JSON error message, for example), read it as a separate stage:
`status()` is a synchronous, non-consuming check, so gate on it and then read the
body yourself.

```rust,no_run
# use aioduct::TokioClient;
# async fn example() -> Result<(), aioduct::AioductError> {
# let client = TokioClient::new();
let resp = client.get("http://example.com/api")?.send().await?;
if resp.status().is_client_error() || resp.status().is_server_error() {
    let status = resp.status();
    let body = resp.text().await?; // read the error body as its own stage
    eprintln!("server said {status}: {body}");
    return Ok(());
}
let body = resp.text().await?; // success path
# let _ = body;
# Ok(())
# }
```

`error_for_status_ref()` borrows instead of consuming, so you can check status
without giving up ownership of the response, then read the body on either branch.
Status and body are intentionally decoupled, and reading the body consumes the
response (no implicit buffering), matching reqwest's and aiohttp's model.

## Response / ResponseBody

The response type returned after sending a request. `SendMode` engines return `Response` (`Response<ResponseBody<SendMode>>`); `LocalMode` engines return `Response<ResponseBody<LocalMode>>`. Both implement `ResponseExt` and `SseResponseExt`.

Native streaming and upgrade carriers share a sealed `ExecutionMode` type parameter that defaults to `SendMode` (`Send + Unpin`, used by Tokio and smol) and accepts `LocalMode` (`!Send + Unpin`, used by Compio): `ResponseBody<M>`, `BodyStream<M>`, `BodyNext<'a, M>`, `SseStream<M>`, `SseNext<'a, M>`, `Upgraded<M>`, and `RawUpgraded<M>`.

### Inspecting

```rust,no_run
# use aioduct::TokioClient;
# async fn example() -> Result<(), aioduct::AioductError> {
# let client = TokioClient::new();
# let resp = client.get("http://example.com")?.send().await?;
let status = resp.status();           // StatusCode
let headers = resp.headers();         // &HeaderMap
let version = resp.version();         // Version
let length = resp.content_length();   // Option<u64>
let range = resp.content_range();     // Option<ContentRange> — RFC 9110 §14.4 byte Content-Range
let url = resp.url();                 // &Uri — final URL after redirects
let tls = resp.tls_info();            // Option<&TlsInfo> — TLS handshake info
let quic = resp.quic_stats();         // Option<&QuicConnectionStats> — HTTP/3 QUIC stats snapshot
# Ok(())
# }
```

`content_range()` is available on `Response`, `BlockingResponse`, `WasiResponse`,
and `ResponseExt`. Following RFC 9110 §§14.4, 15.3.7, and
15.5.17, it returns `Some(ContentRange)` only for a single-part
`206 Partial Content` response with a satisfied byte range (excluding
`multipart/byteranges` / `multipart/x-byteranges`) or a
`416 Range Not Satisfiable` response with an unsatisfied byte range
(`bytes */complete-length`). Duplicate headers, non-`bytes` range units, invalid
bounds, and other status codes return `None`. Inspect the parsed value with
`byte_range()` (`Option<(u64, u64)>`), `byte_len()` (`Option<u64>`),
`complete_length()` (`Option<u64>`), `is_unsatisfied()` (`bool`), or `Display`.

### Error on Status

```rust,no_run
# use aioduct::TokioClient;
# async fn example() -> Result<(), aioduct::AioductError> {
# let client = TokioClient::new();
// Consume the response, returning Err for 4xx/5xx
let resp = client.get("http://example.com")?.send().await?
    .error_for_status()?;

// Non-consuming variant
let resp = client.get("http://example.com")?.send().await?;
resp.error_for_status_ref()?;
let text = resp.text().await?;
# Ok(())
# }
```

### Consuming the Body

```rust,no_run
# use aioduct::TokioClient;
# async fn example() -> Result<(), aioduct::AioductError> {
# let client = TokioClient::new();
// As bytes
let bytes = client.get("http://example.com")?.send().await?.bytes().await?;

// As string
let text = client.get("http://example.com")?.send().await?.text().await?;

// As JSON (requires `json` feature)
// let data: MyStruct = resp.json().await?;

// Raw hyper body
let body = client.get("http://example.com")?.send().await?.into_body();

// HTTP upgrade (WebSocket) — after 101 response
// let upgraded = resp.upgrade().await?;
# Ok(())
# }
```

## Blocking Client

With the `blocking` feature enabled, `BlockingTokioClient`, `BlockingSmolClient`,
and `BlockingCompioClient` wrap `TokioClient`, `SmolClient`, and `CompioClient`
for synchronous callers. `BlockingResponse` exposes the same buffered consumers
as async responses (including `json()` with the `json` feature) and native
response metadata accessors across both `SendMode` and `LocalMode` before body
consumption. Blocking request builders forward the common buffered request-body
and per-request behavior controls, including `body()`, `form()`, `timeout()`,
`read_timeout()`, `connect_timeout()`, `no_decompression()`, `query()`, and
`version()`.

```rust,no_run
# #[cfg(all(feature = "blocking", feature = "tokio"))]
# fn example() -> Result<(), aioduct::AioductError> {
use aioduct::{BlockingTokioClient, TokioClient};

let client = BlockingTokioClient::new(TokioClient::new());
let mut resp = client.post("http://example.com/")?
    .form(&[("name", "alice")])
    .no_decompression()
    .send()?;
resp.headers_mut().insert("x-local", "yes".parse().unwrap());
let body = resp.bytes()?;
# Ok(())
# }
```

## Portable Traits

These traits provide a common interface across client types. Implementations must either apply each request-builder option or fail explicitly when the request is sent; unsupported options are not silently ignored.

| Trait               | Description                                              |
|---------------------|----------------------------------------------------------|
| `HttpClient`        | Common client interface (`get`, `post`, etc.)            |
| `RequestBuilderExt` | Common request builder methods (`header`, `body`, etc.)  |
| `ResponseExt`       | Common response methods (`status`, `headers`, `content_range`, `text`, `bytes`, etc.)|
| `ByteStreamExt`     | Streaming body helpers (`next`)                          |
| `SseResponseExt`    | Response capability for establishing an SSE stream (`into_sse_stream`) |
| `SseStreamExt`      | Streaming SSE helpers (`next`, `with_max_payload_size`)  |

Use these traits to write generic code that works with any aioduct client type.

`ByteStreamExt` names its reading future through `type Next<'a>`; normal calls
remain `stream.next().await`. A generic task that must be `Send` can require
`S: ByteStreamExt + Send` and `for<'a> S::Next<'a>: Send`. The base trait does not
force local or host-managed streams to be `Send`. The higher-ranked bound has a
current compiler limitation that can imply `'static` for third-party streams
borrowing external data; aioduct's self-contained stream types avoid that case.
The named futures have private fields and no public layout guarantee. WASI's
trait future still performs the existing synchronous host read when polled.

## Redirects

aioduct follows redirects automatically (up to `max_redirects`, default 10):

| Status | Behavior                            |
|--------|-------------------------------------|
| 301    | Follow with GET, drop body + content headers |
| 302    | Follow with GET, drop body + content headers |
| 303    | Follow with GET, drop body + content headers |
| 307    | Follow with original method + body  |
| 308    | Follow with original method + body  |

Sensitive headers (`Authorization`, `Cookie`, `Proxy-Authorization`) and request headers whose `HeaderValue` is marked sensitive are automatically stripped when redirecting to a different origin.

Disable with `.max_redirects(0)` on the builder.

## Request Lifecycle Observer

The native 0.3 request-level API uses an `Observer` provider on the client and
one `RequestObservation` per executing logical request. Retries and redirects
reuse that observation. The response, byte-stream, and SSE types remain
independent of the observer type.

```rust,no_run
use aioduct::{Interest, Observer, RequestObservation, RequestInfo,
              RequestFinish, TokioClient};

struct Metrics;
struct RequestMetrics { request_id: Option<u64> }

impl Observer for Metrics {
    type Context = u64;
    type Observation = RequestMetrics;
    type ConnectionObservation = aioduct::NoopConnectionObservation;

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, aioduct::NoopConnectionObservation)
    }

    fn endpoint_interest(&self) -> Interest {
        Interest::ENDPOINT_DISCOVERY
    }

    fn on_endpoint_event(&self, event: &aioduct::EndpointEvent<'_>) {
        if let aioduct::EndpointEventKind::RefreshFailed { family, error } = event.kind {
            eprintln!("{} DNS refresh failed for {family:?} ({error:?})", event.origin);
        }
    }

    fn begin(&self, _: RequestInfo<'_>, context: Option<u64>)
        -> (Interest, RequestMetrics)
    {
        (Interest::REQUEST_FINISH | Interest::RESPONSE_BODY_BYTES,
         RequestMetrics { request_id: context })
    }
}

impl RequestObservation for RequestMetrics {
    fn on_request_finish(&self, event: &RequestFinish<'_>) {
        // Export event.reason, response, attempt_count and original_data_bytes
        // together with self.request_id to your chosen backend.
    }
}

let client = TokioClient::builder()
    .client_side_load_balancing(aioduct::ClientSideLoadBalancingConfig::default())
    .observer(Metrics)
    .build()?;
let response: aioduct::Response = client.get("https://example.com/")?
    .observation_context(42).send().await?;
let bytes = response.bytes().await?;
```

Request observation is enabled by default, including when context is absent.
`.disable_observation()` on a request skips `begin`; returning `Interest::EMPTY`
from `begin` creates no continuation. `Observer`, `RequestObservation`, and
`ConnectionObservation` require `Send + Sync + 'static` (and `Observer::Context`
requires `Send + 'static`) across `SendMode`, `LocalMode`, and `wasi-p2` so
observation handles are shared uniformly without mode-specific registries.
Original DATA summaries are opt-in and
do not enable per-chunk callbacks. The finish event follows actual body
completion, error, abandonment, or successful channel handoff, not merely
receipt of headers. Callbacks are synchronous, receive `&self`, and run outside
aioduct's internal locks. Exporting and fan-out are the implementation's job.

### Observation timing precision

Observation events carry opaque `observer::Instant` timestamps whose duration
helpers (`elapsed`, `checked_duration_since`, `saturating_duration_since`,
`duration_since`, and `-`) always return `std::time::Duration`.

- By default, `Observer::timing_precision(&self)` returns
  `TimingPrecision::Coarse`, sampling the OS coarse monotonic clock
  (`CLOCK_MONOTONIC_COARSE`, `CLOCK_UPTIME_RAW_APPROX`, `CLOCK_MONOTONIC_FAST`,
  `GetTickCount64`, or WASI monotonic time) with minimal overhead.
- Override `Observer::timing_precision(&self)` to return
  `TimingPrecision::Precise` when sub-millisecond observation resolution is
  needed. `HttpEngineBuilder::build` and `WasiClientBuilder::build` query
  `timing_precision()` once at build time so every request, attempt,
  connection, endpoint, transport, channel-handoff, and WASI guest event emitted
  for that client shares one consistent clock precision.
- Comparing or subtracting timestamps sampled at different precisions returns
  `None` (`partial_cmp`, `checked_duration_since`) or `Duration::ZERO`
  (`saturating_duration_since`, `duration_since`, `-`), because coarse and
  precise OS clocks may have distinct epochs. Inspect provenance with
  `Instant::precision()`, extract the underlying `std::time::Instant` when
  precise via `Instant::as_precise()`, and sample matching observer-side
  timestamps with `self.timing_precision().now()` (or `Instant::now_with(...)`).
- Protocol deadlines, timeouts, retries, HTTP caching, connection pooling, and
  standalone `RateLimiter` / `BandwidthLimiter` pacing always use precise
  monotonic timing independently of `Observer::timing_precision()`.

**Implementation status:** native Send/Local requests expose the request start,
selected headers, typed attempt and acquisition facts, upload/body terminal
facts, independent channel handoff/I/O, connection establishment/lifecycle,
finish summaries, original DATA summaries, and independent SSE
lifecycle/statistics callbacks. The response, body-stream, SSE, and upgraded
channel types do not carry the observer type. WASI guests observe requests and
response bodies while the host observes the underlying connections. See the
complete runtime-specific references for local executables that exercise the
native callback families together: [Tokio](https://github.com/adamcavendish/aioduct/tree/main/examples/tokio/observability),
[smol](https://github.com/adamcavendish/aioduct/tree/main/examples/smol/observability),
and [compio](https://github.com/adamcavendish/aioduct/tree/main/examples/compio/observability).

### Endpoint and connection observations

To [monitor endpoint health](connection_pool.md#monitoring-endpoint-health),
implement `endpoint_interest` and `on_endpoint_event` as in the example above.
A native client with [client-side load balancing](runtime.md#endpoint-discovery-and-client-side-load-balancing)
enabled checks this interest once at build time. Both methods have defaults
that leave the subscription off. You can return `Interest::EMPTY` from
`begin` and `begin_connection` and still receive endpoint events.
Disabling observation on a single request also leaves this subscription active.

Each event carries the origin (scheme, host and effective port), a monotonic
timestamp and a sequence starting at one per client and origin. Concurrent
callbacks can arrive out of order. Use the sequence to order them. Callbacks
run synchronously outside discovery and pool locks. Keep them short. The event
omits the request path, query string, credentials and resolver error text.

For native [endpoint selection](connection_pool.md#tracing-endpoint-selection),
`ConnectionAcquisitionEvent::ConnectionAcquired` reports the physical
connection, the optional `EndpointIdentity` and whether dispatch reused a
sender. `DialAssociation` links the two `DialLinked` callbacks when both
sides subscribe. The independent connection observation can still report
dial candidates and a winner when a request calls `.disable_observation()`.
In that case there is no link to the request.

### Independent SSE observations

Select `Interest::SSE_LIFECYCLE` for `on_response_sse(ResponseSseEvent)` callbacks:
`Started` at conversion, original borrowed `AioductError`, reliable `Ended` when no next
event remains, and `Abandoned` when the unfinished stream is dropped. An error
does not itself end SSE or prevent parser recovery. Cancelling one `next()` future
does not abandon the still-owned stream. There are no successful-message, Pending,
per-read, or per-comment callbacks.

`Interest::SSE_STATISTICS` internally enables this lifecycle and attaches optional
`SseStatisticsSnapshot` references to error/end/abandonment events, not `Started`.
It records delivered Message events, actually parsed comment lines, accepted retry
fields, and pending/peak parser input lengths. These are protocol facts, not
application success, HTTP retry counts, message sizes, or total-memory metrics.
Lifecycle-only events carry `None`; collected but unused counters are real zeros.

HTTP/body and SSE finish independently. A cache pre-read or the last body frame
can complete HTTP while SSE still has buffered events to deliver. Dropping that
SSE stream must not change the completed HTTP result. Library body errors and
SSE errors borrow the same original error; decoder errors do not rewrite HTTP.

Generic async code can use `SseResponseExt::into_sse_stream` and `SseStreamExt`.
Its named `Next<'a>` future supports an optional `for<'a> S::Next<'a>: Send`
bound, without imposing it on Local consumers. Blocking SSE reuses this associated
stream and its persistent runtime session; it has no second parser or observer.
The WASI guest implements these extension traits. Polling its `next` future
drives a synchronous host read.


## Trailers

HTTP trailers are optional header fields sent after the body in HTTP/1.1
chunked transfer encoding, HTTP/2, or HTTP/3. They are available through three
channels:

### Via the bytes stream

The simplest approach: drain the body with `into_bytes_stream()` and call
`trailers()` once the stream is exhausted. Trailers are captured
automatically as non-data frames are consumed.

```rust,no_run
use aioduct::TokioClient;

let resp = client
    .get("https://example.com/api")?
    .send()
    .await?;

let mut stream = resp.into_bytes_stream();
while let Some(chunk) = stream.next().await {
    let _bytes = chunk?;
    // process body data …
}

// Trailers are available after the stream is fully consumed
if let Some(trailers) = stream.trailers() {
    for (name, value) in trailers.iter() {
        println!("trailer {name}: {value:?}");
    }
}
```

### Via the raw body frame stream

For lower-level control, iterate the body frames directly:

```rust,no_run
use aioduct::TokioClient;
use http_body_util::BodyExt;

let resp = client
    .get("https://example.com/api")?
    .send()
    .await?;

let mut body = resp.into_body();
while let Some(frame) = body.frame().await {
    let frame = frame?;
    if frame.is_trailers() {
        let trailers = frame.into_trailers().unwrap();
        for (name, value) in trailers.iter() {
            println!("{name}: {value:?}");
        }
    }
}
```


## HTTP/3 UDP Transport Types

Available on native targets (`#[cfg(not(target_arch = "wasm32"))]`) for custom
UDP transports (such as kernel-bypass DPDK sockets or test harnesses) without
exposing any third-party QUIC runtime crate. See [HTTP/3](http3.md) for the full
transport architecture and disposal lifecycle.

| Item | Description |
|------|-------------|
| `H3UdpSocket` | Async UDP socket trait (`create_sender`, `poll_recv`, `local_addr`, GSO/GRO capability queries) |
| `H3UdpSender` | Per-connection send handle (`poll_send`) returned by `H3UdpSocket::create_sender` for multi-waiter shared-socket backpressure |
| `H3UdpSocketFactory` | Factory trait (`bind_shared(SocketAddr)`, `bind_exclusive(IpAddr, SocketAddr)`) supplied to `HttpEngineBuilder::h3_udp_socket_factory` |
| `QuicConnectionStats` | Owned snapshot of QUIC path and UDP statistics returned by `Response::quic_stats()` and `BlockingResponse::quic_stats()` |
| `QuicUdpStats` | Owned per-direction UDP datagram/byte/IO counters carried by `QuicConnectionStats::{udp_tx, udp_rx}` |
| `UdpTransmit<'a>` | Outbound UDP datagram or GSO batch descriptor passed to `H3UdpSender::poll_send` |
| `UdpRecvMeta` | Inbound datagram/GRO metadata populated by `H3UdpSocket::poll_recv` |
| `EcnCodepoint` | Explicit Congestion Notification codepoint (`Ect0`, `Ect1`, `Ce`) |
| `wrap_h3_udp_socket<R: RuntimePoll>` | Wrap a standard `std::net::UdpSocket` into `Box<dyn H3UdpSocket>` using runtime `R`'s reactor (`http3` + `rustls` on native targets) |

## Error Types

```rust,no_run
use aioduct::AioductError;

// AioductError variants (Clone + Debug + PartialEq + Eq):
// AioductError::HttpProtocol(_) — structured HTTP/1.x, HTTP/2, HTTP/3, and QUIC protocol errors (`HttpProtocolError`)
// AioductError::Io(_)           — value-typed I/O errors (`IoError`: kind, raw_os_error, message)
// AioductError::Tls(_)          — structured TLS handshake, verification, alert, ALPN, config, and PEM detail (`TlsError`)
// AioductError::Proxy(_)        — structured proxy configuration, HTTP CONNECT, and SOCKS4/SOCKS5 detail (`ProxyError`)
// AioductError::Dns(_)          — structured DNS resolution, wire, DNSSEC validation (`DnssecValidationKind`), and transport detail (`DnsTlsKind`, `DnsHttpKind`, `DnsQuicKind`, `DnsEncryptedProtocol`) (`dns` / `dnssec` / `dot` / `doh` / `doh3` / `doq` features on native targets)
// AioductError::ChunkDownload(_) — structured parallel range-download framing, Content-Range, validator, worker, and sink errors (`ChunkDownloadError`)
// AioductError::MessageSignature(_) — RFC 9421 detail payload (`MessageSignatureError`)
// AioductError::WasiHost(_)     — WASI HTTP host setup and body/trailer policy detail (`wasmtime` feature on native targets)
// AioductError::Wasi(_)         — WASI Preview 2 guest-side HTTP error detail (`wasi-p2` feature)
// AioductError::Timeout         — request timed out
// AioductError::ConnectTimeout  — connection establishment timed out
// AioductError::ReadTimeout     — reading response timed out
// AioductError::WriteTimeout    — writing request body timed out
// AioductError::SseEventTooLarge { limit_bytes } — SSE event exceeded configured payload limit
// AioductError::DecodedSizeExceeded { limit_bytes } — decompressed body exceeded configured max_decoded_size cap
// AioductError::DownloadTooLarge { limit_bytes, actual_bytes } — download exceeded configured max_bytes limit
// AioductError::IncompatibleAddressFamily — local bind address conflicts with the address family for load balancing
// AioductError::EndpointDiscovery { kind, message } — initial endpoint discovery failed
// AioductError::NoAvailableEndpoints { reason } — no eligible endpoint in the service view
// AioductError::InvalidUrl(_)   — URL parse or scheme errors
// AioductError::InvalidMethod(_) — invalid HTTP method
// AioductError::Status(_)       — unexpected or error HTTP status (e.g. 4xx/5xx from error_for_status(), non-2xx in chunk_download)
// AioductError::Redirect(_)     — invalid or rejected redirect
// AioductError::TooManyRedirects(_) — redirect limit exceeded
// AioductError::HttpsOnly(_)    — HTTPS-only mode rejected a non-HTTPS URL
// AioductError::InvalidHeader(_) — header name or value errors
// AioductError::BodyEncode { kind, message } — failed to serialize JSON, form, or query payload (`BodyEncodeKind`)
// AioductError::BodyDecode { kind, message } — failed to decode UTF-8, JSON, or compressed body (`BodyDecodeKind`)
// AioductError::BodyStream { message } — user-supplied or forwarded request body stream failed
// AioductError::Unsupported(_)  — runtime or transport does not support an option
// AioductError::ZeroLimit { field } — a builder option or constructor parameter requiring a positive value was set to zero
// AioductError::InvalidConfig { field, message } — a configuration field or constructor parameter was out of range
// AioductError::PoolLimit { kind, limit } — a configured pool limit was reached
// AioductError::PoolWaitTimeout — the pool wait deadline elapsed
// AioductError::Blocking*       — blocking client misuse variants
// AioductError::Entropy { os_code, message } — OS cryptographic entropy (`getrandom`) failed
// AioductError::Internal { message } — internal invariant violation
// AioductError::Context { url, remote_addr, source } — a failure with typed request context
```

### Error Convenience Methods

| Method          | Description                                      |
|-----------------|--------------------------------------------------|
| `is_closed()`   | Returns `true` if the error is a closed connection |
| `is_timeout()`  | Returns `true` if the error is a timeout          |
| `is_write_timeout()` | Returns `true` if the error is an upload timeout |
| `is_connect()`  | Returns `true` if the error occurred during connect (including network TLS, proxy, and QUIC handshakes) |
| `is_tls()`      | Returns `true` if the error is a TLS failure (including QUIC TLS handshake `CRYPTO_ERROR` alerts) |
| `is_proxy()`    | Returns `true` if the error is a proxy failure |
| `is_http_protocol()` | Returns `true` if the error is an HTTP/1.x, HTTP/2, HTTP/3, or QUIC protocol failure |
| `is_chunk_download()` | Returns `true` if the error is a parallel range-download (`chunk_download`) failure |
| `is_dns()`      | Returns `true` if the error was caused by a DNS resolution failure |
| `is_pool_limit()` | Returns `true` if the error is a pool limit (client-side backpressure) |
| `decoded_size_limit()` | Returns the configured `max_decoded_size` cap when decompression exceeded it |
| `is_download_too_large()` | Returns `true` if a download exceeded its configured `max_bytes` limit |
| `is_validator_mismatch()` | Returns `true` if a ranged download detected a validator mismatch or omission |
| `pool_limit_kind()` | Returns the `PoolLimitKind` that was reached, if any |
| `pool_limit_value()` | Returns the configured limit value when known |
| `url()` | Returns the request URL attached to a send-phase failure |
| `remote_addr()` | Returns the remote address attached to a transport failure |
| `inner()` | Returns the wrapped `&AioductError` behind the request context |
| `io()` | Returns the value-typed `IoError` detail payload, if any |
| `tls()` | Returns the structured `TlsError` detail payload, if any |
| `proxy()` | Returns the structured `ProxyError` detail payload, if any |
| `http_protocol()` | Returns the structured `HttpProtocolError` detail payload, if any (`PeerOrigin`, `Http2ErrorScope`, `h2_reason_code()`, `h2_last_stream_id()`, `h3_error_code()`, `h3_last_stream_id()`, `is_remote_h2_goaway()`, `is_remote_h2_refused_stream()`, and RFC 9113 `H2_*` / RFC 9114 `H3_*` / RFC 9204 `QPACK_*` / RFC 9297 `H3_DATAGRAM_ERROR` error code constants) |
| `chunk_download()` | Returns the structured `ChunkDownloadError` detail payload, if any |
| `dns()` | Returns the structured `DnsError` detail payload, if any (`dns` feature on native targets; includes `DnsError::DnssecValidation(DnssecValidationKind)` for `dnssec`, `DnsError::Http { kind: DnsHttpKind, .. }` for `doh`/`doh3`, `DnsError::Quic { kind: DnsQuicKind, .. }` for `doq`/`doh3`, and `DnsError::ForbiddenPlaintextPort { protocol: DnsEncryptedProtocol, port }` for `dot`/`doq`) |
| `message_signature()` | Returns the RFC 9421 detail payload, if any |
| `wasi_host()` | Returns the WASI HTTP host detail payload, if any (`wasmtime` feature on native targets) |
| `wasi()` | Returns the WASI Preview 2 HTTP detail payload, if any (`wasi-p2` feature) |
