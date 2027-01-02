# Feature Flags

aioduct uses feature flags to control runtime, TLS, and serialization dependencies. The default feature set is **empty** — you must enable at least one runtime.

## Available Features

| Feature               | Dependencies                                | Stability    | Description                                                                                                        |
|-----------------------|---------------------------------------------|--------------|--------------------------------------------------------------------------------------------------------------------|
| `tokio`               | tokio, async-io, blocking                   | Stable       | Tokio async runtime                                                                                                |
| `smol`                | smol, async-io, futures-io, blocking        | Stable       | Smol async runtime                                                                                                 |
| `compio`              | compio-runtime, async-io, blocking          | Experimental | Compio runtime (io_uring / IOCP)                                                                                   |
| `wasi-p2`             | wasi                                        | Experimental | WASI Preview 2 guest HTTP client                                                                                   |
| `wasmtime`            | wasmtime, wasmtime-wasi, wasmtime-wasi-http | Experimental | Wasmtime host-side WASI HTTP adapter                                                                               |
| `rustls`              | rustls, webpki-roots                        | Stable       | TLS backend via rustls; requires exactly one rustls provider                                                       |
| `rustls-ring`         | rustls ring provider, `ring`                | Stable       | Ring crypto provider for rustls and `dnssec`                                                                       |
| `rustls-aws-lc-rs`    | rustls AWS-LC provider, `aws-lc-rs`         | Stable       | AWS-LC crypto provider for rustls and `dnssec`                                                                     |
| `rustls-native-roots` | rustls-native-certs                         | Stable       | Use OS certificate store with either rustls provider                                                               |
| `json`                | serde, serde_json, serde_urlencoded         | Stable       | JSON request/response helpers                                                                                      |
| `charset`             | encoding_rs                                 | Stable       | Charset decoding for response text                                                                                 |
| `gzip`                | flate2                                      | Stable       | Gzip response decompression                                                                                        |
| `deflate`             | flate2                                      | Stable       | Deflate response decompression                                                                                     |
| `brotli`              | brotli                                      | Stable       | Brotli response decompression                                                                                      |
| `zstd`                | zstd                                        | Stable       | Zstd response decompression                                                                                        |
| `blocking`            | selected native runtime                     | Stable       | Synchronous wrapper for Tokio, smol, or compio clients                                                             |
| `dns`                 | socket2 (native)                            | Stable       | Built-in runtime-agnostic DNS resolver (UDP, TCP, and opt-in RFC 6762 mDNS; works across tokio, smol, compio, and blocking) |
| `dnssec`              | `dns`, `ring` or `aws-lc-rs`                | Experimental | Client-side DNSSEC cryptographic validation in `DnsResolver` (RFC 4033/4034/4035/5155/6840; `DnssecPolicy::Validate` + `DnssecTrustAnchor`, requires exactly one of `rustls-ring` or `rustls-aws-lc-rs`) |
| `doh`                 | `dns`, `rustls`                             | Stable       | Runtime-agnostic DNS-over-HTTPS (RFC 8484; requires one rustls provider, works across all native runtimes) |
| `doh3`                | `dns`, `rustls`, `quinn-proto`              | Experimental | Runtime-agnostic DNS-over-HTTP/3 (RFC 8484 over RFC 9114; requires one rustls provider, works across `tokio`, `smol`, `compio`, blocking, and custom `RuntimeCompletion`) |
| `doq`                 | `dns`, `rustls`, `quinn-proto`              | Experimental | Runtime-agnostic DNS-over-QUIC (RFC 9250; requires one rustls provider, works across `tokio`, `smol`, `compio`, blocking, and custom `RuntimeCompletion`) |
| `dot`                 | `dns`, `rustls`                             | Stable       | Runtime-agnostic DNS-over-TLS (RFC 7858; requires one rustls provider, works across all native runtimes)   |
| `tower`               | tower-service, tower-layer                  | Stable       | Tower Service/Layer integration                                                                                    |
| `tracing`             | tracing                                     | Stable       | Transport tracing diagnostics                                                                                      |
| `http3`               | quinn-proto, quinn-udp, lru (native)        | Experimental | Built-in HTTP/3 transport; works with `tokio`, `smol`, or `compio`, `rustls`, and one rustls provider; cleanly ignored with zero native dependencies on `wasm32` |

The native runtimes use the `blocking` crate for ordinary
[`SystemResolver` lookups](runtime.md#native-dns-resolution). Enable the
separate `blocking` feature to use a synchronous client.

[Endpoint discovery deadlines](runtime.md#primary-and-fallback-timing) run
directly on the active `RuntimeCompletion` clock and timer.
[System discovery](runtime.md#system-lookups-during-discovery) uses dedicated
workers and `scoped-tls` to track the client's limit across resolver calls,
and works on any native executor. The built-in
[`dns` resolver](runtime.md#built-in-dns-resolver) runs natively on
Tokio, smol, compio, and blocking clients without pulling in Tokio. Ordinary
lookups through Tokio's default resolver require a Tokio context.
WASI guests use host-managed resolution.

[Configuring client-side load balancing](runtime.md#endpoint-discovery-and-client-side-load-balancing)
requires no additional native feature. WASI HTTP rejects this option
at build time.

## Crypto Provider Features

Use `rustls` for the HTTPS backend (or `dnssec` for DNSSEC validation) and choose exactly one crypto provider: `rustls-ring` or `rustls-aws-lc-rs`. `dnssec` does not require `rustls` when using plaintext UDP/TCP DNS. The backend and provider flags are separate so future TLS backends, such as a reserved `native-tls`/OpenSSL backend, can compose with higher-level HTTP features without changing the provider model. `rustls-native-roots` is provider-neutral: it enables the rustls backend and composes with either provider.

## Compile Error Without Runtime

If no runtime feature is selected, aioduct emits a compile error:

```text
error: aioduct: enable at least one runtime feature: tokio, smol, compio, or wasi-p2
```

## Common Feature Combinations

```toml
# HTTP only, tokio runtime
aioduct = { version = "0.2.6", features = ["tokio"] }

# HTTPS + JSON, tokio runtime
aioduct = { version = "0.2.6", features = ["tokio", "rustls", "rustls-ring", "json"] }

# HTTPS with AWS-LC, tokio runtime
aioduct = { version = "0.2.6", features = ["tokio", "rustls", "rustls-aws-lc-rs"] }

# HTTPS with AWS-LC and OS native roots
aioduct = { version = "0.2.6", features = ["tokio", "rustls-native-roots", "rustls-aws-lc-rs"] }

# HTTP only, smol runtime
aioduct = { version = "0.2.6", features = ["smol"] }

# HTTPS, smol runtime
aioduct = { version = "0.2.6", features = ["smol", "rustls", "rustls-ring"] }

# HTTP only, compio runtime (experimental)
aioduct = { version = "0.2.6", features = ["compio"] }

# HTTPS + JSON + compression, tokio runtime
aioduct = { version = "0.2.6", features = ["tokio", "rustls", "rustls-ring", "json", "gzip", "brotli", "zstd", "deflate"] }

# Blocking client (select one native runtime; Tokio shown)
aioduct = { version = "0.2.6", features = ["tokio", "rustls", "rustls-ring", "blocking"] }

# With transport tracing diagnostics
aioduct = { version = "0.2.6", features = ["tokio", "rustls", "rustls-ring", "tracing"] }

# With tower integration
aioduct = { version = "0.2.6", features = ["tokio", "rustls", "rustls-ring", "tower"] }

# Built-in DNS resolver (works with tokio, smol, or compio; smol shown)
aioduct = { version = "0.2.6", features = ["smol", "dns"] }

# Built-in DNS with end-to-end DNSSEC validation over UDP/TCP (no rustls required)
aioduct = { version = "0.2.6", features = ["tokio", "dnssec", "rustls-ring"] }

# Built-in DNS with both DoT and DoH (tokio + ring)
aioduct = { version = "0.2.6", features = ["tokio", "rustls-ring", "dns", "dot", "doh"] }

# DNS-over-HTTPS (works with tokio, smol, or compio and either rustls provider)
aioduct = { version = "0.2.6", features = ["smol", "rustls-ring", "doh"] }

# DNS-over-TLS (works with tokio, smol, or compio and either rustls provider)
aioduct = { version = "0.2.6", features = ["compio", "rustls-aws-lc-rs", "dot"] }

# DNS-over-QUIC (works with tokio, smol, or compio and either rustls provider)
aioduct = { version = "0.2.6", features = ["compio", "rustls-aws-lc-rs", "doq"] }

# DNS-over-HTTP/3 (works with tokio, smol, or compio and either rustls provider)
aioduct = { version = "0.2.6", features = ["smol", "rustls-ring", "doh3"] }

# HTTP/3 with ring
aioduct = { version = "0.2.6", features = ["tokio", "http3", "rustls", "rustls-ring"] }

# HTTP/3 with AWS-LC
aioduct = { version = "0.2.6", features = ["tokio", "http3", "rustls", "rustls-aws-lc-rs"] }
```

## Wasmtime Host Adapter

Wasmtime host integration is first-party under `aioduct::wasmtime`. Enable the
`wasmtime` feature together with the host runtime and TLS provider:

```toml
# Wasmtime host adapter with tokio + rustls/ring
aioduct = { version = "0.2.6", features = ["wasmtime", "tokio", "rustls", "rustls-ring"] }

# Wasmtime host adapter with smol + rustls/ring
aioduct = { version = "0.2.6", features = ["wasmtime", "smol", "rustls", "rustls-ring"] }

# Wasmtime host adapter with compio + rustls/ring
aioduct = { version = "0.2.6", features = ["wasmtime", "compio", "rustls", "rustls-ring"] }
```

`aioduct::wasmtime` accepts native `RuntimePoll` transports such as
`TokioClient` and `SmolClient`. It also provides `CompioHostTransport`, which
owns a local-runtime worker bridge for `CompioClient` builders. See
`examples/wasmtime-host` for runnable host examples for each native forwarding
transport.

## Core Dependencies (Always Included)

These are pulled in regardless of feature flags:

- `hyper` 1.x — HTTP/1.1 protocol engine (I/O traits live in `aioduct::io`, and HTTP/2 is driven by aioduct's built-in engine)
- `http` — Standard HTTP types (Method, StatusCode, HeaderMap, etc.)
- `http-body-util` — Body combinators for hyper
- `bytes` — Zero-copy byte buffers
- `pin-project-lite` — Safe pin projections
- `thiserror` — Error derive macros
- `base64` — Base64 encoding for basic auth and WebSocket handshake keys
- `getrandom` — OS cryptographic entropy for Digest `cnonce`, WebSocket keys, multipart boundaries, DNS transaction IDs, and retry backoff jitter
- `percent-encoding` — URL percent-encoding for query params and forms
