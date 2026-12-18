# Error architecture for agents

Implementation and review reference for `aioduct`'s value-typed error model.
Normative workspace rules live in the
[Rust coding standards](../contributing/rust-coding-standards.md); this document
maps where each failure lives, how foreign errors convert at crate boundaries,
which legacy shapes are being retired, and what reviewers must verify.

## Placement decision table

Choose the representation from the role of the failure:

| Role | Representation | Naming | `std::error::Error` |
| --- | --- | --- | --- |
| General or small domain failure (1–4 variants) | Direct variant on `AioductError` (e.g., `Timeout`, `Status`, `DecodedSizeExceeded`, `Io(IoError)`) | Variant on `AioductError` | Via `AioductError` |
| Self-contained domain/RFC subsystem (5+ structured variants) | Public `#[non_exhaustive]` payload-only sub-enum on `AioductError` + accessor (internal helpers within that subsystem may return `Result<T, <Subsystem>Error>`) | `pub enum <Subsystem>Error` | Yes (`thiserror::Error`) |
| Module-private scheduling, replay, retry, or backpressure control flow | Module-private enum/struct pairing `AioductError` with control metadata (returned `Box<Request<B>>`, retry disposition, eviction action) | `*Outcome`, `*Disposition`, `*Rejection` | No |
| External trait requiring `std::error::Error` (`h3::quic::StreamErrorIncoming::Unknown`, `std::io::Write` in decompression) | Minimal file-private adapter marker, converted to structured `AioductError` before crossing the file boundary | File-private adapter type | Yes (file-local only) |

## Target public sub-enum map

Public sub-enums stay strictly payload-only (`pub fn` returns
`Result<T, AioductError>`) and follow the value-typed contract defined in the
[Rust coding standards](../contributing/rust-coding-standards.md):

| Sub-enum | Owning domain / RFC boundary | Accessor | Compile-time availability |
| --- | --- | --- | --- |
| `MessageSignatureError` | RFC 9421 signing base, formatting, and verification | `message_signature()` | Portable (always compiled) |
| `DnsError` | RFC 1035 / 5452 / 7766 / 7858 / 8484 wire, validation, exchange, RCODEs, and entropy | `dns()` | `dns` on native targets |
| `TlsError` | TLS handshakes, verification, ALPN, WASI TLS failures, and strict PEM CA-bundle parsing | `tls()` | Portable value enum (native `rustls` + `wasi-p2`) |
| `ProxyError` | HTTP `CONNECT`, SOCKS4/4a, SOCKS5 auth/protocol/target rejections, routing, and chains | `proxy()` | Portable value enum (portable config + native handshakes) |
| `HttpProtocolError` | HTTP/1.1, HTTP/2, HTTP/3 framing, stream resets, `GOAWAY`, incomplete messages, QUIC transport | `http_protocol()` | Portable value enum (decoupled from `hyper`/`h2`/`h3`/`quinn`) |
| `WasiHostError` | Wasmtime WASI HTTP host setup, origin, header, body-limit, and trailer policy | `wasi_host()` | `wasmtime` on native targets |

Small value carriers without a large variant tree (`IoError { kind, os_code, message }`,
`PoolLimitKind`, `EndpointDiscoveryErrorKind`, `NoEndpointsReason`) live
directly as payloads on `AioductError` variants.

Fallible user-supplied extension boundaries map foreign failures into explicit
domain variants rather than an opaque catch-all: `http_body::Body` stream
errors map to an explicit body variant (preserving `AioductError` intact when
the body already returns it), and low-level `io::Result` extension traits
(`ConnectorSend`, `ConnectorLocal`, `TlsConnect`, `SocketConfig`,
`H3UdpSocketFactory`, plus `tower_layer::Layer` on `ConnectorService`) extract
through the `std::io::Error` boundary rule below. Traits that already return
`AioductError` (`Resolve`, `RuntimeCompletion`, `BlockingRuntime`,
`MessageSignature*Signer`/`Verifier`) or are infallible (`CacheStore`,
`CredentialResolver`) require no foreign-error adapter.

## Foreign-error boundary extraction

Extract every policy-relevant signal where a foreign error enters `aioduct` so
retry, pool, observer, and WASI classifiers match structured fields directly:

| Foreign source | Signals extracted at boundary | Target destination |
| --- | --- | --- |
| `std::io::Error` | Inspect `io::Error::get_ref()` first: route wrapped `rustls::Error` to `TlsError` and wrapped decompression size limit to `DecodedSizeExceeded`; otherwise extract `kind: io::ErrorKind`, `os_code: raw_os_error()`, and `message` | `AioductError::Io(IoError)` (or routed `Tls` / `DecodedSizeExceeded`) |
| `http::Error` | Map directly to header, URI, status, or method validation variants | `AioductError::InvalidHeader` / `InvalidUrl` / request variant |
| `hyper::Error` / `h2::Error` | Extract cancellation, closed connection, incomplete message, header-size/parse failure, HTTP/2 `GOAWAY`/`RST_STREAM` reason code, and nested I/O kind | `AioductError::HttpProtocol(HttpProtocolError)` or `Io(IoError)` |
| `h3` / `quinn` errors | Extract H3 app code (`H3_REQUEST_REJECTED`, `H3_VERSION_FALLBACK`, etc.), local vs peer close, idle timeout, QUIC transport error, driver/endpoint loss, and 0-byte unsent status | `AioductError::HttpProtocol(HttpProtocolError)` (with `h3_transport` replay metadata in module-private `*Outcome`) |
| `rustls::Error` / `rustls_pemfile` | Extract verification/certificate failure, peer alert, handshake/ALPN mismatch, or strict PEM CA-bundle parse failure (`Empty`, `PrivateKey`, `NoCertificates`, `UnsupportedSection`, `Malformed`, `InvalidCertificate`) | `AioductError::Tls(TlsError)` |
| `getrandom::Error` | Extract OS error via `raw_os_error()` (`Option<i32>` on non-UEFI, matching `IoError::os_code`) and message | `AioductError::Dns(DnsError::Entropy { .. })` |
| `serde_json::Error` / `serde_urlencoded::ser::Error` / `FromUtf8Error` | Extract codec kind (UTF-8, JSON serialize/deserialize, form/query encode) and diagnostic location where available | Structured encode/decode variant on `AioductError` |
| `wasi::http::types::ErrorCode` / `wasmtime_wasi_http::Error` | Map guest `wasi::http::types::ErrorCode` (`wasi_p2`) and host `wasmtime_wasi_http::Error` (`wasmtime`) directly to structured variants; carry guest outgoing-body errors on a typed side-channel rejection slot instead of boxing a `Mutex` inside `AioductError` | `AioductError` / `WasiHostError` |
| Foreign `http_body::Body::Error` | Preserve `AioductError` intact when the body returns it; otherwise extract a structured body-stream failure | Explicit body variant on `AioductError` |

## Legacy surfaces being retired during convergence

Pre-existing modules still contain legacy shapes until convergence finishes.
Keep edits to adjacent code clean by routing new failure paths through
structured value types rather than extending these legacy items:

- **Legacy `AioductError` shapes (retiring):** `AioductError::Other`,
  `pub type BoxError`, foreign-error variants (`Http(http::Error)`,
  `Hyper(hyper::Error)`, raw `Io(std::io::Error)`, `Tls(BoxError)`,
  `DnsEntropy(BoxError)`), `TlsPemBundle(TlsPemBundleError)` / `tls_pem_bundle()`
  (being absorbed into `TlsError`), erased `Context { source: BoxError }`, and
  the `Clone` shadow `BuilderError`.
- **Legacy cross-module `downcast_ref` tunnels (retiring):** boxing internal
  errors into `AioductError::Other` or `io::Error::other` for downstream
  recovery (`ExchangeError` and `WireError` checked in `error.rs`,
  `ExchangeError` downcast in `endpoint_discovery.rs`, plus internal DNS
  `ExchangeTransportError`, `ResponseMismatch`, and `ServerFailureKind`;
  `DriverExit`, `ConnectionFailure`, `H3DispatchError`, and single-variant
  `UploadFrameError` in `h3_transport`; `WasiOutgoingBodyError`,
  `RequestBodyLimitExceeded`, and `RequestTrailerPolicyError` in `wasmtime`;
  `DecodedSizeExceeded` in `decompress`).
- **Legacy standalone non-`AioductError` public returns (retiring):**
  `digest_fields` SHA-256 helpers returning
  `Result<_, http::header::InvalidHeaderValue>` (infallible for 32-byte SHA-256
  base64 output) and `Netrc::load` / `Netrc::load_default` returning
  `Result<Self, std::io::Error>`.
- **Legacy misnamed control-flow enums and manual `Error` impls (retiring):**
  non-`std::error::Error` internal enums named `*Error`
  (`Socks4HandshakeError`, `Socks5HandshakeError`, `ProxyNegotiationError`,
  `ProxyAttemptError`, `PooledSendError`, `AcquireError`, single-variant
  `StructuredFieldError`) and hand-written `Display` + `std::error::Error`
  impls (including `ChecksumError` in `aioduct-cli`).

## Review checklist

Verify every item before approving any PR that adds, modifies, or classifies
errors:

- [ ] Every added or modified public consumer API in `aioduct` returns
      `Result<T, AioductError>` (or `T` directly when infallible), excluding
      only low-level `io::Result` extension traits, `#[doc(hidden)]` fuzz
      harnesses, and sibling crates' own error types.
- [ ] Every newly added `aioduct` error type (excluding file-private
      foreign-trait adapters below)—and every error type whose convergence is
      complete—derives `Clone`, `Debug`, `PartialEq`, `Eq`, and
      `thiserror::Error`, with owned structured fields (zero `Arc` clone
      wrappers, `Box<dyn std::error::Error>`, or foreign error fields).
      Mid-convergence edits to an unconverted type keep every newly added
      variant payload value-typed (`Clone + PartialEq + Eq`).
- [ ] Every public sub-enum owns a self-contained domain/RFC boundary, carries
      5+ structured variants, stays payload-only with an `AioductError`
      accessor, and is marked `#[non_exhaustive]`.
- [ ] New failure paths use explicit domain variants on `AioductError` (or a
      public sub-enum within that subsystem) with direct pattern matching—zero
      new `AioductError::Other` sites, crate-internal `*Error` types, or
      cross-module `downcast_ref` lookups.
- [ ] Module-private scheduling, replay, retry, and backpressure carriers are
      named `*Outcome`, `*Disposition`, or `*Rejection`, embed `AioductError`
      when reporting a failure, and do not implement `std::error::Error`.
- [ ] File-private foreign-trait error adapters (`h3::quic`, `io::Write`)
      convert into structured `AioductError` before leaving their file.
- [ ] Feature and target gates stay symmetric across error enums, accessors,
      and match arms, and portable error enums compile cleanly on
      `wasm32-wasip2`.
- [ ] `AioductError::Context` metadata (`url()`, `remote_addr()`, `inner()`)
      and classifiers (`is_timeout()`, `is_connect()`, `is_dns()`,
      `is_closed()`, etc.) match new variants accurately; user-facing error
      docs ([api_reference.md](../docs/src/api_reference.md)) are updated when
      public error shapes change.
- [ ] Unit tests cover `Clone` and `PartialEq` for every newly value-typed
      error or variant, asserting that semantically distinct failures compare
      unequal.
