# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased — 0.3

### Added
- Add `pool_http2_expand_to(n)` to allow on-demand HTTP/2 expansion when
  long-lived requests exhaust the local exchange budget. The total includes
  the first connection and defaults to one. A final value of zero returns
  `AioductError::ZeroLimit` at build time.
- Add `ContentRange` with strict RFC 9110 §§14.4, 15.3.7, and 15.5.17 byte-range
  parsing, invariant-preserving formatting, and accessors (`byte_range()`,
  `byte_len()`, `complete_length()`, `is_unsatisfied()`), exposed via
  `content_range()` on `Response`, `BlockingResponse`,
  `WasiResponse`, and `ResponseExt` for single-part `206 Partial Content` and
  unsatisfied `416 Range Not Satisfiable` responses.
- Add parallel chunk-download controls on `ChunkDownload` (across `SendMode`
  and `LocalMode`): `Probe` (`Head`, `Get`), `Validator` (`Strong`,
  `StrongEtag`, `None`), `.probe(Probe)`, `.chunk_bytes(u64)`,
  `.concurrency(usize)`, `.max_bytes(u64)`, `.if_range(Validator)`,
  `.retry(RetryConfig)`, and `.download_into(&mut Vec<u8>) -> Result<u64, AioductError>`,
  with direct writes to one payload buffer, lazy range scheduling,
  RFC 9110 §15.3.7 prefix continuation, and synchronous cancellation and
  rollback on future drop. Size limits cover both encoded and decoded data.
  A `GET` probe and any prefix continuations share the first part's retry
  limit. Each subsequent part gets its own retry limit.
- Support `RequestBuilder::retry(RetryConfig)` uniformly across `SendMode`
  and `LocalMode` clients.
- Add portable value-typed `ProxyError` (`Clone + Debug + PartialEq + Eq`,
  `#[non_exhaustive]`) with supporting `ProxyProtocol`, `Socks4ReplyCode`,
  `Socks5ReplyCode`, `Socks5AuthFailure`, `ProxyConnectResponseKind`, and
  `SocksProtocolKind` enums carried by `AioductError::Proxy(ProxyError)` with
  `AioductError::proxy()` and `AioductError::is_proxy()`, replacing
  `Socks4HandshakeError`, `Socks5HandshakeError`, `ProxyNegotiationError`,
  `ProxyAttemptError`, and proxy `AioductError::Other` tunnels while preserving
  HTTP `CONNECT` `407` `Proxy-Authenticate` challenges and routing wrapped
  `rustls::Error` during HTTPS proxy handshakes to `AioductError::Tls`.
- Add portable value-typed `HttpProtocolError` (`Clone + Debug + PartialEq + Eq`,
  `#[non_exhaustive]`) with supporting `HttpProtocolVersion`,
  `Http2Initiator`, `PeerOrigin`, `QuicConnectErrorKind`, `QuicCloseKind`, and
  `QuicDriverErrorKind` enums carried by
  `AioductError::HttpProtocol(HttpProtocolError)` with
  `AioductError::http_protocol()` and `AioductError::is_http_protocol()`,
  replacing `AioductError::Hyper(hyper::Error)` and `h3_transport` `Other`/
  `downcast_ref` tunnels (`DriverExit`, `ConnectionFailure`, `H3DispatchError`,
  `UploadFrameError`, raw `quinn::ConnectError`/`quinn::ConnectionError`).
- Add portable value-typed `TlsError` (`Clone + Debug + PartialEq + Eq`,
  `#[non_exhaustive]`) carried by `AioductError::Tls(TlsError)` with
  `AioductError::tls()` and `AioductError::is_tls()`, absorbing
  `TlsPemBundleError` / `AioductError::TlsPemBundle` / `tls_pem_bundle()`,
  `AioductError::Tls(BoxError)`, WASI Preview 2 TLS errors, wrapped
  `rustls::Error` conversions on `From<std::io::Error>` and non-user transport
  `From<hyper::Error>`, and changing `RustlsConnector::with_identity` /
  `with_identity_versioned` to return `Result<Self, AioductError>`.
- Make `MessageSignatureError` and `wasmtime::WasiHostError` value-typed
  (`Clone + Debug + PartialEq + Eq`), absorb Wasmtime request body-limit,
  trailer-policy, and outgoing-body errors into `WasiHostError` backed by a
  per-request side-channel slot (retiring the `Mutex`-in-error and `downcast_ref`
  tunnels), add `AioductError::DecodedSizeExceeded { limit_bytes }`
  (`decoded_size_limit()`), make `digest_fields` SHA-256 helpers infallible,
  and change `Netrc::load` / `Netrc::load_default` to return
  `Result<Netrc, AioductError>`.
- Add value-typed `DnsError` (`Clone + Debug + PartialEq + Eq`,
  `#[non_exhaustive]`) with supporting `DnsSection`,
  `DnsRdataLengthExpectation`, `DnsWireKind`, `DnsResponseMismatchKind`,
  `DnsFramingKind`, `DnsTlsKind`, and `DnsHttpKind` payload enums, exposed via
  `AioductError::Dns` and `AioductError::dns()` (under the `dns` feature on
  native targets). Covers DNS wire, RFC 5452 / 0x20 response matching, stream
  framing, TLS/ALPN, DoH HTTP/2 and HTTP/1.1 status/header/body, upstream I/O
  with `ErrorKind`/`os_code`, RCODE, exhaustion, target/port validation, and OS
  cryptographic entropy failures (`DnsError::Entropy`) with direct pattern
  matching in `is_dns()`, `is_timeout()`, `retry`, `wasmtime`, and
  `EndpointDiscoveryErrorKind::classify`, eliminating `AioductError::DnsEntropy`
  and internal DNS `AioductError::Other` downcasts.
- Make `AioductError` fully value-typed (`Clone + Debug + PartialEq + Eq`):
  - Replace raw `AioductError::Io(std::io::Error)` with value-typed
    `AioductError::Io(IoError)` (`kind()`, `raw_os_error()`, `message()`) and
    `AioductError::io()`, extracting wrapped `rustls::Error`, QUIC driver
    protocol errors, and decompression decoded-size limits at the `io::Error`
    boundary.
  - Replace erased `AioductError::Context { source: BoxError }` with typed
    `source: Box<AioductError>` so `source()` traverses `Context` layers and
    `root_cause()` always resolves to the innermost `AioductError`.
  - Add portable `ChunkDownloadError` (`ContentRangeErrorKind`,
    `ValidatorHeader`, `ValidatorMismatchKind`, `ChunkWorkerFailureKind`) on
    `AioductError::ChunkDownload` (`chunk_download()`, `is_chunk_download()`),
    absorbing `ValidatorMismatch` (`is_validator_mismatch()` preserved) and
    `ChunkSink` failures.
  - Add `WasiError` (`WasiRequestOption`, `WasiResourceOperation`) under the
    `wasi-p2` feature on `AioductError::Wasi` (`wasi()`), with exhaustive
    `wasi::http::types::ErrorCode` routing onto top-level `AioductError` and
    `WasiError`.
  - Add `AioductError::InvalidMethod`, `AioductError::BodyEncode`
    (`BodyEncodeKind`), `AioductError::BodyDecode` (`BodyDecodeKind`,
    `JsonErrorCategory`, `DecompressEncoding`), `AioductError::BodyStream`,
    and `AioductError::Internal`, replacing `AioductError::Http(http::Error)`
    (with structured `From<http::Error>` mapping), `AioductError::Other`, and
    `pub type BoxError`.
- Add `AioductError::DownloadTooLarge { limit_bytes, actual_bytes }`
  (`is_download_too_large()`) and
  `ChunkDownloadError::ValidatorMismatch { header, kind, expected, actual }`
  (`is_validator_mismatch()`).
- Add `DnsConfig::with_name_servers(...)` to replace primary upstream DNS
  servers while preserving OS hosts, search domains, split-DNS routes, and
  lookup options.
- Add runtime-agnostic `dns` Cargo feature (without implying `tokio`),
  exposing `aioduct::dns::{DnsResolver, DnsConfig, NameServer, DomainRoute, LookupSource}`
  (plus crate-root `DnsResolver` / `DnsConfig` re-exports) and
  `HttpEngineBuilder::{dns, dns_from_system}` backed by native UDP/TCP drivers
  across `TokioRuntime`, `SmolRuntime`, `CompioRuntime`, and `blocking`
  clients.
- Add native, `#![forbid(unsafe_code)]`, runtime-agnostic Sans-IO
  DNS-over-TLS (RFC 7858, `dot`) and DNS-over-HTTPS (RFC 8484, `doh`) across
  `TokioRuntime`, `SmolRuntime`, `CompioRuntime`, `blocking`, and custom
  `RuntimeCompletion` runtimes with either `rustls-ring` or `rustls-aws-lc-rs`:
  `NameServer::dot`, `NameServer::doh`, `NameServer::{is_dot, is_doh, tls_server_name, doh_endpoint_url}`,
  and `DnsResolver::with_tls(RustlsConnector)`.

### Changed
- Pool and multiplex persistent DNS-over-HTTPS (HTTP/2 multiplexing and HTTP/1.1
  keep-alive, RFC 8484 §5.2), DNS-over-TLS (pipelined multiplexing, RFC 7858
  §3.4), and DNS-over-TCP (pipelined multiplexing, RFC 7766 §§6.2, 7)
  connections inside `DnsResolver` across `TokioRuntime`, `SmolRuntime`,
  `CompioRuntime`, blocking clients, and custom `RuntimeCompletion` runtimes,
  with single-flight dial coalescing, RFC 7766 §6.2.1 in-flight Message ID
  collision deferral, out-of-order response demultiplexing, virtual-clock idle
  eviction, immediate `GOAWAY`/shutdown teardown, transparent retry on reused or
  close-after-reply disconnects, and pool reset in `DnsResolver::with_tls`.
- **Breaking** Change `NameServer::udp(addr)` and `NameServer::tcp(addr)` to
  return `Result<Self, AioductError>`, eagerly rejecting port `0` and canonical
  unspecified IP addresses (`0.0.0.0`, `::`, `::ffff:0.0.0.0`) with
  `AioductError::InvalidUrl` to match `NameServer::dot` and `NameServer::doh`.
- Rotate `EndpointView` and isolate topology generation in
  `DnsResolver::with_tls(...)` so upgrading a resolver with custom TLS trust
  roots never shares an endpoint discovery view with the pre-TLS resolver.
- Make static `DnsResolver::from_config(...)` lookups lock-free, stamp
  `DnsResolver::from_system()` reload intervals at reload completion time on
  the caller's runtime clock while preserving single-flight protection across
  timeouts, share the default WebPKI root store across default encrypted DNS
  resolvers, and remove unused OS policy probes.
- Pre-fill OS cryptographic DNS entropy outside shared cache/tracker locks so
  OS entropy failures surface as typed permanent DNS errors without holding
  resolver locks or breaking entropy-free lookups (IP literals, hosts, cache
  hits, and DoH), align DoQ query framing to message ID `0` per RFC 9250
  §4.2.1, and document the `async-io` socket fallback for custom/wrapper
  `RuntimeCompletion` runtimes.
- Tightened internal DNS compilation boundaries so disabling `dns` (including
  WASI/wasm32 and runtime-only native builds) compiles zero DNS implementation
  code, cached pre-validated DoT SNI and DoH endpoint/URI components inside
  `NameServer` instead of re-parsing per query, reused crate-root HTTP header
  parsers in DoH response validation, unified all poll-based TCP and DoT
  2-byte length framing onto `dns::wire::framing` with consistent flushing, and
  expanded `just miri` coverage to DNS Sans-IO parsers and Windows IP Helper
  raw-pointer walking helpers.
- **Breaking** Require `RuntimeCompletion::now() -> std::time::Instant` and
  `RuntimeCompletion::sleep_until(deadline: std::time::Instant) -> Self::Sleep`
  alongside `sleep(duration)` with no default implementations so every runtime
  exposes a single coherent monotonic clock across timers and deadline checks
  (`TokioRuntime` uses `tokio::time::{Instant::now, sleep, sleep_until}`,
  staying synchronized with paused Tokio time; `SmolRuntime` and `CompioRuntime`
  pair `std::time::Instant::now` with `async_io::Timer::{after, at}`).
- **Breaking** Rebind the `dot` and `doh` Cargo features to `["dns", "rustls"]`
  (removing their `hickory-dns`, `tokio`, and `rustls-ring` implications —
  callers must select a runtime and a `rustls` crypto provider explicitly) and
  switch `HttpEngineBuilder::{dns_over_tls, dns_over_https}` to the native
  `DnsResolver` with eager endpoint validation.
- **Breaking** Rename `body::RequestBodySend` to `body::StreamingBody` and
  narrow the unused `body::RequestBodyLocal` and `HttpEngineCore` internal
  types to `pub(crate)`; align `ConnectorService<R, C, M = SendMode>` generic
  parameter order with the rest of the unified API, update
  `ForwardBuilder<..., LocalMode>::on_response` to receive
  `&mut Response<ResponseBody<LocalMode>>`, re-export `ChunkDownloadResult`,
  `TransportLifetime`, `ConnectInfo`, and `ConnectorService` at the crate root,
  and implement `Debug` on the remaining unified builders and host wrappers.
- **Breaking** Associate an `ExecutionMode` with `RuntimeCompletion` via
  `type Mode: ExecutionMode` (`SendMode` on `TokioRuntime` and `SmolRuntime`;
  `LocalMode` on `CompioRuntime`), tighten `RuntimePoll` to require
  `RuntimeCompletion<Mode = SendMode, Sleep: Send> + Send + Sync`, and wire
  `ResolvePlanFuture<R>` and `EndpointPlanStream<R>` through the mode-indexed
  resolution carriers so `LocalMode` runtimes produce `!Send` resolution
  futures and streams without changing `.drive::<R>()` signatures.
- **Breaking** Unify `ChunkDownloadSend`/`ChunkDownloadLocal` into
  `ChunkDownload<R, C, O = NoopObserver, M = SendMode>`,
  `ForwardBuilderSend`/`ForwardBuilderLocal` into
  `ForwardBuilder<'a, R, C, B, O = NoopObserver, M = SendMode>`, and
  `connector::ConnectorServiceSend`/`ConnectorServiceLocal` into
  `connector::ConnectorService<R, C, M = SendMode>`. Unify
  `HttpEngine::chunk_download()`, `HttpEngine::forward()`, and
  `ForwardBuilder::response_message_signature_async()` across `SendMode` and
  `LocalMode`, removing `chunk_download_local()`, `forward_local()`, and
  `response_message_signature_async_local()` without deprecation shims.
- **Breaking** Unify native HTTP engines and request builders behind
  `ExecutionMode` and the sealed `EngineMode<R, C, O>` capability trait,
  replacing `HttpEngineSend`/`HttpEngineLocal` with
  `HttpEngine<R, C, O = NoopObserver, M = SendMode>`,
  `RequestBuilderSend`/`RequestBuilderLocal` with
  `RequestBuilder<'a, R, C, O = NoopObserver, M = SendMode>`, and
  `OwnedRequestBuilderSend`/`OwnedRequestBuilderLocal` with
  `OwnedRequestBuilder<R, C, O = NoopObserver, M = SendMode>`. Parameterize
  `HttpEngineBuilder<R, C, O = NoopObserver, M = SendMode>` by mode, unify
  `build()`, `get()`, `head()`, `post()`, `put()`, `patch()`, `delete()`,
  `request()`, `message_signature_async()`, `connector_layer()`,
  `bandwidth_limiter()`, `with_native_roots()`, `with_native_roots_connector()`,
  and `BlockingRequestBuilder` observation setters across `SendMode` and
  `LocalMode` (removing `build_local`, `get_local`, `post_local`,
  `request_local`, `message_signature_async_local`, and
  `connector_layer_local`), attach URL context (`AioductError::with_url`) on
  `LocalMode` `RequestBuilder::send()` failures to match `SendMode`, and
  restrict `SendMode`-only capabilities (`unix_socket`, `connection_coalescing`,
  `http3`, `alt_svc_h3`, `h3_zero_rtt`, `http3_config`, `h3_udp_socket_factory`
  on `HttpEngineBuilder`, plus `with_http3`, `with_alt_svc_h3`,
  `with_http3_connector`, and `with_alt_svc_h3_connector` on `HttpEngine`) to
  `SendMode` at compile time.
- **Breaking** Unify native response, streaming, SSE, and upgrade carriers
  behind the sealed `ExecutionMode` marker (`SendMode` default, `LocalMode` for
  completion-based runtimes), removing `ResponseBodySend`/`ResponseBodyLocal`,
  `BodyStreamSend`/`BodyStreamLocal`, `BodyNextSend`/`BodyNextLocal`,
  `SseStreamSend`/`SseStreamLocal`/`SseNextLocal`, and
  `UpgradedSend`/`UpgradedLocal` in favor of `ResponseBody<M = SendMode>`,
  `BodyStream<M = SendMode>`, `BodyNext<'a, M = SendMode>`,
  `SseStream<M = SendMode>` (replacing body-generic `SseStream<B>`),
  `SseNext<'a, M = SendMode>`, `Upgraded<M = SendMode>`, and
  `RawUpgraded<M = SendMode>`, all gated symmetrically under
  `#[cfg(not(target_arch = "wasm32"))]`. Enable `Upgraded::into_inner()` and
  `Response::into_body()` on `LocalMode`, unify
  `Response<ResponseBody<M>>::upgrade()` and `BlockingResponse` native
  accessors across both modes, and re-export `ResponseBody`, `BodyNext`,
  `SseNext`, and `ByteStreamExt` at the crate root.
- **Breaking** For native endpoint discovery, replace `EndpointQuery.previous`
  and `allow_view_change` with `EndpointSelection` in `selection`. Supply the
  round's absolute `deadline` or `None`. Declare stable family coverage in
  `EndpointScope.families` and keep per-answer coverage in
  `EndpointAnswer.families`. `FallbackResolver` now reserves time for the
  fallback and can return a complete primary view after a fast fallback
  refresh. The `resolve` and `resolve_all` signatures are unchanged.
- **Breaking** `SystemResolver` is a distinct type that works on any native
  executor. Code that relied on its type identity with a runtime's
  `DefaultResolver` should name that adapter explicitly. Existing
  `.resolver(SystemResolver)` calls keep their syntax.
- **Breaking** Native HTTP/2 requests now share setup and wait in FIFO order
  by default, even without a physical connection cap. Omitted pool wait has
  no separate deadline. Set `pool_connection_wait_timeout(Duration::ZERO)`
  to fail fast. `PoolLimitKind::Http2Busy` distinguishes a busy HTTP/2 route
  from a full physical cap. Existing connection and request deadlines apply.
  GOAWAY allows a replacement as soon as physical capacity permits, even
  while all local exchanges on the retiring connection are occupied.
- **Breaking** `ChunkDownload` rejects a final part count, part size or
  concurrency of zero across both `SendMode` and `LocalMode`. `download()` and
  `download_into()` return `AioductError::ZeroLimit { field }` before sending
  the probe. The last call to `chunks(usize)` or `chunk_bytes(u64)` selects the
  sizing mode.
- **Breaking** Parallel range downloads now enforce RFC 9110 §§8.8.2.2, 8.8.3,
  13.1.5, and 15.3.7.3 strong validators by default (`Validator::Strong`),
  falling back to a single `GET` when the probe lacks a strong `ETag` (or, with
  no `ETag`, a `Last-Modified` at least 60 seconds before `Date` to allow for
  clock skew). Callers targeting trusted origins without strong validators
  can opt into `.if_range(Validator::None)`. All policies reject `206`
  responses whose final URI differs from the probe's.
- **Breaking** When an origin answers a ranged `chunk_download` request with
  `200 OK` or `203 Non-Authoritative Information` (RFC 9110 §§13.1.5, 14.2),
  `chunk_download` now cancels remaining in-flight parts and consumes that
  single complete representation instead of returning an error.
- A fixed Unix socket takes precedence over HTTP/3 preference and Alt-Svc
  throughout redirects. A smol client can dial that socket when its caller
  runs inside Tokio. `unix_socket()` is restricted to `SendMode` builders at
  compile time.
- HTTP/1.0 connections close after the response unless keep-alive was
  negotiated. A waiter whose assigned H1 connection expires has first claim
  on a spare sender for the same key. The idle-eviction counter also covers
  multiplexed connections that become idle after their last exchange. A zero
  idle timeout retires an idle sender immediately without a periodic wakeup.
- A standalone HTTP/2 GOAWAY permits transparent replay of a submitted
  request only for an idempotent method with a reproducible body. Readmission
  and re-signing respect the original request deadline on both new and reused
  connections. Each configured Digest replay refreshes its nonce count. HTTP/3
  waits for the final response following interim headers and rejects status
  101 on that stream. A first Alt-Svc advertisement can redirect a pending
  direct HTTP/3 dial before its next address starts.
- **Breaking** Replace `pool_max_active_per_host(n)` with
  `pool_max_connections_per_key(n)`. It counts each physical dial candidate
  and transport through disposal. Zero keeps physical capacity unlimited.
  Match `PoolLimitKind::MaxConnectionsPerKey` in place of `MaxActivePerHost`.
  Replace `pool_max_idle_per_host(n)` with `pool_max_idle_connections_per_key(n)`.
  Zero disables idle retention. Ready connections can still pass to waiting requests.
- **Breaking** Replace `pool_max_active_streams_per_connection(n)` with
  `pool_max_in_flight_requests_per_connection(n)`. The setter takes a `usize`.
  `build()` returns `AioductError::ZeroLimit { field }`
  if the final value is zero.
  The local budget defaults to 256 for HTTP/2 and 1,024 for HTTP/3.
  An explicit value applies to both protocols. On HTTP/3 the current Quinn pin
  retains opened stream charges through disposal, including after a successful response.
- **Breaking** Migrate `PoolStats::idle_pool_entries` and
  `PoolHostStats::idle` to `reusable_connections` for available capacity.
  Replace `checked_out_pool_handles` and per-host `active` with
  `connections` for physical occupancy or `in_flight_requests` for
  exchange occupancy. Totals and host rows also report `draining_connections`
  and `waiters`. A busy H2/H3 connection can remain reusable. HTTP/3 counts
  each started QUIC candidate, including candidates on a shared UDP endpoint.
- When a pooled HTTP/2 sender goes stale or a successful CONNECT response
  fails tunnel validation, the pool withdraws only that physical connection.
  Other connections sharing the key keep their assigned requests. If Hyper
  returns the original request intact, it can use a spare stream on a
  replacement connection, even for a one-shot POST with retries disabled.
  Recovery can queue once under the original request and first-byte deadlines.
  A certificate name leaves the coalescing index when its last covering
  sender is withdrawn.
- **Breaking** Native `ConnectorSend` and `ConnectorLocal` implementations now
  receive a unique `TransportLifetime` in `connect` and `connect_bound`. Pass it
  to the underlying connector or finish it after actual transport disposal,
  including failed dials. The TCP conversion hooks `from_std_tcp` and
  `into_std_tcp` have been removed. Tokio and smol return a managed stream
  that can be named through the connector's associated `Stream` type.
- **Breaking** Tower connector layers forward a single-use `ConnectInfo` and
  inspect its `uri()` and `addr()` accessors. Explicit base-service type names
  take the runtime as their first type parameter (`ConnectorService<R, C, M>`).
  Cancellation may return while an already-started dial is still cleaning up.
- Native HTTP/1 and HTTP/2 over TCP support opt-in FIFO acquisition with
  `pool_connection_wait_timeout` and `pool_max_waiters`.
  Waiters can claim an H1 sender, a reserved H2 exchange or a dial slot.
  A ready connection passes to eligible waiters before idle trimming,
  including at idle limit zero. The default wait timeout is zero.
  A configured physical TCP limit now also applies with `no_connection_reuse()`.
- A pending or assigned FIFO ticket expires at the earliest request, connection
  or pool deadline. A forwarded request returned intact by HTTP/1.1, HTTP/2
  or HTTP/3 also keeps its running first-byte deadline. The pool wakes the
  next eligible waiter even when it belongs to another origin and the expired
  caller stays unpolled.
- Native `pool_max_lifetime` includes dial and handshake time. Expiry stops
  reuse even on busy HTTP/2 and HTTP/3 connections. Requests that already
  claimed an exchange can finish when the peer grants stream credit.
- Pooled HTTP/2 over native TCP, including explicit TLS H2 and cleartext h2c,
  reserves one local exchange until the response, upload body and buffered
  upload DATA complete. The stream limit applies with zero pool wait and
  defaults to 256. Abandoning the last live exchange retires a connection
  with unreclaimed slots. A claimed CONNECT tunnel retains its exchange.
- Native TCP pooling now charges every live dial candidate, including losing
  Happy Eyeballs and adaptive-fallback candidates, against
  `pool_max_connections_per_key` until disposal is confirmed. The winning physical
  identity is retained through proxy/TLS/Hyper setup and H1 reuse. A later
  candidate can wait for capacity while an earlier candidate continues
  cleaning up. Successive Happy Eyeballs attempts start at least 10 ms apart,
  including after an immediate failure. Removing an idle HTTP/1.1 connection
  explicitly requests driver shutdown and keeps the physical slot charged through
  connector disposal and task teardown.
- Direct HTTP/3 connections with a finite physical cap reserve each address
  candidate before binding an exclusive UDP socket. With spare capacity, slow
  candidates can still win after the next handshake starts. The winner keeps
  its slot through idle reuse. Losing candidates and connections whose Quinn
  driver stops unexpectedly release their slots after confirmed local disposal.
  Affected requests retain the driver error. At `build()`, uncapped clients
  bind one shared Quinn endpoint per available address family, up to two.
  An explicit local IP selects one family. Native IPv4 sockets prevent
  misdelivery of QUIC handshake replies on macOS. HTTP/3 also accepts
  bracketed IPv6 URL literals and routes IPv4-mapped addresses over IPv4.
  Finite-cap clients bind during the request, after admission.
- Equivalent IPv6 spellings share one HTTP/3 pool key and physical limit.
  Alt-Svc advertisements and clearing use the same HTTPS
  origin across equivalent host spellings and explicit or omitted default ports.
- The next request can immediately use the current HTTP/3 Alt-Svc advertisement
  after a DNS, QUIC handshake or established connection failure. This removes
  the 60-second origin-wide backoff. A late failure on an old connection
  also preserves a newly advertised endpoint.
- HTTPS redirects, configured status retries and Digest authentication can
  use the HTTP/3 service advertised by the preceding response. A network
  304 or 5xx can update the origin's advertisement even when the caller
  receives a cached body.
- Alt-Svc discovery accounts for the age of each HTTPS response and accepts
  quoted lifetimes, quoted-pairs and mixed-case `ma` names. An expired
  advertisement takes effect immediately, including on a redirect.
  A semicolon inside a quoted extension value stays part of that value.
- The Alt-Svc cache now shares a 5,000-alternative limit across an engine
  and its clones. Insertion evicts the oldest advertisements first, even
  when they are still fresh. An origin that loses its last HTTP/3 alternative
  falls back to TCP on its next automatically routed request in Alt-Svc mode.
- Queued requests keep their FIFO position when an Alt-Svc advertisement
  changes. Before starting a fresh QUIC dial or another address candidate,
  the native Send client checks the current service. An unsent request
  that changes route joins the destination queue with its original deadlines.
- With client-side load balancing enabled, direct HTTP/3 shares discovered
  addresses and request counts with TCP. Automatic upgrades require a fresh
  advertisement for the original host and port. A connect timeout in the
  QUIC queue or during setup can fall back to TCP before submission.
  Explicit HTTP/1.x and HTTP/2 requests, including HTTP/1.1 upgrades, take
  precedence over HTTP/3 preference and discovery.
- The native Send client ignores all `Alt-Svc` fields on a 421 response and
  removes the rejected alternative for the requested origin. A late 421
  leaves other advertised services available. On other responses, repeated
  fields form one ordered list. See the
  [HTTP/3 guide](docs/src/http3.md#alt-svc-protocol-upgrade).
- A configured HTTP/3 stream limit now includes the first request on each
  connection. Cancelling before QUIC stream allocation returns the reservation.
  Opened streams stay charged until connection disposal with the current
  Quinn pin. After exhausting its stream budget, the pool closes the
  connection once the last exchange ends. A queued caller at the physical
  cap can then dial within its original deadlines. Receiving GOAWAY also
  drains the connection while preserving unclaimed waiters' FIFO positions
  and deadlines. Early responses remain readable while the client finishes
  delivering the upload. A stream limit
  of one requires a fresh handshake for each successive request.
- Native Send HTTP/2 and HTTP/3 clients verify the peer chain for each
  coalesced target origin. Opaque or mutated rustls configurations retain
  exact-origin pooling. HTTP/3 also checks the resolved UDP endpoint and
  selected Alt-Svc service. A coalesced 421 excludes that origin on that
  physical connection. A configured retry can replay an empty or buffered
  request once on a different connection within the original attempt deadline
  and retry budget. Cancellation or expiry before submission refunds the
  reserved retry token. One-shot uploads return the original 421.
  With FIFO waiting enabled, a newly available H2 or finite-budget H3
  stream can also serve the oldest eligible request queued for another
  origin. An optional DNS lookup starts when a plausible cross-origin sender
  appears. Exact-origin requests can take available streams during resolution.
  The waiting request keeps its FIFO position and deadline. A 421 revokes
  unclaimed handoffs for that connection and origin. At zero pool wait, if
  DNS is pending and the target is at its connection and stream limits, the
  request returns `MaxConnectionsPerKey` immediately. A verified cross-origin
  connection with spare capacity can still serve the request.
- Ordinary one-shot HTTP/3 uploads can share a connection with a live SSE
  response. If the selected connection closes before accepting any request
  bytes, the client can recover the original body within the request deadline.
  A stream-specific refusal permits one retry when the request is still
  available. The original request deadline covers re-signing, replacement
  dials and waits for QUIC stream credit. Replacement DNS and dialing honor
  the earliest request, first-byte or connect deadline when the caller
  resumes. Expiry stops further address attempts. A request or first-byte
  timeout during setup preserves the Alt-Svc advertisement. An ambiguous
  failure after a partial HEADERS write is terminal for a one-shot upload.
- Pin the HTTP/3 transport directly to official Quinn 0.11.x at
  `6cbe088396c45e7e443295966b463814d467f90a`. Source consumers inherit
  the pin. Aioduct tracks driver completion, preserves fatal UDP errors and
  waits for surviving connection and stream handles before releasing capacity.
  The [HTTP/3 guide](docs/src/http3.md#quinn-revision-for-the-03-source-tree)
  documents the constructor behavior checked on each upgrade and the
  separate crates.io release requirement.
- Refresh the HTTP transports, compression libraries, synchronization
  primitives, and telemetry examples. The workspace uses Hyper 1.13, h2
  0.4.21, Tokio 1.54.1, and the Compio 0.20.0-beta.2 component releases.
- **BREAKING CHANGE**: Raise the minimum supported Rust version from 1.95 to 1.97.
- **BREAKING CHANGE**: Upgrade the optional Wasmtime host integration from
  Wasmtime 46 to 51. Hosts enabling `wasmtime` must use matching Wasmtime 51
  `wasmtime`, `wasmtime-wasi`, and `wasmtime-wasi-http` dependencies. Import
  `WasiHttpView`, `WasiHttpCtxView`, and `WasiHttpHooks` from the
  `wasmtime_wasi_http` crate root instead of its `p2` module.
- Updated HTTP/2 transport validation rejects comma-separated `Content-Length`
  values, including repeated equal lengths, before forwarding. Separate fields
  with equal numeric lengths still normalize to one field for HTTP/1 forwarding.
- Replace netrc middleware with explicit native client `.netrc(Netrc)` configuration.
- Keep request/connection observation separate from request header preparation;
  trace propagation is performed by applications through existing headers.
- Preserve decompression configuration and per-request `no_decompression()`.
- **BREAKING CHANGE**: Selected response failures (e.g., decompression errors) no 
  longer enter the configured retry boundary. Retries are scoped to request/connection 
  failures only. Response body processing errors now propagate directly to the caller 
  without automatic retry attempts.

- **Breaking** Rename the public error type to `aioduct::AioductError`.
- **Breaking** Unify every public error entry point on `AioductError`.
  `send()` returns `AioductError`; the request URL
  and remote address move to `AioductError::Context`, readable through `url()`
  and `inner()`. Pool limits and blocking misuse are variants (`PoolLimit`,
  `PoolWaitTimeout`,
  `BlockingInAsyncRuntime`, `BlockingSessionPoisoned`,
  `BlockingNestedSession`). `SendError`, `PoolError`, `PoolLimitError`,
  `BlockingRuntimeError`, `BuildError`, and `PolicyError` are removed.
  `TlsError`, `DnsError`, `MessageSignatureError`, and `WasiHostError` serve as
  value-typed payload detail types reached through `tls()`, `dns()`,
  `message_signature()`, and `wasi_host()`.

### Fixed
- Route remaining native runtime clocks and timers through the active
  `RuntimeCompletion` instead of ambient wall-clock or runtime sniffing:
  custom-runtime `DnsResolver` lookups use `R::{now, sleep_until}` on
  `AsyncIoTransport<R>` (with `SmolTransport` and `CompioTransport` delegating
  to `SmolRuntime` / `CompioRuntime`), Wasmtime host forwarding and
  `DeadlineBody` deadlines track the host transport's runtime clock across
  Tokio/smol/compio, HTTP/3 `Endpoints` selects `quinn::TokioRuntime` or
  `quinn::SmolRuntime` explicitly from `R: RuntimePoll` rather than ambient
  runtime sniffing, monotonic protocol caches (`H2cProbeCache`, `AltSvcCache` /
  `RequestTime`, `HstsStore`) follow `R::now`, and remaining timeout/backoff
  sleeps guard against early wakeups via `SleepUntilMono<R>`.
- Allow custom `RuntimeLocal` / `LocalMode` engines to establish HTTPS origin
  and HTTPS proxy connections with `rustls` without requiring the `compio`
  feature, and guard native-only modules, re-exports, and
  `AioductError::WasiHost` variants/accessors cleanly against
  `wasm32` and non-Tokio `__bench` feature combinations.
- Preserve nested response-body observation owners when a
  `ForwardBuilder::on_response` hook replaces the forwarded response with an
  already-observed `Response` (across both `SendMode` and `LocalMode`),
  preventing debug `set_owner` panics and premature `ConsumerAbandoned` finish
  events.
- Preserve `ResponseSource` (for example `Cache` vs `Transport`) on
  `SendMode` retry `ResponseDisposition::Retry` observer events to match
  `LocalMode`, and expose `BlockingResponse::json()` generically for all
  `ResponseExt` implementations.
- Enforce `write_timeout()` when HTTP/1.1 or HTTP/2 stops accepting upload
  data. Stalled producers and transport backpressure now surface as
  `AioductError::WriteTimeout` on Tokio, smol, and compio.
- Native clients select DNS through `RuntimeCompletion::default_resolver()`.
  Enabling Tokio alongside smol or compio no longer makes hostname lookups
  require a Tokio context. This also covers blocking calls and static misses.
- Let bandwidth-limited downloads finish when a response frame exceeds the
  token bucket capacity. Each read returns only the bytes granted by the
  shared bucket and retains the remainder across refills.
- Update the locked smol executor dependency to async-executor 1.14.1, which
  fixes a use-after-free when a Waker fires during executor destruction.
- Supply a timer for HTTP/2 keep-alive on all native clients. Setting a
  PING interval no longer panics during the HTTP/2 handshake.
- Native HTTP/2 clients can recover once from a peer's `REFUSED_STREAM` on
  the first request or a reused connection. A reproducible POST can retry on
  a new stream alongside a live response, including with a one-connection
  limit. The retry follows pool queue order and the original request deadline.
- Native HTTPS requests with `.version(HTTP_3)` select QUIC before pool
  checkout. Managed origins use the origin's UDP port. Ordinary origins
  can also use an eligible Alt-Svc endpoint. DNS and QUIC setup errors
  propagate. An unsupported HTTP/3 route returns `Error::Unsupported`
  before dialing.
- An eligible Alt-Svc request receiving `H3_VERSION_FALLBACK` retries once
  over HTTP/1.1. The retry can reuse the idle origin connection that advertised
  H3, including at a physical cap of one. A stream reset preserves sibling
  requests. A connection close retires that connection. Subsequent requests
  can use the advertised H3 route in either case.
- A conflicting outgoing HTTP/3 `Host` returns `Error::InvalidHeader` before
  opening a request stream. Other requests on the connection can continue.
- Preserve the HTTP/3 response when the server stops a request upload with
  an unknown stream error code. The client stops polling the upload body
  and reads the response, including an early HTTP 413 and its body.
- Forwarded requests count the first-byte timeout from upload completion even
  while the caller is parked. Compio wakes the task waiting for HTTP/1.1 or
  HTTP/2 headers when the upload finishes. When a stale HTTP/1.1 sender
  returns the original request, replacement DNS and proxy negotiation now
  report the earliest timeout and stop before the next dial or handshake
  step. On HTTP/3, expiry stops recovery before another dial or stream
  starts. A final response already available to the caller still takes
  precedence.
- Close a native HTTP/1.1 connection after its final response when either side
  sends `Connection: close`. A stalled upload could previously keep the last
  physical slot occupied and cause a queued request to time out.
- The default uncapped HTTP/3 client keeps earlier QUIC handshakes alive
  when starting another address. With `pool_max_connections_per_key(1)`, the first
  handshake can complete after the 250 ms stagger without starting another dial.
- Keep native HTTP/1 connection observation open across a successful upgrade
  or CONNECT handoff while the managed tunnel can still perform I/O.
- Revoke H3 pool senders and request-opening state after terminal cleanup,
  including retained futures that were never polled, await stream credit, or
  have partially written request headers. Keep the request body and transport
  registered through destruction and upload/response handoff.
- Observe Quinn driver loss during QUIC/H3 setup, request opening, and established
  H3 operation. Preserve typed I/O and Endpoint failure causes through the error
  source chain without replacing complete buffered responses. Driver future
  disposal remains distinct from protocol-core and route disposal.
- Track H3 driver and upload task destruction, explicitly close abandoned H3
  handshakes, and detach receive owners after H3 driver termination. Retained
  header waits, response bodies, and SSE wrappers preserve buffered complete
  responses or a terminal error without retaining their receive stream.
- Cancel Hyper's background tasks when a native H1/H2 handshake is abandoned
  or fails, on both Send and Local runtimes. Track task disposal independently
  of retained sender clones.
- Upgrade async-trait to 0.1.92 and remove a redundant formatting borrow for
  Rust 1.99 Clippy compatibility.

### Removed
- **Breaking** Remove the `hickory-dns` Cargo feature, `aioduct::hickory`,
  `HickoryResolver`, and the `hickory-resolver` dependency. Migrate to the
  runtime-agnostic `dns`, `dot`, and `doh` features (`DnsResolver`,
  `DnsConfig`, and `HttpEngineBuilder::{dns, dns_from_system, dns_over_tls, dns_over_https}`),
  which run natively across Tokio, smol, compio, and blocking clients without
  requiring Tokio.
- **Breaking** Remove the `wasm` feature, `aioduct::wasm`, `WasmClient`, and
  `OwnedWasmRequestBuilder`. Browser and Worker applications should use their
  host's Fetch API or a Fetch-based client. The `wasi-p2` guest client and
  the native `wasmtime` host adapter remain available.
- **Breaking** Remove `RawUpgraded::downcast<T>()` and `RawUpgradedParts<T>`.
  Use `response.upgrade().await?` for a bidirectional stream. Calling
  `into_inner()` detaches channel observation and returns a `RawUpgraded<M>`
  handle implementing Hyper's `Read` and `Write`. Read previously buffered
  bytes directly from that handle.
  Hyper 1.13.0 has a known limitation with
  [HTTP/1.1 CONNECT returning 204](docs/src/upgrade.md#http11-connect-with-status-204).
- **Breaking** Native HTTP/1 upgrades and HTTP/2 CONNECT tunnels are claimed
  through `response.upgrade().await?`. Migrate H2 callers using
  `hyper::upgrade::on(&mut converted_response)` to this method, including
  extended CONNECT. Converting to `http::Response` abandons an unclaimed
  tunnel. Calling `upgraded.into_inner()` keeps its stream reservation with
  the returned I/O handle.
- Remove `Middleware`, `.middleware(...)`, `TracingMiddleware`, `OtelMiddleware`,
  and `NetrcMiddleware`, including middleware-only body proxies and replay audits.
- Remove the `otel` feature. Keep `tracing` for transport diagnostic events.

This entry describes the middleware change, not completion of the entire 0.3
observability redesign.

## [0.2.6] - 2026-09-28

### Fixed
- Native clients now synthesize `Host` only for HTTP/1 after connection
  selection. HTTP/2 and HTTP/3 use the URI authority without a redundant
  automatic `Host`, fixing HTTP/2 stream resets from google.com (#416).
  Explicit, middleware-provided, signed, and forwarded Host policies are
  preserved across retries and redirects.
- Cache matching now considers every `Vary` header line, including repeated
  fields with mixed-case names.
- Updated fixed-size chunk iteration for Rust 1.98 Clippy compatibility.

### Changed
- Ordinary request middleware no longer receives an automatically synthesized
  `Host`; use the full URI argument to read destination authority. Automatic
  signing that covers `host` still supplies it before middleware and signing.
- Responses with `Vary: Host` are not stored or reused when Host is absent
  before connection selection, preventing incorrect cache sharing across
  HTTP versions. This includes stale responses and conditional revalidation;
  explicit and automatically signed Host variants remain cacheable.

## [0.2.5] - 2026-07-30

### Fixed
- `WasmClient` now invokes host Fetch and timer capabilities structurally from
  `globalThis`, allowing outbound requests in compatible worker runtimes such
  as Cloudflare workerd while preserving browser support and
  cancellation-safe timeout cleanup.

## [0.2.4] - 2026-07-23

### Added
- Added runnable Tokio, smol, and compio examples for forwarding real incoming
  multipart uploads, selecting and chaining proxies, and comparing buffered
  with one-shot retry behavior, plus a Tokio HTTP/3 streaming upload example.

### Fixed
- Rustls streams now drain pending ciphertext before accepting more plaintext,
  preserving write accounting and HTTPS upload progress under transport
  backpressure.
- Request replay and connection recovery now retain the complete finalized
  request contract and require protocol evidence before resending a request.
- HTTP/3 uploads now stream under producer and transport backpressure, handle
  early responses independently, and use progress-aware write timeouts.
- HTTP/3 trailers observed before response handoff or while reading a response,
  extended CONNECT, and 0-RTT fail closed while their end-to-end validation and
  lifecycle guarantees remain deferred. A request trailer emitted after
  response handoff cancels the detached upload but cannot replace the response
  already returned. Wire-level malformed-field handling remains upstream-owned,
  and GOAWAY alone no longer authorizes request replay.
- Forwarding now derives one finalized dispatch plan after request hooks, applies
  protocol-aware target and hop-field translation, and preserves exact real
  incoming upload bodies without buffering or duplicate delivery.
- Proxy dispatch now binds each attempt to one immutable resolved route,
  executes complete one- and two-hop CONNECT/SOCKS chains, and validates CONNECT
  status, framing, ALPN, and post-header tunnel bytes.
- One connection-acquisition deadline now covers pool coordination, DNS, TCP,
  proxy negotiation, and TLS at every hop; stale pooled fallback starts a fresh
  acquisition budget without consuming upload or response-body timeouts.

### Changed
- HTTP/3 now integrates upstream `h3` through aioduct's own Quinn adapter,
  replacing the `h3-quinn` runtime dependency.

## [0.2.3] - 2026-07-09

### Fixed
- Forwarded one-shot upload bodies now bypass pooled upstream connections
  across send, local, and forwarding dispatch paths, preserving streaming proxy
  semantics while avoiding write failures on closed HTTP/1.x, HTTP/2, and
  HTTP/3 connections.
- Added real `hyper::body::Incoming` multipart forwarding regressions for
  HTTP/1.0, HTTP/1.1, h2c, HTTPS/H1, HTTPS/H2, H3, and stale pooled upstream
  paths.

### Changed
- Renamed the send-runtime forwarding builder from `ForwardBuilder` to
  `ForwardBuilderSend`, matching `ForwardBuilderLocal` and the existing
  `RequestBuilderSend`/`RequestBuilderLocal` naming split.
- Renamed the send-runtime chunk downloader and upgrade stream from
  `ChunkDownload` and `Upgraded` to `ChunkDownloadSend` and `UpgradedSend`.

## [0.2.2] - 2026-07-03

### Changed
- Moved the Wasmtime host adapter into the main crate as
  `aioduct::wasmtime`, gated by the `wasmtime` feature, so users do not need
  a separate `aioduct-wasmtime` workspace package.
- Updated Wasmtime host examples, feature-flag documentation, mdBook pages,
  CI, and local release recipes for the first-party module path.

## [0.2.1] - 2026-07-03

### Added
- RFC 9421 HTTP Message Signatures support for request and response signing,
  verification, `Accept-Signature`, `Content-Digest`, trailer components,
  asynchronous signers, and forwarded message signing.
- The `aioduct-wasmtime` workspace package, a Wasmtime host adapter with
  Tokio, smol, and compio host transports, runtime/TLS feature flags,
  strict PEM CA bundle parsing,
  forwarded timeout controls, header deny-list policy, and runnable host
  examples.
- Per-request controls for read timeout, write timeout, disabling client
  default timeout, and disabling response decompression, with blocking and
  generic request-builder parity where applicable.
- Client ergonomics for base URLs, address-family selection, request-builder
  introspection, custom retry classification, multipart boundary/subtype
  selection, custom proxy CONNECT headers, and response byte-stream trailers.

### Fixed
- `pool_max_active_per_host` is enforced before fresh dials by reserving active
  pool slots while connections are in flight.
- Redirect and proxy behavior is hardened by rejecting non-http(s) redirect
  targets, stripping sensitive header values across unsafe redirects, keeping
  coalesced connections segregated by proxy route, and preventing HTTP/3 from
  bypassing configured proxies.
- Response streaming skips empty data frames and preserves trailer access after
  streams are drained.
- HSTS, cache, error, IP-literal, timeout, TLS, and proxy conformance coverage
  has been tightened with focused security and interoperability tests.

### Changed
- Upgraded compio support to the 0.12 runtime/driver/net line and compio-io
  0.10, including the local stream bridge changes required by compio's new
  `!Unpin` `AsyncStream`.
- Raised the minimum supported Rust version to 1.95.0.
- Expanded the proxy compatibility matrix, security controls documentation,
  HTTP Message Signatures documentation, Wasmtime host documentation, and
  multi-runtime CI/test coverage.

## [0.2.0] - 2026-06-12

First stable release of the 0.2.0 line. Highlights of the full cycle: a unified
multi-runtime engine over tokio, smol, and compio (plus blocking, WASM, and
WASI Preview 2); per-request protocol control; HTTP/2, HTTP/3, and h2c support;
a diagnosable connection pool; and proxy support spanning HTTP, HTTPS, and SOCKS.

Changes since `0.2.0-alpha.7`:

### Added
- Connection pool diagnostics: `PoolStats` and `PoolHostStats` snapshot types plus `pool_stats()` on `HttpEngineSend`/`HttpEngineLocal`. Exposes monotonic counters (checkout hits/coalesced-hits/misses, stale-reuse retries, idle-timeout/max-lifetime/not-ready/capacity evictions) and a per-host idle/active inventory breakdown. Counters live in `Arc<AtomicU64>` outside the pool mutex so hot-path increments avoid lock contention; `snapshot()` recovers from a poisoned mutex rather than returning all-zero
- Shared connection metrics across H2/H3 multiplex clones: `requests_served`, `bytes_sent`, and `bytes_received` now accumulate per transport via a shared `Arc`, so multiplexed clones report cumulative transport totals instead of resetting to zero per clone
- Pool stats surfaced in the CLI: `aioduct http -v` summary and `aioduct download` output now show pool hit/miss/eviction counters and idle/active inventory
- `basic_auth()` and `query()` on the WASM and WASI Preview 2 request builders (and their owned/`RequestBuilderExt` variants), matching the native builder's base64 and percent-encoding behavior

### Fixed
- URL fragments are preserved across redirects per RFC 7231 §7.1.2: when a `Location` header has no fragment, the original request's fragment is inherited; a `Location` fragment takes priority. Fragments are tracked separately since `http::Uri` strips them
- `pool_max_active_per_host` is now wired into the local engine builder (`build_local()`), matching the send path — the per-host active-connection cap was previously silently ignored on local engines
- `checkout_misses` is recorded only after the `can_connect()` gate, so a request rejected by the per-host cap no longer counts as a pool miss
- Stale-retry observer parity on the local dispatch path: the local primary and H2-wait stale arms now emit `Failed { retry: StaleConnection }` and `PoolCheckoutComplete { outcome: StaleRetry }`, and the send H2-wait stale arm emits the missing `PoolCheckoutComplete { StaleRetry }`
- `Failed { retry: None }` observer event is now emitted on H2-wait non-stale errors in both dispatch paths, matching the primary checkout error path
- `H2ConnectGuard` only unmarks `connecting_h2` when it owns the mark, so a guard dropped after an H2-wait timeout can no longer clear another task's mark and trigger redundant H2 connections
- `checkin()` clears the connection's pool/key before its early returns, preventing `Drop` from double-decrementing the active count and under-enforcing the `can_connect()` cap

### Changed
- Added end-to-end TLS-to-proxy integration coverage for HTTPS proxy endpoints (both HTTP-target and double-TLS HTTPS-target paths), and a real TLS-backed test for HTTPS→HTTP `Referer` suppression (RFC 7231 §5.5.2). Test-only; no behavior change

## [0.2.0-alpha.7] - 2026-06-08

### Added
- Per-request h2c prior knowledge via `RequestBuilder::h2c_prior_knowledge()` — replaces the global `http2_prior_knowledge` engine flag with per-request protocol control, letting a single client request both h1 and h2c targets
- `ForwardBuilderLocal::h2c()` and `::adaptive_h2c()` for local-path parity with the send-path forward builder
- `PoolKey` proxy route segregation — connections through different proxy configurations are no longer incorrectly shared

### Fixed
- SOCKS5 handshake race: changed sync `TcpStream::connect` to async connect to eliminate TCP reset
- h2c pool-key timing: unmark `connecting_h2` on the original pool key before mutating it to `Auto` during adaptive fallback, preventing a stale guard leak
- AdaptiveH2c resolution downgrades to `Auto` before pool key construction when routing through proxies, avoiding H1/H2 pool-key contamination
- Authority-form URI for ordinary CONNECT over h2c (RFC 7540 §8.3) in forward builders — absolute URI now used only for extended CONNECT
- HTTPS second proxy in two-hop HTTPS-first-proxy paths now TLS-wraps the stream before dispatching

### Changed
- `http2_prior_knowledge` removed from `HttpEngineCore` and builder — migrate to per-request `.h2c_prior_knowledge()`
- H2c readiness probe: 8×25ms polling loop replaces single 50ms sleep (~25ms median faster)
- Test modules reorganized: split `tests/mod.rs` into per-domain files under `tests/`, inline test modules extracted to separate files
- Send-path methods suffixed with `_send` for consistency
- Proxy connect modules renamed: `connect.rs` → `proxy_connect_send.rs`, `connect_local.rs` → `proxy_connect_local.rs`
- Protocol framing extracted into `connect_protocol_send/local.rs`, shared CONNECT handshake into `connect_handshake.rs`

## [0.2.0-alpha.6] - 2026-06-05

### Fixed
- HTTP proxy for plain HTTP targets uses CONNECT tunnel instead of plaintext
  forwarding, fixing 400 errors on pooled connection reuse
- Proxy-Authorization header no longer leaks through CONNECT tunnel to target
- CONNECT handshake hang on compio runtime: missing `poll_flush` after write
- h2c prior-knowledge now honored through CONNECT tunnel proxy

### Removed
- Legacy `Runtime` trait and runtime implementations (tokio/smol/compio legacy)
- `TimingCollector` from hot path; `Response::timings()` accessor and field
- Deprecated type aliases: `RequestBuilder`, `OwnedRequestBuilder`

### Changed
- HTTP proxy + HTTP target path unified to CONNECT tunnel across all runtimes
- Proxy tests rewritten for CONNECT behavior with separate proxy and target servers
- `RequestObserver` is the recommended replacement for request timing data

## [0.2.0-alpha.5] - 2026-06-04

### Added
- DNS-based service discovery: `SystemResolver`, `FallbackResolver`, `StaticResolver` made public, `resolve_all()` on `HttpEngineSend`/`HttpEngineLocal`, `force_addr()` on request builders
- `is_dns()` error classifier on `Error` and `SendError`
- `is_closed()` on `SendError`
- `max_decoded_size()` builder method to prevent gzip decompression bombs
- `pool_max_active_per_host()` wired into dispatch layer
- Outbound request smuggling defense: framing headers stripped before send
- HEAD response body drain before pool checkin
- WASM/WASI runtime parity documentation
- 130+ tests covering all 16 AIO-REQWEST audit areas

### Fixed
- Gzip decompression bomb: no size cap existed, `bytes()` allocated unbounded memory
- HEAD connections with illegal body bytes contaminating next pooled request
- `Error::Hyper(IncompleteBody)` not classified by `is_timeout()` or `is_connect()`
- Pool connections returned before body drain on HEAD/204/304 responses

### Changed
- Framing-header stripping moved after middleware to prevent re-injection
- Pool cross-runtime parity: smol and compio max_lifetime/idle_timeout tests
- TLS tests expanded: custom CA, version rejection, mTLS, hostname verification

## [0.2.0-alpha.4] - 2026-05-28

### Fixed
- HTTP CONNECT proxy: include `:443` port in CONNECT target when authority lacks explicit port, fixing TLS `InvalidContentType` errors with HTTPS upstreams through HTTP proxies
- Remove `openssl-sys` from musl build dependency chain (`aioduct-bench` → `isahc` → `curl` and `reqwest` → `native-tls`)

### Changed
- Nightly CI: use `dist plan` instead of `dist host`, scope musl targets, switch to `ubuntu-24.04` runner

## [0.2.0-alpha.3] - 2026-05-27

### Added
- SOCKS5h proxy scheme (remote DNS)
- HTTPS proxy scheme (TLS-wrapped CONNECT tunnel to proxy)
- Proxy chaining (up to 2 hops) via `ProxyChain` — route requests through multiple proxies in sequence
- `ProxyConfig::detect_from_url()` — auto-detect proxy scheme from URL string
- `CredentialResolver` trait with `EnvCredentialResolver` and `CompositeResolver` for external credential lookup
- `--proxy-user`, `--noproxy`, `--system-proxy`, and repeated `-x` CLI flags for proxy configuration
- HTTP trailer support end-to-end (library + CLI)
- HTTP trailers surfaced in verbose TUI response headers and summary pages
- Error state rendering in TUI trace page
- Observer events: `RetryKind` enum (None/StaleConnection/Explicit), `Redirected` and `Retrying` phases
- Binary body detection and header redaction in HTTP TUI
- Event log sanitization (strips ANSI escapes, collapses newlines, replaces control chars)
- Clipboard copy support for visible TUI pages
- Cross-runtime e2e benchmarks (tokio, smol, compio)
- Consolidated shared utilities in `util.rs` (human_bytes, human_speed, duration_ms, redact_headers, is_binary_content_type, truncate helpers, find_split_point)

### Changed
- HTTP CLI architecture refactored: `build_client` → `HttpArgs::to_client`, `client.rs` deleted
- HTTP output unified via `ResponseOutput` trait with `TuiOutput` / `PlainOutput` adapters
- Download module utilities consolidated in `tui_common.rs`
- `VerboseTui::wait()` and `stop()` now take `&mut self`
- HTTP TUI expanded to 6-tab navigation (Overview/Trace/Headers/Body/Events/Summary) with timeline waterfall chart, SSE event tracking, redirect/retry panels, and per-page filtering

## [0.2.0-alpha.2] - 2026-05-22

### Added
- Unified `aioduct` CLI binary with `http` and `download` subcommands
- `aioduct http`: curl-inspired HTTP client with familiar flags (-X, -d, -H, -o, -L, -u, etc.)
- Verbose HTTP TUI with phase timeline, request/response headers, and status bar
- `aioduct download`: aria2-inspired multi-file parallel downloader with segmented Range requests, heat-map TUI, file-level progress bars, piece worker panel, recovery queue visualization, adaptive piece grid (Small/Medium/Large), and WebDAV recursive directory download
- cargo-dist binary release pipeline
- SHA-256 checksum verification for downloads
- WASM demos for CookieJar, Link header parsing, and ProblemDetails
- `copy_to_clipboard` and `parse_byte_size` helpers in `common.rs`

### Changed
- `aioduct-aria` and `aioduct-curl` packages merged into single `aioduct-cli` crate

### Fixed
- H1 connection pool now returns connections immediately for HEAD/204/304 responses
- TUI scroll accuracy and live SSE rendering
- Multi-file download: skip already-complete files, rename `--no-continue` to `--no-resume`

## [0.2.0-alpha.1] - 2026-05-19

### Breaking Changes
- Renamed `Client<R>` → `HttpEngineSend<R, C>` (poll-based runtimes) and `HttpEngineLocal<R, C>` (completion-based runtimes)
- Monolithic `Runtime` trait split into `RuntimeCompletion`, `RuntimePoll`, `RuntimeLocal`
- Networking extracted from runtime trait into `ConnectorSend` / `ConnectorLocal` traits — connector is now passed at construction time
- `RequestBuilder` split into `RequestBuilderSend` and `RequestBuilderLocal`
- `ResponseBody` split into `ResponseBodySend` and `ResponseBodyLocal`
- WASM/WASI response body methods are now async and fallible (lazy streaming instead of eager buffering)
- `ResponseExt` trait gains `type ByteStream`, `json()`, `into_bytes_stream()`
- `Connector` trait renamed to `ConnectorLocal`

### Added
- Type aliases: `TokioClient`, `SmolClient`, `CompioClient`, `WasmClient`, `WasiClient`
- Engine aliases: `TokioEngine`, `SmolEngine`, `CompioEngine`
- Blocking wrappers: `BlockingTokioClient`, `BlockingSmolClient`, `BlockingCompioClient`
- Portable traits: `HttpClient`, `RequestBuilderExt`, `ResponseExt`, `ByteStreamExt`
- WASM/WASI lazy body streaming with `WasmBodyStream` and `WasiBodyStream`
- Deferred H1 connection pool check-in — connections return to pool only after response body is fully consumed
- H2 multiplex-wait path — concurrent requests to the same origin wait for in-flight H2 handshake instead of opening redundant connections
- AdaptiveH2c fallback — probes h2c, falls back to h1 if rejected, caches result per origin
- `pool_max_idle_per_host(0)` disables connection pooling entirely
- Happy Eyeballs (RFC 8305) — parallel dual-stack connection racing
- `HttpClient` trait for runtime-agnostic client code
- `tower` feature gate with `connector_layer` / `connector_layer_local` for Tower service integration

### Fixed
- Pool checkout returns stale connections when idle timeout expired
- H2 multiplex clones not evicted when underlying transport breaks
- Connection `upgrade()` handle consumed before caller can use it
- `Connection: close` header not respected — connection was returned to pool
- TLS H1 upgrade path did not apply socket config
- Pool reaper panic when spawned outside async runtime context
- Decompression busy-spin consuming 100% CPU on slow streams
- SOCKS proxy timeout not propagated to handshake phase
- Middleware body propagation losing streamed chunks
- Cookie and cache correctness issues (#136, #139, #152, #123)
- H3 body streaming and trailer handling (#130, #125)
- WASM timeout leak on dropped futures (#173)
- Cache body buffering bypassing `read_timeout` and `bandwidth_limiter` (#169)
- `bytes_sent` metric reporting 0 for streaming request bodies (#184)
- Stale connection retry now preserves middleware-injected headers (#207)
- AdaptiveH2c fallback missing socket config and wrong `remote_addr` (#208, #209)
- Chunk download rejecting valid 200 OK responses
- Numerous additional correctness and security fixes (batches 2–10)

## [0.1.10] - 2026-05-11

### Fixed
- Stale connection retry now works for buffered POST bodies — non-streaming request bodies are transparently replayed when a pooled connection turns out to be stale, fixing "connection closed" errors for POST+JSON requests that previously only retried for empty-body methods (GET, HEAD, DELETE)

## [0.1.9] - 2026-05-10

### Fixed
- Transparent retry on stale pool connections — when a reused connection fails with RST, FIN, GOAWAY, or "connection closed" during `send_request`, the client automatically retries once on a fresh connection for empty-body requests (GET, HEAD, DELETE, etc.)

### Added
- `Error::is_closed()` public API — returns `true` when the error indicates a reused connection was closed by the peer (TCP RST/FIN, HTTP/2 GOAWAY, hyper canceled/incomplete)

## [0.1.8] - 2026-05-09

### Added
- HTTP/3 0-RTT (early data) support — opt-in via `ClientBuilder::h3_zero_rtt(true)`, used only for idempotent methods (GET, HEAD, OPTIONS) with automatic fallback to full handshake on rejection
- Connection coalescing (RFC 7540 §9.1.1) — reuses existing h2/h3 connections whose TLS certificate SANs cover the target domain and whose remote IP matches DNS resolution, matching browser behavior
- DNS-over-HTTPS via `ClientBuilder::dns_over_https(server_ip, server_name)` — encrypted name resolution through DoH endpoints (requires `doh` feature)
- DNS-over-TLS via `ClientBuilder::dns_over_tls(server_ip, server_name)` — encrypted name resolution through DoT endpoints (requires `dot` feature)
- Bandwidth limiter auto-wired into response bodies and aria download engine with per-client isolation
- Interactive landing page with live WASM demo at project GitHub Pages

### Fixed
- Enable `socket2/all` feature unconditionally — `TcpKeepalive::with_retries()` and `SockRef::bind_device()` now compile on smol-only and compio-only builds (tokio was enabling it transitively, masking the issue)
- Include tests in published crate to silence cargo packaging warnings

### Changed
- CI: added isolated-runtime clippy job that checks tokio, smol, and compio individually to catch transitive-dep masking
- CI: pages workflow skips wasm-target snippets during native compilation check
- Deps: bump hickory-proto and hickory-net from 0.26.0 to 0.26.1

## [0.1.7] - 2026-05-04

### Added
- Per-forward h2c mode via `ForwardBuilder::h2c()` — force HTTP/2 prior knowledge on individual forwards without setting `http2_prior_knowledge()` on the entire client
- Adaptive h2c fallback via `ForwardBuilder::adaptive_h2c()` — probes whether the upstream speaks h2c, falls back to HTTP/1.1 on failure, and caches the result per-authority so subsequent requests skip the probe
- `H2cProbeCache` with configurable TTL for per-authority h2c capability caching
- Ergonomic HTTP/2 settings on `ClientBuilder`: `http2_initial_stream_window_size`, `http2_initial_connection_window_size`, `http2_max_frame_size`, `http2_adaptive_window`, `http2_keep_alive_interval`, `http2_keep_alive_timeout`, `http2_keep_alive_while_idle`, `http2_max_header_list_size`, `http2_max_send_buf_size`, `http2_max_concurrent_reset_streams`
- `ClientBuilder::h2c_probe_ttl(duration)` for configuring adaptive h2c cache expiry
- `ProtocolHint` pool key discriminator — h2c connections are pooled separately from h1, preventing protocol mismatch on reuse
- SSE parser rewritten for full WHATWG spec compliance — correct field parsing, multi-line `data`, BOM handling, and last-event-id tracking
- WASM/browser runtime support — portable modules (decompress, digest_auth, proxy, timing) ungated for `wasm32`; WASI-P2 client support
- Vectored writes for compio and smol runtimes; eliminated boxed sleep allocations
- WASM integration tests running in headless Chrome CI

### Fixed
- `AioductBody` no longer requires `Sync` — relaxed unnecessary bound that prevented using non-`Sync` body types
- Adaptive h2c probe correctly detects h1-only servers — hyper's h2 handshake can "succeed" against an h1 server because it returns the sender before the server processes the preface; the probe now waits briefly and checks connection readiness

### Changed
- Dependency versions centralized in workspace root `Cargo.toml`; crate-level `Cargo.toml` files reference workspace versions
- Large modules split for maintainability; H2 config deduplicated

## [0.1.6] - 2026-04-30

### Added
- Request forwarding via `Client::forward(req)` — proxy/gateway builder that strips hop-by-hop headers, rewrites the URI to an upstream, streams the body without buffering, and bypasses all client middleware (redirects, cookies, cache, decompression). Supports path prefix stripping, host preservation, custom header injection/removal, and `on_request`/`on_response` hooks for escape-hatch mutations.
- WebSocket/HTTP upgrade forwarding — `ForwardBuilder` auto-detects upgrade requests (HTTP/1.1 `Connection: Upgrade` and HTTP/2 extended CONNECT via `Protocol` extension), preserves relevant headers through hop-by-hop stripping, and returns the response with an extractable `Upgraded` stream for bidirectional tunneling
- Re-export `hyper::ext::Protocol` for constructing H2 extended CONNECT requests without a direct hyper dependency

## [0.1.5] - 2026-04-30

### Fixed
- `Client::build()` no longer requires a runtime context — the pool reaper task is now spawned lazily on first connection checkin, allowing client construction in synchronous code outside a Tokio/smol/compio runtime

## [0.1.4] - 2026-04-28

### Added
- Pluggable cache store via `CacheStore` trait — implement custom backends (moka, foyer, Redis, etc.) and pass to `HttpCache::with_store()`
- `InMemoryCacheStore` extracted as the default `CacheStore` implementation
- `CacheEntry` made public for custom store implementations
- New public exports: `CacheStore`, `InMemoryCacheStore`, `CacheEntry`
- Per-request timing breakdown via `Response::timings()` — exposes DNS resolution, TCP connect, TLS handshake, transfer (TTFB), and total durations as `RequestTimings`
- Pool-hit requests report transfer and total only; skipped phases are `None`
- Integration tests for HTTP and HTTPS timing verification
- Explicit rustls crypto provider selection: `rustls-ring` and `rustls-aws-lc-rs` feature flags replace the implicit provider model; AWS-LC now supported for internally built TLS configurations and HTTP/3 (quinn) transport

### Fixed
- Redirect resolution replaced hand-rolled logic with `url::Url::join` — correctly handles relative paths, parent traversals (`../`), query-only redirects (`?q=`), and protocol-relative URLs (`//host/path`)
- Digest auth 401-retry path no longer loses the original request body on retry
- HTTP cache stores responses after decompression and header stripping so cache hits return the same content callers receive
- Cookie `host_only` flag tracked per RFC 6265 §5.3 — cookies set without an explicit `Domain` attribute no longer leak to subdomains
- JSON `Content-Type` preserved when callers set a custom content type
- Hickory DNS resolver falls back to default config when system DNS loading fails; parallel IPv4/IPv6 lookups enabled
- HTTP/3 connector tries all resolved addresses before failing, and binds default QUIC endpoints to IPv6 unspecified with IPv4 fallback
- HTTP/3 graceful `STOP_SENDING` (`H3_NO_ERROR`) no longer surfaces as a request error
- Tracing events record request host instead of full URIs — avoids leaking query strings, redirect targets, and credentials

## [0.1.3] - 2026-04-24

### Fixed
- Fixed TLS 1.3 handshake hang: flush client Finished message immediately after handshake loop completes, preventing HTTPS requests from stalling until timeout
- Moved `tokio-rustls` and `hyper-util` dev-dependencies to workspace, enforcing consistent dependency management

### Added
- HTTPS integration tests covering H2 over TLS, HTTP/1.1 over TLS, no-ALPN server, and `danger_accept_invalid_certs` paths

## [0.1.2] - 2026-04-20

### Fixed
- Fixed docs.rs build failure by gating `compile_error!` with `not(doc)` so rustdoc succeeds without a runtime feature
- Added `package.metadata.docs.rs` with `all-features = true` to expose the full API surface on docs.rs

## [0.1.1] - 2026-04-20

### Added
- HSTS (HTTP Strict Transport Security) auto-upgrade with `HstsStore` (RFC 6797)
- SameSite cookie attribute (Strict/Lax/None) and cookie prefix validation (__Host-, __Secure-) per RFC 6265bis
- `immutable` Cache-Control directive — skip revalidation for immutable resources (RFC 8246)
- `stale-while-revalidate` and `stale-if-error` Cache-Control extensions (RFC 5861)
- `stale-if-error` client fallback — serves stale cached responses when the origin returns 5xx or is unreachable, within the grace window
- Retry-After header parsing (seconds and HTTP-date formats) integrated into retry loop (RFC 9110)
- 429 Too Many Requests now triggers retry (alongside 5xx)
- Link header parsing with `Response::links()` (RFC 8288)
- RFC 9457 Problem Details response helper with `Response::problem_details()` (requires `json` feature)
- TCP Fast Open support on Linux via `ClientBuilder::tcp_fast_open()` (RFC 7413)
- Forwarded header builder and parser (RFC 7239)

### Changed
- Test suite expanded from 485 to 793 tests (95% line coverage)

### Fixed
- Resolved all clippy warnings under `--all-features --all-targets`
- Fixed env-var race conditions in netrc tests via serialization mutex

## [0.1.0] - 2026-04-19

### Added
- Async-native HTTP client built on hyper 1.x
- Runtime-agnostic design: tokio, smol, and compio support via feature flags
- HTTPS via rustls (no native-tls dependency)
- Connection pooling with LIFO ordering, readiness checks, and background reaper
- HTTP/2 multiplexing and connection tuning (`Http2Config`)
- HTTP/3 (QUIC) support via `http3` feature flag
- Automatic redirect following (301/302/303/307/308) with sensitive header stripping
- Request/response middleware layer (`Middleware` trait)
- Cookie jar for automatic cookie management
- Automatic response decompression (gzip, brotli, zstd, deflate)
- Server-Sent Events (SSE) streaming
- Multipart/form-data uploads
- Streaming request and response bodies
- Parallel chunk downloads with range requests
- JSON request/response support via `json` feature
- Retry with exponential backoff and jitter
- HTTP and SOCKS5 proxy support (including environment variable detection)
- Per-request and client-wide timeouts (connect + total)
- TCP keepalive and local address binding
- Custom DNS resolver support
- Bearer and Basic authentication helpers
- Happy Eyeballs (RFC 6555) connection racing — interleaves IPv6/IPv4 addresses with 250ms stagger
- HTTP Digest authentication — automatic 401 retry with MD5 challenge-response (RFC 7616)
- Bandwidth limiter — token-bucket byte-rate throttle for download speed limiting
- `.netrc` support — `Netrc` parser and `NetrcMiddleware` for automatic credential injection
- `aioduct-aria` — aria2-inspired parallel download CLI with segmented range requests
- `aioduct-curl` — curl-inspired HTTP CLI with familiar flags (-X, -d, -H, -o, -L, -u, etc.)
- Comprehensive test suite (485 tests)
- Criterion benchmarks comparing against reqwest
- mdbook documentation
