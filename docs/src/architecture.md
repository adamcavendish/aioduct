# Architecture

## Module Layout

```text
src/
  lib.rs                  # Public exports, feature gates, client aliases
  client/                 # Engines, builders, request flow, dispatch, replay,
                          # connection deadlines, and proxy establishment
  request/                # RequestBuilder (SendMode and LocalMode dispatch)
  response/               # Response and body transforms/consumption
  body/                   # Buffered and streaming request/response bodies
  forward/                # Forward builders, dispatch plans, targets, headers,
                          # and trailer policy
  proxy/                  # Proxy configuration, immutable routes, chains,
                          # bypass rules, and establishment plans
  connector/              # ConnectorService<R, C, M> and ConnectInfo (tower)
  runtime/                # Runtime traits, executors, resolvers, and adapters
  pool/                   # Pool keys, connection handles, and accounting
  tls/                    # TLS traits plus the rustls connector state machine
  h3_proto/               # Pure Sans-IO HTTP/3 framing, control/stream state machines, and QPACK
  h3_transport/           # HTTP/3 connection lifecycle, GOAWAY replay, and request/response ownership
  quic/                   # Multi-runtime QUIC async driver over quinn-proto + quinn-udp and H3 UDP traits
  message_signatures/     # RFC 9421 parsing, signing, and verification
  mode.rs                 # ExecutionMode, EngineMode, SendMode, and LocalMode
  upgrade/                # Upgraded<M> and RawUpgraded<M>
  chunk_download/         # Mode-parameterized parallel range downloader (ChunkDownload<..., M>)
  cache/ cookie/ sse/     # Higher-level HTTP facilities
  wasi_p2.rs              # WASI Preview 2 guest transport
  wasmtime/               # Host-side WASI HTTP adapter
```

The tree above shows ownership boundaries rather than every supporting module.
Protocol helpers such as HTTP/2 configuration, framing validation, SOCKS
handshakes, redirects, digest authentication, and observability remain
top-level modules where they are shared by several dispatch paths.

## Request Flow

A request in aioduct goes through these stages:

```text
client.get("http://example.com/path")?
  -> RequestBuilder (method, URI, headers, body, protocol, timeouts)
  -> RequestBuilder::send()
    -> apply HSTS, default headers, cookies, netrc, and cache validators
    -> classify body replayability and finalize digest/signature metadata
    -> capture the finalized request state used by eligible retries
    -> for each redirect, digest retry, or configured retry attempt:
      -> resolve one immutable ProxyDispatchRoute
      -> select the exact/negotiable protocol and full pool key
      -> check out a matching H1, H2, or H3 transport
      -> use one acquisition deadline for pool coordination, DNS, TCP/QUIC,
         proxy negotiation, TLS, and protocol setup (including pooled h2c confirmation)
      -> send the request with evidence-gated stale-connection recovery
      -> supervise upload completion and return response headers
    -> apply redirects, cookies, cache policy,
       decompression, read timeout, and bandwidth limiting
  -> Response<ResponseBody>
```

The `LocalMode` engine follows the same policy with `RequestBuilder<..., LocalMode>`, local
futures, and local connector/transport implementations. Forwarding bypasses
ordinary client response processing but enters the same dispatch layer after its
upstream target, protocol, and hop-field policy have been finalized. See
[Request Dispatch Guarantees](request_dispatch.md) for replay, proxy, timeout,
and protocol boundaries.

## Key Design Decisions

### No hyper-util

hyper 1.x provides raw connection-level primitives. hyper-util wraps them in a legacy `Client` that mimics hyper 0.x behavior. aioduct skips hyper-util entirely and implements:

- **I/O adapters** bridge Tokio, smol, and compio streams to aioduct's own zero-`unsafe` `aioduct::io::{PollRead, PollWrite}` traits operating on initialized `&mut [u8]` slices with explicit `ReadStatus::{Bytes(usize), Eof}` EOF semantics.
- **Runtime-agnostic Sans-IO HTTP/2 engine**: `h2_proto` (pure Sans-IO HPACK RFC 7541, frames, flow control, RFC 9113 / RFC 8441 client state machine) paired with `h2_transport` (single-task, zero-`unsafe` driver spawned once per connection via `R::spawn_send` or `R::spawn_local`, with zero `h2` crate dependency and exact `GOAWAY last_stream_id` visibility).
- **Pure Sans-IO HTTP/3 engine and thin QUIC driver**: `h3_proto` (zero-`unsafe` RFC 9000 varint, RFC 9114 framing/control/stream state machines, RFC 9204 static-table QPACK reusing the shared RFC 7541 Huffman codec) paired with `h3_transport` and aioduct's own `quic` async driver directly over `quinn-proto` + `quinn-udp` (zero runtime `quinn` or `h3` crate dependency, `aioduct`-owned UDP socket traits, and exact `GOAWAY last_stream_id` replay visibility).

### Mode-Parameterized Engine: SendMode vs LocalMode

Native clients share one mode-parameterized engine type (`HttpEngine<R, C, O, M>`, paired with the sealed `ExecutionMode` and `EngineMode` traits) to support both poll-based and completion-based runtimes without runtime indirection:

- **`HttpEngine<R, C, O, SendMode>`** — for runtimes where futures are `Send` (tokio, smol, with `R: RuntimePoll` and `C: ConnectorSend`). The connector produces streams that are `Send`, enabling work-stealing schedulers.
- **`HttpEngine<R, C, O, LocalMode>`** — for thread-per-core runtimes (compio, with `R: RuntimeLocal` and `C: ConnectorLocal`) where futures are `!Send`. The connector produces streams that stay on the local thread.

Both share `HttpEngineCore<B>` for configuration state (pool settings, timeouts, netrc, TLS, etc.), minimizing code duplication. Response, byte-stream, SSE-stream, upgrade carriers (`ResponseBody<M>`, `BodyStream<M>`, `SseStream<M>`, `Upgraded<M>`, `RawUpgraded<M>`), high-level builders (`ChunkDownload<..., M>`, `ForwardBuilder<..., M>`), and Tower connector services (`ConnectorService<R, C, M>`) are unified across both engines via the sealed `ExecutionMode` marker (`mode.rs`).

### Connector Abstraction

Networking is decoupled from the runtime via connector traits:

- **`ConnectorSend`**: `Clone + Send + Sync + 'static`, connects asynchronously, returns a `Send` stream.
- **`ConnectorLocal`**: `'static`, connects asynchronously, returns a `!Send` stream.

Each runtime module provides a default `TcpConnector` that implements the appropriate trait. Users can supply custom connectors for testing, proxying, or alternative transports.

### Generic over Runtime

`HttpEngine<R, C, O, M>` carries the runtime, connector, observer, and execution mode as type parameters rather than using dynamic dispatch. This means:

- Zero-cost abstraction — no vtable overhead
- All runtime-specific code is monomorphized away
- The compiler can inline across the runtime boundary

### Portable Traits

The `HttpClient`, `RequestBuilderExt`, `ResponseExt`, `ByteStreamExt`, `SseResponseExt`, and `SseStreamExt` traits provide a common interface across `Send`, `Local`, and `wasi-p2` clients, enabling generic code that is runtime-agnostic.

### Endpoint Discovery

With client-side load balancing enabled, each origin has one synchronous
`DiscoveryOriginMachine`. It coalesces waiting requests, tracks driver sessions
and decides when to start, join or retry a lookup. It uses explicit `MonoTime`
samples and a per-origin jitter seed. The shared DNS evidence and membership
rules live in `endpoint_discovery`.

The native driver reads `MonoClock`, polls the resolver and owns timers,
cancellation and waiter channels. It publishes each confirmed view to the
pool under the same lock used for admission, then releases the lock before
delivering observer events or waking callers.

### Connection Pool

Each managed origin has a synchronous `MembershipMachine` that reconciles
published endpoint views, preserves surviving generation state across renewals,
tracks `ObservedMember` transitions and `IsolationMachine` health for TCP and
QUIC, and ranks candidates for least-outstanding-request selection, backup
dial ordering, and waiter rechecks from explicit `MonoTime` samples and a
per-pool rank seed. Within each generation, `IsolationMachine` tracks
[passive isolation](connection_pool.md#passive-endpoint-isolation) separately
for TCP and QUIC using explicit `MonoTime` samples and a reservation ID to
decide when one recovery dial may start and whether its result still belongs
to the current owner. The scheduler supplies transport availability snapshots
and atomic request load readings under the admission lock, applies the returned
decisions, then wakes callers, delivers observer events, and disposes of
retired connections after releasing the lock.

The pool key contains `(scheme, authority, protocol hint, proxy route, forced
transport endpoint, effective HTTP/3 endpoint, effective TCP service-binding
target)`. The complete proxy route keeps direct connections separate from each
distinct proxy configuration. Forced addresses cannot satisfy ordinary checkouts
or requests forced to another address, the HTTP/3 endpoint isolates `Alt-Svc`
and `HTTPS` QUIC endpoints from older or origin endpoints, and the effective TCP
service-binding target isolates RFC 9460 `HTTPS` alternate `TargetName`/port
connections from origin TCP connections.

Connections are stored in a `VecDeque` per full key. On checkout, expired
connections are evicted. On checkin, the pool respects `pool_max_idle_connections_per_key`.
HTTP/2 and HTTP/3 connections can be shared across concurrent requests because
they multiplex streams.

### TLS State Machine

The rustls integration implements an async TLS handshake as a manual state machine. Because `rustls::ClientConnection` expects synchronous `std::io::Read`/`Write`, the adapter uses helper functions that wrap async streams and return `WouldBlock` when the underlying stream would block. This avoids spawning a blocking task or using a separate thread for the handshake.

### Timeout via Pin Projection

The `Timeout` type is a pin-projected enum with two variants:

- `NoTimeout { future }` — passes through directly
- `WithTimeout { future, sleep }` — polls both; if sleep completes first, returns `AioductError::Timeout`

This avoids `tokio::select!` or any runtime-specific timeout mechanism, keeping the implementation runtime-agnostic.
