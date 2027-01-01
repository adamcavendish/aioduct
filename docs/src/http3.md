# HTTP/3

aioduct has experimental HTTP/3 support built on an in-house, zero-`unsafe`
HTTP/3 + QPACK protocol engine (RFC 9114 / RFC 9204) and a
thin multi-runtime QUIC async driver directly over
[quinn-proto](https://crates.io/crates/quinn-proto) and
[quinn-udp](https://crates.io/crates/quinn-udp) — with no runtime dependency on
the upstream `quinn` or `h3` crates. Plain HTTP/3 `CONNECT` (RFC 9114 §4.4) and
Extended `CONNECT` (RFC 9220) tunnels are supported across all native runtimes.

The Tokio-only
[`http3-streaming-upload`](https://github.com/adamcavendish/aioduct/tree/main/examples/tokio/http3-streaming-upload)
example demonstrates ordered upload chunks, producer write timeouts, and
request trailers against a local HTTP/3 server.

## Feature Flag

Enable the `http3` transport feature with the rustls backend and a rustls crypto provider:

```toml
[dependencies]
aioduct = { version = "0.2.6", features = ["tokio", "http3", "rustls", "rustls-ring"] }
```

To use AWS-LC instead of ring, select the AWS-LC rustls provider:

```toml
[dependencies]
aioduct = { version = "0.2.6", features = ["tokio", "http3", "rustls", "rustls-aws-lc-rs"] }
```

The `http3` feature only selects the QUIC/HTTP/3 transport dependencies (`quinn-proto` and `quinn-udp`). Today HTTP/3 still requires the rustls backend because `quinn-proto` uses rustls for QUIC TLS; choose exactly one of `rustls-ring` or `rustls-aws-lc-rs`.

The supported built-in HTTP/3 setups cover all three native async runtimes —
`SendMode` (`tokio`, `smol`, and custom `RuntimePoll`) and `LocalMode`
(`compio` / custom `RuntimeLocal`) — plus `BlockingTokioClient`,
`BlockingSmolClient`, and `BlockingCompioClient`. Each runtime drives
`quinn-proto` directly through aioduct's runtime clock/timer
(`MonoClock` / `SleepUntilMono`) and native UDP adapters
(`tokio::net::UdpSocket` on `TokioRuntime`, `async-io` on `SmolRuntime` and
custom `RuntimePoll` runtimes, and native completion-based
`compio_net::UdpSocket` on `CompioRuntime`) with zero ambient runtime sniffing.
On both `TokioClient` and `CompioClient`, shared OS UDP sockets bind and
validate eagerly in `.build()` and attach lazily on the first dial inside the
active runtime, so HTTP/3 clients can be constructed outside an async runtime
context across all three native runtimes (`tokio`, `smol`, and `compio`) and
wrapped directly in `BlockingTokioClient`, `BlockingSmolClient`, or
`BlockingCompioClient`.

## Endpoint selection

To balance direct HTTP/3 requests, enable
[client-side load balancing](runtime.md#endpoint-discovery-and-client-side-load-balancing)
alongside the HTTP/3 mode you want. The following example enables automatic
upgrades and requires the 0.3 source tree. The 0.2 releases above do not
provide `ClientSideLoadBalancingConfig`.

```rust,no_run
use aioduct::{ClientSideLoadBalancingConfig, Http3Mode, TokioClient};

let client = TokioClient::builder()
    .http3(Http3Mode::AltSvc)
    .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
    .build()?;
```

- For a managed origin, automatic selection considers only fresh `h3`
  advertisements for the original host and effective port. The client skips
  foreign entries even when they appear first. Without a matching entry it
  uses TCP. For example, `https://api.example.com` can upgrade with
  `h3=":443"` but skips `h3=":8443"` and `h3="alt.example.com:443"`.
- An explicit HTTP/1.0, HTTP/1.1 or HTTP/2 request uses TCP, including
  when the client prefers HTTP/3. The `upgrade()` helper selects HTTP/1.1.
- With `Http3Mode::Strict` and automatic selection, or an explicit HTTP/3 request,
  the client uses QUIC at the original HTTPS service even without an
  advertisement. Failure to establish HTTP/3 returns an error. With
  `Http3Mode::Prefer`, automatic direct HTTPS requests also try QUIC immediately
  and fall back to TCP on connectivity-level QUIC failures or
  `H3_VERSION_FALLBACK` (while TLS certificate/alert/ALPN/config errors and
  explicit `Version::HTTP_3` requests still fail closed).
- Discovery supplies the addresses for both TCP and QUIC. The request
  retains its original authority and TLS identity. Each request can reuse
  an eligible sender or start a new dial. The pool checks membership again
  before the first exchange. Removing an address stops new claims while
  streams already claimed can finish. If DNS replaces every candidate
  during setup, the unsent request reselects under its original connection,
  request and first-byte deadlines. The pool stops its wait timer when
  the client accepts a dial slot. Handshake and socket cleanup time do
  not count toward a later wait.
  When its own cancelled dial still occupies the last slot, the request
  waits for that slot to be released even with zero pool wait. A managed
  connection serves only its own origin. [Pool limits and endpoint selection](connection_pool.md#endpoint-selection)

Before request submission, an automatic upgrade can fall back to TCP if
the connect timeout expires in the QUIC queue or during setup. This also
applies to a QUIC timeout, reset, transport refusal or unreachable peer
while establishing HTTP/3, including when opening its control streams.
If [passive isolation](connection_pool.md#passive-endpoint-isolation) leaves
no available QUIC address, a later automatic request can use TCP. A request
that requires HTTP/3 receives `NoEndpointsReason::AllIsolated` in that case.
A DNS or pool wait timeout, TLS alert, certificate failure, version mismatch or
unrecognized setup error stops the attempt that encountered it. TCP acquisition gets its own
connect timeout and keeps the original request and first-byte deadlines.
[RFC 9114 §3.1](https://www.rfc-editor.org/rfc/rfc9114#section-3.1) ·
[RFC 7838 §2.4](https://www.rfc-editor.org/rfc/rfc7838#section-2.4)

For passive isolation the pool uses local TLS certificate and authentication
alerts exposed as QUIC crypto errors. These include invalid certificates,
invalid certificate signatures and a failed Finished check. `quinn-proto` can report
a TLS failure without an alert as a generic protocol violation. Such errors
and alerts sent by the peer fail the request without isolating the address.
A receive error on a shared UDP socket can interrupt several handshakes and
does not count against individual peers.

## QUIC driver over `quinn-proto` and `quinn-udp`

The HTTP/3 client drives `quinn-proto` (`0.11.x`) and `quinn-udp`
(`0.6.x`) directly from crates.io without depending on the `quinn` runtime
crate or any Git patch. Each client endpoint owns one `EndpointDriver` task for
UDP receive/demultiplexing and spawns a single unified `ConnectionDriver` task
per outbound connection on the configured runtime executor (`RuntimePoll` or
`RuntimeLocal`), hosting both QUIC I/O/timers and HTTP/3 control/QPACK
supervision in one task:

- **Direct error and disposal tracking**: fatal UDP `poll_recv` and
  `H3UdpSender::poll_send` I/O errors are recorded directly on the owning
  endpoint or connection driver receipt (`DriverTermination::Io`), while
  `EINTR`, transient `WouldBlock`, unconnected receive `ConnectionReset`, and
  `EMSGSIZE` MTU rejections (RFC 9000 §14.3) are handled without terminating
  healthy connections. Fatal UDP write errors immediately fail the connection,
  finalize attached HTTP/3 supervision synchronously, and wake active
  response/SSE readers.
- **Self-cleaning stream waiters**: `QuicSendStream::stopped()` allocates no
  waiter state until polled and removes its waiter entry immediately on drop,
  preventing waiter accumulation across cancelled streams.
- **TLS metadata**: established HTTP/3 connections populate `Response::tls_info()`
  with `"TLSv1.3"` (RFC 9001 §4.1) and the peer leaf certificate DER when
  available (matching `"TLSv1.2"` / `"TLSv1.3"` on HTTP/1.1 and HTTP/2).
- **Exclusive socket disposal**: finite-cap endpoints take a uniquely owned
  `Box<dyn H3UdpSocket>` from `H3UdpSocketFactory::bind_exclusive` and wait for
  connection driver, stream/future handles, endpoint driver, and socket release
  receipts before returning pool capacity.

## Local task and request cleanup

An abandoned H3 handshake explicitly closes its QUIC connection, including when
another owner retains a connection handle. The H3 driver and upload supervisors
register with a runtime-neutral task group before spawning. A task-group drain
acknowledges destruction of those futures, after their destructors return.

Receive ownership covers both the response-header wait and the returned body.
When the H3 driver ends, cleanup first makes the connection terminal, preserves
already buffered response data and EOF, then destroys the receive owner. A
retained response or SSE wrapper can still yield the saved data and terminal
result without keeping the receive stream alive or requiring another user poll
to initiate cleanup. Normal header waits do not read response DATA ahead of the
caller. A complete early response still allows the upload to continue when the
peer has not stopped reading it.

Pool sender clones and request-opening futures are also revocable. The request
body, raw sender and stream/header-write state are registered before the dispatch
future is returned. Terminal cleanup can destroy them even if the caller never
polls that future, or parks it while waiting for stream credit or writing request
headers. A poll already in progress keeps its registration through the
synchronous handoff to the upload task and response owner. Registration ends
after the actual destructor, not merely after taking the value out of a slot.
Cancelling one opening does not cancel healthy sibling requests.

With a finite connection cap, each candidate owns its endpoint. Normal
cancellation follows QUIC's closing and draining timers. If a driver stops
unexpectedly, the affected request retains its driver error. During the QUIC
handshake and HTTP/3 setup, a fatal protocol error reported by `quinn-proto`
takes precedence over a concurrent driver failure. This preserves TLS alerts
and version mismatches. If the driver failure causes a local close, the
original driver error explains the failure.

For both cancellation and driver failure, aioduct waits for the connection
driver (if started), the endpoint driver, the last local QUIC connection and
stream handles, and the socket and `H3UdpSender` owners. It drops the
exclusively owned UDP socket before acknowledging I/O disposal. The pool
returns the slot after setup, local tasks and I/O have all been released.
A missing or failed disposal receipt keeps the slot charged.

After an abnormal exit the OS can immediately reuse the port. An endpoint
newly bound there may respond to a late packet from the old connection with
a Stateless Reset. [RFC 9000 §10.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.2)

Aioduct watches its driver receipt during QUIC/H3 handshakes,
request opening and established H3 operation. Driver loss initiates local H3
cleanup even when ordinary stream/close waiters would not wake. Incomplete
responses preserve the original value-typed driver or Endpoint cause through
`AioductError::http_protocol()`. Buffered complete responses remain successful. A later QUIC driver
failure during closing remains in its separate receipt and does not rewrite
an already committed H3 outcome. No healthy shared Endpoint is closed merely
to clean up one failed connection.

## Usage

HTTP/3 selection is controlled through `Http3Mode` via `HttpEngineBuilder::http3(Http3Mode)` (default: `Http3Mode::Disabled`):

### `Http3Mode::Strict` (Required HTTP/3)

Use QUIC for direct HTTPS requests with automatic protocol selection and **no**
TCP fallback. An explicit HTTP/1.x or HTTP/2 version takes precedence, and
`upgrade()` selects HTTP/1.1. These requests use TCP with or without load
balancing.

```rust,no_run
use aioduct::TokioClient;

let client = TokioClient::with_http3()?;
```

Or via the builder:

```rust,no_run
use aioduct::{Http3Mode, TokioClient};

let client = TokioClient::builder()
    .http3(Http3Mode::Strict)
    .build()?;
```

### `Http3Mode::Prefer` (Direct HTTP/3 with TCP Fallback)

Attempt HTTP/3 directly on the first automatic direct HTTPS request without
waiting for an `Alt-Svc` header, and fall back to TCP (HTTP/2 or HTTP/1.1) on
connectivity-level QUIC failures (UDP blackhole, `ConnectTimeout`,
`CONNECTION_REFUSED`, unreachable/reset) or `H3_VERSION_FALLBACK`. TLS
certificate, identity, ALPN, and configuration errors still fail closed,
explicit `.version(Version::HTTP_3)` requests never fall back, and `CONNECT`,
`Upgrade`, and `OPTIONS *` stay on TCP.

```rust,no_run
use aioduct::{Http3Mode, TokioClient};

let client = TokioClient::builder()
    .http3(Http3Mode::Prefer)
    .build()?;
```

### `Http3Mode::AltSvc` (Alt-Svc / HTTPS-RR Auto-Upgrade)

Start with HTTP/1.1 or HTTP/2 over TCP, and automatically upgrade to HTTP/3 when the server advertises it via the `Alt-Svc` header — or connect over HTTP/3 on the **first request** when the configured resolver (such as `DnsResolver`) returns a compatible RFC 9460 `HTTPS` DNS record advertising `alpn=h3` (controlled by `.https_service_binding(true)`, enabled by default):

```rust,no_run
use aioduct::TokioClient;

// Uses the runtime's default resolver: starts over TCP and upgrades when Alt-Svc
// is seen. Configure `.dns(...)` or `.resolver(...)` on the builder to also
// discover HTTP/3 on the first request via HTTPS DNS records.
let client = TokioClient::with_alt_svc_h3()?;
```

Or via the builder:

```rust,no_run
use aioduct::{Http3Mode, TokioClient};

let client = TokioClient::builder()
    .http3(Http3Mode::AltSvc)
    .build()?;
```

When both `Alt-Svc` and `HTTPS` DNS service bindings are active, aioduct queries
`HTTPS` records for the cached `Alt-Svc` alt-authority per RFC 9460 §9.3, uses
any `h3`-compatible `TargetName` and `port` (while still evicting the cached
`Alt-Svc` entry on HTTP 421), and falls back to non-Alt-Svc origin behavior if
the alt-authority's `HTTPS` records do not advertise `h3`. With
`Http3Mode::Strict`, compatible `h3` `HTTPS` records redirect the QUIC target
and port without ever downgrading to TCP; with `Http3Mode::Prefer`, QUIC
candidates are attempted first with TLS-over-TCP failover.

> **Note:** HTTP/3 reuses the builder's configured TLS settings when `build()` runs — defaulting to WebPKI roots, or honoring TLS builder modifiers (`.add_root_certificates(...)`, `.identity(...)`, `.min_tls_version(...)`, etc.) or a custom `.tls(...)` connector. Combining `.tls(...)` with TLS builder modifiers fails `build()` with `AioductError::InvalidConfig`.

## Alt-Svc Protocol Upgrade

Requests using automatic protocol selection follow this sequence with
`.http3(Http3Mode::AltSvc)` or `with_alt_svc_h3()`.

1. The first request to a new origin goes over TCP (HTTP/1.1 or HTTP/2 via ALPN).
2. The client caches an `Alt-Svc` advertisement such as `h3=":443"; ma=86400` on direct HTTPS responses unless the response status is 421. Responses received over a proxy never populate the `Alt-Svc` cache, and advertised targets that require a proxy (or fall outside `NO_PROXY`) are skipped rather than dialed directly over QUIC.
3. Subsequent requests can use QUIC while an eligible HTTP/3 advertisement
   remains fresh, and include an `Alt-Used` request header naming the active
   alternative service (`uri-host:port`, RFC 7838 §5). Requests using
   `.force_addr(...)` bypass cached `Alt-Svc` routing. For load-balanced
   origins the service must match the original host and effective port.
4. The `ma` parameter sets an alternative's lifetime in seconds (default 24 hours).
   The name is case-insensitive. Quoted numbers also accept quoted-pairs,
   so `ma=0`, `ma="0"` and `ma="\0"` expire the alternative immediately.
   `persist=1` is recognized and other `persist` values are ignored per RFC 7838 §3.1
   (aioduct does not currently perform OS network-change cache clearing).
   The client subtracts the response age using `Age`, `Date` and the time
   between request dispatch and response receipt. For HTTP/3 the clock starts
   at the first successful write of request HEADERS, after QUIC grants stream
   credit. Other fresh alternatives on the same line remain eligible in the
   advertised order.
5. Except on a 421 response, `Alt-Svc: clear` — or any syntactically valid
   `Alt-Svc` field containing only unsupported ALPN tokens (such as `h3-29`) —
   replaces and removes cached entries, reverting to TCP for that origin.
   ALPN protocol identifiers follow RFC 7838 §3 canonical percent-encoding
   (uppercase hex digits; valid token characters other than `%` must not be
   percent-encoded).

An engine and its clones share a cache of up to **5,000 advertised
alternatives** across all origins. Each supported service counts once,
including HTTP/1.1 (`http%2F1.1`) and HTTP/2 (`h2`) alternatives. A single
oversized field retains its first 5,000 highest-preference entries. At
capacity, a new advertisement evicts from the earliest-written origin first,
trimming lower-preference tail entries before higher-preference ones. Looking up a service preserves
its position. A replacement moves its origin's new list to the newest end
in the order received. If an origin loses its last HTTP/3 alternative,
its next automatic request in Alt-Svc mode uses TCP. The connection pool
manages open connections and in-flight requests independently.

If a request is waiting for capacity on service A, a change to its
advertisement leaves the request in A's FIFO. A new request can reach B
while the older one reaches its original wait timeout on A. When the pool
grants a fresh dial, the client checks the current advertisement again.
This includes an explicit HTTP/3 request that was queued for a direct origin
dial when the origin first advertised another service. The same check runs
before each additional QUIC address starts.
If the selected service changes before the client accepts the dial slot,
the unsent request uses normal admission on the new route. It joins the tail
if that route is full and keeps its original pool wait deadline. A streaming
upload can follow this path before any of its body is sent.

Tokio and smol `SendMode` clients configured with a Unix socket use that socket
across same-origin redirects, including when HTTP/3 discovery or preference
is enabled. `unix_socket(...)` is restricted to `SendMode` builders at compile
time.

An established connection offered to the waiting request can still serve
it after the advertisement expires. For an ordinary origin, a QUIC handshake
started while the service was fresh can also finish. A managed automatic
upgrade watches the matching advertisement through setup. Expiry, removal
or eviction of the last matching service wakes even a stalled handshake.
The unsent request re-enters dispatch under its original connection, request
and first-byte deadlines. If the new route requires another wait after
dialing began, the pool times that wait separately.
RFC 7838 applies the freshness lifetime
to establishing new connections and permits continued use of existing ones.
[RFC 7838 §2.2](https://www.rfc-editor.org/rfc/rfc7838#section-2.2)

The native Send client processes the response headers from each ordinary
HTTPS attempt before following a redirect, retrying a status, or answering a
Digest challenge. The next attempt can immediately use the advertised
service. On a cross-origin redirect, the advertisement belongs to the origin
that sent the redirect. If a network 304 or 5xx leads the client to serve a
cached body, only the network response headers update discovery. The stored
response can still carry an older advertisement.
[RFC 7838 §3](https://www.rfc-editor.org/rfc/rfc7838#section-3)

For ordinary origins, the Alt-Svc cache supports alternate hosts and ports. For example, `h3="alt.example.com:8443"` routes QUIC traffic to a different endpoint while keeping the original host for SNI.

Calling `.version(http::Version::HTTP_3)` requires HTTP/3 for that request.
For an ordinary origin, a direct HTTPS request uses an eligible advertised
service if one exists. Otherwise it uses QUIC at the origin's URI port
(443 by default). For a managed origin, required HTTP/3 always uses the
origin. Certificate validation uses the origin hostname in all cases.
If DNS or the QUIC handshake fails, the attempt returns its error.

For ordinary origins, an automatic request with time remaining can continue
over TCP after DNS failure or a connectivity-level QUIC setup failure
(`ConnectTimeout` during admission or dial, UDP refusal/unreachable,
local address-family unavailability, QUIC handshake timeout, reset, or
`CONNECTION_REFUSED`). TLS certificate, identity, ALPN, and other fatal QUIC
protocol errors fail closed rather than downgrading to TCP (RFC 7838 §2.4),
including on `HTTPS` service-binding-refined `Alt-Svc` endpoints, and
unmanaged QUIC Happy Eyeballs stops immediately on fatal handshake errors
instead of dialing remaining candidate IPs. Managed origins follow the
[endpoint selection rules](#endpoint-selection). If the request or first-byte
deadline has expired, the client returns the corresponding timeout.
Each new request can try the
advertised service immediately, subject to the usual pool limits and
deadlines. If a failed dial still holds the last physical slot during
disposal, the next request follows its configured pool wait and connect
deadline. A persistently unreachable service can add a handshake timeout to
each automatic request before TCP fallback.
[RFC 9114 §§3.1–3.1.1](https://www.rfc-editor.org/rfc/rfc9114#section-3.1) · [RFC 7838 §2.4](https://www.rfc-editor.org/rfc/rfc7838#section-2.4)

Per RFC 7838 §2.3 and RFC 9114 §3.2, enabling `.http3(Http3Mode::AltSvc)` with
`.tls_sni(false)` fails `build()` with `AioductError::InvalidConfig`. With
`.http3(Http3Mode::Strict)` or `.http3(Http3Mode::Prefer)` and `.tls_sni(false)`,
HTTP/3 requests to domain names fail closed with `AioductError::InvalidConfig`
before dialing while IP-literal requests remain allowed.

An explicit request and an automatic request can share an existing QUIC
connection when both select the same endpoint and pool key and a stream
slot is available. Each request keeps its own fallback policy.

The cache identifies the HTTPS origin by scheme, host and effective port.
For example, `https://example.com` and `https://EXAMPLE.COM:443` share
advertisements and `clear`. IPv6 literals are compared by
address value. Two distinct advertised hostnames that resolve to the same
UDP socket address keep separate service identities.
[RFC 9110 §4.3.1](https://www.rfc-editor.org/rfc/rfc9110#section-4.3.1) · [RFC 7838 §2](https://www.rfc-editor.org/rfc/rfc7838#section-2)

The client ignores every `Alt-Svc` field on a **421 Misdirected Request**
response, including `clear`. When an advertised service returns 421, the
client removes that service for the requested origin before retry
classification. A late 421 from A leaves a replacement B available. If A
was the only eligible service, the next automatic request uses TCP.
[RFC 7838 §6](https://www.rfc-editor.org/rfc/rfc7838#section-6)

For other responses, the client combines repeated field lines in order.
It selects the first eligible HTTP/3 service and honors `clear` anywhere
in the list. A field containing only an invalid port such as
`h3=":bad-port"` leaves the cached list intact.
[RFC 9110 §5.2](https://www.rfc-editor.org/rfc/rfc9110#section-5.2) · [RFC 7838 §3](https://www.rfc-editor.org/rfc/rfc7838#section-3)

When a coalesced connection or an `Alt-Svc` alternative service returns 421,
the pool excludes the rejected alias (when coalesced) and removes the rejected
advertisement for that origin. An eligible configured retry can retry once
(including for non-idempotent methods with a reproducible body) on a remaining
service or the origin within the existing retry budget and deadline (RFC 7838 §6).
The forwarding API passes the upstream `Alt-Svc` field downstream without
learning new advertisements from the response, and strips inbound `Alt-Used`
headers on request ingress by default.
[Retry policy](retry.md#what-gets-retried)

If a peer closes an established HTTP/3 connection, the next request uses the
current advertisement. If it still names the same service, the client can
open a fresh QUIC connection there. If it names a replacement, a late close
from the old connection leaves the replacement eligible. A one-shot POST
received by the peer before an ambiguous close returns the original error.
An eligible automatic request receiving `H3_VERSION_FALLBACK` can retry
once over HTTP/1.1. The next independent request can use HTTP/3 again.
[RFC 9114 §4.1.1](https://www.rfc-editor.org/rfc/rfc9114#section-4.1.1) · [§8.1](https://www.rfc-editor.org/rfc/rfc9114#section-8.1)

For ordinary origins with automatic selection, if DNS for the service fails while the
request is waiting for an HTTP/3 stream, the client leaves that queue and
tries the TCP origin. The same fallback applies when a connection with
a matching certificate first appears after the request has queued.
[RFC 7838 §2.4](https://www.rfc-editor.org/rfc/rfc7838#section-2.4)

## How It Works

When HTTP/3 is enabled (either mode):

1. **HTTPS requests** selected for HTTP/3 use QUIC. The client opens a QUIC connection, performs the TLS 1.3 handshake, and sends the request via the h3 protocol.
2. **Plain HTTP** uses TCP for automatic requests. Requiring HTTP/3 for a plain HTTP URI returns `AioductError::Unsupported`.
3. **Connection pooling** first looks for an exact match on the origin, protocol and route, including any forced address and the selected HTTP/3 endpoint. For cross-origin reuse, the client verifies the peer certificate chain for the target origin and checks that the target resolves to the same IP and UDP port. Only unmanaged connections can serve other unmanaged origins. An Alt-Svc connection can serve another origin that selected the same effective service hostname and port. Two different service names that resolve to the same socket address remain distinct. A coalesced 421 excludes that QUIC connection for the rejected origin and removes the selected advertisement for that origin. [Connection coalescing](connection_pool.md#connection-coalescing) · [RFC 9114 §3.3](https://www.rfc-editor.org/rfc/rfc9114#section-3.3)

The default native client uses TCP and negotiates HTTP/1.1 or HTTP/2 via ALPN
for HTTPS. An explicit HTTP/3 request requires a configured QUIC endpoint.
An unsupported transport or route returns `AioductError::Unsupported` before dialing.

At `build()`, an uncapped client binds one shared UDP socket for each
available IP family, up to two sockets on a dual-stack host. IPv4 traffic
uses a native IPv4 socket. The IPv6 socket has `IPV6_V6ONLY` set before
binding. This prevents an overlapping dual-stack bind on macOS from
delivering IPv4 handshake replies to another socket. Requests to different
hosts and clones of the client share the endpoint for their destination family.

An explicit `local_address` selects one family. IPv4-mapped IPv6 addresses
use the IPv4 transport. For a hostname, the DNS family preference applies
to those addresses as IPv4. IP literals bypass the DNS preference and still
require a matching local socket; when no candidate address matches the
available local socket family, the attempt fails with
`AioductError::Io` (`io::ErrorKind::AddrNotAvailable`). With multiple eligible destinations the
client staggers QUIC attempts by 250 ms. Earlier attempts continue and the
first successful handshake wins.

With a finite `pool_max_connections_per_key`, each candidate reserves a physical
slot before binding its own UDP socket. At a cap of one, a slow first address
can use the entire connection deadline. With spare capacity, the next
address can start while the first handshake is still pending. An idle winner
retains its slot, socket, endpoint driver and receive buffer. A fresh dial
can use a losing candidate's slot after transport disposal and local task
cleanup. A positive `pool_connection_wait_timeout` permits waiting for the
first slot. Concurrent requests that miss the pool can dial independently.
At a cap of one, if the request that started the handshake cancels, a queued
request can dial again after cleanup. Waiting and a new handshake consume
time from that request's own connection deadline.

Each retained exclusive endpoint has its own QUIC receive buffer. On Linux
these buffers can account for several MiB per endpoint. After idle eviction,
the allocator can keep freed pages resident for reuse. To check whether
cleanup finished, inspect the physical connection count in `pool_stats()`
alongside the process's open UDP sockets. An uncapped client keeps its
shared sockets open for the client's lifetime.

A configured `pool_max_in_flight_requests_per_connection` charges the initiating
request before another caller can reuse its connection. The upload and the
response each retain the reservation. An early response can finish while
its upload continues. Cancelling a request before QUIC allocates a stream
makes the slot available to a queued caller on the same connection.
An opened stream stays charged for the connection's lifetime in the current
QUIC pool accounting. At a finite limit of `n`, the pool can reuse the connection
for up to `n` opened requests. After exhaustion it closes the connection
when the last exchange finishes. If a server responds early and keeps reading,
the client continues uploading. After local FIN, a tracked upload keeps
the connection live until QUIC acknowledges the outgoing data and FIN, the
peer stops the upload, the caller abandons the response, or the transport
ends. The response can be read throughout. This acknowledgement confirms
transport delivery and the stream charge lasts through connection disposal.

At a physical cap of one, a queued request can then dial a replacement within
its original deadlines. At a stream limit of one, each successive request
uses a fresh handshake. The default local budget is 1,024 opened requests per QUIC connection.
[Connection pool limits](connection_pool.md#http3-quic-pooling)
· [RFC 9114 §4.1](https://www.rfc-editor.org/rfc/rfc9114#section-4.1)

Once the driver receives GOAWAY, the pool withdraws the connection from reuse.
A request still waiting to claim an assigned slot keeps its FIFO position
and deadline. Active responses, including SSE, can finish on the old
connection. Once its last live exchange ends, the pool closes the connection
and releases the physical slot after transport and driver disposal.
[RFC 9114 §5.2](https://www.rfc-editor.org/rfc/rfc9114#section-5.2)

The builder applies the final TLS, local address, Linux interface, and pool
settings at `build()`. When a wildcard family is unavailable, the uncapped
client can use the other family. An explicit bind failure, failure of both
families, or a resource or runtime setup error fails the build. A finite-cap
client binds on admission and can report a bind error during the request.
On Linux, `.interface(...)` binds QUIC UDP sockets with `SO_BINDTODEVICE`;
combining `.interface(...)` with `.h3_udp_socket_factory(...)` fails `build()`
with `AioductError::Unsupported`.

## 0-RTT (Early Data)

Enable HTTP/3 0-RTT (early data) for repeat QUIC connections by calling
`.h3_zero_rtt(true)` alongside any non-disabled `Http3Mode`
([RFC 8470](https://www.rfc-editor.org/rfc/rfc8470),
[RFC 9001 §4.6](https://www.rfc-editor.org/rfc/rfc9001#section-4.6),
[RFC 9114 §7.2.4.2](https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.2),
[RFC 9204 §3.2.3](https://www.rfc-editor.org/rfc/rfc9204#section-3.2.3)):

```rust,no_run
use aioduct::{Http3Mode, TokioClient};

let _client = TokioClient::builder()
    .http3(Http3Mode::Strict)
    .h3_zero_rtt(true)
    .build()?;
# Ok::<(), aioduct::AioductError>(())
```

Key safety and protocol guarantees:

- **Automatic request gating (RFC 8470 §4, RFC 9110 §9.2.1)** — only safe,
  replayable requests (`GET`, `HEAD`, `OPTIONS`, `TRACE` with an empty or
  buffered body) are sent in 0-RTT. Unsafe methods (`POST`, `PUT`, `DELETE`,
  `PATCH`, `CONNECT`, custom methods), streaming one-shot bodies, and forwarded
  requests (`ForwardBuilder`) always use 1-RTT. Direct origin requests do not
  emit `Early-Data: 1` (RFC 8470 §5.1).
- **Private until 1-RTT confirmation** — an unconfirmed 0-RTT QUIC connection is
  kept out of the shared connection pool and SAN coalescing index until the
  1-RTT handshake, `h3` ALPN verification, and post-handshake `SETTINGS`
  validation complete, preventing concurrent unsafe requests from entering 0-RTT.
- **Isolated QUIC session and `SETTINGS` cache (RFC 9001 §4.6, RFC 9114 §7.2.4.2,
  RFC 9204 §3.2.3)** — TLS 1.3 resumption tickets (`max_early_data_size ==
  u32::MAX`) and validated peer HTTP/3 `SETTINGS` are stored in a bounded
  QUIC-only cache keyed by `(sni, target_host, target_port)` and isolated from
  TCP TLS session caches. Incompatible post-handshake `SETTINGS` reductions or
  compatibility checks close the connection with `H3_SETTINGS_ERROR` (`0x109`) or
  `QPACK_DECODER_STREAM_ERROR` (`0x202`) and invalidate the cached entry.
- **Transparent 1-RTT recovery (RFC 8470 §5.2)** — if the peer rejects 0-RTT
  early data or replies with `425 Too Early` to a request sent in early data,
  aioduct performs one automatic zero-backoff 1-RTT retry (reusing the confirmed
  1-RTT connection, re-signing RFC 9421 message signatures, honoring request,
  connect, and first-byte deadlines, and without consuming
  `RetryConfig::max_retries`). Non-0-RTT `425 Too Early` responses and forwarded
  `425` responses are returned directly without auto-retrying.
- **Clean no-op without HTTP/3** — calling `.h3_zero_rtt(true)` while HTTP/3 is
  `Http3Mode::Disabled` leaves HTTP/3 disabled and succeeds.

## Request Upload Lifecycle

HTTP/3 request uploads use data frames followed by the request-stream FIN:

```text
headers -> data* -> FIN
```

The client reads any interim 1xx response heads before returning the final
response and its body. Interim heads leave the original first-byte deadline in
force. HTTP/3 forbids status 101. Receiving it fails that
stream with `H3_MESSAGE_ERROR`. [RFC 9114 §4.1](https://www.rfc-editor.org/rfc/rfc9114#section-4.1) · [§4.5](https://www.rfc-editor.org/rfc/rfc9114#section-4.5)

Request upload and response receipt run concurrently. A final response does not
implicitly cancel the upload. Once response headers are handed to the caller,
aioduct supervises the remaining upload in a detached task until it completes,
the peer sends STOP_SENDING, the request is canceled, or the upload fails.

When the server stops the upload with `STOP_SENDING` carrying any code other
than `H3_REQUEST_REJECTED` (`0x10b`) or `H3_VERSION_FALLBACK` (`0x110`),
aioduct releases the upload body and continues waiting for the response stream.
For example, a server can stop a large POST (even with `H3_REQUEST_CANCELLED`
or `H3_EXCESSIVE_LOAD`) and still deliver an HTTP 413 or 401 response after the
stop frame. If the server resets its response direction or closes without a
response, the caller receives the error while awaiting headers or reading the
body. `H3_REQUEST_REJECTED` and `H3_VERSION_FALLBACK` still fail promptly
unless a complete final response is already available on the stream.
[RFC 9114 §4.1](https://www.rfc-editor.org/rfc/rfc9114#section-4.1)
· [§8](https://www.rfc-editor.org/rfc/rfc9114#section-8)

If `write_timeout` expires while writing the request `HEADERS` frame, body
chunks, or request trailers before response handoff, `send()` returns
`AioductError::WriteTimeout` without automatically replaying the request. After
response handoff, the response remains available; the timeout cancels the
detached request send direction but cannot be surfaced through the
already-completed `send()` future. Dropping the response before its body
completes also cancels an unfinished upload. A bodyless response (`HEAD`,
`204`, `205`, `304`, or `Content-Length: 0`) dropped without polling its body
still marks the exchange complete so the pooled QUIC connection remains reusable.

Request and response trailers are supported end-to-end on HTTP/3 (RFC 9114
§4.1). Outgoing request trailers validate declared `Content-Length`, RFC 9110
§6.5 / RFC 9114 §4.2 field rules, and the peer's advertised
`SETTINGS_MAX_FIELD_SECTION_SIZE` before writing the trailing `HEADERS` frame
and closing the send stream with QUIC `FIN`. If an invalid or oversized request
trailer is observed before response handoff, `send()` returns the validation
error (`AioductError::InvalidHeader` or `HttpProtocolError::HeaderTooLarge`)
even when a final response became ready on the same poll. If an invalid trailer
is emitted only after response handoff, the detached upload fails and resets
its send direction (`H3_REQUEST_CANCELLED`), while a valid detached trailer
completes normally so the pooled connection remains reusable. Incoming response
trailers are strictly validated by the built-in HTTP/3 protocol engine
(rejecting malformed trailers or trailers on `HEAD`, `204`, `205`, or `304`
responses with `H3_MESSAGE_ERROR`) and delivered as
`http_body::Frame::trailers(...)` through `Response::into_body()`,
`BodyStream::trailers()`, and `ForwardBuilder`.

### Recovery during request opening

When a pooled connection starts draining before QUIC accepts any request
bytes, aioduct can recover the original request with its body still unread.
If QUIC has accepted part of a one-shot POST's HEADERS, the POST can finish
on the draining connection while the peer continues reading. If the peer sends
a `GOAWAY` frame whose `last_stream_id` excludes that request stream
(`stream_id >= last_stream_id`) before any `1xx` interim response arrives,
aioduct surfaces `HttpProtocolError::Http3GoAway { last_stream_id, .. }`
(`HttpProtocolError::h3_last_stream_id()`) and proves the request unprocessed
under RFC 9114 §5.2 so replayable requests (or requests whose unread body was
recovered during opening) can retry on a replacement connection. If the
connection closes without a response, an explicit stream rejection, or an
excluding `GOAWAY` cutoff, the caller receives the transport error without
replaying ambiguous non-idempotent requests. A
concurrent POST still waiting for QUIC stream credit can recover its own
unread upload and use a replacement within its pool limits and deadlines.
Exact recovery preserves the prepared signature and reports one upload
completion for the logical request. For a forwarded request, the first-byte
timeout starts when the transport consumes the end of the upload source.
An empty upload starts it at the first send. Time spent waiting for the caller
to resume counts toward that deadline. If it expires first during exact recovery,
the caller receives `AioductError::ReadTimeout` and recovery stops before it can
open another stream or start another QUIC handshake. The pool removes the
expired ticket and releases any unclaimed dial reservation even if the
forwarder has stopped polling.

The original total request deadline also applies while signing a replay,
resolving a replacement, establishing its connection, or waiting for QUIC
stream credit. During replacement DNS and dialing, aioduct checks the
earliest of the total, running first-byte and connect deadlines before each
poll. For example, if a required HTTP/3 dial exceeds its connect deadline
first, a caller that resumes after all three deadlines receives
`AioductError::ConnectTimeout`. A late poll stops before Happy Eyeballs can try
another address. A final response already available on a submitted request
can still be delivered.

An explicit `H3_REQUEST_REJECTED` on the request stream permits one new
attempt when the opening still owns the original request or the body can be
reproduced. With client-side load balancing, [transport recovery](request_dispatch.md#endpoint-selection-during-transport-recovery)
prefers a different eligible address. The new stream can still use the
same eligible connection if no alternative is available. If a QUIC
handshake fails during this recovery, the race skips that address
generation even if another stream there becomes available. A consumed
one-shot body makes the refusal terminal.
[RFC 9114 §4.1.1](https://www.rfc-editor.org/rfc/rfc9114#section-4.1.1) · [RFC 9114 §5.2](https://www.rfc-editor.org/rfc/rfc9114#section-5.2)

`H3_VERSION_FALLBACK` asks the client to repeat the affected operation over
HTTP/1.1. In opportunistic Alt-Svc mode, aioduct retries a reproducible
idempotent request once, using the same transport-recovery budget and total
deadline. The retry first looks for an HTTP/1.1 connection. It can reuse an
already-idle HTTP/1.1 connection from automatic negotiation on the same TCP
route. When balancing across endpoints, the initial dial can still fall
back to that idle connection if a cold endpoint refuses the connection or
its TCP handshake stalls. A fresh TLS dial offers only HTTP/1.1. If the TCP
cap is full and the only connection is busy or negotiated HTTP/2, the
configured wait policy applies.
A queued retry waits under the HTTP/1.1 key within the original total deadline.
An automatic connection returned while the retry waits may be retired to free
a slot for a new TLS handshake. A forwarded request rebuilt for this retry
starts a new first-byte wait when its HTTP/1.1 upload source ends. For an
empty body that wait begins at the first HTTP/1.1 send. If the borrowed
sender then returns the request intact, that same deadline covers the next
queue position and replacement dial.
A stream reset leaves sibling requests and the Alt-Svc advertisement usable.
The pool can still retire an abandoned stream's connection after its last live
exchange ends. If the peer closes the whole connection with this code,
the pool retires that connection. A later request can open a new HTTP/3
connection to the currently advertised service within its pool limits.

The code gives no assurance about prior application processing. A buffered
`POST`, a one-shot body, or a request requiring HTTP/3 returns the peer error.
[RFC 9114 §8.1](https://www.rfc-editor.org/rfc/rfc9114#section-8.1)

## HTTP/3 CONNECT and Extended CONNECT (RFC 9114 §4.4, RFC 9220)

aioduct supports both plain HTTP/3 `CONNECT` tunnels (RFC 9114 §4.4) and
RFC 9220 Extended `CONNECT` tunnels (for example, WebSockets over HTTP/3)
across `TokioRuntime`, `SmolRuntime`, and `CompioRuntime` (`LocalMode`):

```rust,no_run
use aioduct::TokioClient;
use http::{Method, Version};

# async fn example() -> Result<(), aioduct::AioductError> {
let client = TokioClient::with_http3()?;
let resp = client
    .request(Method::CONNECT, "https://example.com/ws")?
    .protocol("websocket")
    .version(Version::HTTP_3)
    .send()
    .await?;

assert!(resp.status().is_success());
let _tunnel = resp.upgrade().await?;
# Ok(())
# }
```

- **Capability gating (RFC 9220 §3)** — before opening an Extended `CONNECT`
  stream, aioduct waits for the server's initial `SETTINGS` frame and verifies
  `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` (`0x08`). Peers that omit the setting
  or advertise `0` fail with `AioductError::Unsupported` before opening a
  stream while leaving the pooled QUIC connection reusable; invalid setting
  values close the connection with `H3_SETTINGS_ERROR` (`0x109`).
- **Stream framing and lifecycle (RFC 9114 §4.4, RFC 9220 §3)** — plain
  `CONNECT` omits `:scheme` and `:path` and sends an explicit `host:port`
  `:authority`. Any `2xx` response switches the stream into bidirectional
  `DATA`-framed tunnel mode (ignoring any `Content-Length` header per
  RFC 9110 §9.3.6) and exposes it through `Response::upgrade().await?` while
  keeping the multiplexed QUIC connection reusable for sibling requests.
  Receiving `HEADERS` (trailers) after `2xx` closes the connection with
  `H3_FRAME_UNEXPECTED` (`0x105`); orderly shutdown sends QUIC `FIN`, early
  cancellation resets with `H3_REQUEST_CANCELLED` (`0x10c`), and peer
  `H3_CONNECT_ERROR` (`0x10f`) surfaces as `io::ErrorKind::ConnectionReset`.
- **Observability & forwarding** — `Observer` reports
  `ChannelHandoffMode::Http3Connect` and
  `ChannelHandoffMode::Http3ExtendedConnect`. `ForwardBuilder` supports plain
  HTTP/3 `CONNECT` and cross-version `H2 ↔ H3` Extended `CONNECT` forwarding.
  `CONNECT` requests never use 0-RTT early data or opportunistic `Alt-Svc` H3.

## Deferred Protocol Capabilities

The built-in HTTP/3 protocol engine enforces RFC 9114 framing, control-stream
and peer QPACK unidirectional-stream validation (RFC 9204), bounded pre-decode
header allocation, end-to-end request and response trailers (including strict
field validation and `ForwardBuilder` parity), QPACK `NeverIndexed` (`N=1`)
encoding for sensitive headers, plain and Extended `CONNECT` tunnels
(RFC 9114 §4.4, RFC 9220), and exact `GOAWAY` `last_stream_id` visibility
(`HttpProtocolError::h3_last_stream_id()`, proving streams with
`stream_id >= last_stream_id` unprocessed under RFC 9114 §5.2).

The following capabilities remain intentionally deferred and fail closed:

- **Authority-free `OPTIONS *` forwarding** — forwarded `OPTIONS *` without
  authority fails closed until forwarding parity work lifts the boundary.
- **HTTP/3 Datagrams & MASQUE (`CONNECT-UDP` / Capsules)** — RFC 9297 HTTP
  Datagrams/Capsules and RFC 9298 `CONNECT-UDP` proxying are not yet implemented.

## Transport Tuning, Diagnostics, and Custom UDP Sockets

Use `Http3Config` with `HttpEngineBuilder::http3_config(...)` to tune QUIC
flow-control windows, congestion control (`Http3CongestionControl::{Cubic, Bbr, NewReno}`
and `initial_congestion_window(u64)`), idle timeout, keep-alive interval,
initial RTT, MTU settings, and `max_field_section_size`
(`SETTINGS_MAX_FIELD_SECTION_SIZE`, default 16 KiB) for high-BDP or
intra-datacenter links. When unset, aioduct keeps `quinn-proto`'s default
transport parameters with a 15-second keep-alive interval and a 16 KiB received
field-section limit. QUIC encodes `max_idle_timeout` in whole milliseconds
(RFC 9000 §18.2), so `Some(Duration::ZERO)` returns `AioductError::ZeroLimit`,
and values below 1 millisecond or above `2^62 - 1` milliseconds return
`AioductError::InvalidConfig` rather than silently truncating to an infinite
idle timeout. Setting `initial_congestion_window(0)`,
`datagram_receive_buffer_size(Some(0))`, or `datagram_send_buffer_size(0)` also
returns `AioductError::ZeroLimit`. Invalid bounds are validated lazily by
`Http3Config::validate()` and `HttpEngineBuilder::build()`, returning
`AioductError::InvalidConfig` or `AioductError::ZeroLimit`.

Use `HttpEngineBuilder::http3_local_port(u16)` to bind the shared HTTP/3 UDP
endpoint to a fixed local port (`0`, the default, selects an OS ephemeral port).
Combining a non-zero `http3_local_port` with a finite
`pool_max_connections_per_key` fails `build()` with
`AioductError::InvalidConfig` (`field: "http3_local_port"`) because finite-cap
mode binds exclusive per-connection UDP sockets.

Every HTTP/3 response (including HTTP/3 `CONNECT` and Extended `CONNECT`
responses) snapshots the connection's QUIC path and UDP counters at response
header receipt and exposes them via `Response::quic_stats()` and
`BlockingResponse::quic_stats()` returning `Option<&QuicConnectionStats>`
(always `None` for non-HTTP/3 responses). Both `QuicConnectionStats` and
`QuicUdpStats` are owned, backend-independent types compiled on all native
targets with optional `serde::{Serialize, Deserialize}` under the `json`
feature.

```rust,no_run
use std::time::Duration;
use aioduct::{Http3Config, Http3CongestionControl, Http3Mode, TokioClient};

let h3 = Http3Config::new()
    .congestion_control(Http3CongestionControl::Bbr)
    .initial_congestion_window(65_536)
    .stream_receive_window(32 * 1024 * 1024)
    .receive_window(64 * 1024 * 1024)
    .send_window(64 * 1024 * 1024)
    .initial_rtt(Duration::from_millis(1));

let _client = TokioClient::builder()
    .http3(Http3Mode::Prefer)
    .http3_config(h3)
    .build()?;
# Ok::<(), aioduct::AioductError>(())
```

To run HTTP/3 over a custom datagram transport (such as a user-space DPDK UDP
stack or an in-memory simulated network), implement `H3UdpSocketFactory` and
pass it to `HttpEngineBuilder::h3_udp_socket_factory(...)`.

- In shared-endpoint mode (`pool_max_connections_per_key` unset), aioduct calls
  `bind_shared(local: SocketAddr)` per address family (passing port `0` for
  ephemeral or the fixed `http3_local_port`) and treats
  `ErrorKind::AddrNotAvailable` / `ErrorKind::Unsupported` as family
  unavailability.
- In finite-cap mode (`pool_max_connections_per_key` set), aioduct calls
  `bind_exclusive(local, remote)` per outbound dial candidate and takes a
  uniquely owned `Box<dyn H3UdpSocket>` so exclusive socket disposal receipts
  remain exact at compile time.
  Custom factories that also need standard OS UDP fallback sockets can wrap a
  `std::net::UdpSocket` with `aioduct::wrap_h3_udp_socket::<R>(socket)` (which
  returns `Box<dyn H3UdpSocket>`, convertible to `Arc<dyn H3UdpSocket>` via
  `Arc::from` for `bind_shared`).
  The factory runs on a blocking worker. If a dial is cancelled during a bind,
  its pool slot stays reserved until the bind returns and the socket is dropped.
  Shared factories still run synchronously during client construction.

### DPDK UDP sockets

The `dpdk` feature of the workspace's unpublished `aioduct-dpdk` adapter
requires Linux and **DPDK 24.11.2 or later**. Point `pkg-config` at the
target installation's `libdpdk.pc` and rebuild the adapter when switching
DPDK ABI versions. Builds without this feature do not require DPDK.

Give each worker its queue and the matching
`port.flow_hook(queue_id, local_ip)`. Dedicated multi-queue ports use
bounded software forwarding for packets delivered to a different queue by
RSS. Shared ports require exact hardware rules and keep ARP on the kernel
side. Seed each next-hop MAC in `NetConfig::static_neighbors` or through
`WorkerHandle::insert_static_neighbor` before binding. For off-subnet peers,
seed the gateway. Missing entries return `HostUnreachable`. The probe reads
the kernel neighbor cache at startup and accepts an explicit next-hop
`--peer-mac` with `--peer-ip`.

An explicit IPv4 source must match the DPDK worker for a DPDK route.
The hybrid socket wraps kernel fallback sockets via
`aioduct::wrap_h3_udp_socket::<TokioRuntime>`. Aioduct's connection driver
transmits through a per-connection `H3UdpSender::poll_send` handle so the hybrid
adapter routes each transmit by destination CIDR and tracks per-path
backpressure directly without thread-local state.

Keep the initial QUIC datagram size within the link MTU minus 28 bytes for
IPv4/UDP. The UDP socket interface does not distinguish probes from data.
As in `quinn-udp`, oversized individual datagrams are lost locally so
DPLPMTUD can recover. Direct UDP callers can use
`DpdkUdpSocket::try_send_datagrams` for a strict link-size error.
Validated ICMP reductions apply only to the quoted UDP path and expire.
When a worker stops, pending socket operations wake and return `BrokenPipe`.

Check `remove_udp_rx_flow` errors and the active rule count. A failed
removal remains counted and blocks rebinding. A failed device stop or close
retains DMA storage and EAL for the rest of the process. Restart the
process to recover from this state. EAL initialization is process-wide
and cannot be repeated after cleanup.

## Limitations

- **Experimental** — HTTP/3 transport and QUIC integration are still evolving across `tokio`, `smol`, and `compio`.
- **Strict vs. fallback modes** — with `Http3Mode::Strict` or explicit `.version(Version::HTTP_3)`, a server without QUIC support causes the request to fail. Use `Http3Mode::Prefer` for direct HTTP/3 with automatic TCP fallback, `Http3Mode::AltSvc` for TCP-first Alt-Svc/HTTPS-RR upgrade, or `Http3Mode::Disabled` (default) for TCP only.
- **QUIC runtime** — Native clients drive `quinn-proto` directly using the
  configured runtime clock, timers, and task spawner (`TokioRuntime` uses
  `tokio::net::UdpSocket`, `SmolRuntime` and custom `RuntimePoll` runtimes use
  `async-io`, and `CompioRuntime` uses native `compio_net::UdpSocket`). Both
  `TokioClient` and `CompioClient` validate and bind shared OS UDP sockets
  eagerly in `.build()` and attach them lazily on the first dial inside an
  active runtime (including `BlockingTokioClient` and `BlockingCompioClient`);
  custom `H3UdpSocketFactory` implementations that call
  `wrap_h3_udp_socket::<TokioRuntime>` inside `bind_shared` still require an
  active Tokio runtime when `bind_shared` runs. Both `SendMode` and `LocalMode`
  support cross-origin HTTP/3 connection coalescing. Forwarded HTTP/3 requests
  require a configured QUIC endpoint on either mode.
- **rustls required today** — future TLS backend work may change the available combinations, but current HTTP/3 support composes with rustls provider features.
