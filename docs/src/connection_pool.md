# Connection Pool

aioduct maintains a connection pool to reuse TCP (and TLS) connections across requests to the same origin, avoiding the overhead of repeated handshakes.

## How It Works

### Pool Key

Connections are keyed by `(scheme, authority, protocol hint, proxy route,
forced transport address, effective HTTP/3 endpoint)` -- for example,
`(https, api.example.com:443, Auto, direct, none, none)`. Two requests share a
pooled connection when all six fields match. The HTTP/2 and HTTP/3 coalescing
rules below also permit verified cross-origin reuse. A retry after
`H3_VERSION_FALLBACK` can use an idle HTTP/1.1 connection negotiated under
`Auto` on the same route, including the same forced address. It returns that
connection to its original key. The proxy route component keeps direct
traffic separate from proxied traffic and separates different proxy
configurations for the same origin. The forced-address component prevents a
per-request transport override from satisfying an ordinary checkout or a
request forced to a different address. The HTTP/3 endpoint component keeps
connections to distinct Alt-Svc hosts or ports separate while preserving the
origin authority used for SNI and request semantics. Equivalent spellings
of one IPv6 address share the same HTTP/3 connection and physical limit.
For example, a request to `[0:0:0:0:0:0:0:1]` can use the connection
opened for `[::1]` at the same port. Its HTTP authority retains the spelling
from the request.

### Lifecycle

1. **Checkout**: When a request is made, the pool checks for an existing idle connection to the target pool key. It uses LIFO ordering (most recently returned first) to prefer the freshest connections. Each candidate is checked for readiness and maximum lifetime — if a connection is stale, closed, too old, or saturated by the active stream cap, it's skipped or discarded and the next one is tried.
2. **Reserve**: If no reusable connection is available and `pool_max_connections_per_key` is configured, a fresh native TCP or direct QUIC establishment reserves a physical slot before creating a socket. Every live Happy Eyeballs or adaptive-fallback candidate reserves its own slot. By default, the first reservation fails immediately with a typed [`PoolLimitKind::MaxConnectionsPerKey`][pool-limit] error when the cap is full. A later candidate waits for its own slot while already-started candidates continue progressing.
3. **Send**: The request is sent on the connection (either reused or freshly established).
4. **Checkin.** HTTP/2 and HTTP/3 can share their sender while a response is still open. On native TCP, each pooled H2 request retains its own exchange slot as described below. HTTP/1.1 returns an exclusive sender after the body drains and Hyper reports readiness. The pool retires connections that have exhausted their lifetime and evicts the oldest idle connection when the per-key idle limit is exceeded.

`pool_max_lifetime` starts when the native pool reserves the physical dial
candidate. If setup takes the entire lifetime, the initiating request can
still complete. Subsequent requests need another connection. A busy HTTP/2
or HTTP/3 connection also stops accepting new requests at expiry. A request
that already claimed an exchange on it can still open its stream when the
peer grants credit. The old connection keeps its physical slot until disposal.

In an ordinary native HTTP/1.1 exchange, a `Connection: close` option in
the request or final response closes the connection after the final response
body ends, even if the request body producer is waiting to send more data.
A response delimited by EOF occupies the connection until the peer closes
its write side. A queued request can use a new physical slot after disposal.
When the connection supports persistence, the upload may continue after an
early response, including when the client uses `no_connection_reuse()`.

### Idle Eviction

Connections are evicted in three ways:
- **On checkout**: Expired connections (past idle timeout) are discarded while searching for a ready one.
- **On checkin**: When the per-host queue is full, the oldest connection is evicted.
- **Background reaper**. One task per pool parks when there are no connections or tickets to expire. Cache insertion, an exclusive handoff, or an earlier FIFO deadline can wake it. Idle and lifetime sweeps batch expirations, and FIFO tickets retain their individual deadlines.

A zero `pool_idle_timeout` retires an HTTP/1.1 connection on return and a
multiplexed connection when its last active exchange ends. In this mode a
pool with FIFO waiting wakes for its waiter deadlines. A configured maximum
connection lifetime still takes effect.

Evicting an idle HTTP/1.1 connection requests closure of its Hyper driver and
TCP transport. The connection counts toward the physical limit until its
registered tasks have drained and the connector confirms disposal. A custom
connector that retains a socket can therefore keep that slot occupied after
the idle entry disappears from pool statistics.

The SAN index counts the connections advertising each certificate name under each lookup key. Retiring the last sender covering a name removes that mapping, including when a certificate rotates on a continuously active origin. Idle retention is bounded per lookup key. Its aggregate peak depends on how many origins the client visits within the idle timeout.

The reaper holds a weak reference to the pool. Dropping the last pool owner
also requests closure of the HTTP/1.1 connections still in the idle queues.
Dropping the last pool owner wakes a parked reaper on both Send and Local runtimes.

### Limits

`pool_max_idle_connections_per_key(n)` controls how many idle handles are retained per pool key after requests complete. It does not limit the number of in-flight requests by itself.

`pool_max_connections_per_key(n)` covers every live native TCP candidate for the same origin, proxy route, forced address and endpoint across protocol hints. A candidate stays charged while dialing, during setup, while idle or in use, and through disposal. A failed or losing candidate releases its slot after the connector confirms disposal and protocol tasks finish. With one slot, a second address waits for the first candidate's cleanup. Direct QUIC candidates also count individually under their effective HTTP/3 endpoint. A value of `0` disables the physical cap.

`pool_max_in_flight_requests_per_connection(n)` limits local exchanges on native TCP H2 and direct H3 connections, including their first request. By default, the established protocol selects the limit, 256 for H2 and 1,024 for H3. An explicit positive `usize` applies to both, including after protocol fallback. If the final value is zero, `build()` and `build_local()` return `AioductError::ZeroLimit { field }`. Omit the setting to use the protocol defaults. An adaptive h2c probe that establishes H2 uses the H2 limit. The limit applies even with zero pool wait or unlimited physical connections. The same local exchange budget applies to HTTP/2 over a Unix socket.

### Waiting for a connection or exchange

With a physical cap and a positive `pool_connection_wait_timeout`, a native
TCP request can queue for an eligible H1 sender, H2 exchange slot or dial
reservation. This covers native HTTP/1, automatic HTTPS negotiating H1 or H2,
explicit H2 over TLS and cleartext H2 prior knowledge. An H2 connection can
serve several eligible waiters in FIFO order. If the connection is withdrawn
before a waiter claims its slot, the waiter keeps its place and deadline through
the next establishment. Direct QUIC requests can queue for a fresh physical
dial. With a finite H3 stream limit, an eligible waiter can also claim a free
exchange on an established connection. A request requiring a fresh connection
can only claim a dial. Unix sockets have a separate acquisition path.

HTTP/1.0 persistence requires an explicit keep-alive option. After a
nonpersistent final response ends, the client closes the connection even
if the upload is still pending. Its physical slot becomes available after
disposal. [RFC 9112 §9.3](https://www.rfc-editor.org/rfc/rfc9112#section-9.3)

With one physical slot, requests B and C can queue while A holds the
response body. Once the body ends and Hyper's sender is ready, the pool
offers the connection to B even at `pool_max_idle_connections_per_key(0)`. If B
cancels before claiming it, C can use the same connection. If B's assigned sender expires, B keeps its ticket and can claim another cached
sender for the same key before a later arrival. If a fresh
dial is required, it waits for actual transport disposal. The physical cap
also applies with `no_connection_reuse()`.

`pool_max_waiters` bounds queued and assigned-but-unclaimed requests across
the client. Its default is 256. A full queue, including a configured bound
of zero, returns `PoolLimitKind::MaxWaiters` with the configured limit.
Each FIFO ticket carries the earliest of the total request, connection and
pool wait deadlines. When a transport returns a forwarded request intact
before submission, its replacement ticket also carries any first-byte
deadline that has already started. This applies to pooled HTTP/1.1 and
HTTP/2 senders, including an HTTP/1.1 checkout during a retry from HTTP/3.
At expiry the pool removes the ticket, returns any unclaimed slot and wakes
the next eligible waiter, including one queued under another origin. This
also works while the expired caller stays unpolled and no new requests arrive.
That future can still own its unsent upload body. Total request expiry yields
`AioductError::Timeout`, first-byte expiry yields `AioductError::ReadTimeout`, connection
expiry yields `AioductError::ConnectTimeout`, and pool wait expiry yields
`AioductError::PoolWaitTimeout`. All four satisfy `is_timeout()`.
Claiming a dial slot ends the pool wait. Replacement DNS, dialing and proxy
negotiation still count toward the applicable request, connect and first-byte
deadlines, including time the caller spends unpolled.

The default wait timeout is zero. At a configured physical cap, a request
with no eligible sender, exchange or dial slot then gets
`PoolLimitKind::MaxConnectionsPerKey` immediately. With spare physical capacity
it can dial. Without a physical cap, concurrent requests can join an
in-progress H2 setup. If that setup publishes a full connection, another
dial can proceed.

### HTTP/2 Multiplexing

On each pooled native TCP H2 connection, aioduct reserves the first exchange
before publishing the sender. Each subsequent checkout also reserves an
exchange before submitting to Hyper. The default is 256 local exchanges on
Tokio, smol and Compio. Hyper also enforces the peer's
`SETTINGS_MAX_CONCURRENT_STREAMS` and its connection and stream flow-control
windows. During concurrent uploads, a buffered request body can span several
DATA frames as credit becomes available. [Stream concurrency](https://www.rfc-editor.org/rfc/rfc9113#section-5.1.2) · [Flow control](https://www.rfc-editor.org/rfc/rfc9113#section-5.2.1)

An ordinary exchange releases its slot once the response has finished and
the upload body and any buffered upload DATA have been released. A CONNECT
tunnel claimed with `response.upgrade().await?`
holds the slot through `UpgradedSend::into_inner()`. Dropping the tunnel
ends the caller's use. Hyper does not provide a stream disposal receipt for
CONNECT, so this path keeps its local slot charged until connection retirement.

If a submitted exchange is abandoned before completion can be established,
its slot stays charged. Other exchanges, including a live SSE response, can
keep using the connection. Once the last live exchange ends, a connection
with outstanding abandoned slots is retired.

A peer's `RST_STREAM(REFUSED_STREAM)` allows one transport replay of an
empty or reproducible request, including a POST. The retry joins normal
pool admission with the original request deadline. With a live SSE and
room for another exchange, the peer can receive the retry on a new stream
of the same connection. The refused exchange retains its charge. A full
connection, a connection in GOAWAY, or existing waiters can therefore
change where or when the retry runs. A second refusal or a consumed
one-shot upload returns the peer error. [RFC 9113 §5.4.2](https://www.rfc-editor.org/rfc/rfc9113#section-5.4.2) · [§8.7](https://www.rfc-editor.org/rfc/rfc9113#section-8.7)

A connection-wide GOAWAY withdraws the sender. Hyper's error omits the
last processed stream ID, so transparent recovery of a submitted request
requires an idempotent method and a reproducible body. Both new and reused
connections allow one such recovery. Re-signing and replacement admission
use the original request deadline and any running first-byte deadline.
An ordinary POST whose stream might have been processed returns the transport error.
[RFC 9113 §6.8](https://www.rfc-editor.org/rfc/rfc9113#section-6.8)

If a pooled HTTP/2 sender returns the original request before serialization,
aioduct withdraws that sender and acquires an eligible connection once more.
This also works for a one-shot POST with configured retries disabled. A
replacement carrying an SSE can serve the upload on a spare stream. If it
must wait, the upload joins the FIFO tail with its original request deadline
and any first-byte deadline already running. This also lets an already-authorized
replay proceed when Hyper returns it intact before submission. A second
returned request ends recovery. If Hyper has taken a one-shot body and is
waiting for peer stream capacity when a graceful GOAWAY closes the connection,
Hyper 1.13 reports cancellation and aioduct returns that error to the caller.
[RFC 9113 §6.8](https://www.rfc-editor.org/rfc/rfc9113#section-6.8)

### HTTP/3 (QUIC) Pooling

When the `http3` feature is enabled with the rustls backend and one rustls provider, QUIC connections are pooled alongside TCP connections. Like HTTP/2, HTTP/3 multiplexes streams over a single connection, so a pooled QUIC connection can serve multiple sequential requests to the same origin without re-establishing the handshake. TCP and QUIC candidates retain the same origin identity but are segregated by the full pool key, including protocol hint and any forced transport endpoint.

H3 defaults to 1,024 local exchanges per connection. Aioduct reserves the first request's slot before making the connection available
to other callers. Cancelling before Quinn opens a stream returns that slot.
Once a stream opens, the current Quinn transport has no per-stream retirement
notification. A finite limit of `n` therefore allows at most `n` opened
requests over the lifetime of each QUIC connection, including sequential
requests. Unused slots remain available for reuse. When all slots have been
used and the last exchange ends, the pool closes the connection even if
nobody is waiting. An open SSE response or an upload whose final bytes still
await acknowledgement keeps the exchange live. Abandoning an opened request
also retains its charge and triggers retirement once its last live sibling ends.

With one physical slot, the next FIFO waiter can dial after confirmed disposal,
with its original queue position and deadlines. With spare physical capacity
another connection can start sooner. A stream limit of one requires a new
QUIC handshake for each successive request. With zero pool wait, a caller
can still receive `MaxConnectionsPerKey` during disposal.

An ordinary one-shot upload can use a spare stream while another response
on the same connection is still open, including an SSE stream. When a
pooled connection starts draining before Quinn accepts any request bytes,
aioduct can send the original headers and unread body on a fresh connection.
If capacity is full after that first checkout, the recovered request joins
the FIFO behind callers already waiting. Its total deadline still applies.
Forwarded requests with streaming bodies keep their fresh-connection policy.

## Configuration

```rust,no_run
use std::time::Duration;
use aioduct::TokioClient;

let client = TokioClient::builder()
    .pool_idle_timeout(Duration::from_secs(90))  // default: 90s
    .pool_max_lifetime(Duration::from_secs(600)) // default: none
    .pool_max_idle_connections_per_key(10)       // default: 10
    .pool_max_connections_per_key(64)            // default: unlimited
    .pool_connection_wait_timeout(Duration::from_millis(200))
    .pool_max_waiters(128)
    .pool_max_in_flight_requests_per_connection(100)
    .build()?;
```

The builder methods compose fluently and are applied to the underlying
`ConnectionPool` before the client is built.

### Options

| Option                                    | Default   | Description                                          |
|-------------------------------------------|-----------|------------------------------------------------------|
| `pool_idle_timeout`                       | 90s       | How long an idle connection is kept before eviction   |
| `pool_max_lifetime`                       | none      | Maximum connection age before it stops being reused   |
| `pool_max_idle_connections_per_key`                  | 10        | Maximum idle connections per full pool key            |
| `pool_max_connections_per_key`                | unlimited | Maximum live native TCP or direct QUIC candidates and transports per capacity key (0 disables the cap) |
| `pool_connection_wait_timeout`            | zero      | Maximum wait for a ready H1 sender, an eligible H2/H3 exchange, or a TCP/QUIC dial slot |
| `pool_max_waiters`                        | 256       | Maximum queued and assigned, unclaimed waiters across the pool |
| `pool_max_in_flight_requests_per_connection`  | H2 256, H3 1,024 | Charged local exchanges per connection. An explicit value applies to both protocols. |

[pool-limit]: https://docs.rs/aioduct/latest/aioduct/enum.PoolLimitKind.html

Tokio, smol, compio, and blocking clients use this native pool. Wasm and
wasi-p2 transports are platform-managed, so pooling and DNS reuse behavior are
provided by the browser or WASI host rather than by `ConnectionPool`.

## Connection Health

On checkout, the pool verifies each candidate connection is still ready using hyper's `SendRequest::is_ready()`. If a connection has been closed by the server (e.g., due to keep-alive timeout), it's discarded and the next pooled connection is tried. If no ready connection is found, a new one is established.

## Diagnostics

`pool_stats()` reports lifetime event counters and current pool occupancy for native Send and Local engines. Inventory is sampled on demand under the pool and scheduler locks. Exchange completion can progress during the snapshot. The totals equal the sum of the returned rows. Reuse eligibility is advisory and can change before the next checkout.

With the default unlimited physical capacity, HTTP/3 counts each QUIC dial candidate when it starts, including competing addresses. A successful candidate keeps one record across all exchanges on that connection. A failed, cancelled or retired candidate leaves the count after its connection driver, aioduct-owned handles and tasks are disposed. The shared endpoint can keep its UDP socket bound and retain routing entries for late packets even when `connections` reaches zero. With a finite `pool_max_connections_per_key`, each candidate owns an exclusive endpoint and counts until that endpoint and its socket are also disposed.

```rust,no_run
use aioduct::TokioClient;

# async fn example() -> Result<(), aioduct::AioductError> {
let client = TokioClient::new();

client.get("https://example.com/")?.send().await?;
client.get("https://example.com/")?.send().await?;

let stats = client.pool_stats();
println!("hits={} misses={}", stats.checkout_hits, stats.checkout_misses);
println!("connections={} in_flight={} waiters={}", stats.connections, stats.in_flight_requests, stats.waiters);

for host in &stats.hosts {
    println!(
        "{}://{} ({}, route={}) has {} reusable of {} connections",
        host.scheme, host.authority, host.protocol_hint, host.route, host.reusable_connections, host.connections,
    );
}
# Ok(())
# }
```

### `PoolStats` fields

| Field                          | Type             | Meaning                                                                 |
|--------------------------------|------------------|-------------------------------------------------------------------------|
| `checkout_hits`                | `u64`            | Checkouts that found an idle connection in the pool                      |
| `checkout_coalesced_hits`      | `u64`            | Checkouts reused via SAN-based coalescing (always 0 on local engines)   |
| `checkout_misses`              | `u64`            | Requests that exhausted all pool paths and required a fresh connection   |
| `stale_reuse_retries`          | `u64`            | Connections detected as stale mid-request and transparently retried      |
| `idle_timeout_evictions`       | `u64`            | Connections evicted due to idle timeout expiry                           |
| `max_lifetime_evictions`       | `u64`            | Connections evicted due to exceeding their maximum lifetime              |
| `checkout_not_ready_evictions` | `u64`            | Connections discarded at checkout because `is_ready()` returned false    |
| `capacity_evictions`           | `u64`            | Connections evicted because the per-host idle queue was at capacity      |
| `connections` | `usize` | Physical slots occupied by dialing, open and closing transports |
| `reusable_connections` | `usize` | Physical connections eligible for a new checkout with local capacity available |
| `in_flight_requests` | `usize` | Occupied local exchange slots, including unopened reservations and retained protocol work |
| `draining_connections` | `usize` | Transports withdrawn from further HTTP use or finishing disposal |
| `waiters` | `usize` | Queued and assigned tickets still awaiting claim |
| `hosts` | `Vec<PoolHostStats>` | The same five gauges per pool key, with scheme, authority, protocol hint and opaque route label |

A live multiplexed connection can have both spare capacity and several charged requests. Reaching its exchange limit makes it temporarily unavailable. Draining begins when it stops accepting future exchanges. A completed H3 response can still occupy an exchange slot until its physical connection retires. An HTTP/1 upgrade ends the HTTP exchange and keeps its physical slot occupied for the tunnel.

For HTTP/2, `reusable_connections` follows the readiness of Hyper's request sender. After the peer sends GOAWAY, an entry can still count as reusable until the next checkout. Withdrawing that sender preserves other connections for the same origin, including streams already reserved for waiting requests. Streams the peer already accepted on the retiring sender can finish. [RFC 9113 §6.8](https://www.rfc-editor.org/rfc/rfc9113#section-6.8)

Coalesced exchanges count against the physical owner's row. A waiter counts against its requested key until claim. An alternate DNS address being considered for a dial counts when it obtains its own reservation. Browser and WASI transports manage their own connections.

The CLI surfaces these stats directly: `aioduct http -v` shows a pool summary, and `aioduct download` reports pool counters and inventory alongside its progress output.

## Connection Coalescing

The native Send client can reuse a direct HTTP/2 or HTTP/3 connection for another HTTPS origin. This is enabled by default. The pool tries the target's own connection first.

For cross-origin checkout, the pool finds candidates by DNS or IP subject alternative name (SAN). The target must resolve to the connected IP address and port. Aioduct then verifies the stored peer chain for the target hostname or IP, using the connection's managed rustls WebPKI verifier, trust roots, revocation policy and current time. Verification runs outside the pool lock. Before assigning a stream, the pool rechecks that the same connection is eligible and has capacity. The physical connection and its streams remain charged to its original owner. [RFC 9113 §9.1.1](https://www.rfc-editor.org/rfc/rfc9113#section-9.1.1) · [RFC 9114 §3.3](https://www.rfc-editor.org/rfc/rfc9114#section-3.3)

HTTP/3 additionally requires compatible direct or Alt-Svc routes and a matching UDP endpoint. Requests with a proxy or a forced address, and connectors with an opaque or disabled verifier, use exact-origin pooling. Passing a configuration to `RustlsConnector::new` or calling `config_mut()` also selects exact-origin pooling.

With a finite physical limit and zero pool wait, an immediately available
DNS result can still establish that another origin's connection is eligible.
If DNS is pending and the target has neither a reusable connection nor a
free dial slot, the request returns `PoolLimitKind::MaxConnectionsPerKey`
on that poll. If a dial slot is available, the request reserves it and
continues the same lookup. Successful cross-origin reuse or cancellation
during that lookup returns the unused dial slot.

With FIFO waiting enabled, a request already queued for B can receive an H2
stream when A releases one. It can also receive a spare stream on a newly
published connection. The pool assigns the credit to the oldest eligible
ticket across A and its matching origins. The same rule applies to H3 with a
finite stream limit, including credit returned by an unopened reservation.
An opened H3 stream remains charged through connection disposal.

A queued request for B starts an optional DNS lookup only when the pool has
a connection for another origin whose certificate names and route could match B.
Publishing such a connection wakes the waiter. On a warm single-origin pool,
waiting for a stream starts no DNS lookup. A request selected to dial still
resolves its destination as usual.

During B's lookup, B can take a stream on its own connection, and a younger
request for A can take a spare stream on A. Once DNS confirms the peer, B
competes for available credit using its original FIFO ticket. If A used the
last slot and no other slot becomes available, B can reach its original wait
deadline. A certificate failure, withdrawal or 421 before claim also preserves
the ticket and deadline. Dispatch and the waiter share one lookup per route.

If a connection opened for A returns **421 Misdirected Request** for B, the pool records the pair as soon as it receives the final headers. A can still use the healthy connection. The pool remembers up to 256 rejected connection/origin pairs. After eviction, a later independent request may encounter another 421. A request already recovering keeps its own exclusion until it finishes. [Retry policy](retry.md#what-gets-retried)

### Configuration

```rust,no_run
use aioduct::TokioClient;

// Enabled by default; disable if needed:
let client = TokioClient::builder()
    .connection_coalescing(false)
    .build()?;
```
