# Connection Pool

aioduct maintains a connection pool to reuse TCP (and TLS) connections across requests to the same origin, avoiding the overhead of repeated handshakes.

## Choosing an HTTP/2 policy

For ordinary requests, the defaults share one HTTP/2 connection per route.
Choose one of these starting points. Each example is independent.

```rust,no_run
use aioduct::TokioClient;
use std::time::Duration;

// Ordinary requests. Up to 256 local exchanges share the connection.
let client = TokioClient::new();

// Bound one attempt through send(), including any time in the queue.
let client = TokioClient::builder().timeout(Duration::from_secs(30)).build()?;

// Long-lived responses such as SSE can occupy every local exchange.
// Allow up to four connections in total, opened only as needed.
let client = TokioClient::builder().pool_http2_expand_to(4).build()?;
```

The 30 seconds above is an example. By default there is no request,
connection or pool deadline for reusable HTTP/2 requests. If the first dial
stalls or long-lived exchanges occupy every slot, followers can wait until
capacity returns, the caller cancels or the pool closes. Reading an SSE body
after `send()` returns falls outside the request timeout.

## How It Works

### Pool Key

Connections are keyed by `(scheme, authority, protocol hint, proxy route,
forced transport address, effective HTTP/3 endpoint, effective TCP service-binding target)`
-- for example, `(https, api.example.com:443, Auto, direct, none, none, none)`.
Two requests share a pooled connection when all seven fields match. On the same
route, automatic HTTPS and explicit HTTP/2 requests also share a negotiated H2
sender and its connection limit. Before checking other origins for coalescing,
the pool looks for a compatible HTTP/2 connection on the requested origin, even
if the request that opened it used a different protocol hint. A same-origin hit
needs no DNS lookup for coalescing. The same ordering applies when an
opportunistic HTTP/3 attempt falls back to TCP. An HTTP/1.1 sender cannot serve
an explicit H2 request. An explicit HTTP/1.x request, including `upgrade()`, can
use an idle HTTP/1.1 sender on the automatic route. Its own dial requires
HTTP/1.1 and returns the sender to that same route.

An adaptive h2c request waits for a complete, valid server SETTINGS preface
even when it reuses a connection opened with `h2c_prior_knowledge()`. The
prior-knowledge request itself does not wait. The adaptive request holds its
exchange until confirmation, not just for the 200 ms used by a fresh probe.
Cancelling it or reaching its connection deadline releases only its exchange.
A malformed preface ends the connection. An unsent request returns to normal
admission with its original deadline; a replacement dial still needs physical
capacity. An unconfirmed sender cannot consume the adaptive upload.

After an `adaptive_h2c()` probe falls back to HTTP/1.1, the pool stores
the connection under `Auto` on the same route. A queued adaptive request
can take it directly when it becomes ready, and later adaptive requests
can reuse it from the idle pool. A retry after
`H3_VERSION_FALLBACK` can use an idle HTTP/1.1 connection negotiated under
`Auto` on the same route, including the same forced address. It returns that
connection to its original key. The proxy route component keeps direct
traffic separate from proxied traffic and separates different proxy
configurations for the same origin. The forced-address component prevents a
per-request transport override from satisfying an ordinary checkout or a
request forced to a different address. The HTTP/3 endpoint component keeps
connections to distinct Alt-Svc or RFC 9460 `HTTPS` service-binding hosts or
ports separate while preserving the origin authority used for SNI and request
semantics. Likewise, the TCP service-binding target component keeps direct
TLS-over-TCP connections opened to a distinct RFC 9460 `HTTPS` `TargetName` or
alternate `port` separate from origin-target TCP connections (both for idle
pooling and per-key physical capacity accounting) while keeping the origin
authority for TLS SNI, certificate verification, and HTTP `Host` / `:authority`
headers. Equivalent spellings of one IPv6 address share the same HTTP/3
connection and physical limit.
For example, a request to `[0:0:0:0:0:0:0:1]` can use the connection
opened for `[::1]` at the same port. Its HTTP authority retains the spelling
from the request.

### Endpoint selection

With [client-side load balancing](runtime.md#endpoint-discovery-and-client-side-load-balancing)
enabled, the native pool considers reusable connections and new dials together
for each direct request to a named origin. It counts assigned dials, exclusive
HTTP/1.1 requests and active HTTP/2 and HTTP/3 exchanges. Equal loads rotate
among eligible addresses, with a different starting point per client.

TCP and [direct HTTP/3](http3.md#endpoint-selection) share the origin's
addresses, generations and load counters. Each transport has its own physical
connection limit. A QUIC connection draining after withdrawal still counts
toward the QUIC limit until disposal. A request falling back to TCP competes
for capacity on the TCP route.

- A [configured retry](retry.md#endpoint-selection-on-retry) prefers an
  untried address among peers that can serve the request. It follows the
  same FIFO order, connection limits and stream limits as other requests.
- The default allows one reusable HTTP/2 connection per address.
  `pool_http2_expand_to(n)` applies separately to each address.
  `pool_max_connections_per_key(n)` still caps the whole route, including
  addresses that are draining. With two backends, expansion to two and a
  physical cap of three, at most three connections can coexist.
- The idle limit is shared within a pool key. When enough warm addresses
  fill it, an idle one wins a tie with a cold address. Busy backends can
  still cause new dials. For low-rate traffic across all backends, set
  `pool_max_idle_connections_per_key` at least as high as the address count.
  Zero disables idle retention and keeps all addresses in rotation.
- A DNS withdrawal stops new claims. A previously claimed request may still
  reach that peer and an open response can finish there. Re-adding the same
  address starts a new generation with its own connections and h2c probe
  results. Managed connections cannot serve another origin or borrow its
  connections.

### Tracing endpoint selection

Use the [request lifecycle observer](api_reference.md#request-lifecycle-observer)
to follow one request through endpoint selection. Return
`Interest::CONNECTION_ACQUISITION | Interest::ATTEMPT` from `Observer::begin`
and `Interest::CONNECTION_ESTABLISHMENT` from `begin_connection`.

1. Match the two `DialLinked` events by `dial`. The request event carries
   the HTTP attempt number. The connection observation groups every TCP or
   QUIC candidate in that race, including failures and cancellations. Its
   `ConnectAttempt.sequence` is local to the race.
2. `ConnectAttemptSucceeded` reports transport success. A candidate can
   lose eligibility before `ConnectAttemptSelected` identifies the winner.
   TLS or protocol setup can still fail. Another race can then start under
   the same HTTP attempt.
3. `Established` assigns a physical `connection`. Match it to
   `ConnectionAcquired` on each request that claims the connection or one
   of its streams. The claim carries the actual `endpoint` and `reused`
   flag. A cold dial can give way to a warm sender after a pool miss.
   That race has no selected candidate. A claim alone cannot prove that
   the peer received the request.
4. Match `RetryScheduled.attempt` to the previous claim and
   `next_attempt` to the next `Started` event within the same request.
   A 503 can cause an HTTP retry. A failed dial before submission keeps
   the current attempt number. An intact request returned before sending
   can also have multiple acquisitions under one attempt.

For example, if A wins TCP but fails TLS and B serves the request, both
races link to attempt 1. Only B has a claim. A subsequent request that
reuses B reports the same connection and endpoint without another dial.

The request can subscribe to acquisition alone to see the claimed endpoint.
Unmanaged routes report `endpoint: None`. Compare address and generation
together within a client and origin. Keep addresses, generations and opaque
associations in traces and out of metric labels. These events leave
`pool_stats()` unchanged.

### Monitoring endpoint health

A service can return 200 on every request while the resolver keeps returning
SERVFAIL. Use the [client observer](api_reference.md#endpoint-and-connection-observations)
to detect the outage. One subscription covers every managed origin, including
refreshes with no waiting request. Clones and blocking wrappers share it.

| Event | When it fires |
| --- | --- |
| `RefreshFailed` | The initial lookup or a refresh fails for A or AAAA. Each family reports its own `EndpointDiscoveryErrorKind`. Repeated failures of the same class are silent until recovery or a change of class. |
| `RefreshRecovered` | The failed family receives a confirmed answer, including a confirmed empty result. The other family may still be pending. |
| `MemberAdded`, `MemberRemoved` | A generation enters or leaves the published view. Renewing or reordering the addresses produces no membership changes. |
| `StaleStarted` | The first claim of a connection or stream after all confirmations for that generation expire. Expiry, queueing, and starting a dial alone produce no event. |
| `FreshAgain` | A member used while stale has a fresh confirmation again. An A record or a mapped AAAA record can supply it. |
| `Isolated`, `Recovered` | TCP or QUIC enters [passive isolation](#passive-endpoint-isolation) or successfully recovers. Cooldown expiry, cancelled probes and failed probes do not report recovery. |

For each published view, sequence numbers follow the previous view's order
for removals, then the new view's order for additions and freshness recoveries.
The pool uses the same instant to check the admission cutoff and decide
whether a claim used a stale address.

Removal ends stale use and isolation for that generation without reporting a
recovery. Draining requests may still finish on the removed connection.
For alerts, count changes by event kind, family, error class or transport.
Keep origin, address and generation in diagnostic logs. These events do not
change the [pool counters](#diagnostics) or trigger additional DNS queries.

### Passive endpoint isolation

With client-side load balancing enabled, the pool tracks connection failures
per origin, address generation and transport. HTTP/1 and HTTP/2 share TCP
health. QUIC has its own history. Renewing DNS permissions preserves that
history. Removing an address and adding it again starts with a clean record.

Two consecutive transport failures during connection setup isolate the address.
Examples include a refused connection, a reset during TLS, a TCP connect
still pending after 250 ms when another candidate wins, and a connect timeout
during a dial or handshake. A server identity verification failure isolates
the address immediately and returns the original error to that request.
A shorter request or first-byte deadline, cancellation, pool contention,
GOAWAY and HTTP response status codes do not count as setup failures.

For [TCP handshake failover](request_dispatch.md#direct-endpoint-selection),
the pool releases the failed candidate's provisional request load and waits
for that connection's I/O and tasks to finish. This wait uses the remaining
acquisition budget even with zero pool wait or a spare physical slot.
Unconfirmed disposal stops failover. Once disposal is confirmed, the request
re-enters normal admission with the current endpoint list. It can reuse a
warm connection or dial a new address, subject to the same FIFO, waiter
limit and physical cap as other arrivals.

Isolation stops new claims and drains cached connections. Already claimed
requests can finish. Physical slots remain charged through disposal.
When every eligible address is cooling down, the pool returns
`NoAvailableEndpoints` with `NoEndpointsReason::AllIsolated`, including
when the pool rechecks membership after a setup failure. If eligible
addresses remain but this acquisition has already exhausted them, it
returns the setup error with the peer address. If DNS withdrawal used
the last permitted redial without a socket failure, the request gets
an I/O error of kind `AddrNotAvailable`. The endpoint remains eligible
for later requests.

After 250 ms, a request can try a fresh connection. A failed recovery extends
the next cooldown to 500 ms, then 1 s, 2 s, 4 s and finally 5 s. Successful
protocol setup and the first claim reset the failure history. Recovery needs
a current discovery permission and can proceed during a DNS outage within
[`max_stale`](runtime.md#shared-refresh-lifecycle).

When all addresses are isolated, one request tries the earliest due address.
Concurrent callers join that attempt within their own deadlines and the
shared `pool_max_waiters` limit. If the caller making the connection cancels,
the next eligible waiter can take its place. An explicit zero pool wait
returns `AllIsolated` immediately while that attempt is in progress.

### Lifecycle

1. **Checkout**: When a request is made, the pool checks for an existing idle connection to the target pool key. It uses LIFO ordering (most recently returned first) to prefer the freshest connections. Each candidate is checked for readiness and maximum lifetime — if a connection is stale, closed, too old, or saturated by the active stream cap, it's skipped or discarded and the next one is tried.
2. **Reserve** a physical slot before creating a socket. Each Happy Eyeballs or adaptive-fallback candidate holds its own slot until disposal. A later candidate can wait for a slot while other candidates continue. The [waiting policy](#waiting-for-a-connection-or-exchange) determines what happens when the first reservation cannot proceed.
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

`pool_http2_expand_to(n)` sets the total number of HTTP/2 connections accepting
new requests on an ordinary route or on each [managed address](#endpoint-selection).
The default is one. If the final value is zero,
`build()` returns
`AioductError::ZeroLimit { field: "pool_http2_expand_to" }`.
Concurrent requests share the first negotiation. The initiating request takes
the first local exchange, then queued requests receive the remaining capacity
in FIFO order. If HTTPS negotiates HTTP/1.1 or an adaptive h2c probe falls
back to HTTP/1.1, direct followers that resolve only to that same peer can
dial HTTP/1.1 in parallel up to the physical cap. A different address or an
address race still requires protocol selection for the actual peer. A proxy's
address alone does not identify the tunnel target. A failed or cancelled h2c
fallback does not establish HTTP/1.1 support. If setup fails or is cancelled,
only the oldest eligible follower takes over.

With expansion enabled, the pool starts one additional negotiation when demand
remains and every eligible H2 connection has exhausted its local exchanges.
It checks demand and capacity again after each negotiation. If a local slot
opens before a queued request claims its dial, the request reuses that slot.
Waiting for the peer's stream credit alone never starts an expansion.
After GOAWAY, the pool can replace the old connection while its streams
finish. The old connection keeps its physical slot until disposal, so a
physical cap of one delays replacement.
Increasing the physical cap alone never enables expansion. At the HTTP/2
limit, a fresh connection can replace an idle sender. If all senders are
busy, the new connection serves only the request that required a fresh dial.

[RFC 9113 §9.1](https://www.rfc-editor.org/rfc/rfc9113#section-9.1) recommends
one HTTP/2 connection per host and port. Opt in to extra connections when
long-lived exchanges would otherwise block unrelated requests. Each additional
connection costs another handshake and competes for network capacity.

`pool_max_idle_connections_per_key(n)` controls how many idle handles are retained per pool key after requests complete. It does not limit the number of in-flight requests by itself.

`pool_max_connections_per_key(n)` covers every live native TCP candidate for the same origin, proxy route, forced address, and effective service-binding target across protocol hints. A candidate stays charged while dialing, during setup, while idle or in use, and through disposal. A failed or losing candidate releases its slot after the connector confirms disposal and protocol tasks finish. With one slot, a second address waits for the first candidate's cleanup. Direct QUIC candidates also count individually under their effective HTTP/3 endpoint. A value of `0` disables the physical cap.

`pool_max_in_flight_requests_per_connection(n)` limits local exchanges on native TCP H2 and direct H3 connections, including their first request. By default, the established protocol selects the limit, 256 for H2 and 1,024 for H3. An explicit positive `usize` applies to both, including after protocol fallback. If the final value is zero, `build()` returns `AioductError::ZeroLimit { field }`. Omit the setting to use the protocol defaults. An adaptive h2c probe that establishes H2 uses the H2 limit. The limit applies even with zero pool wait or unlimited physical connections. The same local exchange budget applies to HTTP/2 over a Unix socket.

### Waiting for a connection or exchange

For reusable H2 requests, the same waiting policy covers a shared negotiation,
a local exchange and a physical dial slot. It applies with or without a
physical cap, including explicit H2, automatic HTTPS and h2c prior knowledge.

| `pool_connection_wait_timeout` | HTTP/2 behavior when immediate admission is unavailable |
| --- | --- |
| Omitted | Wait in FIFO order with no separate pool deadline. |
| `Duration::ZERO` | Fail immediately. A permitted expansion can still start immediately. |
| Positive duration | Wait up to this long, then return `AioductError::PoolWaitTimeout`. |

With zero wait, a full physical cap yields
[`PoolLimitKind::MaxConnectionsPerKey`][pool-limit]. If the H2 policy blocks
admission with spare physical capacity, the error is `PoolLimitKind::Http2Busy`.
When an assigned sender is withdrawn before claim, the request keeps its
ticket and original deadline. Cancelling a follower leaves setup running.

Apart from [joining a recovery](#passive-endpoint-isolation), HTTP/1 and
direct HTTP/3 queue only with a finite physical cap and a positive wait. When every physical slot is committed to HTTP/1.1, including any
HTTP/1.1-only dials still in progress (such as a redial after a rejected
h2c probe), automatic HTTPS and adaptive h2c
requests follow this HTTP/1.1 policy. If no compatible connection is ready
and the wait is omitted or zero, they return `PoolLimitKind::MaxConnectionsPerKey`
instead of waiting for a response body to finish. This also applies to
requests already waiting for negotiation when the last slot becomes HTTP/1.1.

A request requiring a fresh connection can only claim a dial.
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
Immediately available resources can be claimed without a ticket.

The [discovery driver](runtime.md#shared-refresh-lifecycle) uses
the same limit. A request starting a shared lookup needs no ticket. Each
follower waiting for an initial lookup or a required refresh counts in
`pool_stats().waiters` and in the row for its origin. The ticket expires at
the caller's deadline, even if the caller is paused. Completion or cancellation
also releases the ticket before the request can enter the transport queue.
Requests with an eligible address skip this wait.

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

**Migration.** Previously, omitting the wait could fail immediately at the
physical cap or open another H2 connection with spare capacity. Explicitly
set zero to fail fast. Set `pool_http2_expand_to(n)` to allow more connections
on saturation. There is no longer an implicit retry dial after roughly a
second of waiting for setup.

### HTTP/2 Multiplexing

On each pooled native TCP H2 connection, aioduct reserves the first exchange
before publishing the sender. Each subsequent checkout also reserves an
exchange before submitting to the HTTP/2 driver. The default is 256 local exchanges on
Tokio, smol and Compio. The HTTP/2 engine also enforces the peer's
`SETTINGS_MAX_CONCURRENT_STREAMS` and its connection and stream flow-control
windows. During concurrent uploads, a buffered request body can span several
DATA frames as credit becomes available. [Stream concurrency](https://www.rfc-editor.org/rfc/rfc9113#section-5.1.2) · [Flow control](https://www.rfc-editor.org/rfc/rfc9113#section-5.2.1)

An ordinary exchange releases its slot once the response has finished and
the upload body and any buffered upload DATA have been flushed to the
transport. A single-stream rejection cleanly retired on a healthy connection
(such as invalid local headers, oversized response headers, a stream-local
protocol rejection, or an isolated upload body error) also releases its slot;
peer `RST_STREAM` resets retain their charge until the connection drains. A
CONNECT tunnel claimed with `response.upgrade().await?` holds the slot through
`Upgraded::into_inner()`; shutting down and draining both halves cleanly
releases the slot so the pooled connection stays reusable, whereas dropping an
active tunnel early resets the stream and leaves the slot charged.

If a submitted exchange is abandoned before completion can be established,
its slot stays charged. Other exchanges, including a live SSE response, can
keep using the connection. Once the last live exchange ends, a connection
with outstanding abandoned slots is retired.

A peer's `RST_STREAM(REFUSED_STREAM)` allows one transport replay of an
empty or reproducible request, including a POST. The retry joins normal
pool admission with the original request deadline. With a live SSE and
room for another exchange, the peer can receive the retry on a new stream
of the same connection. With client-side load balancing, [transport
recovery](request_dispatch.md#endpoint-selection-during-transport-recovery)
prefers a different eligible address. The refused exchange retains its charge. A full
connection, a connection in GOAWAY, or existing waiters can therefore
change where or when the retry runs. A second refusal or a consumed
one-shot upload returns the peer error. [RFC 9113 §5.4.2](https://www.rfc-editor.org/rfc/rfc9113#section-5.4.2) · [§8.7](https://www.rfc-editor.org/rfc/rfc9113#section-8.7)

A connection-wide GOAWAY withdraws the sender and records the peer's
`last_stream_id` (`HttpProtocolError::h2_last_stream_id()`). Streams with
`stream_id > last_stream_id` are provably unprocessed under RFC 9113 §6.8 and
qualify for one transparent replay of any empty or reproducible request
(including POST), clearing the armed first-byte deadline. Streams with
`stream_id <= last_stream_id` may continue to completion on a graceful
`NO_ERROR` GOAWAY; if the connection terminates with an error or closes before
they finish, transparent recovery requires an idempotent method and a
reproducible body, retaining any running first-byte deadline. An ordinary POST
whose stream might have been processed (`stream_id <= last_stream_id`) returns
the transport error.
[RFC 9113 §6.8](https://www.rfc-editor.org/rfc/rfc9113#section-6.8)

If a pooled HTTP/2 sender returns the original request before opening a wire
stream (including requests queued while waiting for peer
`SETTINGS_MAX_CONCURRENT_STREAMS` capacity when GOAWAY arrives), aioduct
withdraws that sender and acquires an eligible connection once more.
This also works for a one-shot POST with configured retries disabled. A
replacement carrying an SSE can serve the upload on a spare stream. If it
must wait, the upload joins the FIFO tail with its original request deadline
and any first-byte deadline already running. This also lets an already-authorized
replay proceed when returned intact before submission. A second returned
request ends recovery.
[RFC 9113 §6.8](https://www.rfc-editor.org/rfc/rfc9113#section-6.8)

### HTTP/3 (QUIC) Pooling

When the `http3` feature is enabled with the rustls backend and one rustls provider, QUIC connections are pooled alongside TCP connections. Like HTTP/2, HTTP/3 multiplexes streams over a single connection, so a pooled QUIC connection can serve multiple sequential requests to the same origin without re-establishing the handshake. TCP and QUIC candidates retain the same origin identity but are segregated by the full pool key, including protocol hint and any forced transport endpoint.

H3 defaults to 1,024 local exchanges per connection. Aioduct reserves the first request's slot before making the connection available
to other callers. Cancelling before QUIC opens a stream returns that slot.
Once a stream opens, the current QUIC pool accounting tracks total opened
requests per connection rather than reclaiming finished slots. A finite limit of `n` therefore allows at most `n` opened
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
pooled connection starts draining before QUIC accepts any request bytes,
aioduct can send the original headers and unread body on a fresh connection.
If capacity is full after that first checkout, the recovered request joins
the FIFO behind callers already waiting. Its total deadline still applies.
Forwarded requests with streaming bodies keep their fresh-connection policy.

## Configuration

To bound only time spent waiting in the pool, set
`.pool_connection_wait_timeout(Duration::from_secs(5))`. A request admitted
after four seconds can still use its remaining request and connection budgets
for DNS and transport setup.

### Options

| Option                                    | Default   | Description                                          |
|-------------------------------------------|-----------|------------------------------------------------------|
| `pool_idle_timeout`                       | 90s       | How long an idle connection is kept before eviction   |
| `pool_max_lifetime`                       | none      | Maximum connection age before it stops being reused   |
| `pool_max_idle_connections_per_key`                  | 10        | Maximum idle connections per full pool key            |
| `pool_max_connections_per_key`                | unlimited | Maximum live native TCP or direct QUIC candidates and transports per capacity key (0 disables the cap) |
| `pool_http2_expand_to` | 1 | Total eligible HTTP/2 connections per route or per managed address, including the first |
| `pool_connection_wait_timeout` | Unset | H2 waits without a separate deadline. H1 and H3 fail fast by default. |
| `pool_max_waiters`                        | 256       | Maximum queued and assigned, unclaimed waiters across the pool |
| `pool_max_in_flight_requests_per_connection`  | H2 256, H3 1,024 | Charged local exchanges per connection. An explicit value applies to both protocols. |

[pool-limit]: https://docs.rs/aioduct/latest/aioduct/enum.PoolLimitKind.html

Tokio, smol, compio, and blocking clients use this native pool. The WASI
host manages connection pooling and DNS reuse for guest requests.

## Connection Health

On checkout, the pool verifies each candidate connection is still ready: Hyper's `SendRequest::is_ready()` for HTTP/1.1, aioduct's `H2Control::is_accepting()` for HTTP/2, and the QUIC/H3 connection state for HTTP/3. If a connection has been closed or is draining (e.g., due to keep-alive timeout or `GOAWAY`), it is discarded and the next pooled connection is tried. If no ready connection is found, a new one is established.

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
| `checkout_coalesced_hits`      | `u64`            | Checkouts reused via SAN-based coalescing                               |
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
| `waiters` | `usize` | Queued and assigned tickets awaiting claim, plus unexpired discovery followers |
| `hosts` | `Vec<PoolHostStats>` | The same five gauges per pool key, with scheme, authority, protocol hint and opaque route label |

A live multiplexed connection can have both spare capacity and several charged requests. Reaching its exchange limit makes it temporarily unavailable. Draining begins when it stops accepting future exchanges. A completed H3 response can still occupy an exchange slot until its physical connection retires. An HTTP/1 upgrade ends the HTTP exchange and keeps its physical slot occupied for the tunnel.

When aioduct reads a complete HTTP/2 GOAWAY frame, the connection counts as
draining and the pool rechecks queued requests, even if every local exchange
is occupied. Streams the peer already accepted (`stream_id <= last_stream_id`)
can finish on a graceful `NO_ERROR` shutdown, while streams strictly above
`last_stream_id` are immediately marked provably unprocessed. The old
connection keeps its physical slot until disposal. Other connections for the
same origin retain their reservations. [RFC 9113 §6.8](https://www.rfc-editor.org/rfc/rfc9113#section-6.8)

Coalesced exchanges count against the physical owner's row. A waiter counts against its requested key until claim. An alternate DNS address being considered for a dial counts when it obtains its own reservation. The WASI host manages guest connections.

The CLI surfaces these stats directly: `aioduct http -v` shows a pool summary, and `aioduct download` reports pool counters and inventory alongside its progress output.

## Connection Coalescing

Native clients (`TokioClient`, `SmolClient`, and `CompioClient`, including their blocking wrappers) can reuse a direct HTTP/2 or HTTP/3 connection for another HTTPS origin. This is enabled by default. The pool tries the target's own connection first.

For cross-origin checkout, the pool finds candidates by DNS or IP subject alternative name (SAN). The target must resolve to the connected IP address and port. Aioduct then verifies the stored peer chain for the target hostname or IP, using the connection's managed rustls WebPKI verifier, trust roots, revocation policy and current time. Verification runs outside the pool lock. Before assigning a stream, the pool rechecks that the same connection is eligible and has capacity. The physical connection and its streams remain charged to its original owner. [RFC 9113 §9.1.1](https://www.rfc-editor.org/rfc/rfc9113#section-9.1.1) · [RFC 9114 §3.3](https://www.rfc-editor.org/rfc/rfc9114#section-3.3)

HTTP/3 additionally requires compatible direct or Alt-Svc routes and a matching UDP endpoint. Requests with a proxy or a forced address, and connectors with an opaque verifier, disabled verification, or a client mTLS identity (`.identity(...)` / `RustlsConnector::with_identity*`), use exact-origin pooling (RFC 9001 §4.4, RFC 9114 §3.3). Passing a configuration to `RustlsConnector::new` or calling `config_mut()` also selects exact-origin pooling.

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

If a connection opened for A returns **421 Misdirected Request** for B, the pool records the pair as soon as it receives the final headers. A can still use the healthy connection. If B selected an [advertised HTTP/3 service](http3.md#alt-svc-protocol-upgrade), the client also removes that service from B's cache. The pool remembers up to 256 rejected connection/origin pairs. After eviction, a later independent request may encounter another 421. A request already recovering keeps its own exclusion until it finishes. [Retry policy](retry.md#what-gets-retried)

### Configuration

```rust,no_run
use aioduct::TokioClient;

// Enabled by default; disable if needed:
let client = TokioClient::builder()
    .connection_coalescing(false)
    .build()?;
```
