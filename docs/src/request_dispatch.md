# Request Dispatch Guarantees

aioduct's native clients share one request-dispatch contract across direct
requests, forwarded requests, pooled connections, retries, and proxies. This
page defines when a request may be sent again, how the outbound protocol is
selected, and which timeout owns connection establishment.

These guarantees apply to the native Tokio, smol, and compio clients. Blocking
clients inherit them from the wrapped native client. The WASI host controls pooling,
proxy routing, and protocol retries for `wasi-p2` guest requests.

## Adaptive cleartext HTTP/2

Ordinary `http://` requests default to HTTP/1.1. On native async and blocking
clients, `adaptive_h2c(true)` allows probing and `adaptive_h2c(false)` disables
it. A request setting overrides the client default. The effective preference
applies to every eligible hop, including cross-origin redirects and retries.

Use this option when you know from deployment configuration or another
out-of-band source that the targets support cleartext HTTP/2 (RFC 9113
§§3 and 3.3). This is prior knowledge with fallback, not in-band protocol
discovery. If redirect destinations are not covered by that knowledge,
restrict redirects or leave probing disabled.

```rust,no_run
# async fn example() -> Result<(), aioduct::AioductError> {
let client = aioduct::TokioClient::builder().adaptive_h2c(true).build()?;
let response = client.get("http://backend:8080/data")?.send().await?;
let legacy = client.get("http://legacy:8080/data")?
    .adaptive_h2c(false)
    .send().await?;
# Ok(())
# }
```

Without a cached result for the TCP endpoint, the client sends the HTTP/2
preface and waits for peer SETTINGS **before submitting the request**. On a fresh
probe the client must read the complete frame before the 200 ms deadline.
The time of the final byte counts, even if the request resumes later. A
probe also times out if the first result is a rejection or closure observed
at or after the deadline. A timely preface alone is not enough: if the
probe fails or the HTTP/2 driver has already stopped when the client checks
the result, it redials for HTTP/1.1 within the same connection deadline.
This can cost an extra connection, but does not replay the request body.
It is neither TLS ALPN nor the deprecated `Upgrade: h2c` handshake. The
[probe cache](connection_pool.md) is scoped to the route and endpoint;
`h2c_probe_ttl` controls retention, not whether to probe.

Reusing a prior-knowledge connection is not a new probe. The request keeps
its exchange while waiting for the complete server preface, even beyond
200 ms. Set `connect_timeout` or `timeout` to bound this wait. If the connection
closes or the preface is invalid, the unsent request can acquire another
connection without restarting the deadline or spending a retry.

For example, if `http://a.example` falls back to HTTP/1.1 and redirects to
`http://b.example`, probing stays enabled for B. A's fallback does not tell
the client which protocol B supports. A retry at B can use B's own cached
result. With probing disabled, neither origin is probed.

- Each hop uses its effective URI after redirects and HSTS. HTTPS keeps
  normal ALPN and HTTP/3 selection, even with `adaptive_h2c(false)`.
- An explicit `version(...)` or `h2c_prior_knowledge()` wins regardless of
  setter order. Prior knowledge requires HTTP/2 without adaptive fallback.
- CONNECT, Upgrade and requests selected for HTTP/1.1 by `auto_tune` do not
  probe. A selected adaptive probe over a Unix socket returns `Unsupported`
  before dialing, including when forwarding a built request.
- The client default does not affect `forward()`. Use the separate
  [forwarding option](request_forwarding.md#adaptive-h2c) for an upstream.

## HTTPS Service Binding (RFC 9460)

On direct `https://` requests with a resolver supporting `HTTPS` (`TYPE65`)
service-binding queries (such as `DnsResolver`), native Tokio, smol, compio,
and blocking clients consume `HTTPS` records by default
(`https_service_binding(true)`):

- **Warm pool preference (RFC 9460 §5.1)**: Before dialing, dispatch scans the
  planned candidates in priority order for an already-open pooled connection
  matching the candidate's transport and effective `(TargetName, port)`.
- **Three-tier address resolution**: For each candidate, dispatch tries
  Additional-section 1-RTT glue first, then authoritative `A`/`AAAA` lookups
  for `TargetName` (ignoring IP hints whenever authoritative `A`/`AAAA`
  records exist, even if filtered out by `AddressFamily`, per RFC 9460 §7.3),
  and finally randomized `ipv6hint`/`ipv4hint` fallback.
- **Origin identity preservation (RFC 9460 §9.4)**: TLS SNI, certificate
  verification, and HTTP `Host` / `:authority` always remain anchored to the
  request URI origin, never the SVCB `TargetName`. Disabling TLS SNI
  (`tls_sni(false)`) disables `HTTPS` service-binding queries.
- **Fail-closed protected DNS (RFC 9460 §3.1)**: When DNS responses are
  cryptographically protected (DoT, DoH, DoH3, DoQ, local `DnssecPolicy::Validate`, or
  DNSSEC `trust_ad`), `SERVFAIL`, transport, authentication (`DnsError::DnssecValidation`),
  or timeout failures abort the attempt instead of silently downgrading to
  plaintext `A`/`AAAA`. Plaintext UDP/TCP `TYPE65` errors fall back under
  SVCB-optional semantics (while local `DnssecValidation` errors are always
  fatal).
- **`Alt-Svc` consistency (RFC 9460 §9.3)**: Cached `Alt-Svc: h3` routes query
  the alt-authority's `HTTPS` record first, applying any compatible `TargetName`
  and `port` or rejecting the `Alt-Svc` route when the alt-authority's `HTTPS`
  ServiceMode records do not advertise `h3`.
- **Bypass and opt-out**: Proxied requests (RFC 9460 §3.2), Unix sockets,
  client-side load balancing, `force_addr`, IP-literal hosts, and `http://`
  requests bypass `HTTPS` service-binding resolution. Set
  `.https_service_binding(false)` on the client builder to opt out globally.

## Replay Safety

Body replayability and request replay eligibility are different properties:

- An empty body can be reproduced without retaining bytes.
- A buffered body can be reproduced from its stored bytes.
- A streaming body is one-shot unless the transport returns the original,
  untouched request before serialization starts.

A complete request is dispatched again only when its method and retry policy
permit another attempt, its body and aioduct-owned protocol metadata can be
reproduced, and the transport provides sufficient processing evidence. Body
replayability alone never authorizes a retry.

In particular:

- A configured retry never replaces a consumed streaming body with an empty
  body.
- A stale HTTP/1 connection that may have delivered a request does not cause an
  ambiguous non-idempotent request to be sent again.
- HTTP/2 `REFUSED_STREAM` and qualifying GOAWAY boundaries may prove that a
  stream was not processed. HTTP/3 `H3_REQUEST_REJECTED` and qualifying
  `GOAWAY` `last_stream_id` boundaries (`stream_id >= last_stream_id` before
  any `1xx` interim response) provide equivalent evidence.
- Replay preserves explicit aioduct-owned protocol metadata, including the
  protocol information needed by HTTP/2 and HTTP/3 extended CONNECT. Arbitrary
  user extensions are not cloned.

## Direct endpoint selection

When [client-side load balancing](runtime.md#endpoint-discovery-and-client-side-load-balancing)
applies, discovery precedes pool admission. With no reusable alternative,
eligible TCP candidates can race. With a warm alternative, the client first
tries the selected cold address alone. A retryable connection failure or
250 ms of stalled TCP connection establishment can return the request to a
still-eligible warm connection. The 250 ms threshold ends when TCP connects.
DNS, pool admission, dialing, TLS, protocol setup and endpoint re-selection
share the original connection deadline.

If the winning TCP connection fails during TLS or protocol setup with a
recognized transport error such as EOF or reset, the pool can select another
endpoint before the first request is claimed. It skips failed address
generations, including TCP refusals from the race. A dial cancelled because
another address won can run once more. An address that leaves DNS and
returns has a new generation. Each TLS handshake checks the original
service name. Certificate errors and ALPN mismatches end the attempt
immediately, even when another connection is warm.

For [direct HTTP/3](http3.md#endpoint-selection), each QUIC candidate uses
its own reservation. A warm sender can take over after a retryable handshake
failure. The TCP stall threshold does not cancel a QUIC handshake. A
connect timeout while queued for an automatic upgrade or during HTTP/3
setup can send the unsent request through TCP endpoint selection with a
fresh connect budget. The request and first-byte deadlines stay in force.
A DNS timeout or pool wait timeout ends the attempt. Required HTTP/3 cannot fall back to
TCP. Explicit HTTP/1.x and HTTP/2 requests skip automatic upgrades.

Forwarding uses the upstream URI for discovery, pool ownership and TLS server
identity, including with `preserve_host()`. A forwarded one-shot upload still
selects an endpoint when it requires a fresh connection. If an adaptive h2c
probe fails, HTTP/1.1 fallback redials the same address and generation.
The probe rejection alone does not count against the endpoint. A transport
failure on the new HTTP/1.1 dial, such as a refused connection, can still
trigger failover before submission. The same applies to a queued request
that follows another connection's HTTP/1.1 negotiation and must first
dial that specific endpoint.

### Endpoint selection during transport recovery

If the transport returns the original request intact or a replay is already
permitted, the pool prefers a different eligible address for the same direct
route. For example, after an HTTP/2 `REFUSED_STREAM` or an HTTP/3
`H3_REQUEST_REJECTED`, it can reuse a stream on another address or dial
that address under the usual pool limits. A single rejection does not
isolate an address. A request that requires a fresh connection still dials.

If another address cannot serve the request, the original address remains
eligible. For example, when the pool is full and a long-lived response
occupies the other endpoint, a FIFO waiter can use a free stream on the
original connection. The pool still checks DNS membership, isolation and
connection eligibility. An address removed and added again starts a new
generation. TCP and QUIC track their choices separately.

If [configured retries](retry.md#endpoint-selection-on-retry) allow a later
attempt, the pool remembers the addresses used during transport recovery
for that same request hop. A redirect or an independent request starts
with no preference. Endpoint availability never grants permission to
[replay a request](#replay-safety).

## One-Shot Bodies and Pooling

A one-shot body may start on a ready pooled HTTP/1.1 or HTTP/2 connection.
aioduct uses request-returning dispatch for both transports (`hyper`'s
`try_send_request` for HTTP/1.1 and aioduct's `H2Connection` pre-submit
recovery for HTTP/2). If the connection rejects the request before
serialization or opening a wire stream, the transport returns the exact request
and aioduct may dispatch that same request once on a fresh connection.

Once serialization is accepted, a later write or connection failure does not
make the body replayable. An ordinary one-shot HTTP/3 upload can use an
available stream on a pooled connection. If the transport returns the
request intact before accepting any bytes, the client can recover once on
a fresh connection. Forwarded streaming uploads require a fresh connection.

## Forwarding Translation

Forwarding rewrites the upstream URI and runs `on_request` before final
protocol classification. One final dispatch plan then controls all of the
following:

- origin-form versus full URI request targets;
- request version accepted by the selected encoder;
- exact or negotiable upstream protocol requirements;
- pool identity, ALPN, and connection establishment;
- ordinary requests, HTTP/1.1 upgrades, and HTTP/2 or HTTP/3 extended CONNECT;
- protocol-aware request and response header cleanup.

HTTP/1.0, HTTP/1.1, HTTP/2, and HTTP/3 ingress can be translated to HTTP/1.1,
HTTP/2, or HTTP/3 egress where the selected request mode is valid. An inbound
version is never passed unchanged to an encoder that cannot represent it.

Hop-by-hop cleanup parses every `Connection` field value and removes every
field it names. Successful upgrades preserve only their required connection
fields. When HTTP/1.1 trailer negotiation applies, aioduct regenerates the
canonical `Connection: TE` and `TE: trailers` fields; HTTP/1.0 egress strips
`TE`. HTTP/2 and HTTP/3 egress may retain only canonical `TE: trailers`; other
`TE` values remain invalid for HTTP/2 and HTTP/3.

Forwarded request bodies stay streaming. A real
`Request<hyper::body::Incoming>` is not collected merely to support retries.

## HTTP/3 Request Lifecycle

HTTP/3 sends request headers before consuming the complete body. The transport
supports data frames, an optional trailing `HEADERS` section, and the
request-stream FIN:

```text
headers -> data* -> trailers? -> FIN
```

The upload and response directions are driven concurrently. An early final
response does not itself stop the upload. After handing the response to the
caller, aioduct continues the upload in a detached supervisor until the body,
optional trailers, and FIN complete, the peer sends STOP_SENDING, the request
is canceled, or the upload fails. Producer stalls and QUIC flow-control stalls
are separate timeout conditions: body polling uses the request write timeout,
while `send_data`, `send_trailers`, and `finish` require transport progress
within that budget.

Request and response trailers are supported on HTTP/3 under the same RFC 9110
§6.5 / RFC 9114 §4.2 field rules as HTTP/2. Outgoing request trailers validate
declared `Content-Length`, forbidden/connection-specific fields, and the peer's
advertised `SETTINGS_MAX_FIELD_SECTION_SIZE` before writing the trailing
`HEADERS` frame; an invalid or oversized trailer observed before response
handoff fails `send()` (even if a final response became ready on the same
poll), while an invalid trailer emitted only after response handoff fails and
cancels the detached send stream. Incoming response trailers are decoded and
delivered as `http_body::Frame::trailers(...)` (and exposed through
`Response::into_body()` or `BodyStream::trailers()`), while malformed trailers
or trailers on contentless responses (`HEAD`, `204`, `205`, `304`) fail with
`H3_MESSAGE_ERROR`. Plain and Extended `CONNECT` tunnels over HTTP/3 are
supported as described in [HTTP/3 CONNECT and Extended CONNECT](http3.md#http3-connect-and-extended-connect-rfc-9114-44-rfc-9220).

## Proxy Route Consistency

Each wire dispatch attempt resolves one immutable proxy route before pool
lookup. The snapshot includes the effective destination port, `NO_PROXY`
decision, selected proxy or chain, resolved credentials, route identity, and
protocol policy. The same snapshot controls pooled checkout, exact request
recovery, fresh acquisition, and transparent stale fallback.

A configured retry, digest-auth retry, or redirect hop is a new wire attempt
and resolves a new snapshot. This lets a selector or credential resolver react
between attempts without allowing the pool key and actual route to disagree
within one attempt.

Implicit destination ports participate in `NO_PROXY` matching: HTTP defaults
to 80 and HTTPS defaults to 443. Explicit non-default ports remain distinct.

## Proxy Establishment

HTTP and HTTPS proxy hops establish transparent CONNECT tunnels, including the
final hop to a plain HTTP origin. HTTPS proxies negotiate HTTP/1.1 for the
textual CONNECT exchange. Genuine HTTP/2 proxy CONNECT is a separate future
transport and is not emulated by advertising H2 and writing HTTP/1.1 bytes.

Any successful 2xx CONNECT response establishes a tunnel. Informational,
redirect, client-error, and server-error responses fail. CONNECT parsing is
bounded and leaves bytes following the response header section available to
the tunneled protocol.

One absolute connection-acquisition deadline covers:

- waiting for another connection attempt and reserving pool capacity;
- DNS resolution and TCP connection;
- TLS to every HTTPS proxy;
- CONNECT or SOCKS negotiation for every hop;
- TLS to the origin inside the completed tunnel;
- adaptive h2c SETTINGS confirmation, including on a reused tunnel.

A transparent fallback from a stale pooled connection starts a new acquisition
deadline when fresh acquisition begins. Request upload and response body
timeouts remain separate from this connection deadline.

HTTP/3 proxy tunneling through CONNECT-UDP is not supported. A configured proxy
uses the documented TCP transport fallback. Standard absolute-form HTTP
forward-proxy dispatch is also separate from the transparent CONNECT mode.

## Runtime Coverage

| Runtime | Dispatch coverage |
|---------|-------------------|
| Tokio | Send path, HTTP/1.0 semantics, HTTP/1.1, HTTP/2, HTTP/3, TLS, and proxies |
| smol | Shared Send path, HTTP/1.0 semantics, HTTP/1.1, HTTP/2, HTTP/3, TLS, and proxies |
| compio | Local path, HTTP/1.0 semantics, HTTP/1.1, HTTP/2, TLS, and proxies |
| blocking | Guarantees inherited from the wrapped native client |
| wasi-p2 | Host-managed WASI HTTP transport |

Every dispatch change requires focused policy tests and a representative real
transport regression. Protocol tests assert exact origin receipt counts so a
successful retry cannot hide a duplicate side effect.
