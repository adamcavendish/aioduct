# Runtime and Connector Traits

aioduct is runtime-agnostic. The runtime and connector traits define the minimal interfaces that an async runtime and its networking layer must provide.

## Runtime Trait Hierarchy

The runtime system uses one shared completion trait with separate Send-capable
and thread-local execution traits:

```rust
pub trait RuntimeCompletion: 'static {
    type Mode: aioduct::ExecutionMode;
    type Sleep: Future<Output = ()>;

    fn now() -> aioduct::MonoTime;
    fn system_time() -> std::time::SystemTime;
    fn sleep(duration: Duration) -> Self::Sleep;
    fn sleep_until(deadline: aioduct::MonoTime) -> Self::Sleep;
    // Provided by the trait. Custom runtimes may override it.
    fn default_resolver() -> Option<std::sync::Arc<dyn aioduct::Resolve>>;
    fn block_on<F: Future>(future: F) -> Result<F::Output, aioduct::AioductError>;
}

pub trait RuntimePoll: RuntimeCompletion<Mode = aioduct::SendMode, Sleep: Send> + Send + Sync {
    fn spawn_send<F>(future: F)
    where
        F: Future<Output = ()> + Send + 'static;
}

pub trait RuntimeLocal: RuntimeCompletion {
    fn spawn_local<F>(future: F)
    where
        F: Future<Output = ()> + 'static;
}
```

### RuntimeCompletion (Base)

The foundation trait. It associates the runtime with an `ExecutionMode`
(`SendMode` for poll-based runtimes such as `TokioRuntime` and `SmolRuntime`;
`LocalMode` for thread-local completion runtimes such as `CompioRuntime`),
requires a single coherent monotonic clock contract over `MonoTime` (`now`,
`sleep`, and `sleep_until`) plus an explicit UTC wall-clock source
(`system_time`) — all required with no default implementations so custom or
virtual-clock runtimes never leak ambient `std::time::Instant::now()` or
`std::time::SystemTime::now()` into drivers or policy stores — and provides
`block_on` to drive a future to completion on a new runtime instance. Runtime
construction can fail, so `block_on` returns `Result`. Every native runtime
implements this trait.

### Native DNS resolution

For ordinary requests, native clients use their runtime's `default_resolver()`,
including blocking clients. Enabling another runtime feature leaves that
selection unchanged. Tokio uses
`tokio::net::lookup_host`, smol uses `smol::net::resolve`, and compio runs the
OS lookup through `compio_runtime::spawn_blocking`.

A matching `.resolve()` or `.resolve_to_addrs()` entry takes priority. For
other names, `.resolver(...)` replaces the runtime default. A lookup error
from a custom resolver propagates to the caller. Use `FallbackResolver` to
opt into a second lookup. IP literals and requests with `.force_addr()`
bypass hostname resolution.

`SystemResolver` is now a distinct type. It works on any native executor,
including inside `StaticResolver` and `FallbackResolver`. Its `resolve` method
submits OS lookups to the shared worker pool of the `blocking` crate. Custom
runtimes inherit this resolver when a native runtime feature is enabled and can
override `default_resolver()` to supply their own adapter or return `None`.

### Unified `Resolve` trait and execution plans

Hostname resolution, endpoint discovery, and RFC 9460 SVCB / HTTPS
service-binding lookups share a single object-safe `Resolve` trait
(`Send + Sync + 'static`):

```rust,ignore
pub trait Resolve: Send + Sync + 'static {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan;

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        EndpointPlan::unsupported()
    }

    fn resolve_service_binding(&self, query: ServiceBindingQuery) -> ServiceBindingPlan {
        ServiceBindingPlan::unsupported()
    }
}
```

- **`ResolveRequest`** carries `host`, `port`, `address_family`, and an
  optional relative `timeout` (`Duration`). Construct one with
  `ResolveRequest::new(host, port)` and refine it with `.with_address_family(...)`
  or `.with_timeout(...)`.
- **`EndpointQuery`** carries `host`, `port`, `address_family`, `selection`,
  and an optional relative `timeout` (`Duration`), with a symmetric
  `.with_timeout(...)` builder method.
- **`ServiceBindingQuery`** carries `host`, optional `port`, `scheme`
  (`ServiceBindingScheme::Https` or `ServiceBindingScheme::Svcb`), and an
  optional relative `timeout` (`Duration`). Construct one with
  `ServiceBindingQuery::https(host, port)` or
  `ServiceBindingQuery::svcb(scheme, host)` (with `.with_port(...)`,
  `.with_default_port(...)`, and `.with_timeout(...)`). Timeouts on plans and
  queries anchor lazily on first poll against the driving runtime's clock, and
  `EndpointAnswer` / `ServiceBindingAnswer` carry relative remaining `ttl`
  (`Option<Duration>`).
- **`ResolvePlan`**, **`EndpointPlan`**, and **`ServiceBindingPlan`** are
  `Send` execution plans rather than runtime-bound futures or streams. Custom
  resolvers return `ResolvePlan::ready`, `ResolvePlan::from_future`,
  `EndpointPlan::from_stream`, `EndpointPlan::from_answers`,
  `ServiceBindingPlan::ready`, or `ServiceBindingPlan::from_future`. Built-in
  combinators (`StaticResolver`, `FallbackResolver`) preserve plan structure so
  built-in and custom DNS resolvers (such as `DnsResolver`) can run on
  any `RuntimeCompletion` runtime (`TokioRuntime`, `SmolRuntime`,
  `CompioRuntime`, or a custom runtime) without splitting `Resolve` into
  separate `Send` and `Local` traits.
- Drive plans on a chosen runtime with `ResolvePlan::drive::<R>()` (returning
  `ResolvePlanFuture<R>`), `EndpointPlan::drive::<R>()` (returning
  `EndpointPlanStream<R>`), or `ServiceBindingPlan::drive::<R>()` (returning
  `ServiceBindingPlanFuture<R>`). All three types carry `R::Mode` internally,
  implementing `Send` whenever `R::Mode = SendMode` and `R::Sleep: Send`
  (`TokioRuntime`, `SmolRuntime`) while staying `!Send` for `LocalMode`
  runtimes (`CompioRuntime`).
- Any async closure `Fn(ResolveRequest) -> Fut + Send + Sync + 'static` where
  `Fut: Future<Output = Result<Vec<SocketAddr>, AioductError>> + Send + 'static`
  implements `Resolve` automatically (without manual `Box::pin`), inheriting
  the default `Unsupported` behavior for `resolve_endpoints` and
  `resolve_service_binding`.

### Built-in DNS resolver

Enable the `dns` feature for a runtime-agnostic DNS resolver
(`DnsResolver<D = SystemClock>`, configured via `DnsResolverBuilder`) whose
default `DnsResolver<SystemClock>` implements `Resolve::resolve`,
`Resolve::resolve_endpoints`, and `Resolve::resolve_service_binding` across
`TokioRuntime`, `SmolRuntime`, `CompioRuntime`, and custom `RuntimeCompletion`
runtimes (including synchronous callers via `RuntimeCompletion::block_on` and
`blocking` clients for ordinary hostname resolution), and whose runtime-bound
`DnsResolver<R>` anchors cache TTLs, server backoff, OS config reload
throttling, and mDNS interface caching to runtime `R`'s clock without pulling
in Tokio:

- **RFC 9460 SVCB / HTTPS service-binding resolution**: `DnsResolver::resolve_service_binding`
  supports `HTTPS` (`TYPE65`, RFC 9460 §9.1 Port Prefix Naming: bare hostname
  for port `443`, `_<port>._https.<host>` otherwise) and generic `SVCB`
  (`TYPE64`, RFC 9460 §2.3 / RFC 9461 §3 `_<scheme>.<host>` and
  `_<port>._<scheme>.<host>`), rejecting generic `SVCB` queries for `"http"` /
  `"https"` per RFC 9460 §9. It follows mixed `CNAME` and `AliasMode` chains
  (bounded at 8 cumulative hops with loop detection and authority-endpoint
  fallback per RFC 9460 §3.1), preserves `alias_target` for SVCB-optional
  clients (RFC 9460 §3), sorts `ServiceMode` endpoints by ascending
  `SvcPriority` with random tie shuffling (RFC 9460 §2.4.1), resolves
  `TargetName = "."` to the record owner (RFC 9460 §2.5.2), atomically stages
  and caches reachable Additional-section `SVCB`/`HTTPS`/`CNAME`/`A`/`AAAA`
  records in 1 RTT while enforcing RFC 2181 §5.4.1 rank and initiating-origin
  isolation so unauthenticated Additional data never poisons unrelated domains
  or ordinary `resolve` / `resolve_endpoints` answers and never overwrites or
  evicts retained Answer-rank cache entries, and short-circuits IP literals,
  `.localhost.`, `/etc/hosts` overrides, and `.onion.` with zero wire traffic.
  `SystemResolver` inherits the default `Unsupported` response;
  `StaticResolver` returns an empty answer for overridden hosts and delegates
  unmatched hosts; `FallbackResolver` falls back on errors (preserving a
  non-`Unsupported` primary error when the fallback returns `Unsupported`, and
  with `rustls` enabled preserving a primary failure on a cryptographically
  protected DNS route over a fallback's empty answer or unprotected failure per
  RFC 9460 §3.1).
- **Automatic `HttpEngine` `HTTPS` service-binding consumption**: Enabled by
  default (`HttpEngineBuilder::https_service_binding(true)`) across
  `TokioClient`, `SmolClient`, `CompioClient`, `Blocking*Client`, and custom
  `RuntimeCompletion` runtimes whenever the configured resolver supports
  `Resolve::resolve_service_binding` (such as `DnsResolver` or a custom
  resolver). On direct `https://` requests, the engine consumes `TargetName`,
  `port`, `alpn`, `no-default-alpn`, `AliasMode` fallback targets, 1-RTT
  Additional-section glue, and randomized `ipv4hint`/`ipv6hint` fallback
  (ignored whenever authoritative `A`/`AAAA` or Additional records exist, even
  if filtered out by `AddressFamily`, per RFC 9460 §7.3),
  prefers consistent warm pooled connections before dialing (RFC 9460 §5.1),
  and reconciles cached HTTP/3 `Alt-Svc` authorities against their `HTTPS`
  records (RFC 9460 §9.3) while keeping TLS SNI, certificate validation, and
  HTTP `Host`/`:authority` anchored to the request origin (RFC 9460 §9.4).
  Set `.https_service_binding(false)` to disable `HTTPS` record queries (for
  example behind legacy recursive resolvers that mishandle `TYPE65`). Plain
  `http://` requests are never implicitly upgraded; proxied requests
  (RFC 9460 §3.2), requests with `.tls_sni(false)` (RFC 9460 §9.4), IP
  literals, Unix sockets, `force_addr`, and client-side load balancing bypass
  service-binding queries automatically.

- Configure a client with `.dns(config)` (using `DnsConfig`, `NameServer`,
  `DomainRoute`, `LookupSource`, `MdnsPolicy`, `AddressSelectionPolicy`, and —
  with the `dnssec` feature — `DnssecPolicy` and `DnssecTrustAnchor` from
  `aioduct::dns`), `.dns_from_system()?` to load the host resolver
  configuration, `.dns_resolver(DnsResolver<R>)` to share a runtime-bound
  resolver created with `DnsResolver::builder()...build_for_runtime::<R>()?`,
  or `.resolver(DnsResolver<SystemClock>)` for cross-runtime sharing.
- Opt into end-to-end client-side DNSSEC validation (`dnssec` feature with either
  `rustls-ring` or `rustls-aws-lc-rs`, no `rustls` required for UDP/TCP) via
  `DnsConfig::with_dnssec(DnssecPolicy::Validate)` (defaults to
  `DnssecPolicy::Disabled`). By default validation anchors at the built-in IANA
  Root Zone Trust Anchors (KSK-2017 `20326` and KSK-2024 `38696`), or custom
  anchors can be supplied via `DnsConfig::with_dnssec_trust_anchors(...)`
  (`DnssecTrustAnchor::{iana_root, from_ds, from_dnskey}`). When enabled on
  non-mDNS routes, `DnsResolver` forces EDNS0 `DO=1` and `CD=1` with `AD=0`,
  suppresses EDNS0 downgrade retries, runs local RFC 4035/5155/6840 validation
  using `RuntimeCompletion::system_time()` (`wall_now`), caches verified zone
  trust per `(CacheScope, class, zone)` in a bounded LRU (cleared on cache
  clear and topology reload), clamps answer TTLs to RRSIG
  remaining lifetimes, fails over across configured servers on `Bogus`
  responses before failing closed with
  `DnsError::DnssecValidation(DnssecValidationKind)` (never serving stale or
  poisoning the cache), overrides upstream `AD` bits with the local
  `Secure`/`Insecure` verdict, skips unvalidated Additional-section SVCB/HTTPS
  chaining and glue, and treats `DnssecPolicy::Validate` routes as
  cryptographically protected under RFC 9460 §3.1. `/etc/hosts`, IP literals,
  `.localhost.`, `.onion.`, and mDNS (`.local.`) bypass DNSSEC validation.
- Opt into Multicast DNS (RFC 6762) with `DnsConfig::with_mdns(MdnsPolicy::Rfc6762)`
  (defaults to `MdnsPolicy::Disabled`, including on `DnsConfig::from_system()`
  and `DnsResolver::from_system()`, so Kubernetes `*.svc.cluster.local.` and
  enterprise unicast `.local` zones are never hijacked). When enabled, queries
  for `.local.` and link-local reverse domains (`254.169.in-addr.arpa.` and
  `[89ab].e.f.ip6.arpa.`) use RFC 6762 §5.1 / §6.7 one-shot queries from
  ephemeral non-5353 UDP ports across active IPv4 (`224.0.0.251:5353`) and IPv6
  (`[ff02::fb]:5353`) multicast interfaces with RFC 6762 §11 local-link
  source-address verification, IP TTL / hop limit 255, RFC 6762 §6.1 NSEC
  negative-response handling, 10-second legacy-unicast TTL clamping, IPv6
  link-local `scope_id` propagation, and RFC 6762 §21 search-list protection
  (multi-label relative names never append `.local.`). Explicit `DomainRoute`
  rules always override mDNS, and mDNS queries never leak to configured unicast
  upstream servers or inherit global `trust_ad` / encrypted-DNS protection.
- By default (`DnsConfig::with_address_selection(true)`), `DnsResolver` applies
  RFC 6724 §6 destination address selection whenever a lookup yields two or more
  addresses: the runtime driver probes kernel source-address selection via a
  short-lived connected UDP socket without transmitting network packets, orders
  candidate destinations using the configured `AddressSelectionPolicy` (loaded
  from `/etc/gai.conf` on Linux/BSD when present — honoring `gai.conf(5)`'s
  `reload yes` / `reload no` directive, checking watched `reload yes` files at
  most once per second to satisfy RFC 6724 §8's 1-second policy staleness bound
  while keeping `reload no` frozen — or the RFC 6724 §2.1 default table
  otherwise), and re-probes fresh kernel routes even on DNS cache hits so
  routing and source-address ordering never goes stale across network changes
  (RFC 6724 §8). Explicit `AddressFamily` preferences (`Ipv4Only`, `Ipv6Only`,
  `PreferIpv4`, `PreferIpv6`) are always honored on top of RFC 6724 ordering
  (RFC 6724 §1), and `DnsConfig::with_address_selection(false)` disables
  sorting to preserve raw DNS wire order.
- `DnsResolver::from_system()?` reloads OS DNS settings lazily — at most once
  every five seconds, or at most once per second while `/etc/gai.conf` enables
  `reload yes` (unless disabled by `resolv.conf` `options no-reload`) — without
  blocking the async executor, rotating its `EndpointView` generation whenever
  upstream topology (`name_servers` or `domain_routes`) changes so cached
  answers and endpoint discovery never mix views across network changes.
- `DnsResolver::from_config(config)` runs against a static `DnsConfig` with a
  stable `EndpointView`, per-query UDP source port randomization and 0x20
  transaction matching (RFC 5452 §9.1), automatic TCP fallback on truncation
  (`TC=1`), EDNS0 downgrade retry on `FORMERR`/`BADVERS`, and inline structured
  concurrency that releases UDP and unpooled exchange sockets immediately when
  a lookup future or discovery stream is dropped (while pooled TCP, DoT, DoH,
  and DoQ / DoH3 connections remain managed per runtime scope and close on idle
  timeout or resolver/runtime drop).
- On `TokioRuntime`, `SmolRuntime`, and `CompioRuntime`, `DnsResolver` drives
  each runtime's native UDP and TCP sockets directly (`Send` on poll runtimes,
  `!Send` on `CompioRuntime`). Custom or wrapper `RuntimeCompletion`
  implementations (including newtype wrappers around built-in runtimes) fall
  back to an internal `async-io` socket adapter that performs UDP and TCP I/O
  via `async-io` while running all clocks, deadlines, and timers on `R::now`
  and `R::sleep_until`.
- Use `DnsConfig::from_system()?.with_name_servers(...)` to replace the primary
  upstream name servers on a system snapshot while keeping local hosts, search
  domains, split-DNS routes, and options.
- Enable `dot` (DNS-over-TLS, RFC 7858), `doh` (DNS-over-HTTPS, RFC 8484),
  `doh3` (DNS-over-HTTP/3, RFC 8484 over RFC 9114), or `doq` (DNS-over-QUIC,
  RFC 9250) with either `rustls-ring` or `rustls-aws-lc-rs` for encrypted DNS
  on every native runtime (`TokioClient`, `SmolClient`, `CompioClient`, and
  blocking clients) without pulling in Tokio. Use
  `HttpEngineBuilder::dns_over_tls` / `dns_over_https` / `dns_over_http3` /
  `dns_over_quic` for default WebPKI roots, or configure `NameServer::dot` /
  `NameServer::doh` / `NameServer::doh3` / `NameServer::doq` with
  `DnsResolver::builder().config(...).tls(RustlsConnector)` for custom ports,
  DoH/DoH3 paths, or trust roots (finishing with `.build()?` for a
  cross-runtime `DnsResolver<SystemClock>` attached via `.resolver(...)`, or
  `.build_for_runtime::<R>()?` for a runtime-bound `DnsResolver<R>` attached
  via `.dns_resolver(...)`). DoT uses
  ALPN `"dot"` and forbids port 53; DoH uses `POST` with
  `application/dns-message` over HTTP/2 (with HTTP/1.1 fallback), honors HTTP
  `Age` headers on DNS TTLs, ignores cookies, and never falls back to plaintext
  DNS; DoH3 uses QUIC + TLS 1.3 with strict ALPN `"h3"` and HTTP/3 `POST`
  `application/dns-message` (sharing DoH's `Age` TTL deduction, cookie hygiene,
  and 65,535-byte response ceiling while multiplexing independent queries over
  QUIC bidirectional streams, honoring `GOAWAY` stream-ID retirement and
  `H3_REQUEST_REJECTED` safe retries, and never silently falling back to TCP
  DoH or plaintext DNS); DoQ uses QUIC + TLS 1.3 with strict ALPN `"doq"`, forbids port 53,
  disables TLS session resumption and 0-RTT, pads queries to
  128-octet blocks via EDNS(0) Padding (RFC 7830 / RFC 8467), maps one
  client-initiated bidirectional QUIC stream per query with Message ID `0`,
  cancels timed-out queries with `STOP_SENDING(DOQ_REQUEST_CANCELLED)`, rejects
  forbidden `edns-tcp-keepalive` options with
  `CONNECTION_CLOSE(DOQ_PROTOCOL_ERROR)`, and never falls back to plaintext
  DNS. Built-in native runtimes (`TokioRuntime`, `SmolRuntime`, `CompioRuntime`)
  pool persistent multiplexed DoH HTTP/2, DoH3 HTTP/3, DoQ QUIC, and pipelined
  TCP/DoT connections per upstream server and runtime scope (retiring
  connections on idle timeout, `GOAWAY`, `CONNECTION_CLOSE`, or
  resolver/runtime drop), while HTTP/1.1 DoH and custom `RuntimeCompletion`
  runtimes reuse or drive connections inline with zero background tasks.

### RuntimePoll (Send-capable runtimes)

Extends `RuntimeCompletion` with:

- **`spawn_send`**: Spawn a `Send` future as a detached background task. Used for driving HTTP/1.x, HTTP/2, and HTTP/3 connection futures on work-stealing schedulers.

Its `RuntimeCompletion::Mode` must be `SendMode` and its `RuntimeCompletion::Sleep` future must be `Send`.

Implemented by `TokioRuntime` and `SmolRuntime`.

### RuntimeLocal (Thread-local runtimes)

Extends `RuntimeCompletion` with:

- **`spawn_local`**: Spawn a `!Send` future on the current thread. Used for thread-per-core runtimes where tasks never cross thread boundaries.

Its `RuntimeCompletion::Mode` is unconstrained (typically `LocalMode` for thread-local runtimes like `CompioRuntime`) and its `RuntimeCompletion::Sleep` future does not need to be `Send`.

Implemented by `CompioRuntime`.

## Endpoint Discovery and Client-side Load Balancing

Endpoint discovery tracks which addresses belong to an HTTP origin.
Client-side load balancing chooses an eligible address for each request.
Both use the original URL, so the application can keep using the service name.

**Client-side load balancing is off by default.** Leave the option unset for
ordinary connection selection. Enable it on a native client when a service
name resolves to multiple backends and requests should reach more than one
of them, even when a multiplexed connection has spare capacity. This covers
direct HTTP/1.1 and HTTP/2, including TLS and adaptive h2c, and direct
[HTTP/3](http3.md#endpoint-selection) when enabled.

Set the policy once for the client. Use `ClientSideLoadBalancingConfig::default()`
for the defaults or customize the same value before passing it to the builder.

```rust
use aioduct::{ClientSideLoadBalancingConfig, TokioClient};

# fn build() -> Result<(), aioduct::AioductError> {
let client = TokioClient::builder()
    .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
    .build()?;
# Ok(())
# }
```

For example, to limit stale use to one minute, pass
`ClientSideLoadBalancingConfig::default().max_stale(Duration::from_secs(60))`
with `std::time::Duration` in scope. Calling `client_side_load_balancing` again
replaces the entire configuration. `build()` validates the final
intervals and rejects incompatible `local_address` and `address_family`
settings. The first eligible request starts discovery. Clones and blocking
wrappers share the policy and results. Built-in native resolvers support
discovery. A custom resolver must implement [`resolve_endpoints`](#endpoint-discovery-for-native-resolvers).

To detect background DNS failures while requests still succeed, subscribe to
[endpoint events](connection_pool.md#monitoring-endpoint-health) once on the
client's `Observer`. Managed origins come from the requests automatically.
The native transport owns these events. WASI guests leave discovery to the host.

The pool selects an eligible address with the fewest outstanding requests,
rotating among ties. For example, while one backend streams an SSE response,
short requests can use a less busy backend. See [pool limits and endpoint
selection](connection_pool.md#endpoint-selection) for idle retention and
HTTP/2 expansion. [Passive isolation](connection_pool.md#passive-endpoint-isolation)
temporarily skips addresses that fail to connect and allows a later request
to test recovery without waiting for another DNS answer.

The policy covers every HTTP(S) origin addressed by name. Each request uses
the scheme, case-insensitive host and effective port of its actual destination
([RFC 9110 §4.3.1](https://www.rfc-editor.org/rfc/rfc9110#section-4.3.1)).
This includes relative URLs resolved against `base_url`, absolute URLs,
each redirect target and the upstream of `forward`, even with `preserve_host()`.
Use a separate client for destinations that need ordinary routing.

IP literals follow ordinary routing. A direct request with `force_addr`
stays pinned for same-origin redirects. A cross-origin redirect clears the
override, including on retries of the new target. A proxy route to a named
origin returns `Unsupported` even with `force_addr`. Unix sockets and
WASI HTTP reject the option at build time.

HTTP/3 requires an HTTP/3-enabled client. Managed origins accept an automatic
Alt-Svc upgrade only on the same host and effective port. Required HTTP/3
uses QUIC at the origin. Managed connections are excluded from cross-origin
coalescing. See [HTTP/3 endpoint selection](http3.md#endpoint-selection).

A cache hit needs no endpoint selection. With this option enabled,
`stale-if-error` never hides an `Unsupported` error when revalidating a
named origin. Transient network failures retain normal cache behavior.

| Policy | Default | Meaning |
| --- | --- | --- |
| `refresh_interval` | 5 seconds | Refresh interval for answers without an expiry. Must be positive. |
| `min_refresh_interval` | 1 second | Minimum time between refresh starts, even at TTL zero. Must be positive. It does not extend the answer's validity. |
| `max_stale` | No age limit | How long to keep confirmed addresses after a failed refresh, measured from each family's original refresh due time. Zero disables stale use. |

### Shared refresh lifecycle

The native discovery driver keeps one
membership table per client and origin, shared by client clones. Callers
without an eligible address join one lookup and retain their own deadlines.
The first useful family can wake them while the other family is pending.
Cancelling one request leaves the lookup available to the others. If one
blocking session pauses, another session using a clone of the same client
can continue that lookup with the same deadline.

Each lookup has an independent five-second deadline shared by all resolver
branches. Failures trigger exponential backoff with jitter capped at 30 seconds.
Neither backoff nor the minimum refresh interval moves a family's stale
cutoff. Confirmed empty answers survive failures and pin subsequent queries
to the same DNS scope. Before the next check is due, callers receive
`NoEndpointsReason::ConfirmedEmpty` immediately. Once it is due, they wait
for the shared recheck.

The driver publishes each confirmed view to the native TCP pool, even
when no caller is waiting. Removing an address stops new claims while
in-flight exchanges finish. The pool rechecks the address generation
and the family's stale cutoff when a caller claims a connection or stream.
If the selected address has aged out, the pool selects another eligible
address by load. A queued caller keeps its place and deadline.
A redial bound to one address stops waiting for capacity when that address
expires. Reconfirming a retained address restores eligibility for the same
generation.

The driver checks the request URI against proxy rules before each lookup.
Different paths on the same origin can have different routes. Periodic
refresh pauses when no requests or unexpired direct connections remain.
On resuming, callers can use an eligible member immediately while DNS
refreshes. If all members have aged out, callers wait for a shared refresh.
This also applies if the first family expires while the other family is
still pending. A failed refresh of the expired addresses yields
`NoEndpointsReason::MaxStaleExceeded`.
Dropping the last client stops the driver and prevents late publications.

## Endpoint discovery for native resolvers

Ordinary DNS resolution uses `Resolve::resolve`, which takes a `ResolveRequest`
and returns a `ResolvePlan`.
Implement `resolve_endpoints` (returning an `EndpointPlan`) when a caller needs
complete address sets, their origin and expiry, or authoritative negative
answers. Calling this method directly and driving the plan with
`.drive::<R>()` performs one lookup on runtime `R`. It does not start
background refresh or change how the HTTP client selects connections.

### System lookups during discovery

For `resolve_endpoints`, the native default resolvers and explicit
`SystemResolver` run OS lookups in a dedicated, process-wide pool. It currently
allows 32 concurrent calls. Workers start on demand and exit after 30 seconds
of inactivity. Waiting for capacity is asynchronous
and counts against the original query timeout. Calling a resolver directly
uses the process limit without assigning unrelated lookups to one client.

A client configured for load balancing currently shares a limit of four
calls across its clones and the system branches of `StaticResolver` and
`FallbackResolver`.
Only one OS lookup per host and port can run at a time for that client.
The resolver asks the OS for the full address list even on a partial refresh.
A timed-out lookup keeps its slot until the OS returns. A later query can
stop waiting at its own timeout and never receives the old query's result.

Closing the last client or blocking session does not wait for these workers.
A permanently stuck OS call still occupies one slot. When all slots are busy,
new system discovery calls wait for capacity or their timeout. An OS failure
or timeout provides no evidence that the endpoint set is empty.

`DnsResolver` and custom asynchronous resolvers keep their own execution model.
`DnsResolver` drives lookup state machines inline on the caller's runtime —
with zero background tasks for UDP, HTTP/1.1 DoH, and custom
`RuntimeCompletion` runtimes, and runtime-scoped pooled connection drivers for
TCP/DoT pipelining, DoH HTTP/2 multiplexing, DoH3 HTTP/3 multiplexing, and DoQ
QUIC multiplexing on built-in runtimes — while custom resolvers that start
independent tasks must manage their own cancellation and concurrency limits.

### Migrating a resolver to 0.3

Implement `Resolve::resolve(&self, request: ResolveRequest) -> ResolvePlan`
(replacing the previous split `resolve` and `resolve_all` methods) and return
`Result<Vec<SocketAddr>, AioductError>` via `ResolvePlan::ready` or
`ResolvePlan::from_future`. For discovery, return `EndpointPlan` from
`Resolve::resolve_endpoints` (using `EndpointPlan::from_stream`,
`EndpointPlan::from_answers`, or `EndpointPlan::unsupported`) and drive it
with `.drive::<R>()`, which produces `EndpointPlanStream<R>`, a single `Unpin`
stream of `Result<EndpointAnswer, AioductError>` (`Send` whenever
`R::Mode = SendMode` and `R::Sleep: Send`, `!Send` for `LocalMode` runtimes). Replace the old `previous` and
`allow_view_change` query fields with `selection`, pass relative `timeout: Option<Duration>`
(anchored lazily on first poll against the driving runtime's clock) instead of
an absolute `Instant` deadline, and report remaining freshness on
`EndpointAnswer.ttl: Option<Duration>`. Preserve the caller's remaining
`timeout` when forwarding a query, and use `None` for an unbounded round. This
adds no HTTP client timeout setting.

| Query selection | What the resolver may return |
| --- | --- |
| `EndpointSelection::Initial` | Choose an initial view. The first family may arrive before the other. |
| `EndpointSelection::Refresh(scope)` | Refresh the selected name and view. Another view must provide a complete replacement with at least one eligible address. |
| `EndpointSelection::Pinned(scope)` | Query only the selected scope, even when that source fails. Use this after confirming that the scope is empty. |

Set `EndpointScope.families` to the source's full coverage for the service.
Set `EndpointAnswer.families` to the families covered by that individual
outcome. For example, an IPv4-only source can answer an `AddressFamily::Any`
query with a single complete A result. A dual-stack source keeps
`scope.families` set to `Both`, even when only A needs refreshing.
Its A result can update IPv4 in the current view. When evaluating a replacement,
use the service's full address-family policy. For example, while refreshing A
on a dual-stack service, a replacement with trusted A `NoData` and a usable
AAAA address is complete. An A result alone from a dual-stack source is not.
Changing the advertised coverage for the same name and view during a lookup
cannot turn an incomplete result into a replacement.

Keep answers from distinct names, views and rounds separate. Report at most
one outcome per family in a scope. For example, after A `NoData`, a joint
answer covering both A and AAAA overlaps the first answer. `FallbackResolver`
rejects that candidate for the rest of the round, just as it rejects a
positive candidate after `NxDomain` in the same scope. Other scopes remain
eligible. Once the resolver switches views, it ignores late answers from the
previous view, including those from the same nested resolver.

A failed, missing or cancelled lookup provides no evidence that an address
was removed. If filtering an OS lookup by family leaves no addresses, the
resolver returns an I/O error with kind `AddrNotAvailable`. In contrast, an
explicit empty static override confirms an empty set for the families it
covers. For a single-family query, `FallbackResolver` uses only the matching
part of a joint answer. It narrows `answer.families`, not `scope.families`:
the unrequested family cannot count toward a complete replacement. If a
custom resolver returns a nonempty address list with no usable addresses
in the applicable families, that list does not prove an empty set either.

An explicit empty list or `NoData` for every family the client can use
confirms an empty set. For an IPv4-only client, A `NoData` is sufficient
even when the source covers both families. For a dual-stack client,
refreshing only A leaves the previous AAAA result in place. Withdrawing a
whole name on `NxDomain` requires negative evidence for every family in
the source's scope in the same lookup.

When filtering endpoint lists, the system, static and fallback resolvers
treat IPv4-mapped IPv6 addresses as IPv4 for dialing. For example, an
explicit IPv4 answer containing `[::ffff:192.0.2.1]:8443` supplies
`192.0.2.1:8443` under both `Any` and `Ipv4Only`. It cannot satisfy an
IPv6-only client. When a dual-stack service refreshes only its A records,
a mapped AAAA record still belongs to the AAAA result and keeps its
original expiry.

Reuse the returned scope when refreshing. Its opaque view preserves the
initial service policy separately from the source's coverage. For example,
an IPv4-only service does not become dual-stack just because the source
returned both address families during the initial lookup.
A selected or pinned source reports each scoped
`EndpointOutcome::Failed` as it arrives, even if the other family is pending.

### Built-in DNS endpoint discovery

With `dns`, `DnsResolver::from_system()?` and `DnsResolver::from_config(config)`
query `AAAA` and `A` concurrently (RFC 8305 §3) across UDP, TCP, DoT (`dot`),
DoH (`doh`), DoH3 (`doh3`), and DoQ (`doq`). `resolve_endpoints` streams a usable family as soon as its
scope is unambiguous while the other family is still pending, and respects
`AddressFamily`, `EndpointSelection::{Initial, Refresh, Pinned}`, and
`resolv.conf` `options no-aaaa`.

CNAME chains keep the selected service name in `EndpointScope` and follow at
most eight alias links (RFC 1034 §3.6.2). Negative answers (`NoData` and
`NxDomain`) are accepted only when the responding server is trusted for
negative responses (`NameServer::with_trust_negative_responses`) and the
authority section includes an enclosing `IN` SOA record (RFC 2308 §§1–3).
Untrusted or unverified negatives yield `EndpointOutcome::Failed` and never
withdraw confirmed addresses. For `DnsResolver::from_system()`, any upstream
topology change on reload rotates `EndpointView` so discovery rounds never
mix views across network changes.

### Primary and fallback timing

For an initial lookup with a timeout, `FallbackResolver` gives the primary
the first half of the remaining budget. An unscoped lookup error before selection
ends that branch's lookup and starts the fallback without waiting for EOF.
If the primary is still pending at the midpoint, both can finish within the
original timeout. Without a timeout the initial lookup waits for the
primary before trying the fallback.

On an initial lookup, the first applicable view on each branch can supply
one usable family immediately. A different view must cover its entire scope.
Even a complete negative answer from the primary allows the fallback to
supply addresses. If both sources finish without usable addresses, the
primary's complete negative answer takes precedence regardless of arrival
order. If only the fallback has a complete negative answer, the resolver
returns that instead. A complete negative requires `NoData`, `NxDomain` or
explicit empty address sets covering every family of one scope. A failure
in another scope does not invalidate it.

When refreshing the current primary, a negative answer covering all requested
families prevents a switch to the fallback. For a dual-stack lookup, a
negative A answer alone leaves the fallback eligible if AAAA fails or stalls.
For an A-only refresh, the same A answer completes the request.

When refreshing an adopted fallback, both branches run concurrently. Keep
polling the stream after the first answer to receive a possible replacement
from the primary. Before publishing it, check that the current view still
allows switching. For example, if the fallback has just confirmed an empty
set, keep that scope pinned until it recovers. A delayed answer from the old
view cannot withdraw members after a switch.

The timeout timer, `DnsResolver`, and explicit `SystemResolver` work on any
native executor (`TokioRuntime`, `SmolRuntime`, or `CompioRuntime`). Poll the
stream in the runtime required by any custom source. For example, a
`FallbackResolver` that pairs `DnsResolver` with `SystemResolver` works on any
native runtime, while pairing a Tokio-bound custom resolver with
`SystemResolver` still requires Tokio for that custom resolver.

Built-in resolvers report `AioductError::Timeout` if the timeout expires
before the first result. After a result, expiry ends the stream and leaves
missing families unknown. Dropping the stream cancels pending asynchronous
queries. An OS lookup may continue on its worker.

## Connector Traits

Networking is decoupled from the runtime via connector traits. DNS resolution
happens before connector dispatch, so each connector establishes a stream to a
pre-resolved `SocketAddr`.

```rust
pub trait ConnectorSend: Clone + Send + Sync + 'static {
    type Stream: aioduct::io::PollRead
        + aioduct::io::PollWrite
        + SocketConfig
        + Unpin
        + Send
        + 'static;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

pub trait ConnectorLocal: 'static {
    type Stream: aioduct::io::PollRead
        + aioduct::io::PollWrite
        + SocketConfig
        + Unpin
        + 'static;

    async fn connect(&self, addr: SocketAddr, lifetime: TransportLifetime) -> io::Result<Self::Stream>;
}
```

### ConnectorSend

For use with `HttpEngine<R, C, O, SendMode>`. Must be `Clone + Send + Sync` so it can be shared across tasks on a work-stealing scheduler. The returned stream must be `Send`.

### ConnectorLocal

For use with `HttpEngine<R, C, O, LocalMode>`. No `Send` bounds — the connector and its streams live on a single thread.

Both traits receive a non-cloneable `aioduct::runtime::TransportLifetime` for
each physical dial, including `connect_bound` and each Happy Eyeballs candidate.
Forwarding connectors pass it through to their inner connector. A connector
that owns a socket keeps the token through setup, transfers it with the stream
on success, and calls `finish(Ok(()))` after the socket and its pending
operations have been released. This also applies to errors before a stream
can be returned. A rejected attempt that allocated nothing can finish
immediately. A cleanup failure uses `finish(Err(error))`. Losing an unfinished
token leaves disposal unconfirmed.

Dropping a request or timing out a Tower layer requests best-effort cancellation.
An active connector can await `lifetime.close_requested()`. Aioduct continues
driving an invoked connector on its runtime, so cleanup can outlive the
request. A nonterminating connector can hold resources indefinitely.

Tower middleware runs once for each direct TCP candidate, including each
address attempted by Happy Eyeballs. Forwarding the single-use `ConnectInfo`
preserves the configured local bind address. Proxy hops bypass the layer.
Inspect the target with
`uri()` and `addr()`, then forward the request once. Middleware that needs
custom socket ownership implements a connector. For built-in TCP connectors,
name the returned stream using the connector's associated `Stream` type.

### SocketConfig

Connector stream types implement `SocketConfig`. The engine uses that trait
after connection establishment to apply TCP keepalive, TCP Fast Open, and
interface binding where the platform supports them. Destination addresses and
local bind addresses are passed to connector methods rather than stored in a
configuration object.

## Built-in Implementations

### TokioRuntime + TcpConnector

Enabled with `features = ["tokio"]`.

```rust
use aioduct::TokioClient;

let client = TokioClient::new();
```

- `TokioRuntime` creates a current-thread runtime for `block_on`, rejects
  blocking use from inside an active Tokio runtime, and implements
  `RuntimePoll` with `tokio::spawn` plus `tokio::time::Instant::now()` mapped
  onto the shared `MonoTime` timeline and bounded-segment
  `tokio::time::sleep_until` waits (staying synchronized with
  `tokio::time::pause()` and `tokio::time::advance()`, and slicing long sleeps
  into 24-day segments so unbounded or near-`MonoTime::MAX` / host-`Instant::MAX`
  waits never overflow Tokio's timer wheel, trigger Tokio's 30-year `safe_delay`
  cap, or busy-spin), while `system_time()` delegates to
  `std::time::SystemTime::now()` and does not freeze under `tokio::time::pause()`. **Do not use
  `tokio::time::pause()` when sharing runtime-bound stores or limiters
  (`HttpCache<TokioRuntime>`, `HstsStore<TokioRuntime>`,
  `RateLimiter<TokioRuntime>`, `BandwidthLimiter<TokioRuntime>`, or
  `DnsResolver<TokioRuntime>`) across multiple independent Tokio runtimes**: paused Tokio
  clocks are supported only for single-runtime tests (use `SystemClock` stores
  attached via `.system_*` or `DnsResolver<SystemClock>` attached via
  `.resolver(...)` for cross-runtime sharing).
- `tokio_rt::TcpConnector` implements `ConnectorSend` using `tokio::net::TcpStream`. Sets `TCP_NODELAY` by default.
- The `TokioIo` adapter bridges tokio's `AsyncRead`/`AsyncWrite` to `aioduct::io::{PollRead, PollWrite}` without `unsafe`.

### SmolRuntime + TcpConnector

Enabled with `features = ["smol"]`.

```rust
use aioduct::SmolClient;

let client = SmolClient::new();
```

- `SmolRuntime` implements `RuntimeCompletion` and `RuntimePoll` using
  `smol::block_on`, `smol::spawn`, the process-global OS monotonic `MonoTime`
  clock, `std::time::SystemTime::now`, and bounded-segment `async_io::Timer`
  sleeps (capped at 24 days per OS wait so multi-decade delays stay below Linux
  `epoll`/`poll`, Windows IOCP `INFINITE`, and BSD/macOS `kevent` ceilings).
- `smol_rt::TcpConnector` implements `ConnectorSend` using `smol::net::TcpStream`.
- The `SmolIo` adapter bridges `futures_io::AsyncRead`/`AsyncWrite` to `aioduct::io::{PollRead, PollWrite}`.

### CompioRuntime + TcpConnector (Experimental)

Enabled with `features = ["compio"]`.

```rust
use aioduct::CompioClient;

compio_runtime::Runtime::new().unwrap().block_on(async {
    let client = CompioClient::new();
    let resp = client.get("http://httpbin.org/get")?.send().await?;
    println!("status: {}", resp.status());
    Ok::<_, aioduct::AioductError>(())
});
```

Compio is a completion-based I/O runtime (io_uring on Linux, IOCP on Windows) with a thread-per-core execution model.

- `CompioRuntime` creates a `compio_runtime::Runtime` for `block_on`, uses
  `compio_runtime::spawn` for local tasks, pairs the process-global OS monotonic
  `MonoTime` clock with bounded-segment `async_io::Timer` sleeps (capped at 24
  days per OS wait) for the monotonic clock and sleep contract, and delegates
  `system_time()` to `std::time::SystemTime::now()`.
- `compio_rt::TcpConnector` implements `ConnectorLocal`. Streams are `!Send` since they are bound to the completion ring of the current thread.

**Important**: compio futures are `!Send` (they cannot be sent between threads). The `CompioClient` type alias uses `HttpEngine<..., LocalMode>`, which does not require `Send` bounds on futures or streams. This is safe because compio's thread-per-core model guarantees futures never cross thread boundaries.

`aioduct::io::{PollRead, PollWrite}` operate directly on initialized `&mut [u8]`
and `&[u8]` slices with an explicit `ReadStatus::{Bytes(usize), Eof}` return
type — eliminating uninitialized-memory `unsafe` across all runtime adapters,
distinguishing empty-buffer `InvalidInput` from clean peer EOF, and validating
byte counts (`InvalidData` if an underlying reader or writer reports more bytes
than buffer capacity, or `WriteZero` on a zero-byte non-empty write).

## HTTP/2 Connection Drivers

aioduct drives HTTP/2 with its own built-in runtime-agnostic HTTP/2 engine
without `hyper/http2`, the `h2` crate, or `hyper::rt::Executor`
glue. Each established HTTP/2 connection spawns a single background driver task
directly via `RuntimePoll::spawn_send` (`SendMode`) or
`RuntimeLocal::spawn_local` (`LocalMode`), keeping request-body generic bounds
isolated from the shared control plane.

## Implementing a Custom Runtime

To add a new poll-based runtime:

1. Implement `RuntimeCompletion` (with `type Mode = SendMode`) and `RuntimePoll` for your runtime marker type. Map your runtime's monotonic clock onto `aioduct::MonoTime` (for example `MonoTime::ZERO.saturating_add(elapsed)` from one fixed monotonic origin or virtual clock) so `now()`, `sleep()`, and `sleep_until()` share the exact same monotonic timeline, complete promptly on `Duration::ZERO` or past deadlines (`deadline <= Self::now()`), clamp or park without panicking on overflowing durations such as `Duration::MAX`, and supply UTC wall-clock readings via `system_time()`.
2. Implement `ConnectorSend` for a connector struct that establishes TCP connections using your runtime's networking primitives.
3. Provide an IO adapter that implements `aioduct::io::PollRead` and `aioduct::io::PollWrite` by delegating to your runtime's native async IO traits.

For a thread-local runtime, implement `RuntimeCompletion` (with `type Mode = LocalMode`) and `RuntimeLocal` instead, with a `ConnectorLocal` implementation.

> **Clock-domain boundary**: Request/connect/read/write/pool/DNS deadlines, HTTP/2 keep-alive PING and BDP timers, Happy Eyeballs timers, connection pool expiration/reaping, TLS handshake duration tracking, and monotonic protocol caches (`H2cProbeCache`, `AltSvcCache`) all run on precise `RuntimeCompletion::now` / `sleep` / `sleep_until` timing. Observability timestamps (`observer::Instant`) default to low-overhead OS coarse monotonic time via `Observer::timing_precision()` (`TimingPrecision::Coarse`) with per-observer opt-in to `TimingPrecision::Precise`. Shared stores, limiters, and the built-in DNS resolver (`HttpCache<D>`, `HstsStore<D>`, `RateLimiter<D>`, `BandwidthLimiter<D>`, and `DnsResolver<D>`) encode their clock domain in the type parameter `D` (defaulting to `SystemClock`):
>
> - **Runtime-bound (`D = R`)**: Created with `::for_runtime::<R>()` (or `HttpCache::builder().build_for_runtime::<R>()`, `DnsResolver::builder()...build_for_runtime::<R>()?`) or builder shortcuts (`.with_default_cache()`, `.with_cache_config(...)`, `.with_cache_store(...)`, `.with_hsts()`, `.max_requests_per_sec(...)`, `.max_download_speed(...)`, `.dns(...)`, `.dns_from_system()?`, `.dns_over_https(...)?`, `.dns_over_http3(...)?`, `.dns_over_tls(...)?`, `.dns_over_quic(...)?`), and attached with `.cache(...)`, `.hsts(...)`, `.rate_limiter(...)`, `.bandwidth_limiter(...)`, or `.dns_resolver(...)` (where `R` is inferred automatically from the builder). They sample `R::now()` directly on `MonoTime` (performing zero eager clock reads at construction) and drive async waits/timers on `R`'s timer, so paused/virtual clocks such as `tokio::time::pause()` or `FakeRuntime` work end-to-end. `DnsResolver<R>` does not implement `Resolve` (preventing accidental cross-runtime sharing) and instead exposes direct `.resolve()`, `.resolve_endpoints()`, and `.resolve_service_binding()` methods on `R`.
> - **Cross-runtime system clock (`D = SystemClock`)**: Created with `::new()`, `DnsResolver::from_config(...)`, `DnsResolver::from_system()?`, `HttpCache::builder().build()`, or `DnsResolver::builder()...build()?`, and attached explicitly with `.system_cache(...)`, `.system_hsts(...)`, `.system_rate_limiter(...)`, `.system_bandwidth_limiter(...)`, or `.resolver(...)`. They use the process-global OS monotonic clock for persistent store state (with OS-monotonic async timers for limiters and per-lookup driving-runtime timers for DNS execution), so one store, limiter, or `DnsResolver<SystemClock>` can be shared safely across Tokio (including `BlockingTokioClient` and paused runtimes), `smol`, `compio`, `FallbackResolver`, `StaticResolver`, and standalone callers without clock conflation or busy-spinning.
> - **Attached store handle (`D = AttachedClock`)**: Returned by borrowed getters (`HttpEngine::{cache, hsts, rate_limiter, bandwidth_limiter}`) for runtime inspection or standalone operations without permitting re-attachment (even after cloning) to another builder.
>
> Do **not** use `tokio::time::pause()` when sharing a runtime-bound store, limiter, or `DnsResolver<TokioRuntime>` across multiple Tokio runtimes; paused Tokio clocks are only supported for single-runtime tests. Calendar-time HTTP semantics (`Date` / `Expires` comparisons, `Retry-After` HTTP-dates, `Alt-Svc` response age, `Last-Modified` clock-skew validation, and engine-attached `CookieJar` expiration) run on `RuntimeCompletion::system_time`. Standalone `CookieJar` methods and `Response::cookies()` / `WasiResponse::cookies()` sample `std::time::SystemTime::now()` at their public entry points.

See `src/runtime/tokio_rt.rs` for a reference `RuntimePoll` + `ConnectorSend` implementation.
