# aioduct parser fuzzing

Standalone `cargo-fuzz` workspace for stateless RFC parsers, DPDK wire/TCP
state machines, and CLI untrusted-input boundary parsers in `crates/aioduct`,
`crates/aioduct-dpdk-net`, and `crates/aioduct-cli`. This directory
is intentionally isolated from the root Cargo
workspace so the shipped crates stay on stable Rust (MSRV 1.97); nightly is
scoped solely to `fuzz/` and `.github/workflows/fuzz.yml`.

## Prerequisites

- Rust nightly toolchain (`rustup toolchain install nightly`)
- Pinned `cargo-fuzz 0.13.2` (`cargo install --locked --version 0.13.2 cargo-fuzz`)

## Layout and Harness Boundaries

- `src/` (`aioduct_fuzz_support`): small, shared deterministic primitives
  (`ByteCursor`, `SeededRng`, `ManualClock`, `noop_waker`, `counting_waker`,
  `poll_once`, `poll_bounded`). Keep business scenarios and protocol mocks out
  of `src/` so editing one target only recompiles that binary.
- `fuzz_targets/<name>.rs`: single-file targets for small, stateless parsers.
- `fuzz_targets/<name>/main.rs` + sibling submodules: directory-based targets
  for complex stateful machines (keep individual files at or below 1,500 lines).
- `crates/*/src`: keep `__fuzz` strictly as thin `#[doc(hidden)]` export
  facades and minimal private-item shims; no new inline `mod fuzz_harness`
  blocks in production files and no `#[cfg(test)]` inside in-crate fuzz files.
- Verify placement boundaries and ratcheted line budgets with
  `cargo xtask fuzz check-layout` (or `just check-fuzz-layout`). Use
  `--print-budget` when shrinking legacy ceilings after a migration.

## Targets

- `parse_link_headers`: fuzzes `aioduct::link::parse_link_headers` (RFC 8288)
  with both raw `Link` header inputs and structure-aware valid link generators
  comparing single-header, multi-header, and token-vs-quoted equivalence.
- `parse_forwarded`: fuzzes `aioduct::forwarded::parse_forwarded` and
  `format_forwarded` (RFC 7239) with both arbitrary UTF-8 inputs (checking
  panic-freedom and non-empty round-trip idempotence) and structure-aware
  multi-hop element generators.
- `parse_accept_signature`: fuzzes `aioduct::message_signatures::AcceptSignature`
  (`parse` and `from_headers`, RFC 9421 §5 / RFC 9651) with raw single/multi-line
  headers and structure-aware dictionary generators verifying canonical
  round-trips, multi-header equivalence, and target fulfillment.
- `parse_message_signature`: fuzzes `aioduct::message_signatures::MessageSignature`
  (`from_headers` and signature base reconstruction, RFC 9421 §4 / RFC 9651) with
  raw `Signature-Input`/`Signature` pairs and structure-aware multi-signature
  generators verifying single- vs multi-header parity and exact signature base
  equivalence.
- `parse_sse`: fuzzes `aioduct::sse::SseDecoder` (WHATWG HTML §9.2.5 / §9.2.6)
  with raw streams and structure-aware event generators verifying chunk-boundary
  invariance, BOM/CRLF handling, payload-limit enforcement, and `last_event_id`
  preservation.
- `parse_cookies`: fuzzes `aioduct::cookie::CookieJar` (RFC 6265 / RFC 6265bis)
  with raw `Set-Cookie` headers and structure-aware generators verifying
  `Secure`/`__Host-`/`__Secure-`/`SameSite` invariants, RFC 6265 §5.1.1 dates,
  longest-path ordering, IP-literal isolation, and `Max-Age=0` deletion.
- `parse_hsts`: fuzzes `aioduct::HstsStore` (RFC 6797 §§6.1, 8.1, 8.3) with raw
  single/multi-line `Strict-Transport-Security` headers and structure-aware
  directive generators verifying IP-literal exclusion, host canonicalization,
  `includeSubDomains`, `max-age=0` removal, and first-header-only semantics.
- `parse_netrc`: fuzzes `aioduct::Netrc::parse` with raw UTF-8/lossy inputs and
  structure-aware `.netrc` generators verifying `#` comments, quoted/escaped
  credentials, multi-line `macdef` skipping, first-entry precedence, case
  folding, and bracketed IPv6 normalization.
- `parse_no_proxy`: fuzzes `aioduct::NoProxy` (`new` and `matches`) with raw
  rule strings and structure-aware domain, wildcard, and IPv4/IPv6 CIDR
  generators verifying strict port/CIDR validation, bracketed IPv6 CIDRs,
  label-boundary and IP-suffix isolation, and ASCII case-insensitivity.
- `parse_dns_wire`: fuzzes internal `aioduct::dns::wire`, `aioduct::dns::proto::doq`, and `aioduct::dns::proto::doh3` (RFC 1035/1982/2181/2308/3596/3597/4034/4035/4343/5011/5155/5452/6672/6762/6840/6891/7766/7828/7830/8467/8484/9114/9204/9250/9460/9461/9848)
  with raw wire packets (strict and resilient decode modes), raw `SVCB`/`HTTPS`
  RDATA (`check_svcb_rdata`), raw DNSSEC RDATA (`check_dnssec_rdata`: `DNSKEY`,
  `DS`, `RRSIG`, unicast `NSEC`, `NSEC3`, `NSEC3PARAM`), TCP 2-byte framed
  streams, RFC 9250 DoQ stream framing / Message ID 0 / `edns-tcp-keepalive`
  rejection / RFC 7830+8467 128-octet block padding (`check_doq_proto`), RFC 8484
  over RFC 9114/9204 DoH3 request encoding / chunk-invariant response stream
  decoding / peer unidirectional control & QPACK stream validation
  (`check_doh3_proto`), ASCII
  names, and structure-aware query/response generators verifying
  compression pointer safety, uncompressed/compressed round-trips, uncompressed
  case-preserved `SVCB`/`HTTPS` `TargetName`s and `SvcParam` invariants
  (`mandatory`, `alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ech`,
  `ipv6hint`, `dohpath`, unknown/private keys), DNSSEC key tags, RFC 1982
  serial validity, canonical name ordering, wildcard owner reconstruction,
  RFC 4034 §6 / RFC 6840 §5.1 canonical RDATA and `RRSIG` signed-data
  construction (`NS`, `PTR`, `DNAME`, `DNSKEY`, `DS`, `RRSIG`, `NSEC`, `NSEC3`,
  `NSEC3PARAM`), 0x20 case preservation, `Unicast` vs `Multicast` bit-15
  isolation, EDNS0 OPT constraints, RFC 5452 response matching, and RFC 2308
  negative TTL zone ownership.
- `parse_digest_auth`: fuzzes internal `aioduct::digest_auth` (RFC 7616 / RFC 9110 §11.6.1)
  with raw `WWW-Authenticate` / `Authentication-Info`-shaped inputs and
  structure-aware multi-challenge generators verifying SHA-256 vs MD5 preference,
  `-sess` `qop` enforcement, `userhash`, `charset=UTF-8`, RFC 5987 `username*`,
  quoted-pair round-trips, CTL rejection, duplicate-parameter rejection, and
  single- vs multi-header parity.
- `parse_digest_fields`: fuzzes `aioduct::digest_fields` and RFC 9651 structured
  dictionaries (RFC 9530 `Content-Digest` / `Repr-Digest` / `Want-Content-Digest`
  / `Want-Repr-Digest`) with raw headers/bodies and structure-aware multi-algorithm
  generators verifying SHA-256 verification, last-member-wins duplicates, invalid
  base64 and non-byte-sequence rejection, deprecated/unknown algorithm handling,
  and single- vs multi-header parity.
- `parse_alt_svc`: fuzzes internal `aioduct::alt_svc` (RFC 7838) with raw single-
  and multi-line headers, raw authority inputs, and structure-aware generators
  verifying case-sensitive `%s"clear"` vs `"CLEAR"`, IPv4/IPv6/port-only
  authorities, quoted-pair unescaping, `ma` lifetime subtraction and overflow
  saturation, `persist`/unknown parameter ignoring, and single- vs multi-header
  equivalence.
- `parse_content_range`: fuzzes `aioduct::ContentRange` (RFC 9110 §§14.4, 15.3.7,
  15.5.17) with raw strings, raw response headers, and structure-aware generators
  verifying `bytes a-b/c`, `bytes a-b/*`, `bytes */c`, `Display` round-trips,
  `206`/`416` status and `multipart/byteranges` rules, `u64` overflow, inverted
  bounds, and invalid range units.
- `parse_http_date`: fuzzes internal `aioduct::http_date` (RFC 9110 §5.6.7)
  with raw UTF-8/lossy inputs and structure-aware calendar generators verifying
  IMF-fixdate, RFC 850 (50-year sliding window), and asctime parity, leap years,
  leap seconds (`23:59:60`), pre-epoch subsecond flooring, OWS trimming, and
  canonical `IMF-fixdate` round-trips.
- `parse_retry_after`: fuzzes internal `aioduct::retry::parse_retry_after`
  (RFC 9110 §10.2.3) with raw single/multi-line `Retry-After` headers and
  structure-aware `delay-seconds` and `HTTP-date` generators verifying OWS
  trimming, `u64` overflow saturation, singleton rejection of duplicate headers,
  past-date clamping to zero, and subsecond clock subtraction.
- `parse_cache_control`: fuzzes internal `aioduct::cache` directive parsing
  (RFC 9111 §§1.2.2, 4.2.4, 5.2) with raw single/multi-line `Cache-Control`
  headers and structure-aware directive generators verifying single- vs
  multi-header parity, quoted/escaped values, `s-maxage` overrides,
  `stale-while-revalidate` / `stale-if-error` suppression under
  `must-revalidate`/`no-cache`, fail-closed `no-store` on malformed quotes or
  non-UTF-8 bytes, and hop-by-hop header sanitization.
- `parse_message_framing`: fuzzes internal `aioduct::message_framing`
  (RFC 9112 §§6.1, 6.3, 9.3) with raw `Content-Length`, `Transfer-Encoding`, and
  `Connection` headers and structure-aware generators verifying identical vs
  conflicting comma-list/multi-header `Content-Length` normalization, TE+CL
  smuggling closure, HTTP/0.9/1.0/1.1 persistence rules, `CONNECT` 2xx header
  stripping, `1xx`/`204`/`205` length rules, and `BodyLengthValidator` streams.
- `parse_dns_system_conf`: fuzzes internal `aioduct::dns` system configuration
  parsers (`resolv_conf`, `nsswitch`, `macos_resolver`, `windows_parse`,
  `hosts`, `config`, and `assemble_unix_snapshot`) with raw bytes/UTF-8/UTF-16
  and structure-aware generators verifying Kubernetes `ndots:5` and long search
  lists, OpenBSD `lookup`, IPv6 `%zone` and macOS trailing-dot ports, RFC 3879
  site-local IPv6 filtering, BOM/CRLF handling, and canonical deduplication.
- `fuzz_dns_exchange_lookup`: fuzzes internal Sans-IO DNS state machines
  (`ExchangeMachine`, `LookupMachine`, `DnsCache`, `ServerTracker`, and
  `dns::mdns`) under deterministic synthetic time and deterministic
  `SeededDnsRng` with raw wire packets and structure-aware scripts verifying
  bounded stepping, RFC 5452 TxId/0x20/peer-address validation, `TC=1`
  UDP-to-TCP fallback, EDNS0 `FORMERR`/`BADVERS`/`NOTIMP` downgrade, CNAME hop
  cap (<= 8) and loop detection, RFC 7686 `.onion.` zero-wire-leak, RFC 2308
  negative caching, RFC 8767 serve-stale fallback, and RFC 6762 one-shot
  Multicast DNS (`.local.` / `254.169.in-addr.arpa.` / `{8,9,a,b}.e.f.ip6.arpa.`
  routing, `MdnsInterfaceSnapshot` local-link/scope validation, KAME link-local
  normalization, synthesized `NSEC` negative proofs and contradiction
  rejection, `CacheScope::Mdns` `<= 10s` TTL clamping and `TTL == 0` goodbye
  non-retention, cross-scope `CNAME`/`ServiceBinding` isolation, and split-DNS
  precedence over mDNS).
- `fuzz_dnssec_validator`: fuzzes internal Sans-IO `aioduct::dns::dnssec`
  (RFC 4033/4034/4035/4509/5155/5702/6605/6672/6840/8080/8624/9276) across six
  explicitly dispatched tracks (`data[0] % 6`): (0) base32hex roundtrips,
  `ct_eq`, RFC 3110 RSA DNSKEY parsing, DS selection, `TrustAnchorStore`
  lookup, `CanonicalName` ordering, and RFC 1982 RRSIG time windows;
  (1) raw-wire multi-packet `DnssecValidatorMachine` walks; (2) direct `NSEC`
  interval, ENT, wildcard, ancestor-delegation, and insecure-delegation proof
  invariants; (3) direct `NSEC3` hashing, closest-encloser, Opt-Out, RFC 9276
  iteration caps, and hash work budgets; (4) `RRSIG` verification, wildcard
  policies, KeyTrap signature budgets, TTL clamping, and `DNSKEY`/`DS`/trust
  anchor authentication; and (5) structured multi-tier signed zone hierarchies
  covering positive `A`/`AAAA`/`NSEC`/`ANY`, wildcards, `NXDOMAIN`/`NODATA`,
  `CNAME` loops/cross-zone chains, `DNAME`/`YXDOMAIN` synthesis, cached
  `ZoneTrustSnapshot`, clock jumps, subquery failures, and mismatched replies.
- `fuzz_dnssec_lookup`: fuzzes end-to-end Sans-IO DNSSEC integration across
  `ValidatedExchange`, `LookupMachine` (`Resolve`, `Endpoints`, and
  `ServiceBinding`), and `DnsCache` zone-trust caching using zero-TLS
  `MockDnssecCrypto` across five explicitly dispatched tracks (`data[0] % 5`):
  (0) `DnssecTrustAnchor` / `DnsConfig` policy invariants and bounded LRU
  zone-trust cache isolation (`Global`/`Route`/`Mdns`), ancestor promotion,
  expiry, backward wall-clock invalidation, `clear()`, and generation bumps;
  (1) signed hierarchy resolution, RRSIG TTL clamping, warm zone-trust reuse,
  forged-`AD` override on `Insecure` delegations, `Secure` negative proofs,
  multi-server `Bogus` failover, dual-stack fail-closed, and bypasses;
  (2) `BoundaryPrefix` trimming, `CNAME`/`DNAME` referrals (including
  `YXDOMAIN`), `.onion.`/`.localhost.` zero-leak boundaries, split-DNS
  `DomainRoute` / `svc.cluster.local.` isolation, and signed `CNAME` into
  `Insecure` zones; (3) `ServiceBinding` (`SVCB`/`HTTPS`) validation,
  Additional-section glue suppression, RFC 9460 §3.1
  `suppressed_protected_failure`, and `Bogus` fail-closed; and (4) DoH `Age`
  `SOA` subtraction ordering and raw-wire mutation fuzzing across initial and
  `DS`/`DNSKEY` sub-queries.
- `parse_multipart`: fuzzes `aioduct::Multipart` / `Part` construction and
  validators (RFC 7578 / RFC 2046 §5.1.1) with raw boundary/token/header inputs
  and structure-aware multi-part generators verifying RFC 2046 `bcharsnospace`
  boundary rules, CRLF framing without transport padding, zero CRLF/CTL header
  injection in `Content-Disposition` / part headers, exact `buffered_encoded_len`
  matching, and buffered vs. chunked streaming byte-for-byte parity.
- `parse_http_field`: fuzzes internal `aioduct::http_field` (RFC 9110 §§5.6.2,
  5.6.3, 5.6.4) and `decompress::parse_content_encodings` (RFC 9110 §§5.6.1.2,
  8.4, 8.4.1) with raw bytes and structure-aware generators verifying token
  grammar, quoted-string `quoted-pair` round-trips, strict CTL/CRLF rejection,
  quote-aware splitting, and single- vs. multi-header `Content-Encoding` parity.
- `parse_structured_fields`: fuzzes internal `aioduct::structured_fields`
  (RFC 9651 §§3–4) across Dictionary, List, and Item entry points with raw
  UTF-8/lossy inputs and structure-aware generators verifying AST round-trip
  idempotence, canonical serialization, inner-list/parameter whitespace and
  key rules, 15-digit integer and 12.3 decimal bounds, unpadded and non-zero
  pad-bit base64 byte sequences, display strings, duplicate last-wins
  overwrites, and strict CTL/escape/non-ASCII rejection.
- `parse_h2_peer_settings`: fuzzes internal `aioduct::client::h2_peer_settings`
  (`SettingsFrameDetector` and `PeerFrameObserver`, RFC 9113 §§3.4, 4.1, 6.5,
  6.8 and RFC 8441 §3) with raw byte streams and structure-aware multi-frame
  generators verifying chunk-boundary invariance across arbitrary splits,
  constrained server SETTINGS validation, `SETTINGS_ENABLE_CONNECT_PROTOCOL`
  `{0, 1}` tracking and `1 -> 0` revert rejection, receive frame-size limits,
  and connection-scoped `GOAWAY` detection.
- `parse_connect_handshake`: fuzzes internal `aioduct::proxy::connect_proto`
  (`ConnectHandshake`, `parse_connect_response`, RFC 9110 §9.3.6 / RFC 9112
  §§2.2, 4) and `aioduct::client::proxy_connect::handshake`
  (`do_connect_handshake` + `PrefixedIo`) with raw response heads and
  structure-aware HTTP/1.0 and HTTP/1.1 generators verifying strict CRLF
  framing, 3-digit status-code parsing, NUL/CTL and obs-fold rejection,
  header-count limits, chunk-boundary invariance, and lossless trailing tunnel
  byte preservation.
- `parse_socks_wire`: fuzzes internal `aioduct::proxy::socks4_proto`,
  `aioduct::proxy::socks5_proto`, and `aioduct::client::proxy_connect::handshake`
  wire parsers, state machines, and request encoders (SOCKS4/4a, RFC 1928,
  RFC 1929) with raw reply streams and structure-aware generators verifying
  SOCKS4/4a NUL-byte rejection and request round-trips, SOCKS5 method-selection
  and RFC 1929 username/password auth replies, IPv4/IPv6/Domain CONNECT
  request/reply framing, reserved-byte validation, chunk-boundary invariance,
  and retryable vs. fatal error mapping.
- `parse_dns_endpoint`: fuzzes internal `aioduct::dns::config` DoT SNI
  (`parse_tls_server_name`) and DoH endpoint URL (`parse_doh_endpoint_url`,
  RFC 7858 / RFC 8484 §5) validators with raw inputs and structure-aware
  hostname/IPv4/IPv6/URL generators verifying canonicalization idempotence,
  `https://`-only enforcement, userinfo/fragment/port-0/CTL rejection, and
  HTTP/1.1 vs. HTTP/2 URI derivation.
- `parse_doh_response`: fuzzes internal `aioduct::dns::proto::doh`
  (RFC 8484 / RFC 9110 §8.3.1 / RFC 9111 §5.1) with raw headers/chunks and
  structure-aware generators verifying strict `200 OK`, `application/dns-message`
  media-type and parameter parsing, HTTP OWS-only `Content-Encoding` /
  `Content-Length` / `Age` validation, `Age` `u32::MAX` clamping, and the
  65,535-byte DNS payload cap.
- `parse_h3_uni_stream`: fuzzes internal `aioduct::h3_proto::control::UniStreamHeaderDecoder`
  and `h3_proto::varint::VarIntDecoder` (RFC 9000 §16 / RFC 9114 §§4.6, 6.2)
  with raw streams and structure-aware 1/2/4/8-byte varint generators verifying
  chunk-boundary invariance, minimal and non-minimal Push Stream (`0x01`)
  detection, early EOF tolerance, single-emission semantics, and
  unknown/GREASE stream types.
- `parse_problem_details`: fuzzes `aioduct::problem` (RFC 9457 / RFC 9110 §8.3.1)
  and `aioduct::response` media-type `charset` resolution (RFC 9110 §§5.6.4,
  5.6.6, 8.3.1, 8.3.2) with raw and structure-aware generators verifying
  `application/problem+json` parameter validation, mismatched-type member
  ignoring, quoted-string `quoted-pair` unescaping, unknown-charset fallback to
  `default_encoding`, and UTF-8/BOM decoding parity.
- `parse_dpdk_wire`: fuzzes all `aioduct-dpdk-net::wire` codecs (`EtherFrame`,
  `ArpPacket`, `Ipv4Packet`, `IcmpMessage`, `UdpDatagram`, `TcpSegment`,
  `mark_ipv4_ecn_ce`, and RFC 1071 checksums) with raw frames and
  structure-aware round-trip generators verifying VLAN/ECN/option decoding,
  checksum verification, and panic-freedom.
- `fuzz_dpdk_tcp_state`: fuzzes `aioduct-dpdk-net` `NetStack` / `TcpTable` /
  `Tcb` reassembly, SACK/D-SACK, RACK-TLP, PMTU, and ECN/DCTCP/Swift/CUBIC
  state machines under arbitrary packet sequences, flags, options, timestamps,
  ECN marks, timer advances, and application read/write/half-close/drop actions
  verifying panic-freedom and strict out-of-order reassembly memory caps.
- `fuzz_dpdk_net_arp_udp_stack`: fuzzes `aioduct-dpdk-net` `ArpTable`
  (subnet/next-hop routing, `MAX_ARP_ENTRIES`, `MAX_PENDING_PER_NEIGHBOR`,
  pinned survival, retry throttling, expiry/stale transitions), `BoundedRing`
  and `UdpRxDatagram::payload()` safety, `UdpPortTable` / `DpdkUdpSocket`
  (ephemeral allocation/rebind, GSO/GRO, ECN, fragmented `IoSliceMut`,
  DPLPMTUD), and `NetStack` mixed L2/L3/L4 ARP/ICMP/UDP ingress/egress over an
  in-memory mock `PacketDevice` (including VLAN filtering and isolated ports).
- `parse_h2_h3_field_policy`: fuzzes internal `aioduct::h2_h3_field_policy`
  (RFC 9110 §§6.5, 15.2, 15.3.5, 15.4.5; RFC 9113 §8.2; RFC 9114 §4.2) with
  raw bytes and structure-aware header/trailer generators verifying HTTP/2 and
  HTTP/3 parity, connection-specific field rejection, `TE: trailers` request
  exception, forbidden request/response trailer lists, `1xx`/`204`/`304`
  trailer prohibition, and leading/trailing OWS rejection.
- `fuzz_cache_policy`: fuzzes internal `aioduct::cache::policy` and
  `HttpCache` (RFC 9111 §§3, 3.5, 4, 4.1, 4.3, 4.4) with raw URI/`Vary`
  inputs and multi-step state-machine sequences verifying same-origin
  invalidation symmetry and fragment stripping, `Vary: *` and comma-OWS /
  `Cookie` / absent-vs-empty matching, authenticated storage gating, `304`
  revalidation header sanitization, and cross-origin eviction isolation.
- `fuzz_decompress`: fuzzes internal `aioduct::decompress` (RFC 9110 §§5.6.1.2,
  8.4, 12.5.3; gzip/deflate/brotli/zstd) with raw frames and structure-aware
  single/stacked codec round-trip generators verifying `Content-Encoding`
  normalization, strict `max_decoded_size` enforcement, slice vs. arbitrarily
  chunked `DecompressBody` streaming parity, partial-decode `Content-Encoding`
  trimming, `Content-Length` stripping, and trailer preservation.
- `fuzz_forward_headers_trailers`: fuzzes internal `aioduct::forward::hop_by_hop`
  and `trailer_policy` (RFC 9110 §§6.5, 7.6.1, 7.8, 10.1.4; RFC 9112 §7.1.2)
  with raw header blocks and structure-aware request/response generators
  verifying static and `Connection`-nominated hop-by-hop stripping, H2/H3
  canonical `TE: trailers` rules, bodyless response payload/trailer rejection,
  `101 Switching Protocols` upgrade preservation, and forbidden trailer removal.
- `fuzz_forward_target_plan`: fuzzes internal `aioduct::forward` across four
  explicitly dispatched tracks (`data[0] % 4`): `request_target`,
  `dispatch_plan`, and `scheme` (RFC 9112 §3.2; RFC 8441) with raw URIs,
  rewrite + hook + dispatch-plan sequences, and deferred adapters;
  `forward/mod.rs` internals (`TrailerSanitizedBody`, `ForwardBuilder`,
  `prepare_request`, related-request signing targets, deferred signature
  projection, and `ForwardResponseFinalizer::finalize` across
  101/200/204/205/304/HEAD with deterministic HMAC-SHA256 signing and
  `Content-Digest`); and end-to-end `forward/driver.rs`
  `ForwardBuilder::send()` across both `SendMode` and `LocalMode` using a
  deterministic single-threaded runtime and in-memory HTTP/1.1 mock transport.
- `fuzz_redirect`: fuzzes internal `aioduct::redirect` (RFC 3986 §5.2; RFC 6454
  §§4–5; RFC 9110 §§4.2.4, 10.2.2) with raw `Location` values and structured
  origin/header inputs verifying `same_origin` symmetry and opaque-origin
  isolation, http/https scheme restriction, userinfo rejection, fragment
  inheritance, `Referer` sanitization, and cross-origin credential/sensitive
  header stripping.
- `fuzz_retry_machine`: fuzzes internal Sans-IO `aioduct::request::retry_machine`
  (RFC 9110 §§9.2.2, 10.2.3, 15.5.20) under a deterministic virtual clock with
  arbitrary multi-attempt sequences verifying `max_retries` bounds, idempotency
  and `BodyReplayability::OneShot` safety, `Retry-After` and exponential
  backoff, `RetryBudget` accounting, single-shot coalesced `421 Misdirected
  Request` recovery with inherited deadline fail-closed behavior, and monotonic
  `part_attempt` tracking.
- `fuzz_proxy_routing_credentials`: fuzzes internal `aioduct::proxy_credential`
  (RFC 7617) and `aioduct::proxy` (`ProxyConfig`, `ProxyChain`, `ProxySettings`,
  `ProxyDispatchRoute`, `ProxyEstablishmentPlan`) with raw and structure-aware
  credentials, proxy URLs, `NoProxy` rules, and destination URIs verifying
  Basic auth colon/CTL rejection, Base64 round-trips, `HeaderValue` sensitivity
  and error redaction, `Debug` password redaction, `ProxyRouteIdentity`
  credential isolation, destination userinfo rejection, and `AdaptiveH2c`
  downgrade invariants.
- `fuzz_pool_scheduler`: fuzzes internal `aioduct::pool` scheduling across four
  explicitly dispatched tracks (`data[0] % 4`) under deterministic single-threaded
  virtual clocks with zero TLS or runtime feature flags: (0) generic Sans-IO
  `Scheduler` (`Reservation`, `Candidate`, `Lease`, `Completion`, limits,
  waiters, rekey, retirement, discovery waits, H1 commit, unconfirmed disposal,
  and close); (1) native `ConnectionPool` scheduling (`cache.rs`,
  `membership.rs`, `membership/balance.rs`, `membership/isolation.rs`,
  `inventory.rs`, and `tcp.rs`) covering multi-member DNS publication,
  weighted load balancing, `Healthy -> Suspect -> Isolated` exponential backoff
  and owner-only extension, LRU/reconcile/expiry/spare reclamation, and
  inventory snapshot parity; (2) `pool::tcp_wait` and `scheduler/tcp/race.rs`
  (`with_tcp_wait`, `checkout_tcp`, `wait_for_discovery`, `acquire_tcp`,
  `acquire_fresh_dial` across all `TcpReuse` variants, `setup_failure`
  classification, `PendingSetup` drop semantics, `DialCandidates::race`,
  `while_current`, `wait_for_failover`, and `direct_protocol`); and
  (3) `scheduler/supervisor.rs` (`Offer`, `Ready::claim`, `handoff`, `run`,
  `CloseOnDrop`, and `TaskGroup` cancellation) verifying exact single-disposal
  and zero leaked slots, active counts, `san_index` entries, or virtual timers
  after teardown.
- `fuzz_proxy_connect_and_h2c_probe`: fuzzes internal Sans-IO
  `aioduct::client::proxy_connect` (`ProxyConnectMachine` and policy
  classifiers), `aioduct::h2c_probe` (`H2cProbeCache`), and `aioduct::throttle`
  (`RateLimiter`) with arbitrary 1/2-hop proxy chains, target/proxy faults,
  adaptive h2c probe generations, TTL expiries, and synthetic token-bucket
  clocks verifying bounded termination, zero leaked probe/fallback counters,
  HTTPS bypass safety, and monotonic rate-limiter bounds.
- `fuzz_wasmtime_policy`: fuzzes internal `aioduct::wasmtime::policy_core`
  (`Origin`, `DeniedHeaderPolicy`, `header_section_size`,
  `known_body_exceeds_limit`) with raw and structure-aware origin URIs, request
  URIs, denied header names/prefixes, and header/body limits verifying RFC 9110
  §4.2.4 userinfo rejection, invalid-port rejection, case-insensitive scheme
  and host canonicalization, prefix matching, and saturating size limits.
- `fuzz_endpoint_membership`: fuzzes internal Sans-IO
  `aioduct::endpoint_discovery::membership` (`Membership`, `Schedule`,
  `canonical_address`, `ScopeEvidence`) under a deterministic virtual clock
  with arbitrary discovery rounds, multi-view scopes, IPv4/IPv6/IPv4-mapped
  IPv6 answers, `NoData`/`NxDomain`/failures, deadlines, and stale-cutoff
  policies verifying canonical address deduplication, stable member generations,
  stale-round rejection, `confirmed_empty` pinning, and policy-bounded refresh
  scheduling.
- `fuzz_endpoint_machines`: fuzzes internal Sans-IO
  `aioduct::client::discovery::machine::DiscoveryOriginMachine`,
  `aioduct::pool::scheduler::membership::isolation::machine::IsolationMachine`,
  `aioduct::pool::scheduler::membership::machine::{MembershipMachine, DialHistory}`,
  and the coupled discovery-to-pool publication bridge under deterministic
  virtual time, verifying concurrent lookup coalescing, stale-round rejection,
  differential TCP/QUIC passive isolation and owner-gated recovery backoff,
  least-outstanding-requests selection monotonicity, `dial_order`,
  `recheck_waiter`, `DialHistory` retry limits, and live view drain invariants.
- `fuzz_dns_driver_pool`: fuzzes internal Sans-IO `aioduct::dns::proto::framed`
  (`FramedDnsMachine`), `aioduct::dns::proto::pool` (`MuxPoolBucket`,
  `DohPoolBucket`, `IdlePoolBucket`, `FramedAttemptPolicy`,
  `QuicAttemptPolicy`, `DohAttemptPolicy`, `InlineKeepAliveAttemptPolicy`), and
  `aioduct::dns::proto::pool_conn` (`QuicConnLiveness`, `QuicDriverLifecycle`,
  `DohH2Activity`, `DohH2DriverMachine`, idle-freshness and QUIC idle-window
  bounds) directly alongside `aioduct::dns::driver::pool` (`FramedMuxDriver`,
  `FramedMuxHandle`, `DialSlot`, `DialLeaderGuard`, `ShutdownSignal`,
  `ReplyChannel`, and idle LRU cache) over pure shadow-oracle transitions and an
  in-memory chunked/fault-injecting stream with deterministic clock verifying
  RFC 7766 §6.2.1/§6.2.2/§6.2.3/§6.2.4/§7, RFC 7858 §3.4, RFC 8484 §5.2,
  RFC 9113 §6.8/§8.7, RFC 9114 §4.1.1, and RFC 9250 §4.3.2/§4.4/§5.8
  pipelining, TXID collision deferral, out-of-order demuxing, orphan
  tainting/recovery, 3-tier LRU eviction, `touch_seq` overflow renormalization,
  exact conn/H2/H1/dial handle conservation, stream-credit exhaustion,
  consecutive-reset circuit breaking, `GOAWAY` drain-grace and idle-eviction
  race transitions, retry/fallback/eviction policies, bounded shutdown
  eviction, single-flight leader-cancel wakeups, and LRU/TTL bounds.
- `fuzz_dns_engine_and_doh_pool`: fuzzes internal `aioduct::dns::driver::engine`
  (`run_resolve`, `drive_endpoints`, including RFC 6762 dual-stack mDNS
  multicast/unicast paths, multi-interface caps and `169.254/16` LAN upgrades,
  off-link/wrong-port spoof bursts, synthesized `NSEC` caching and
  contradictions, ambiguous `fe80::` `scope_id` fail-closed handling,
  single-stack bind failures, transient receive errors, short sends, and
  interface snapshot refreshes) over a deterministic virtual-clock in-memory
  `DnsTransport` and `aioduct::dns::driver::pool::doh` (HTTP/1.1 keep-alive,
  inline HTTP/2, and multiplexed pooled HTTP/2 over zero-TLS `doh_http` helpers)
  over deterministic chunked/fault-injecting duplex streams verifying bounded
  polling termination, `MAX_CONSECUTIVE_UDP_CYCLES` burst handling, `TC=1` TCP
  fallback, RFC 8484 §5.2 framing/status/media-type/65,535-byte cap
  enforcement, single-stream `RST_STREAM` isolation, `GOAWAY` and idle-timeout
  eviction, and zero leaked sockets, timers, or handles.
- `fuzz_client_execute_machine`: fuzzes internal Sans-IO
  `aioduct::client::execute_machine` (`ExecuteMachine`) and
  `aioduct::client::replay` (`FinalizedRequestState`, `StaleReplayBudget`,
  `RequestReplayPolicy`, `CoalescedRetryToken`) with arbitrary multi-hop
  redirects, cache hits/304 revalidations/`stale-if-error`, Digest 401
  challenges, cookies, HSTS, and `https_only` configurations verifying bounded
  termination, cleartext rejection under `https_only`, cross-origin credential
  and sensitive-header stripping, `OneShot` non-replayability, single-use stale
  replay budgets, and coalesced retry token refund parity.
- `fuzz_client_dispatch_machine`: fuzzes internal Sans-IO
  `aioduct::client::dispatch_machine` (`DispatchRoutePlan`,
  `DirectConnectMachine`, `classify_pooled_send_result`,
  `classify_fresh_send_result`, `capture_fresh_replay_head`) and
  `aioduct::client::service_binding` (`fuzz_service_binding_plan`: RFC 9460
  `HTTPS` candidate planning, ALPN intersection, `Alt-Svc` consistency
  reconciliation, Additional/hint address selection, and protected-DNS error
  classification) with arbitrary URIs, protocol hints, proxy/direct modes,
  recovery deadlines, adaptive h2c redial faults, and pooled/fresh send
  outcomes verifying Local/proxied/HTTP HTTP/3 rejection, fail-closed expired
  recovery deadlines, TLS enforcement on HTTPS origins, zero leaked
  `H2cProbeCache` probe tokens, coalesced `421` `RejectedAlias` attachment,
  and bounded/deduplicated RFC 9460 service-binding plans.
- `fuzz_happy_eyeballs`: fuzzes internal Sans-IO `aioduct::happy_eyeballs`
  across five track-dispatched modes (`data[0] % 5`): (0) RFC 8305 §4
  canonical IPv4/IPv6/IPv4-mapped `interleave`; (1) `PendingTcp` and
  `AttemptStart` interval/fallback-clock invariants; (2) `race_candidates`
  under a deterministic virtual-clock runtime checking reserve-time 250 ms
  stagger, 10 ms min spacing, lazy `allow_parallel` gating, `failure` out-slot
  semantics, and zero handle/slot/timer leaks; (3) supervised `race` and
  `race_while` with `DialTicket` disposal and observer lifecycle ordering; and
  (4) direct synchronous `HappyEyeballsMachine` `MonoTime` sequences verifying
  `MonoTime::MAX` saturation, signed start-timestamp skew, `ActiveAttempts::Many`
  / `ActionQueue::Many` cancellation, and out-of-order/duplicate/post-terminal
  event idempotence.
- `fuzz_chunk_download`: fuzzes `aioduct::chunk_download` across six
  track-dispatched modes (`data[0] % 6`): (0) `validator`, range planning,
  `HEAD`/`GET` probe classification, `206` header validation,
  `reconcile_part_encodings`, and `DownloadConfig` edge errors; (1) the
  deterministic oracle across all 7 `FuzzOracleServerMode`s, parallel
  `concurrency = 1..=4`, `RetryBudget` exhaustion/refund, mid-flight worker
  cancellation across `engine` + `parallel`, and unpolled dropped workers;
  (2) adversarial scripted responses across all 5 engine entry points and sink
  failures; (3)/(4) `driver.rs` end-to-end across `SendMode` and `!Send`
  `LocalMode` over an in-memory HTTP/1.1 `FuzzTcpTransport` connector with
  counting `ChunkEngineProvider` leases, `LeasedBody` EOF/error/early-drop
  checks, `PolicyCache`, `EngineTransport`, and `ChunkDownload` terminal
  methods (`download`, `download_into`, `download_chunks`, `download_to_sink`)
  verifying RFC 9110 validator, `If-Range`, range-partition, prefix
  continuation, `200`/`203` replacement, omitted `Content-Encoding`
  inheritance, `max_bytes`, byte-exact reassembly, `OutputGuard` rollback, and
  zero leaked leases or timers; and (5) pure synchronous two-tier state-machine
  fuzzing of `ChunkDownloadCoordinator` + `PartStreamMachine` across
  `SingleBuffer`/`Chunks`/`Sink`, ground-truth byte-for-byte reassembly
  (clean ranged, `200`/`203` full replacement, `Sink` `FallbackCompressed`,
  and transient body retries), adversarial scripted sequences with trailing
  drain/backoff out-of-phase event resilience, `CancelWorkers -> WorkersDrained`
  barriers, exact `RetryBudget` withdraw/consume/refund balance on early
  cancellation, and `PartStreamMachine` (`full_body`, `exact_body`, `ranged`
  with prefix continuation and `ResetSubrange` retry rollback) chunk-split
  invariance.
- `fuzz_bandwidth_and_h3_admission`: fuzzes `aioduct::bandwidth`
  (`BandwidthLimiter`, `BandwidthBody`) under deterministic synthetic clocks and
  `aioduct::h3_admission` (`AdmissionCore`, `OpeningCore`, RFC 9114 §8
  error-code classification, and RFC 9114 §§3.1.2/4.2/4.3.1 request-head
  validation) with arbitrary rates (`0`, `1`, small, >1 GB/s, `u64::MAX`),
  data/empty/trailer/pending/error body frame streams, shared-bucket contention,
  early drops, and arbitrary stream-open/submission/GOAWAY/terminal-close
  interleavings verifying exact rate conservation, positive wait rounding,
  byte-for-byte data and trailer preservation, zero leaked timers/listeners, and
  RFC 9114 §5.2 post-GOAWAY admission blocking.
- `fuzz_pool_coalescing_and_h2_exchange`: fuzzes internal
  `aioduct::pool::coalescing` (RFC 9110 §§4.3.4–4.3.5 / RFC 9113 §9.1.1
  `san_lookup_name`, `wildcard_san_suffix`, `PoolKey::matches_alias_route`,
  `Rejections` 256-entry LRU eviction and per-request `RejectedAlias` exclusion
  preservation, and end-to-end `ConnectionPool` SAN-index accounting) and
  `aioduct::pool::h2_exchange` (`ExchangeBudget`, `H2Lease`, `H3Lease`,
  `H2Body`, `UploadData`, and `H2Response`) under a deterministic virtual clock
  verifying IP-ID vs. DNS-ID wildcard isolation, concurrent stream cap
  enforcement, `H2Body`/`H2Response` early drop and cancellation accounting,
  and zero leaked live permits or SAN index entries after teardown.
- `fuzz_message_signature_verify`: fuzzes RFC 9421 / RFC 9530 verification
  (`MessageSignatureVerificationPolicy`, `MessageSignatureRequestContext`,
  `MessageSignatureResponseContext`, `verify_request`, `verify_response`, and
  `verify_request_response`) and `AutomaticMessageSignature` (`new`,
  `new_async_send`, `new_async_local`, `covers_host`, `prepare_headers`,
  `forward_response_requirements`, and response preparation) with a
  deterministic HMAC-SHA256 signer verifying round-trip success, single-byte
  signature/header/trailer/body tamper rejection, timestamp/age/clock-skew
  enforcement, `alg`/`keyid`/required-component policy checks, and same-label
  header stripping prior to signing.
- `fuzz_body_timeout_and_sse_stream`: fuzzes internal `aioduct::timeout`
  (`Timeout`, `RaceDeadline`, `race_deadline`, `ReadTimeoutBody`,
  `WriteTimeoutBody`, `FirstByte`/`BodyCompletion`, and
  `UploadProgress`/`TrackedUpload` across `SendMode` and `LocalMode`) under a
  deterministic virtual-clock `RuntimeCompletion`, `aioduct::response::body_transforms`
  (`LimitedBody` and `Response::decompress` with 204/206/304 bypass, valid and
  corrupted gzip/deflate/brotli/zstd chunked streams, and encoded/decoded size
  caps), `aioduct::body` (`RequestBody`, `StreamingBody`, `ObservedRequestBody`,
  and `ObservationHandle`), and `aioduct::sse::stream` (`SseStream`/`SseCore`
  unobserved and observed with `SseContinuation`) verifying strict deadline
  ordering, zero leaked timers/wakers, exact `size_hint` clamping, post-error
  termination, chunking parity with `SseDecoder`, and monotonic
  `peak_buffered_input_bytes`.
- `fuzz_observer_lifecycle`: fuzzes internal `aioduct::observer` lifecycles
  (`continuation`, `connection_owner`, `transport`, `host`, and value helpers)
  with deterministic zero-network recording observers verifying single
  `RequestFinish` delivery, balanced acquisition/rate-limit/backoff/cleanup
  scopes, `AttemptEvent::Failed` deduplication, `RequestAttemptCounter`
  monotonicity, `DialLinked` parity, single establishment and lifecycle
  terminals on `ConnectionObservationOwner`, deferred terminal delivery across
  `EligibilityChange` leases, `HostRequestObservation` SSE/body/finish
  invariants, strict `Interest` bitmask suppression, and panic-freedom under
  arbitrary URIs, authorities, IPs, ports, and `Interest` flags.
- `fuzz_client_connection_lifecycle`: fuzzes internal
  `aioduct::client::connection_deadline` (`AttemptTimeouts`,
  `ConnectionDeadline`, `DispatchDeadline`, `FirstByte` racing across zero and
  overflow-safe `Duration::MAX` bounds), `aioduct::client::connection_lifecycle::h1`
  and `h1/local` (`H1Body`, `H1Terminal`, `wait_for_ready_on_eof`,
  `SendH1Returns`, `LocalH1Returns`, `CloseOnDrop`, and real Hyper HTTP/1.1
  wire responses under a deterministic virtual-clock runtime and in-memory mock
  transports), and `aioduct::client::connection_lifecycle` observation,
  `H2Recovery`, error-classification, target-preparation, `share_multiplex`,
  and closed-sender recovery helpers verifying earliest-deadline precedence,
  fail-closed `before_dispatch`, byte-exact data/trailer/size-hint
  preservation, zero dirty checkins, exact observer event sequences, and zero
  leaked pool slots, tasks, or timers.
- `fuzz_quic_driver`: fuzzes the internal in-house `quinn-proto` async QUIC
  driver (`aioduct::quic::{driver_state,endpoint,connection,stream,udp,udp_api}`)
  with zero TLS, zero OS sockets, zero threads, and zero sleeps via a pure-Rust
  `MockQuicCrypto` (exchanging serialized `TransportParameters` inside real
  QUIC `CRYPTO` frames), `VirtualUdpSocket`, and `ManualQuicRuntime` across four
  tracks (`data[0] % 4`): (0) `EcnCodepoint`, `poll_send_loop`,
  `should_record_io`, and `Driver`/`HandleOwner` `EndpointLost` cascading;
  (1) `QuicEndpoint` error paths, GRO batching, stateless response backpressure,
  fatal recv socket release before `disposed()`, early driver drop, and idle
  drain; (2) full 1-RTT connection handshake and fuzzed
  `open_bi`/`open_uni`/`accept_bi`/`accept_uni`, `QuicSendStream`
  (`poll_write`, `finish`, `reset`, `stopped`), `QuicRecvStream`
  (`poll_read_chunk`, `stop`), `attach`, `close`, GSO/backpressure/`EINTR`,
  packet loss, virtual clock advances, and disposal; and (3) adversarial raw
  UDP datagrams with fuzzed `UdpRecvMeta` injected into `QuicEndpoint`.
- `fuzz_h3_transport_lifecycle`: fuzzes internal zero-TLS `aioduct::h3_transport`
  state machines across eight explicitly dispatched tracks (`data[0] % 8`):
  `ownership`, `response` (including RFC 9114 response head validation),
  `driver` (via `quic::driver_state`), `lifecycle` (including
  `prefer_driver_cause` and pool-retirement normalization),
  `error`/`handshake`/`request` (including `can_promote_to_goaway`,
  `should_replace_with_driver_cause`, `can_recover_opening_request`,
  `downgrade_error_after_interim`, `prefer_local_close_cause`, and
  `OpenRejection`), `admission` + `connection` (`WriteProgress`,
  `record_goaway_min`) + `request_open` (`OpeningBody`), and a deterministic
  in-memory QUIC stream/connection double wired directly to `h3_proto`
  (`PeerUniStreams`, `ControlStreamState`, QPACK encoder/decoder validators,
  `ResponseStream`, and `encode_request_headers`) with virtual clocks and zero
  TLS, sockets, or sleeps verifying revocation, reentrant `Drop`/`Wake` safety,
  `GOAWAY` precedence, replay evidence, and zero leaked registrations or
  admission listeners.
- `fuzz_upgrade_and_websocket`: fuzzes internal `aioduct::upgrade`
  (`local_handoff`, `managed`, `driver`, `observation`, and `mod.rs`) across
  both `SendMode` and `LocalMode` using deterministic in-memory fault-injecting
  duplex I/O, a zero-thread `RuntimePoll` executor, and recording observers
  verifying bidirectional `LocalUpgrade` handoff and `CLAIMS` cleanup,
  buffered prefix preservation and empty-slice release, `ManagedIo` owner-drop
  waker wakeups, `PendingUpgrade` / `Upgraded` / `RawUpgraded` / `into_inner`
  detachment and drop order (`io` before `CloseOnDrop` and
  `ActiveStreamPermit`), HTTP/1.1 `101` and HTTP/2 Extended CONNECT upgrade
  paths, strict `Interest` bitmask gating, saturating byte accounting, and
  single terminal event delivery.
- `fuzz_client_flow_and_auto_tune`: fuzzes `aioduct::address_family`
  (`AddressFamily` filtering, stable reordering, IPv4-mapped IPv6 canonicalization,
  and Happy Eyeballs interleave preservation), `aioduct::auto_tune` and
  `aioduct::client::auto_tune` (`AutoTuneConfig` and `select_protocol` bounds,
  monotonicity, `CONNECT`/`Upgrade` bypass, and zero body polling),
  `aioduct::client::resolve` (IP-literal bypass including bracketed IPv4
  rejection, port derivation, deadline and error preservation, `AddressFamily`
  application, and load-balanced route checks), `aioduct::client::request_flow`
  (default-header multi-value merging, cookie refresh, automatic
  `Content-Digest`, HSTS upgrade idempotence, redirect method rewrite and
  RFC 9110 §15.4 item 5 / §10.1.3 `Referer` downgrade stripping, `force_addr`
  origin scoping, and virtual-clock `finalize_response`), and
  `aioduct::client::request_replay` (`ReplayableRequestHead` capture/restore,
  `Content-Length` / `Transfer-Encoding` hygiene, owned protocol metadata
  preservation, and unknown extension exclusion) with zero TLS, OS sockets, or
  wall-clock sleeps.
- `fuzz_h2_proto_hpack`: fuzzes the in-house Sans-IO HTTP/2 protocol engine
  (`aioduct::h2_proto::{hpack/*, frame, settings, headers, flow_control,
  client}`) with deterministic virtual clocks and zero OS sockets, sleeps, or
  TLS across three tracks: HPACK raw decoding, Huffman EOS/padding rejection,
  integer prefix overflow, dynamic-table resize/eviction, and encoder/decoder
  round-trip parity (RFC 7541); raw wire frame parsing across arbitrary chunk
  boundaries, frame round-trips, `SETTINGS` validation/atomicity, `CONTINUATION`
  interleaving, and pseudo-header/trailer validation (RFC 9113, RFC 8441); and
  flow-control/BDP bounds (`<= 2^31 - 1`), DoS limits, `GOAWAY`
  `last_stream_id` replayability invariants, and clean teardown on
  `ClientConnection`.
- `fuzz_h3_proto_qpack`: fuzzes the in-house pure Sans-IO HTTP/3 protocol engine
  (`aioduct::h3_proto::{varint, frame, settings, control, qpack, headers, stream,
  error}`) with zero QUIC sockets, TLS, or sleeps across eight explicitly
  dispatched tracks (`data[0] % 8`): RFC 9000 §16 varint roundtrips, non-minimal
  encodings, and chunk invariance; frame encoding/decoding, GREASE/`0x41`/`0x54`
  skipping, reserved HTTP/2 frame checks, and truncated-FIN `H3_FRAME_ERROR`;
  `SETTINGS` validation (reserved H2 IDs, duplicates, booleans, GREASE, preface
  roundtrip); control-stream and peer uni-stream state machines (`GOAWAY`
  monotonicity/floods, `CANCEL_PUSH`, duplicate/Push/aborted uni streams);
  RFC 9204 QPACK static-table lookup, Huffman/literal roundtrips, `NeverIndexed`,
  dynamic-table rejection, integer overflow, and encoder/decoder stream
  validators; RFC 9114 request/response/trailer header validation; and
  `ResponseStream` phase transitions (`1xx`, `DATA`, 0-length `DATA` floods,
  trailers, `PUSH_PROMISE`, `Content-Length`, bodyless `HEAD`/`204`/`304`, and
  `error.rs` conversions).
- `fuzz_h2_transport_lifecycle`: fuzzes internal in-house HTTP/2 transport
  modules (`aioduct::h2_transport::{mod,state,driver,body,upgrade,error}`) across
  both `SendMode` and `!Send` `LocalMode` using deterministic in-memory
  fault-injecting duplex I/O and a virtual clock (zero OS sockets, zero sleeps,
  zero TLS) covering concurrent stream open/upload/cancel/drop, Dekker-ordered
  cancellation, socket-flushed upload lease retention, `GOAWAY` (`last_stream_id`
  replayability), `RST_STREAM` (`REFUSED_STREAM` and `UploadAborted`), partial
  reads/writes/`Pending`/EOF/I/O errors, HTTP/2 `CONNECT` and RFC 8441 Extended
  `CONNECT` (`H2UpgradeIo`) tunnels, `H2Control` preface deadlines and
  metrics-once delivery, and zero leaked streams, leases, bodies, wakers,
  commands, or timers after teardown.
- `fuzz_cli_untrusted_parsers`: fuzzes the zero-TLS, zero-tokio CLI download
  untrusted-input boundary parsers exported via `aioduct_cli::__fuzz`
  (`crates/aioduct-cli/src/__fuzz.rs`): `filename.rs` (`from_url_and_headers`,
  `from_url`, `sanitize_file_name`, `sanitize_relative_path` with RFC 5987,
  quote-aware `Content-Disposition`, traversal, control/NUL, and Windows
  reserved-name invariants), `piece/bitfield.rs` (`BitfieldMan` bounds,
  `piece_length == 0`, overflow, canonical masking, and byte/hex round-trips),
  `webdav_xml.rs` (`parse_multistatus`, `resolve_href`, `is_self_reference`),
  `control_file_format.rs` (`ControlFile::from_json_str`, `validate`, and
  `decode_bitfield` agreement plus JSON round-trips), and `checksum_spec.rs`
  (`parse` SHA-256 canonicalization and round-trips).

## Common commands

Run from the repository root (`Justfile` delegates to `cargo xtask fuzz`):

```console
# Discover and validate all registered targets and committed seed directories
just fuzz-list

# Build every target once and replay all committed seeds (`-runs=0`, validating dicts)
just fuzz-check-all

# Fast PR seed check: build with `--dev` (ASan + debug assertions) and replay all seeds
just fuzz-check-pr

# Build a single target and replay its committed seeds (`-runs=0`)
just fuzz-check parse_digest_auth

# Run bounded exploration with guardrails (-timeout=10, -rss_limit_mb=2048)
just fuzz-explore parse_digest_auth 30

# Run exploration with persistent minimized corpus (`-merge=1`, 8 MiB cap)
cargo xtask fuzz explore \
  --target parse_digest_auth \
  --max-total-time 60 \
  --corpus-dir fuzz/corpus/parse_digest_auth

# Run a CI shard locally (parallel exploration + corpus minimization + reports)
cargo xtask fuzz run-shard \
  --shard-index 0 --shard-total 6 \
  --max-total-time 30 --concurrency 4 \
  --corpus-root fuzz/corpus

# Generate merged LLVM source-based HTML + Markdown coverage (requires nightly `llvm-tools-preview`)
just fuzz-coverage

# List available fuzz targets directly via cargo-fuzz
cargo +nightly fuzz list --fuzz-dir fuzz
```

## Continuous fuzzing layout

- **Dynamic discovery & workflow path sync**: `cargo xtask fuzz list` (enforced
  by `just check-gates`) discovers targets from `fuzz/Cargo.toml`, rejects
  unregistered `fuzz/fuzz_targets/*.rs` files, requires non-empty
  `fuzz/seeds/<target>/` directories, and verifies that every fuzzed source
  module referenced in `crates/aioduct/src/__fuzz.rs`,
  `crates/aioduct-cli/src/__fuzz.rs`, and `fuzz/fuzz_targets/*.rs`
  is covered by `.github/workflows/fuzz.yml`'s `on.pull_request.paths` (with no
  stale/missing workflow path entries). `.github/workflows/fuzz.yml` never
  hardcodes target names.
- **Dictionaries (`fuzz/dicts/<target>.dict`)**: Every registered fuzz
  target must have a non-empty libFuzzer keyword dictionary at
  `fuzz/dicts/<target>.dict`. Presence, non-emptiness, syntax, and
  orphan rejection are enforced by `cargo xtask fuzz list` (and
  `just check-gates`), and the dictionary is automatically passed via
  `-dict=` during `fuzz check`, `fuzz explore`, and `run-shard`.
- **Sharded persistent corpus & automatic crash minimization**: Scheduled and
  manual runs execute across 6 shards assigned by stable FNV-1a hash (up to 4
  targets in parallel per runner), restore per-shard minimized corpora from
  durable GitHub Actions Artifacts (`fuzz-corpus-shard-0..5`, via
  `.github/actions/restore-latest-artifact`, pruning stale zombie directories),
  upload updated shard corpora with 30-day retention from `main`, run
  `libFuzzer -merge=1` with an 8 MiB per-target cap, automatically run
  `cargo +nightly fuzz tmin` on newly discovered crashes, surface zero-coverage
  or stalled-throughput warnings in `GITHUB_STEP_SUMMARY`, and open or update a
  deduplicated `fuzz` GitHub issue on scheduled failures. Seed replay runs with
  `-timeout=10` and `-rss_limit_mb=2048` guardrails.
- **Daily parallel source-based coverage**: Every day (`0 4 * * *`) or on
  `workflow_dispatch` with `run_coverage=true`, `fuzz-coverage` restores all 6
  shard corpora artifacts into isolated directories (`fuzz/corpus-shards/0..5`)
  and restores `fuzz-coverage-history` via
  `.github/actions/restore-latest-artifact` (with a legacy `actions/cache`
  fallback for one-time migration), runs
  `cargo xtask fuzz coverage` in parallel (`--concurrency 4`, excluding
  `fuzz_harness.rs` / `__fuzz.rs` / `__bench.rs` / test scaffolding), publishes
  line/region/function tables in `GITHUB_STEP_SUMMARY`, uploads
  `fuzz-coverage-html` (30-day retention; `fuzz-coverage-html-subset` when
  `targets` is set) and `fuzz-coverage-history` (90-day retention on `main`),
  updates up to 240 history entries for the site dashboard
  (`/dev/fuzz/`, default 14-day trend with selectable 1–60 day range) and source
  HTML report (`/dev/fuzz-coverage/`), and triggers GitHub Pages deployment on
  `main`.

### CLI untrusted-input fuzzing policy

- **Admission boundary**: Fuzz only pure parsers and validators of untrusted
  remote network bytes (`Content-Disposition`, URL filename extraction, WebDAV
  XML, future remote manifests/metadata) and persisted disk formats (`.control`
  JSON, bitfields, future cache/config files). Exclude `clap` flags, TUI
  rendering and input (`ratatui`/`crossterm`/`indicatif`), terminal formatting,
  and thin OS/network I/O glue.
- **Isolation & CI gate**: `crates/aioduct-cli` exposes its fuzzed surface
  solely through `--no-default-features --features __fuzz` and
  `crates/aioduct-cli/src/__fuzz.rs` (zero `aioduct`, zero `tokio`, zero TLS,
  and zero TUI dependencies), enforced by
  `cargo clippy -p aioduct-cli --no-default-features --features __fuzz --all-targets -- -D warnings`.
- **Workflow sync & granularity**: `xtask/src/fuzz/workflow_paths.rs`
  automatically discovers every `use crate::...` in
  `crates/aioduct-cli/src/__fuzz.rs` and enforces `.github/workflows/fuzz.yml`
  `on.pull_request.paths` coverage. Small CLI parsers stay multiplexed inside
  `fuzz_cli_untrusted_parsers` unless a new CLI format grows into a standalone
  state machine.

## Handling findings

1. Reproduce with the saved artifact under `fuzz/artifacts/<target>/`:
   `cargo +nightly fuzz run --fuzz-dir fuzz <target> fuzz/artifacts/<target>/<crash-file>`
2. Minimize the reproducer with `cargo +nightly fuzz tmin --fuzz-dir fuzz <target> <crash-file>`.
3. Verify expected behavior against the vendored RFC text in `references/rfc/`.
4. Add a regular stable Rust unit regression test in `crates/aioduct/src/` or
   `crates/aioduct-dpdk-net/src/` before fixing the parser/state machine, and add
   a small human-readable seed under `fuzz/seeds/<target>/` only when it covers a
   new syntax shape.
