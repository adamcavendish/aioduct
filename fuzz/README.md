# aioduct parser fuzzing

Standalone `cargo-fuzz` workspace for stateless RFC parsers and DPDK wire/TCP
state machines in `crates/aioduct` and `crates/aioduct-dpdk-net`. This directory
is intentionally isolated from the root Cargo
workspace so the shipped crates stay on stable Rust (MSRV 1.97); nightly is
scoped solely to `fuzz/` and `.github/workflows/fuzz.yml`.

## Prerequisites

- Rust nightly toolchain (`rustup toolchain install nightly`)
- Pinned `cargo-fuzz 0.13.2` (`cargo install --locked --version 0.13.2 cargo-fuzz`)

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
- `parse_dns_wire`: fuzzes internal `aioduct::dns::wire` (RFC 1035/2181/2308/3596/3597/4343/5452/6762/6891/7766)
  with raw wire packets, TCP 2-byte framed streams, ASCII names, and
  structure-aware query/response generators verifying compression pointer safety,
  uncompressed/compressed round-trips, 0x20 case preservation, `Unicast` vs
  `Multicast` bit-15 isolation, EDNS0 OPT constraints, RFC 5452 response
  matching, and RFC 2308 negative TTL zone ownership.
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
  (`ExchangeMachine`, `LookupMachine`, `DnsCache`, and `ServerTracker`) under
  deterministic synthetic time and deterministic `SeededDnsRng` with raw wire
  packets and structure-aware scripts verifying bounded stepping, RFC 5452
  TxId/0x20/peer-address validation, `TC=1` UDP-to-TCP fallback, EDNS0
  `FORMERR`/`BADVERS`/`NOTIMP` downgrade, CNAME hop cap (<= 8) and loop
  detection, RFC 7686 `.onion.` zero-wire-leak, RFC 2308 negative caching, and
  RFC 8767 serve-stale fallback.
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
- `parse_connect_handshake`: fuzzes internal `aioduct::client::connect_handshake`
  (`parse_connect_response`, RFC 9110 §9.3.6 / RFC 9112 §§4–5) with raw
  response heads and structure-aware HTTP/1.0 and HTTP/1.1 generators verifying
  strict CRLF framing, 3-digit status-code parsing, NUL/CTL and obs-fold
  rejection, header-count limits, and trailing-byte smuggling rejection.
- `parse_socks_wire`: fuzzes internal `aioduct::socks4` and `aioduct::socks5`
  wire parsers and request encoders (SOCKS4/4a, RFC 1928, RFC 1929) with raw
  reply streams and structure-aware generators verifying SOCKS4/4a NUL-byte
  rejection and request round-trips, SOCKS5 method-selection and RFC 1929
  username/password auth replies, IPv4/IPv6/Domain CONNECT request/reply
  framing, reserved-byte validation, and retryable vs. fatal error mapping.
- `parse_doh_response`: fuzzes internal `aioduct::dns::doh_response`
  (RFC 8484 / RFC 9110 §8.3.1 / RFC 9111 §5.1) with raw headers/chunks and
  structure-aware generators verifying strict `200 OK`, `application/dns-message`
  media-type and parameter parsing, HTTP OWS-only `Content-Encoding` /
  `Content-Length` / `Age` validation, `Age` `u32::MAX` clamping, and the
  65,535-byte DNS payload cap.
- `parse_h3_uni_stream`: fuzzes internal `aioduct::h3_uni_stream`
  (`UniStreamTypeSniffer`, RFC 9000 §16 / RFC 9114 §§4.6, 6.2) with raw streams
  and structure-aware 1/2/4/8-byte varint generators verifying chunk-boundary
  invariance, minimal and non-minimal Push Stream (`0x01`) detection, early EOF
  tolerance, single-emission semantics, and unknown/GREASE stream types.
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

## Common commands

Run from the repository root (`Justfile` delegates to `cargo xtask fuzz`):

```console
# Build a target and replay all committed seeds (`-runs=0`)
just fuzz-check parse_link_headers
just fuzz-check parse_forwarded
just fuzz-check parse_accept_signature
just fuzz-check parse_message_signature
just fuzz-check parse_sse
just fuzz-check parse_cookies
just fuzz-check parse_hsts
just fuzz-check parse_netrc
just fuzz-check parse_no_proxy
just fuzz-check parse_dns_wire
just fuzz-check parse_digest_auth
just fuzz-check parse_digest_fields
just fuzz-check parse_alt_svc
just fuzz-check parse_content_range
just fuzz-check parse_http_date
just fuzz-check parse_retry_after
just fuzz-check parse_cache_control
just fuzz-check parse_message_framing
just fuzz-check parse_dns_system_conf
just fuzz-check fuzz_dns_exchange_lookup
just fuzz-check parse_multipart
just fuzz-check parse_http_field
just fuzz-check parse_structured_fields
just fuzz-check parse_h2_peer_settings
just fuzz-check parse_connect_handshake
just fuzz-check parse_socks_wire
just fuzz-check parse_doh_response
just fuzz-check parse_h3_uni_stream
just fuzz-check parse_problem_details
just fuzz-check parse_dpdk_wire
just fuzz-check fuzz_dpdk_tcp_state

# Run bounded exploration using a temporary corpus seeded from fuzz/seeds/
just fuzz-explore parse_link_headers 30
just fuzz-explore parse_forwarded 30
just fuzz-explore parse_accept_signature 30
just fuzz-explore parse_message_signature 30
just fuzz-explore parse_sse 30
just fuzz-explore parse_cookies 30
just fuzz-explore parse_hsts 30
just fuzz-explore parse_netrc 30
just fuzz-explore parse_no_proxy 30
just fuzz-explore parse_dns_wire 30
just fuzz-explore parse_digest_auth 30
just fuzz-explore parse_digest_fields 30
just fuzz-explore parse_alt_svc 30
just fuzz-explore parse_content_range 30
just fuzz-explore parse_http_date 30
just fuzz-explore parse_retry_after 30
just fuzz-explore parse_cache_control 30
just fuzz-explore parse_message_framing 30
just fuzz-explore parse_dns_system_conf 30
just fuzz-explore fuzz_dns_exchange_lookup 30
just fuzz-explore parse_multipart 30
just fuzz-explore parse_http_field 30
just fuzz-explore parse_structured_fields 30
just fuzz-explore parse_h2_peer_settings 30
just fuzz-explore parse_connect_handshake 30
just fuzz-explore parse_socks_wire 30
just fuzz-explore parse_doh_response 30
just fuzz-explore parse_h3_uni_stream 30
just fuzz-explore parse_problem_details 30
just fuzz-explore parse_dpdk_wire 30
just fuzz-explore fuzz_dpdk_tcp_state 30

# List available fuzz targets directly
cargo +nightly fuzz list --fuzz-dir fuzz
```

## Handling findings

1. Reproduce with the saved artifact under `fuzz/artifacts/<target>/`:
   `cargo +nightly fuzz run --fuzz-dir fuzz <target> fuzz/artifacts/<target>/<crash-file>`
2. Minimize the reproducer with `cargo +nightly fuzz tmin --fuzz-dir fuzz <target> <crash-file>`.
3. Verify expected behavior against the vendored RFC text in `references/rfc/`.
4. Add a regular stable Rust unit regression test in `crates/aioduct/src/` or
   `crates/aioduct-dpdk-net/src/` before fixing the parser/state machine, and add
   a small human-readable seed under `fuzz/seeds/<target>/` only when it covers a
   new syntax shape.
