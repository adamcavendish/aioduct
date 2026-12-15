# aioduct parser fuzzing

Standalone `cargo-fuzz` workspace for stateless RFC header parsers in
`crates/aioduct`. This directory is intentionally isolated from the root Cargo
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

# List available fuzz targets directly
cargo +nightly fuzz list --fuzz-dir fuzz
```

## Handling findings

1. Reproduce with the saved artifact under `fuzz/artifacts/<target>/`:
   `cargo +nightly fuzz run --fuzz-dir fuzz <target> fuzz/artifacts/<target>/<crash-file>`
2. Minimize the reproducer with `cargo +nightly fuzz tmin --fuzz-dir fuzz <target> <crash-file>`.
3. Verify expected behavior against the vendored RFC text in `references/rfc/`.
4. Add a regular stable Rust unit regression test in `crates/aioduct/src/`
   before fixing the parser, and add a small human-readable seed under
   `fuzz/seeds/<target>/` only when it covers a new syntax shape.
