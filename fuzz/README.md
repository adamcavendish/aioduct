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

## Common commands

Run from the repository root (`Justfile` delegates to `cargo xtask fuzz`):

```console
# Build a target and replay all committed seeds (`-runs=0`)
just fuzz-check parse_link_headers
just fuzz-check parse_forwarded
just fuzz-check parse_accept_signature
just fuzz-check parse_message_signature

# Run bounded exploration using a temporary corpus seeded from fuzz/seeds/
just fuzz-explore parse_link_headers 30
just fuzz-explore parse_forwarded 30
just fuzz-explore parse_accept_signature 30
just fuzz-explore parse_message_signature 30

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
