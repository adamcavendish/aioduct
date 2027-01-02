# Miri, fuzzing, and WASI-P2 verification

Specialized verification gates for `unsafe` code, pure Sans-IO state machines,
wire/header parsers, and portable WASI-P2 modules. All recipes live in
[Justfile](../../Justfile).

## Miri shards and Sans-IO state machines

Run the narrowest matching shard via `just miri-shard <shard>` when touching
`unsafe` blocks, buffer/pointer invariants, clocks, or Sans-IO state machines:

| Shard | Covered surface |
| --- | --- |
| `core` | Entropy, clocks, `read_buf`, `FakeRuntime`, proxy wire/handshake machines, discovery/isolation/membership machines, chunk-download validator/machine |
| `platform` | System DNS config parsing (OS-agnostic parts), local upgrade driver, observer, happy-eyeballs |
| `dns-proto` | Wire codec, EDNS, SVCB/HTTPS, DoQ/DoH3 framing, DNSSEC helpers |
| `dnssec-validator`, `dnssec-referrals` | DNSSEC chain validation, referral handling, and key/signature lifetimes |
| `h2-proto`, `h2-transport-h3` | HTTP/2 and HTTP/3 Sans-IO protocol and transport state machines |

- **Wire new Sans-IO machines into Miri**: whenever extracting a pure state
  machine under `crates/aioduct/src/`, add its test module prefix to the
  appropriate shard in [Justfile](../../Justfile) so CI Miri executes it
  automatically.
- **Exclude OS-only tests via `--skip`, not `#[cfg(not(miri))]`**: isolate
  filesystem or OS-API tests into dedicated submodules and filter them in the
  shard's `--skip` list so production modules stay free of dead-code warnings
  under Miri.

## Fuzz harnesses and layout budgets

See [fuzz/README.md](../../fuzz/README.md) for the target catalog and nightly
`cargo-fuzz` prerequisites. When adding or migrating harnesses:

- **Keep `__fuzz` in `crates/*/src` thin**: expose only minimal
  `#[doc(hidden)]` facade shims (`fuzz_shim.rs`) with zero inline
  `mod fuzz_harness` blocks and zero `#[cfg(test)]` inside in-crate fuzz files.
- **Use directory targets for stateful machines**: put complex targets under
  `fuzz/fuzz_targets/<name>/main.rs` with sibling modules (<= 1,500 lines per
  file) and keep `fuzz/src/` limited to small deterministic primitives.
- **Enforce layout and seed replay**: run `just check-fuzz-layout` (shrink
  legacy ceilings with `--print-budget` after migrations) and replay committed
  seeds with `just fuzz-check <target>` (`-runs=0`).

## Portable and WASI-P2 checks

- **Portable module edits**: after editing code outside
  `#[cfg(not(target_arch = "wasm32"))]`, run `just test-wasi-p2` to check
  `wasm32-wasip2` feature combinations and execute guest unit tests under
  Wasmtime.
- **Host adapter edits**: after changing Wasmtime host adapters, policy
  boundaries, or guest/host streaming, run `just test-wasmtime-e2e` across
  isolated `tokio`, `smol`, and `compio` builds.
