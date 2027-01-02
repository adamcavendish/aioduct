# Multi-runtime and feature-matrix tests

Placement rules, matrix budgets, and validation order for tests spanning Tokio,
smol, Compio, blocking, and WASI-P2. For runtime coding pitfalls and loopback
peer hygiene, see [defensive-patterns.md](../defensive-patterns.md).

## Placement decision table

Choose the test layer from what the scenario needs to exercise:

| Scenario | Layer & path | Matrix / runner rule |
| --- | --- | --- |
| Pure protocol, parser, scheduler, or state-machine logic | `--lib` unit test using pure inputs or `FakeRuntime` | Runtime-agnostic; eligible for Miri shards |
| Shared runtime behavior (HTTP, pool, DNS, TLS, proxy, timeouts, retries) | Integration test under `[<scope>::]contract::<runtime>::<capability>::<scenario>` | Zero `#[ignore]`; symmetry and parity enforced by `just check-test-matrix` |
| Manual high-concurrency soak or long-duration stress entrypoint | Integration test *outside* `contract::` with `#[ignore = "..."]` | Excluded from matrix symmetry; run explicitly with `--ignored --nocapture --test-threads=1` |

Group new integration test modules into the three existing domain binaries in
`crates/aioduct/Cargo.toml` instead of adding standalone top-level `tests/*.rs`
binaries:

- `integration_http`: `cache`, `forwarding`, `headers`, `http1`,
  `protocol_semantics`, and runtime-specific smoke suites (`smol_integration`,
  `compio_integration`)
- `integration_transport`: `conn_lifecycle`, `dns`, `h3_integration`, `proxy`,
  `timeouts`, `tls`, `transport`
- `integration_client`: `basic_requests`, `decompression`, `observability`,
  `redirects`, `retry`, `streaming`

## Matrix budgets and runtime isolation

- **Respect `TOKIO_EXCLUSIVE_TEST_BUDGET` in `xtask/src/test_matrix.rs`.**
  Every bucket omitted from the allowlist has an implicit Tokio-only ceiling of
  `0`. Write new tests as runtime-agnostic unit tests or cross-runtime
  `contract::` scenarios; when migrating legacy Tokio-only tests, lower the
  corresponding ceiling in the same PR.
- **Isolate test-server executors from client executors.** Spawn in-process
  loopback peers on `aioduct_test_server::peer_runtime()` so enabling `tokio` in
  combined builds never leaks an ambient Tokio context into `smol` or `compio`
  client tasks.
- **Gate `Send`-only helpers explicitly.** Wrap macros or helpers that assume
  `SendMode` (`Send` futures or `ConnectorSend`) in
  `#[cfg(any(feature = "tokio", feature = "smol"))]` so isolated `compio`
  (`LocalMode`) builds compile warning-clean.
- **Keep client-build entropy consumption deterministic.** Defer non-crypto
  random seed initialization in pool or discovery state until the first live
  origin or network operation so deterministic builder-entropy unit tests stay
  stable across `SendMode` and `LocalMode`.

## Pre-PR validation ladder

Escalate checks in order from fastest signal to full workspace verification
(recipes live in [Justfile](../../Justfile)):

1. **Targeted cross-runtime tests** for the touched crate/module across
   `tokio`, `smol`, and `compio`.
2. **Isolated feature Clippy** (`-D warnings`) for every affected runtime and
   feature combination (`just clippy` or targeted `just clippy-features`).
3. **Contract matrix verification**: `just check-test-matrix` while iterating,
   and `just check-test-matrix-all` whenever adding, moving, or renaming
   `contract::` or Tokio-only tests.
4. **Workspace gates and formatting**: `just check-gates`, `just fmt-check`,
   and `just duvet-check` when touching RFC-cited code or tests.
