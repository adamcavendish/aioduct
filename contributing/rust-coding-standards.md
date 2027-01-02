# Rust coding standards

Use these rules when writing or reviewing Rust across the `aioduct` workspace
(Rust edition 2024, MSRV 1.97). Every rule here governs how code is structured
and reviewed independent of a specific HTTP feature; subsystem contracts live
under `docs/src/`.

Stable Rust is the baseline for all shipped crates. Nightly is reserved for
Miri (`just miri`) and isolated tooling.

## Imports

- **Name imported items explicitly outside unit tests**, including in
  integration tests and `xtask`. Glob imports such as `use super::*;` are
  allowed only inside `#[cfg(test)]` unit-test modules.
- **Group imports as `std`, external crates, then `crate::` / `super::`**, with
  a blank line between groups and items sorted within each block.
- **Re-export named items (`pub use foo::Bar`), never `pub use foo::*`**, so
  the public surface stays greppable.
- **Keep imports at the top of the file.** Write a qualified path in place only
  when an import would otherwise need its own `#[cfg(...)]` gate.

## Ownership and borrowing

- **Prefer one owner and borrowed references over `Rc` or `Arc`.** Reach for
  `Arc` where shared ownership is the design (pool handles, `HttpEngineCore`,
  observer channels, cache), not to avoid a lifetime. Justify new shared
  ownership in review: reference counting adds atomic overhead and obscures
  lifetimes.
- **Borrow instead of deep-cloning.** Do not call `.clone()` merely to satisfy
  the borrow checker. Cloning cheap handles (`Bytes`, `HeaderValue`, `Arc`,
  pool handles) is normal; cloning `String`, `Vec`, or `HeaderMap` on request
  construction, framing, or pool lookup paths must be justified.
- **Move payload buffers rather than copying them.** Prefer `Bytes` and slices;
  streaming bodies transfer ownership of frames instead of copying bytes.
- **Keep synchronization private to the owning type.** Locks and guards stay
  private inside the owner rather than travelling across modules. Never hold a
  lock guard across `.await`; extract what you need, drop the guard, then await.

See [Google's Rust ownership and borrowing guidance](https://google.github.io/styleguide/rustguide.html#ownership-and-borrowing).

## Function inputs and outputs

- **Borrow the data, not its container.** For read-only inputs, prefer `&T`,
  `&[T]`, `&str`, and `Option<&T>` over `&Box<T>`, `&Vec<T>`, `&String`, and
  `&Option<T>`. Require a concrete container only when the function depends on
  its capacity, indexing, or ownership.
- **Accept iterables for traversal-only library inputs.** Prefer an iterator or
  `impl IntoIterator` when reusable library code only traverses the input; use
  a slice when indexing or simplicity wins.
- **Return an iterator when callers can consume results lazily.** Use a
  concrete iterator or `impl Iterator`. Return `Vec<T>` when the implementation
  already owns one, or when callers need ownership or random access.
- **Use `impl Into<T>` intentionally.** Public builder setters take
  `impl Into<String>` / `impl Into<Bytes>` by convention; internal functions
  take concrete types.
- **Use plain integers for public counts, sizes, and limits.** Use `usize`,
  `u32`, or `u64` as appropriate for parameters, public fields, and return
  values. Callers should be able to pass literals and configuration values
  directly, as in `.chunk_bytes(1024).concurrency(4)`. Keep `NonZero*` types
  internal to represent validated values.
- **Validate the final builder settings.** Check positive counts, sizes, and
  protocol ranges in `build()`, or before I/O if there is no separate build
  step. Report invalid zero limits with `AioductError::ZeroLimit { field }`,
  and out-of-range RFC or protocol parameters with
  `AioductError::InvalidConfig { field, message }`. Preserve documented uses of
  zero, such as `pool_max_connections_per_key(0)` for unlimited connections.
- **Use a named enum for an ambiguous `bool` parameter.** Retain `bool` only
  when its meaning is unmistakable; if a literal call site still reads poorly,
  name its purpose in an inline comment.
- **Mark returned builders and lazy futures `#[must_use]`** with a message
  spelling out the consequence (for example, that a `RequestBuilder` does
  nothing until `.send()` or `.build()` is called).
- **Use `async fn` / RPITIT for async traits and internal futures.** Box a
  future only at a dispatch seam that requires type erasure, and keep the boxed
  type alias in one place.

See [Google's Rust function input and output guidance](https://google.github.io/styleguide/rustguide.html#function-inputs-and-outputs).

## Public API, enums, and matching

- **Document every public item**, including getters, enum variants, and struct
  fields (`#![deny(missing_docs)]` in `aioduct`). Start with a one-sentence
  summary and document the contract: timeout phases, required runtime features,
  reuse and replay semantics, returned errors, and governing RFC sections.
- **Mark extensible public enums `#[non_exhaustive]`.** Leave a public enum
  exhaustive only when its variant set is intentionally closed. Adding
  `#[non_exhaustive]` to an existing exhaustive public enum is a breaking
  change; review it explicitly.
- **Name known variants when matching a `#[non_exhaustive]` enum.** Outside the
  defining crate, keep the required wildcard arm for future variants and name
  intentionally ignored variants explicitly. Prefer `if let` or `let ... else`
  when handling only selected variants.
- **Keep public configuration extensible.** Prefer private fields with `new()`
  plus consuming setters, or `#[non_exhaustive]`, so adding a field does not
  force a breaking release.
- **Start private, widen only for a documented use case.** Progress from
  private to `pub(crate)` to `pub`. Test, fuzz, and benchmark escape hatches
  live behind reserved `__internal-*` / `__fuzz` / `__bench` features, never
  public constructors.
- **Keep `lib.rs` as a thin crate root.** Limit `crates/aioduct/src/lib.rs` to
  crate attributes, `compile_error!` guards, `mod` declarations, public
  re-exports, and convenience type aliases—no inline function bodies or harness
  implementations. Place `#[doc(hidden)]` adapters (`__bench`, `__fuzz`) in
  dedicated files. Keep `crates/*/src` `__fuzz` code strictly limited to thin
  `#[doc(hidden)] #[cfg(feature = "__fuzz")]` export facades and minimal
  private-field or private-constructor shims—never scenario enums, mock
  servers/clocks/networks, inline `mod fuzz_harness` blocks inside production
  files, or `#[cfg(test)]` modules inside in-crate fuzz files. Put shared
  deterministic fuzz primitives in `fuzz/src/` and scenario orchestration,
  `Arbitrary` inputs, mocks, and oracles under `fuzz/fuzz_targets/` (single
  file `<name>.rs` for simple parsers, or directory `<name>/main.rs` with
  submodules when a target exceeds 1,500 lines), enforced by
  `cargo xtask fuzz check-layout` (`just check-fuzz-layout`). Keep `pub`
  fuzz-only items and `#![cfg_attr(feature = "__fuzz", allow(missing_docs))]`
  confined to non-public modules, place shared cross-subsystem fuzz wrappers in
  their owning modules (`clock/fuzz_shim.rs`, `pool/fuzz_shim.rs`), and avoid
  glob `pub use` or `pub mod *fuzz*` inside publicly reachable modules—also
  enforced by `cargo xtask fuzz check-layout`.
- **Keep docs, comments, and test names in English.** Update `docs/src/*.md` on
  user-visible behavior changes and add a row to `docs/src/feature_flags.md`
  for every new feature.

See Google's guidance on [public enums](https://google.github.io/styleguide/rustguide.html#apply-non_exhaustive-to-publicly-exposed-enums)
and [matching non-exhaustive enums](https://google.github.io/styleguide/rustguide.html#dont-omit-patterns-on-non_exhaustive-enums-when-matching).

## Error handling

- **Choose the return type by caller contract.** Return `Option<T>` for
  expected absence when no reason is needed (cache miss, absent header, no
  proxy), `T` directly when an operation is infallible by construction, and
  `Result<T, AioductError>` for `aioduct`'s public consumer APIs when callers
  must distinguish or recover from failures. Low-level `std::io` extension
  traits and helpers (`ConnectorSend`, `ConnectorLocal`, `TlsConnect`,
  `SocketConfig`, `H3UdpSocket`, `H3UdpSender`, `H3UdpSocketFactory`,
  `wrap_h3_udp_socket`), `#[doc(hidden)]` fuzz harnesses, and sibling workspace
  crates keep their own documented error types. Keep protocol outcomes as
  ordinary values: a `4xx`/`5xx` response is a `Response` unless the caller
  opts into `error_for_status`, and the end of an SSE or body stream is `None`.
- **Spell `Result<T, Error>` directly.** Never define or re-export a local
  alias for `Result`.
- **Keep `AioductError` value-typed (`Clone + Debug + PartialEq + Eq`).**
  Every public error type in `aioduct` (`AioductError` and its payload
  sub-enums) derives `Debug`, `Clone`, `PartialEq`, `Eq`, and
  `thiserror::Error`, and carries `#[non_exhaustive]`.
  Represent failures with owned structured payloads rather than string-only
  messages, opaque catch-alls (`Other`), erased `BoxError` aliases, or `Arc`
  wrappers added solely to imitate `Clone`; callers avoiding clones borrow
  `&AioductError`. Use `PartialEq` to keep the taxonomy honest: if two
  semantically distinct failures match the same variant or kind, refine the
  structured taxonomy.
- **Attach request context with a typed `Box<AioductError>`.** Wrap URL and
  remote-address metadata in `AioductError::Context` around a typed
  `Box<AioductError>` so `url()`, `inner()`, and classifiers pattern-match
  directly without runtime downcasting.
- **Extract foreign errors at crate boundaries.** Convert dependency errors
  into `aioduct`'s own value-typed payloads where they enter the crate so
  third-party error types stay out of public error signatures and downstream
  classifiers never rely on `downcast_ref`.
- **Keep public subsystem sub-enums rare, self-contained, and payload-only.**
  Introduce `pub enum <Subsystem>Error` only when a subsystem (1) owns a
  self-contained domain or RFC boundary, (2) requires 5 or more distinct
  structured variants (1–4 variant failures live directly on `AioductError`),
  and (3) stays strictly payload-only—reachable through an `AioductError`
  variant and accessor, never as a standalone `pub fn` return type—while
  following the same value-typed contract.
- **Use the same error hierarchy internally, and separate control-flow
  outcomes.** Internal fallible functions return `Result<T, AioductError>` (or
  `Result<T, <PublicSubEnum>>` within a subsystem). Name module-private
  scheduling, replay, retry, or backpressure results `*Outcome`,
  `*Disposition`, or `*Rejection`—never `*Error` and never
  `impl std::error::Error`—embedding `AioductError` when carrying a failure.
  Only when a foreign trait signature requires `std::error::Error` (such as
  `std::io::Write` inside decompression), keep a minimal file- or
  module-private `thiserror::Error` adapter marker and convert it to a
  structured `AioductError` before leaving that subsystem.
- **Use `thiserror` across non-test workspace crates.** Derive
  `thiserror::Error` in `aioduct`, `aioduct-cli`, `aioduct-dpdk`, and
  `aioduct-dpdk-net` instead of hand-writing `Display` and `std::error::Error`
  (with the sole exception of recursive `AioductError` itself, which implements
  `Display` and `std::error::Error` explicitly so `Context`'s
  `Box<AioductError>` dereferences to `&AioductError` in `Error::source()`).
- **Never panic in library code.** `aioduct` denies `clippy::unwrap_used`,
  `clippy::expect_used`, and `clippy::panic`. Reserve panics strictly for
  violated programmer invariants the type system cannot express (such as
  invalid static builder constants), and document them under `# Panics`.

```rust
use crate::error::{AioductError, PoolLimitKind};

// Extend `AioductError` in `crates/aioduct/src/error/mod.rs` instead of defining a
// separate public error type, and return `Result<T, AioductError>` directly:
pub fn check_pool_capacity(active: usize, limit: usize) -> Result<(), AioductError> {
    if active >= limit {
        return Err(AioductError::PoolLimit {
            kind: PoolLimitKind::MaxConnectionsPerKey,
            limit: Some(limit),
        });
    }
    Ok(())
}
```

## Runtimes, `Send` vs `Local`, and feature gates

- **Treat multi-runtime support as first-class.** Every change must consider
  `tokio`, `smol`, `compio`, `blocking`, `wasi-p2`, `wasmtime`, and the
  feature combinations defined in `Justfile`.
- **Preserve the `SendMode` vs `LocalMode` engine boundary.**
  `HttpEngine<..., SendMode>` serves poll-based runtimes (`tokio`, `smol`);
  `HttpEngine<..., LocalMode>` serves completion-based runtimes (`compio`). Do
  not add `Send` bounds to shared helpers to simplify an internal call, and do
  not wrap `Send` and `!Send` runtimes behind a synthetic dynamic abstraction.
- **Route runtime differences through runtime and connector traits**
  (`runtime::{RuntimeCompletion, RuntimePoll, RuntimeLocal}`,
  `connector::{ConnectorSend, ConnectorLocal}`). Shared request, pool, and
  framing logic contains no `#[cfg(feature = "...")]` runtime branches.
- **Keep `std::time::Instant` and `tokio::time::Instant` quarantined to
  explicit clock and third-party QUIC/observer adapters.** Production policy,
  pools, caches, limiters, and protocol drivers use `MonoTime` / `MonoClock` /
  `RuntimeCompletion::now()` rather than platform `Instant` values. Every
  production reference to `std::time::Instant` or `tokio::time::Instant` under
  `crates/aioduct/src/` is audited against an explicit allowlist in
  `just check-sans-io-boundaries`.
- **Gate symmetrically and fail explicitly.** Module declarations, re-exports,
  trait impls, enum variants, match arms, and tests carry matching `#[cfg(...)]`
  predicates. Keep features additive; guard invalid combinations with
  `compile_error!` in `lib.rs`. When a policy cannot be enforced because a
  feature is disabled, return `AioductError::Unsupported` rather than silently
  skipping the policy.
- **Keep portable modules compiling on WASI Preview 2.** Portable code must check
  cleanly on `wasm32-wasip2` with `wasi-p2`.
  Native-only modules sit behind `#[cfg(not(target_arch = "wasm32"))]`.
- **Never block an async executor.** Do not call `std::fs`, `std::thread::sleep`,
  or the blocking client from an async runtime.

## Unsafe code

- **Restrict `unsafe` to what safe Rust cannot express:** pin projection over
  foreign I/O types, quarantined temporary protocol bridges (e.g. `HyperIo`
  until `#810`), and syscall / IOCP / `io_uring` glue. Prefer
  `pin_project_lite` over manual pin projection.
- **Document every `unsafe` block with a `// SAFETY:` comment** stating the
  invariant relied upon and why surrounding code upholds it.
- **Verify `unsafe` changes with targeted tests and `just miri`** for covered
  modules.

## Testing, multi-runtime matrix, and RFC traceability

- **Place and name tests consistently.** Unit tests live in `#[cfg(test)] mod tests;`
  beside the code under test; integration tests live in `crates/aioduct/tests/`;
  shared test servers and fixtures live in `aioduct-test-server` and
  `aioduct-test-support`. Name tests for the guarantee they pin.
- **Organize cross-runtime contract tests under the canonical topology:**

  ```text
  [<scope>::]contract::<runtime>::<capability>::<scenario>
  ```

  where `<runtime>` is `tokio`, `smol`, or `compio`, and `<capability>` maps to
  feature gates (`core`, `tls`, `blocking`, `http3`, `dns`, `dns_tls`,
  `dns_http3`, `dnssec`, `dnssec_tls`, `dot`, `doh`, `doh3`, `doq`, `json`, `gzip`,
  `brotli`, `zstd`, `deflate`, `tower`, `wasmtime`).
  - Run native `http3` and `dns_http3` contracts symmetrically across all three
    native runtimes (`tokio`, `smol`, and `compio`). Use `core` for shared
    HTTP/1.1 and HTTP/2 scenarios across all three native runtimes.
  - Share server fixtures, wire recorders, and protocol assertions across
    runtimes while letting `TokioClient` / `SmolClient` (`SendMode`) and
    `CompioClient` (`LocalMode`) exercise their real public APIs.
  - Keep runtime-specific tests outside `contract::` with an explicit runtime
    prefix (`tokio_`, `smol_`, `compio_`).
  - Never silence a `contract::` test with `#[ignore]`.
- **Keep timeouts and environment mutations isolated.** Give genuinely slow
  tests a targeted override with a comment in `.config/nextest.toml` rather
  than raising the global timeout. Reserve `#[ignore]` (with a reason) for
  manual or environment-dependent tests, never flaky failures. Under edition
  2024, `std::env::set_var` is `unsafe`; pass configuration values directly
  instead of mutating process environment whenever possible.
- **Keep doctests honest and verify them explicitly.** Use `no_run` for network
  examples and `compile_fail` for intentionally rejected types. Run
  `cargo test -p aioduct --doc --features <set>` (`cargo nextest` does not run
  doctests).
- **Attach Duvet RFC citations (`//#`) to the owning implementation and shared
  test oracle** rather than repeating annotations per runtime. Verify with
  `just duvet-check` and refresh `.duvet/snapshot.txt` via `just duvet-report`
  only when coverage intentionally changes.

## Enforcement and verification

Every rule should have an automated gate when a tool can check it; reviewers
check the rest.

| Area                                        | Gate / Review                                                                   |
| ------------------------------------------- | ------------------------------------------------------------------------------- |
| Formatting (`rustfmt`, 100 columns)         | `just fmt-check`                                                                |
| Lints, `missing_docs`, no panics in library | `just clippy`, `just clippy-all` (`-D warnings`)                                |
| Rustdoc warnings and links                  | `just doc-check` (`RUSTDOCFLAGS=-Dwarnings`)                                    |
| CI / Justfile runtime symmetry              | `just check-ci-symmetry` (`cargo xtask`)                                        |
| Multi-runtime contract symmetry & Tokio cap | `just check-test-matrix`, `just check-test-matrix-all` (`cargo xtask`)          |
| Pure Sans-IO boundaries, zero-unsafe roots & `Instant` allowlist | `just check-sans-io-boundaries` (`cargo xtask`)                       |
| Functional and unit suites                  | `just test-all`, `just test-wasi-p2`                                            |
| RFC clause traceability                     | `just duvet-check`                                                              |
| Unsafe soundness (covered modules)          | `just miri`                                                                     |
| Minimum supported Rust version (1.97)       | `just msrv`                                                                     |
| Ownership, API shape, error & test design   | Code review against this document                                               |

When a review settles a durable workspace convention not covered here, update
this document in the same change.
