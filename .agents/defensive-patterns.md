# Defensive patterns for agents

High-signal failure modes encountered in `aioduct` that `rustc` alone does not
prevent. Check the sections relevant to your change before implementing or
reviewing a PR. For general Rust rules, see the
[Rust coding standards](../contributing/rust-coding-standards.md).

## Multi-runtime and feature-gate isolation

- **Preserve the `SendMode` vs `LocalMode` boundary without fake wrappers.**
  `TokioClient` / `SmolClient` (`HttpEngine<..., SendMode>`) and `CompioClient`
  (`HttpEngine<..., LocalMode>`) share the unified `build()`/`post()` public
  API via sealed `ExecutionMode` / `EngineMode` while keeping compile-time
  `Send` vs `!Send` separation intact. Share fixtures and protocol assertions
  across runtimes without adding `+ Send` bounds to local code.
- **Never let Tokio's ambient runtime leak into `smol` or `compio`.** Enabling
  `tokio` in a combined build must not make `smol`/`compio` default DNS
  lookups, timers (such as HTTP/2 keep-alive PINGs), or test helpers
  depend on a Tokio context. Keep test servers' Tokio executors separate from
  `smol`/`compio` client executors, gate `Send`-only test macros with
  `#[cfg(any(feature = "tokio", feature = "smol"))]`, and verify isolated
  builds with `just clippy` and `just check-test-matrix-all`.
- **Keep cross-runtime contract tests in the canonical path.** Place shared
  scenarios under `[<scope>::]contract::<runtime>::<capability>::<scenario>`
  with zero `#[ignore]` entries so `cargo xtask check-test-matrix` enforces
  cross-runtime symmetry and baseline parity automatically.
- **Hold a `compio` socket clone across `bind`/`connect`.** On completion-based
  I/O, retain a socket handle before starting a dial so failed or cancelled
  connects can await asynchronous close cleanly.
- **Check the WASI target when editing portable modules.** Code outside
  `#[cfg(not(target_arch = "wasm32"))]` must compile cleanly for
  `wasm32-wasip2 --features wasi-p2`.
- **Group integration tests into existing domain binaries.** Adding standalone
  top-level `crates/aioduct/tests/*.rs` binaries multiplies link artifacts and
  disk usage across feature combinations.

## Connection pool, HTTP/2, and HTTP/3 lifetimes

- **Charge capacity through actual disposal, not stream drop.** TCP/QUIC dial
  candidates and physical slots stay charged until driver teardown finishes. In
  HTTP/3, verify request disposal *after* QUIC driver teardown because callers
  can observe a connection error before the driver finishes dropping the body.
- **Defer graceful pool retirement while completion-I/O TX is flushing, without
  blocking forced close or readiness backpressure.** Under `io_uring` / `IOCP`,
  even a single `RESET_STREAM`, `STOP_SENDING`, or `FIN` datagram leaves an
  in-flight kernel send or lookahead `staged_tx` (`tx_flush_in_progress() ==
  true`); cancelling an attached driver immediately on `TaskGroup::retire()`
  emits `CONNECTION_CLOSE(H3_NO_ERROR)` and triggers `should_discard_pending_tx`
  to drop the unsent stream frames. Route graceful retirement through
  `TaskGroup::track_with_retirement_deferral` using `tx_flush_in_progress()`
  while continuing to poll the inner driver for peer `GOAWAY`/errors, and keep
  `TaskGroup::close()` plus readiness `PollTxOutcome::Blocked` immediate so
  permanently backpressured sockets still drain.
- **Stop assigning HTTP/2 streams on `GOAWAY` immediately.** Even at full
  occupancy, retire the connection for new streams while letting accepted
  streams finish, and preserve submission ambiguity for non-replayable `POST`s.
- **Preserve per-waiter deadlines and refund unclaimed resources.** When a FIFO
  waiter takes over a failed dial, loses an unclaimed reservation, or retries
  after `421`/backoff cancellation, keep each caller's own deadline and refund
  unused reservations or retry tokens.
- **Scope fallback and coalescing strictly.** Share HTTP/1 fallback only with
  followers resolving to the same direct peer; prefer compatible same-origin
  HTTP/2 streams before coalescing (including on TCP fallback from HTTP/3).
- **Never hold a lock guard across `.await`, and never block an async
  executor.** Clone or extract needed data, drop the guard, then await. Never
  call `std::fs`, `std::thread::sleep`, or `blocking::Client` inside Tokio,
  smol, or compio tasks.

## DNS and endpoint discovery

- **Treat failed or partial DNS answers as unknown, never as empty.** Track
  answers by queried name, view, and family coverage; preserve prior confirmed
  addresses on failure; require verified negative evidence (final name, record
  type, SOA, bounded CNAME chain) across the entire scope in one round before
  withdrawing on `NXDOMAIN`.
- **Do not let sequential `AAAA` -> `A` strategies hide a family.** Endpoint
  discovery must query both families in parallel (with `AAAA` first) and
  distinguish filtered-out addresses from explicit empty static overrides.
- **Check the actual destination before pool checkout.** Re-evaluate routing
  across redirects and forwarding upstreams, scope direct `force_addr`
  overrides to the original origin across redirects and retries, and never let
  `stale-if-error` mask an `AioductError::Unsupported` policy rejection.

## Redirects, headers, streaming, and decompression

- **Strip the exact RFC 9110 §15.4 item 5 headers on method rewrite.** When
  `301`/`302` (for `POST`) or `303` (for non-`GET`/`HEAD`) rewrites a request
  to `GET`, strip `Content-Encoding`, `Content-Language`, `Content-Location`,
  `Content-Type`, `Content-Length`, `Digest`, and `Last-Modified`—never
  bulk-strip by `Content-*` prefix (which would drop headers like
  `Content-Disposition`), and keep RFC 3230 `Digest` distinct from per-attempt
  RFC 9530 `Content-Digest`.
- **Strip sensitive headers cross-origin and reject HTTPS downgrades before
  connecting.** Cross-origin redirects must strip `Authorization`, `Cookie`,
  `Proxy-Authorization`, and sensitive header values. `https_only(true)` must
  reject an `http://` redirect target with zero connections to that target.
- **Drain the first hop before redirecting in streaming replay tests.** A test
  server that responds to a streaming `POST` without reading the request body
  can trigger transport write errors instead of exercising redirect replay
  rejection. Assert the inner `AioductError::Redirect` variant and zero target
  requests.
- **Slice large upload frames and time progress while Hyper owns the body.**
  Hand large frames to Hyper in bounded slices so backpressure expires upload
  write timeouts even when the producer is ready; preserve write timeouts
  across stream resets.
- **Finalize decompressors and bound decoded output.** Always call
  `finish()`/`close()` on gzip/deflate/zstd/brotli decoders so truncated
  streams fail rather than returning partial output, and enforce
  `max_decoded_size` in a bounded writer.
- **Let token-bucket downloads progress when a frame exceeds bucket capacity.**
  Deliver only granted bytes, retain the remainder in the body size hint, and
  recheck the bucket on wake when downloads share a limiter.

## Loopback test peers and timing hygiene

- **Enable `TCP_NODELAY` on loopback proxies and TLS origins.** Multi-hop
  loopback proxy chains can stall on OS delayed ACK when sending small writes
  without `TCP_NODELAY` on both proxy sides and the origin.
- **Join loopback peer threads outside the client executor.** Blocking the
  client executor on peer join can deadlock HTTP/1 driver cleanup (for example,
  closing an unopened upgrade after the response drops).
- **Use a short loopback initial RTT for QUIC disposal tests.** Give stalled
  loopback QUIC handshakes a ~25 ms initial RTT so the QUIC driver drains
  abandoned candidates well inside test deadlines.
- **Isolate process-wide environment tests in a child process.** Under edition
  2024 (`std::env::set_var` is `unsafe`), run system-proxy env tests in a
  subprocess rather than mutating the shared test runner environment.
- **Keep test peer state encapsulated.** Loopback servers handle concurrent
  requests; keep `Arc<Mutex<...>>` private inside a dedicated recorder struct
  rather than passing raw lock tuples through tests.

## RFC parsers and structured header fields

- **Do not split header values naively on `,` or `;`.** Structured fields such
  as `Link` (RFC 8288) and `Forwarded` (RFC 7239) can contain delimiters inside
  quoted strings and escaped `quoted-pair` sequences (`\"`, `\\`). Parse with
  quote- and escape-aware state transitions verified against the vendored RFC
  text in `references/rfc/`.

## Errors and disabled capabilities

- **Route every failure through `AioductError` with value-typed payloads.**
  Extract foreign errors at crate boundaries instead of boxing them into
  `AioductError::Other` for downstream `downcast_ref`, avoid `Arc` clone
  wrappers, and separate retry/scheduling control flow into module-private
  `*Outcome` / `*Disposition` / `*Rejection` types. Check
  [error-architecture.md](error-architecture.md) for the taxonomy map, boundary
  conversions, and review checklist.
- **Fail explicitly when a policy cannot run.** Return
  `AioductError::Unsupported` rather than silently ignoring a configured policy
  because a feature is disabled.

## Duvet RFC traceability

- **Annotate the shared source and oracle, not every runtime wrapper.** Attach
  `//#` citations to the owning implementation branch and the shared test
  assertion function so cross-runtime parity extends coverage to every native
  runtime without duplicating quotes.
- **Preserve literal RFC line prefixes in quotes.** Note blocks in RFC 9110
  carry literal `|  ` margin prefixes that must match verbatim. Always run
  `just duvet-check` after touching cited files, and only run
  `just duvet-report` when coverage intentionally changes.

## Documentation and feature drift

- **Keep links relative and repo-internal.** Never commit `file://` URIs or
  machine-local paths into repository Markdown. Enforced by
  `just check-docs-links`.
- **Keep public Cargo features synchronized with docs.** Every public feature
  in `crates/aioduct/Cargo.toml` must have a row in
  [docs/src/feature_flags.md](../docs/src/feature_flags.md). Enforced by
  `just check-feature-docs`.
