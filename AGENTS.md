# AGENTS.md

`aioduct` is an async-native, multi-runtime Rust HTTP client built directly on
`hyper` 1.x (edition 2024, MSRV 1.97).

## Standards and guardrails

- Read and follow the [Rust coding standards](contributing/rust-coding-standards.md)
  before writing, planning, or reviewing Rust changes.
- Before editing code or reviewing a PR, check
  [.agents/defensive-patterns.md](.agents/defensive-patterns.md) for the change
  surface you touch.
- Before adding, changing, or reviewing error types, foreign-error boundary
  conversions, or failure-recovery control flow, read
  [.agents/error-architecture.md](.agents/error-architecture.md).
- Check vendored RFC texts under `references/rfc/` before fetching external
  RFCs; treat any divergence from a governing RFC as a bug to fix.
- While in `0.x`, prefer fixing public API shape and contracts cleanly over
  adding compatibility shims or helper constructors.

## Route by change surface

Read the owning contract page before changing behavior, and update it in the
same PR when observable behavior changes:

| Changing                                             | Read first                                                     |
| ---------------------------------------------------- | -------------------------------------------------------------- |
| Overall crate architecture and layering              | [docs/src/architecture.md](docs/src/architecture.md)           |
| Runtime traits, `Send` vs `Local`, DNS timing        | [docs/src/runtime.md](docs/src/runtime.md)                     |
| WASI-P2 guest behavior and Wasmtime host adapter    | [docs/src/wasi_p2.md](docs/src/wasi_p2.md), [docs/src/wasmtime_host.md](docs/src/wasmtime_host.md) |
| Feature flags and Cargo feature combinations         | [docs/src/feature_flags.md](docs/src/feature_flags.md)         |
| Connection pool, H2/H3 reuse, limits                 | [docs/src/connection_pool.md](docs/src/connection_pool.md)     |
| Request dispatch, retries, timeouts                  | [docs/src/request_dispatch.md](docs/src/request_dispatch.md), [docs/src/retry.md](docs/src/retry.md) |
| Redirects, header stripping, body replay             | [docs/src/redirect.md](docs/src/redirect.md)                   |
| TLS, HSTS, security controls, proxies                | [docs/src/tls.md](docs/src/tls.md), [docs/src/security_controls.md](docs/src/security_controls.md), [docs/src/proxy.md](docs/src/proxy.md) |
| Streaming downloads/uploads, HTTP/3, forwarding      | [docs/src/streaming.md](docs/src/streaming.md), [docs/src/streaming_upload.md](docs/src/streaming_upload.md), [docs/src/http3.md](docs/src/http3.md) |
| RFC traceability annotations and `.duvet/` snapshots | [.duvet/README.md](.duvet/README.md)                           |

## Workspace layout

```text
crates/aioduct/               Core library crate and integration tests (tests/)
crates/aioduct-test-server/   In-process H1/H2/H3/TLS/proxy test peers
crates/aioduct-test-support/  Shared integration fixtures and contract test macros
crates/aioduct-cli/           CLI binary
xtask/                        Workspace verification gates (`cargo xtask ...`)
CONTRIBUTING.md               Contributor guide
contributing/                 Workspace coding standards
docs/                         mdBook user guide and subsystem contracts (`docs/src/`)
references/rfc/               Vendored canonical RFC texts
.duvet/                       Offline RFC traceability configuration and snapshot
fuzz/                         Standalone nightly cargo-fuzz workspace (fuzz/README.md)
.agents/                      Agent-only checklists, testing handbook, and skills
```

## Testing handbook

Load the matching guide before designing, debugging, or running tests in that area:

| Scenario                                                                | Read first                                                                   |
| ----------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| Adding or migrating unit, contract, or multi-runtime tests              | [.agents/handbook/multi-runtime-tests.md](.agents/handbook/multi-runtime-tests.md) |
| Multi-backend LB, rolling discovery, fault injection, or soak runs      | [.agents/handbook/concurrency-and-soak.md](.agents/handbook/concurrency-and-soak.md) |
| Linux kernel paths (`io_uring`, `SO_BINDTODEVICE`, TFO, GSO/ECN, DPDK)  | [.agents/handbook/linux-kernel-validation.md](.agents/handbook/linux-kernel-validation.md) |
| `unsafe` / Sans-IO Miri shards, fuzz harnesses, or WASI-P2 verification | [.agents/handbook/miri-and-fuzz.md](.agents/handbook/miri-and-fuzz.md)       |

## Verification gates

Run the narrowest meaningful tests while iterating, then verify the gates
relevant to your change before handing off:

- Formatting and lints: `just fmt-check`, `just clippy`, `just clippy-all`
- Workspace gates: `just check-ci-symmetry`, `just check-docs-links`,
  `just check-feature-docs`, `just check-sans-io-boundaries`,
  `just check-test-matrix`, `just check-test-matrix-all`
- RFC traceability: `just duvet-check`
- Docs and MSRV: `just doc-check`, `just book`, `just msrv`
- Suites: `just test-all`, `just test-wasi-p2`, `just miri`
