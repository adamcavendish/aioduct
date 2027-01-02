# List available recipes
default:
    @just --list

all_features_ring := "json,charset,rustls,rustls-ring,rustls-native-roots,dns,dnssec,dot,doh,doh3,doq,blocking,tokio,smol,compio,http3,gzip,brotli,zstd,deflate,tower,tracing,wasi-p2,wasmtime"
all_features_aws_lc_rs := "json,charset,rustls,rustls-aws-lc-rs,rustls-native-roots,dns,dnssec,dot,doh,doh3,doq,blocking,tokio,smol,compio,http3,gzip,brotli,zstd,deflate,tower,tracing,wasi-p2,wasmtime"
tokio_features_ring := "json,charset,rustls,rustls-ring,rustls-native-roots,dns,dnssec,dot,doh,doh3,doq,blocking,tokio,http3,gzip,brotli,zstd,deflate,tower,tracing,wasi-p2,wasmtime"
smol_features_ring := "json,charset,rustls,rustls-ring,rustls-native-roots,dns,dnssec,dot,doh,doh3,doq,blocking,smol,http3,gzip,brotli,zstd,deflate,tower,tracing,wasi-p2,wasmtime"
compio_features_aws_lc_rs := "json,charset,rustls,rustls-aws-lc-rs,rustls-native-roots,dns,dnssec,dot,doh,doh3,doq,blocking,compio,http3,gzip,brotli,zstd,deflate,tower,tracing,wasi-p2,wasmtime"
fuzz_features := "__internal-no-runtime,__fuzz,dns,json,charset,gzip,deflate,brotli,zstd"

# ---------- Build ----------

# Build the aioduct library with Tokio, smol, compio, and blocking support
build:
    cargo build -p aioduct --lib --features tokio,smol,compio,blocking

# Build all workspace members, including the CLI and examples
build-workspace:
    cargo build --workspace --features tokio

# Build with every compatible all-feature provider set
build-all:
    cargo build -p aioduct --features {{ all_features_ring }}
    cargo build -p aioduct --features {{ all_features_aws_lc_rs }}
    cargo build -p aioduct --features {{ smol_features_ring }}
    cargo build -p aioduct --features {{ compio_features_aws_lc_rs }}

# Check MSRV (1.97)
msrv:
    cargo +1.97.0 check -p aioduct --features {{ all_features_ring }}
    cargo +1.97.0 check -p aioduct --features {{ all_features_aws_lc_rs }}
    cargo +1.97.0 check -p aioduct --features {{ smol_features_ring }}
    cargo +1.97.0 check -p aioduct --features {{ compio_features_aws_lc_rs }}

# ---------- Lint ----------

# Run clippy across symmetric isolated feature combinations
clippy:
    cargo clippy -p aioduct --lib --no-default-features --features __internal-no-runtime -- -D warnings
    cargo clippy -p aioduct --lib --no-default-features --features __internal-no-runtime,doq,rustls-ring -- -D warnings
    cargo clippy -p aioduct --lib --no-default-features --features __internal-no-runtime,doh3,rustls-ring -- -D warnings
    cargo clippy -p aioduct --features tokio                             --all-targets -- -D warnings
    cargo clippy -p aioduct --features tokio,blocking                    --all-targets -- -D warnings
    cargo clippy -p aioduct --features tokio,json                        --all-targets -- -D warnings
    cargo clippy -p aioduct --features tokio,dns                         --all-targets -- -D warnings
    cargo clippy -p aioduct --features tokio,dnssec,rustls-ring          --all-targets -- -D warnings
    cargo clippy -p aioduct --features tokio,rustls,rustls-ring          --all-targets -- -D warnings
    cargo clippy -p aioduct --features tokio,http3,rustls,rustls-ring    --all-targets -- -D warnings
    cargo clippy -p aioduct --features tokio,doq,rustls-ring             --all-targets -- -D warnings
    cargo clippy -p aioduct --features tokio,doh3,rustls-ring            --all-targets -- -D warnings
    cargo clippy -p aioduct --features tokio,dot,doh,rustls-ring         --all-targets -- -D warnings
    cargo clippy -p aioduct --features tokio,wasmtime,rustls,rustls-ring --all-targets -- -D warnings
    cargo clippy -p aioduct --features smol                              --all-targets -- -D warnings
    cargo clippy -p aioduct --features smol,blocking                     --all-targets -- -D warnings
    cargo clippy -p aioduct --features smol,json                         --all-targets -- -D warnings
    cargo clippy -p aioduct --features smol,dns                          --all-targets -- -D warnings
    cargo clippy -p aioduct --features smol,dnssec,rustls-ring           --all-targets -- -D warnings
    cargo clippy -p aioduct --features smol,rustls,rustls-ring           --all-targets -- -D warnings
    cargo clippy -p aioduct --features smol,http3,rustls,rustls-ring     --all-targets -- -D warnings
    cargo clippy -p aioduct --features smol,doq,rustls-ring              --all-targets -- -D warnings
    cargo clippy -p aioduct --features smol,doh3,rustls-ring             --all-targets -- -D warnings
    cargo clippy -p aioduct --features smol,dot,doh,rustls-ring          --all-targets -- -D warnings
    cargo clippy -p aioduct --features smol,wasmtime,rustls,rustls-ring  --all-targets -- -D warnings
    cargo clippy -p aioduct --features compio                                  --all-targets -- -D warnings
    cargo clippy -p aioduct --features compio,blocking                         --all-targets -- -D warnings
    cargo clippy -p aioduct --features compio,json                             --all-targets -- -D warnings
    cargo clippy -p aioduct --features compio,dns                              --all-targets -- -D warnings
    cargo clippy -p aioduct --features compio,dnssec,rustls-aws-lc-rs          --all-targets -- -D warnings
    cargo clippy -p aioduct --features compio,rustls,rustls-aws-lc-rs          --all-targets -- -D warnings
    cargo clippy -p aioduct --features compio,http3,rustls,rustls-aws-lc-rs    --all-targets -- -D warnings
    cargo clippy -p aioduct --features compio,doq,rustls-aws-lc-rs             --all-targets -- -D warnings
    cargo clippy -p aioduct --features compio,doh3,rustls-aws-lc-rs            --all-targets -- -D warnings
    cargo clippy -p aioduct --features compio,dot,doh,rustls-aws-lc-rs         --all-targets -- -D warnings
    cargo clippy -p aioduct --features compio,wasmtime,rustls,rustls-aws-lc-rs --all-targets -- -D warnings

# Run clippy with every compatible all-feature provider set
clippy-all:
    cargo clippy -p aioduct --features {{ all_features_ring }} --all-targets -- -D warnings
    cargo clippy -p aioduct --features {{ tokio_features_ring }} --all-targets -- -D warnings
    cargo clippy -p aioduct --features {{ smol_features_ring }} --all-targets -- -D warnings
    cargo clippy -p aioduct --features {{ all_features_aws_lc_rs }} --all-targets -- -D warnings
    cargo clippy -p aioduct --features {{ compio_features_aws_lc_rs }} --all-targets -- -D warnings
    cargo clippy -p aioduct --lib --no-default-features --features {{ fuzz_features }} -- -D warnings
    cargo clippy -p aioduct-cli --all-targets -- -D warnings
    cargo clippy -p aioduct-cli --no-default-features --features __fuzz --all-targets -- -D warnings
    cargo clippy -p xtask --all-targets -- -D warnings
    cargo clippy -p aioduct-wasmtime-e2e --all-targets -- -D warnings
    cargo check --workspace --all-targets

# Run clippy with a specific feature set
clippy-features features:
    cargo clippy -p aioduct --features {{ features }} --all-targets -- -D warnings

# Check formatting
fmt-check:
    cargo fmt --all -- --check

# Apply formatting
fmt:
    cargo fmt --all

# ---------- RFC Compliance (Duvet) ----------

# Generate the offline Duvet HTML report and refresh .duvet/snapshot.txt (requires duvet 0.4.2)
duvet-report:
    duvet report

# Verify .duvet/snapshot.txt and RFC references without modifying the snapshot (CI mode)
duvet-check:
    duvet report --ci

# ---------- Test ----------

# Run tests with the tokio runtime and json feature set
test:
    cargo nextest run --features tokio,json

# Run the full test matrix without keeping incremental state for each feature set
[env('CARGO_INCREMENTAL', '0')]
test-all:
    cargo nextest run -p aioduct --features {{ all_features_ring }}
    cargo nextest run -p aioduct --features {{ all_features_aws_lc_rs }}
    cargo nextest run -p aioduct --features {{ smol_features_ring }}
    cargo nextest run -p aioduct --features {{ compio_features_aws_lc_rs }}

# Run tests with a specific feature set
test-features features:
    cargo nextest run --features {{ features }}

# Verify multi-runtime contract test symmetry and discovery invariants for one feature set
check-test-matrix features=all_features_ring:
    cargo xtask check-test-matrix --features {{ features }}

# Verify local Markdown links in user, contributor, and agent documentation
check-docs-links:
    cargo xtask check-docs-links

# Verify public Cargo features match docs/src/feature_flags.md
check-feature-docs:
    cargo xtask check-feature-docs

# Verify CI and Justfile runtime symmetry across tokio, smol, and compio
check-ci-symmetry:
    cargo xtask check-ci-symmetry

# Verify pure Sans-IO module boundaries and root `#![forbid(unsafe_code)]`
check-sans-io-boundaries:
    cargo xtask check-sans-io-boundaries

# Verify Compio backend manifest features and ratcheted hyper dependency allowlist
check-dep-boundaries:
    cargo xtask check-dep-boundaries

# Enforce fuzz harness placement boundaries and ratchet line budgets
check-fuzz-layout:
    cargo xtask fuzz check-layout

# Run xtask unit tests and fast workspace documentation/feature/boundary gates
check-gates:
    cargo test -p xtask
    cargo xtask check-ci-symmetry
    cargo xtask check-dep-boundaries
    cargo xtask check-docs-links
    cargo xtask check-feature-docs
    cargo xtask check-sans-io-boundaries
    cargo xtask fuzz check-layout
    cargo xtask fuzz list > /dev/null

# List and validate all registered fuzz targets, committed seed directories, and dictionaries
fuzz-list:
    cargo xtask fuzz list

# Build a standalone nightly fuzz target and replay its committed seeds (`-runs=0`)
fuzz-check target:
    cargo xtask fuzz check --target {{ target }}

# Build all standalone nightly fuzz targets once and replay every committed seed (`-runs=0`)
fuzz-check-all:
    cargo xtask fuzz check --all

# Build all standalone nightly fuzz targets with `--dev` (ASan + debug assertions) and replay seeds
fuzz-check-pr:
    cargo xtask fuzz check --all --dev

# Run bounded nightly fuzz exploration for a target using a temporary seeded corpus
fuzz-explore target max_total_time="300":
    cargo xtask fuzz explore --target {{ target }} --max-total-time {{ max_total_time }}

# Generate merged LLVM source-based HTML and Markdown fuzz coverage
fuzz-coverage output_dir="fuzz-coverage":
    cargo xtask fuzz coverage --output-dir {{ output_dir }}

# Verify xtask unit tests and cross-profile baseline parity from saved nextest JSON files
check-test-matrix-baseline dir:
    cargo test -p xtask
    cargo xtask check-test-matrix \
        --features {{ all_features_aws_lc_rs }} \
        --json "{{ dir }}/nextest-matrix-aws-lc-rs.json" \
        --baseline-features {{ all_features_ring }} \
        --baseline-json "{{ dir }}/nextest-matrix-ring.json"
    cargo xtask check-test-matrix \
        --features {{ smol_features_ring }} \
        --json "{{ dir }}/nextest-matrix-smol-ring.json" \
        --baseline-features {{ all_features_ring }} \
        --baseline-json "{{ dir }}/nextest-matrix-ring.json"
    cargo xtask check-test-matrix \
        --features {{ compio_features_aws_lc_rs }} \
        --json "{{ dir }}/nextest-matrix-compio-aws-lc-rs.json" \
        --baseline-features {{ all_features_ring }} \
        --baseline-json "{{ dir }}/nextest-matrix-ring.json"
    cargo xtask check-test-matrix \
        --features {{ all_features_ring }} \
        --json "{{ dir }}/nextest-matrix-ring.json" \
        --check-tokio-budget \
        --isolated-json "{{ dir }}/nextest-matrix-smol-ring.json" \
        --isolated-json "{{ dir }}/nextest-matrix-compio-aws-lc-rs.json"

# Verify multi-runtime contract test matrix and baseline parity across every CI feature set
[env('CARGO_INCREMENTAL', '0')]
check-test-matrix-all:
    #!/usr/bin/env bash
    set -euo pipefail
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' EXIT
    cargo xtask check-test-matrix --features "{{ all_features_ring }}" --write-json "${tmp_dir}/nextest-matrix-ring.json"
    cargo xtask check-test-matrix --features "{{ all_features_aws_lc_rs }}" --write-json "${tmp_dir}/nextest-matrix-aws-lc-rs.json"
    cargo xtask check-test-matrix --features "{{ smol_features_ring }}" --write-json "${tmp_dir}/nextest-matrix-smol-ring.json"
    cargo xtask check-test-matrix --features "{{ compio_features_aws_lc_rs }}" --write-json "${tmp_dir}/nextest-matrix-compio-aws-lc-rs.json"
    just check-test-matrix-baseline "${tmp_dir}"

# Run WASI-P2 feature-isolation checks and unit tests under wasmtime
test-wasi-p2:
    cargo check -p aioduct --target wasm32-wasip2 --features wasi-p2,json,gzip,brotli,deflate
    cargo check -p aioduct --target wasm32-wasip2 --features wasi-p2,http3
    cargo check -p aioduct --target wasm32-wasip2 --features wasi-p2,http3,rustls,rustls-ring
    CARGO_TARGET_WASM32_WASIP2_RUNNER="wasmtime run --" \
        cargo test -p aioduct --target wasm32-wasip2 --features wasi-p2,json --lib

# Run Wasmtime WASI-P2 guest/host end-to-end tests across tokio, smol, and compio
[env('CARGO_INCREMENTAL', '0')]
test-wasmtime-e2e:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build -p example-wasi-p2-demo --target wasm32-wasip2
    target_dir="${CARGO_TARGET_DIR:-$(pwd)/target}"
    export AIODUCT_WASI_DEMO_WASM="${target_dir}/wasm32-wasip2/debug/example-wasi-p2-demo.wasm"
    cargo test -p aioduct-wasmtime-e2e --no-default-features --features tokio
    cargo test -p aioduct-wasmtime-e2e --no-default-features --features smol
    cargo test -p aioduct-wasmtime-e2e --no-default-features --features compio

# ---------- Coverage ----------

coverage_ignore_regex := "(^|/)crates/aioduct-test-"

# Show coverage summary table
[env('LLVM_PROFILE_FILE_NAME', 'aioduct-%4m.profraw')]
coverage:
    cargo llvm-cov clean --workspace
    cargo llvm-cov nextest -p aioduct --features {{ all_features_ring }} --no-report
    cargo llvm-cov nextest -p aioduct --features {{ all_features_aws_lc_rs }} --no-clean --ignore-filename-regex '{{ coverage_ignore_regex }}'

# Generate HTML coverage report and open in browser
[env('LLVM_PROFILE_FILE_NAME', 'aioduct-%4m.profraw')]
coverage-html:
    mkdir -p coverage/html
    cargo llvm-cov clean --workspace
    cargo llvm-cov nextest -p aioduct --features {{ all_features_ring }} --no-report
    cargo llvm-cov nextest -p aioduct --features {{ all_features_aws_lc_rs }} --no-clean --ignore-filename-regex '{{ coverage_ignore_regex }}' --html --output-dir coverage/html
    open coverage/html/index.html 2>/dev/null || xdg-open coverage/html/index.html 2>/dev/null || true

# Generate LCOV output for CI/editors
[env('LLVM_PROFILE_FILE_NAME', 'aioduct-%4m.profraw')]
coverage-lcov:
    mkdir -p coverage
    cargo llvm-cov clean --workspace
    cargo llvm-cov nextest -p aioduct --features {{ all_features_ring }} --no-report
    cargo llvm-cov nextest -p aioduct --features {{ all_features_aws_lc_rs }} --no-clean --ignore-filename-regex '{{ coverage_ignore_regex }}' --lcov --output-path coverage/lcov.info

# ---------- Miri ----------

miri_features := "tokio"

# Run one Miri shard: core, platform, dns-proto, dnssec-validator, dnssec-referrals, h2-proto, or h2-transport-h3
miri-shard shard:
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{ shard }}" in
        core)
            set -- \
                entropy::tests ::time::tests clock::tests \
                io::tests runtime::hyper_io::tests runtime::fake::tests \
                proxy::socks4_proto:: proxy::socks5_proto:: proxy::connect_proto:: \
                proxy::error::tests client::proxy_connect::handshake:: \
                client::discovery::machine:: \
                pool::scheduler::membership::isolation::machine:: \
                pool::scheduler::membership::machine:: \
                chunk_download::validator:: chunk_download::machine::
            ;;
        platform)
            # Use one positive `dns::system_conf::` prefix plus `--skip` on the
            # OS-filesystem / CoreFoundation submodules so `libtest` scans the
            # crate once without `#[cfg(not(miri))]` dead-code warnings.
            set -- \
                dns::system_conf:: upgrade::driver::tests_local observer:: \
                happy_eyeballs:: \
                --skip dns::system_conf::macos:: \
                --skip dns::system_conf::reloader:: \
                --skip dns::system_conf::unix:: \
                --skip dns::system_conf::tests::load_system_conf_dispatcher_smoke \
                --skip happy_eyeballs::tests::
            ;;
        dns-proto)
            # Use one positive `dns::` prefix plus `--skip` on excluded
            # submodules (and the two heavy DNSSEC validator shards) so
            # `libtest` scans the full crate once and automatically covers any
            # newly added DNS protocol submodules.
            set -- \
                dns:: \
                --skip dns::config:: --skip dns::driver:: --skip dns::error:: \
                --skip dns::machine:: --skip dns::resolver:: --skip dns::servers:: \
                --skip dns::system_conf:: \
                --skip dns::dnssec::tests::validator:: \
                --skip dns::dnssec::tests::validator_referrals_and_lifetimes::
            ;;
        dnssec-validator)
            set -- dns::dnssec::tests::validator::
            ;;
        dnssec-referrals)
            set -- dns::dnssec::tests::validator_referrals_and_lifetimes::
            ;;
        h2-proto)
            set -- h2_proto::
            ;;
        h2-transport-h3)
            set -- h2_transport:: h3_proto::
            ;;
        *)
            echo "unknown Miri shard: {{ shard }} (expected: core, platform, dns-proto, dnssec-validator, dnssec-referrals, h2-proto, h2-transport-h3)" >&2
            exit 2
            ;;
    esac
    exec cargo +nightly miri test -p aioduct --no-default-features --features "{{ miri_features }}" --lib -- "$@"

# Run Miri on unsafe code paths, deterministic runtime/clock primitives, HTTP/2 & HTTP/3 Sans-IO, and DNS helpers
miri:
    just miri-shard core
    just miri-shard platform
    just miri-shard dns-proto
    just miri-shard dnssec-validator
    just miri-shard dnssec-referrals
    just miri-shard h2-proto
    just miri-shard h2-transport-h3

# Run Miri on all tests (comprehensive, slow)
miri-all:
    cargo +nightly miri test -p aioduct --no-default-features --features "{{ miri_features }}" --lib

# ---------- Bench ----------

# Run all benchmarks
bench:
    cargo bench -p aioduct-bench

# Run a specific benchmark group by name filter
bench-group group:
    cargo bench -p aioduct-bench --bench bench_main -- {{ group }}

# Run benchmarks and save baseline
bench-save name:
    cargo bench -p aioduct-bench -- --save-baseline {{ name }}

# Compare against a saved baseline
bench-compare baseline:
    cargo bench -p aioduct-bench -- --baseline {{ baseline }}

# ---------- Docs ----------

# Build and open rustdoc
doc:
    RUSTDOCFLAGS="-Dwarnings" cargo doc -p aioduct --features {{ all_features_ring }} --no-deps --open

# Build rustdoc without opening (CI mode)
doc-check:
    RUSTDOCFLAGS="-Dwarnings" cargo doc -p aioduct --features {{ all_features_ring }} --no-deps
    RUSTDOCFLAGS="-Dwarnings" cargo doc -p aioduct --features {{ all_features_aws_lc_rs }} --no-deps

# Build the mdbook
book:
    mdbook build docs

# Serve the mdbook with live reload
book-serve:
    mdbook serve docs --open

# ---------- Publish ----------

# Dry-run publish to verify packaging
publish-dry-run:
    cargo publish --dry-run -p aioduct --features {{ all_features_ring }}

# Publish aioduct to crates.io
publish:
    cargo publish -p aioduct --features {{ all_features_ring }}

# ---------- CI (run everything) ----------

# Run the full CI pipeline locally
ci: fmt-check clippy-all doc-check check-gates duvet-check book msrv check-test-matrix-all test-all test-wasi-p2 test-wasmtime-e2e coverage-lcov check-snippets check-site

# Cross-check the CLI for all cargo-dist targets (requires cross-compilers)
cross-check:
    cargo check -p aioduct-cli --target x86_64-unknown-linux-gnu
    cargo check -p aioduct-cli --target aarch64-unknown-linux-gnu
    cargo check -p aioduct-cli --target x86_64-apple-darwin
    cargo check -p aioduct-cli --target aarch64-apple-darwin
    cargo check -p aioduct-cli --target x86_64-pc-windows-msvc

# ---------- Site ----------

# Check that all comparison site snippets compile
check-snippets:
    bash scripts/check-snippets.sh

# Check benchmark dashboard data normalization
check-benchmark-dashboard:
    node --test scripts/benchmark-dashboard.test.mjs

# Check fuzz coverage dashboard data normalization
check-fuzz-coverage-dashboard:
    node --test scripts/fuzz-coverage-dashboard.test.mjs

# Check the landing page configurator and dev dashboards
check-site: check-benchmark-dashboard check-fuzz-coverage-dashboard
    node --test scripts/configurator.test.mjs

# Assemble the full site (landing page + dev dashboards + mdBook docs)
site-build: book check-site
    rm -rf _site
    mkdir -p _site
    cp site/index.html site/style.css site/app.js site/configurator.mjs _site/
    cp -r site/dev _site/dev
    printf '[]\n' > _site/dev/bench/benchmark-data.json
    printf '[]\n' > _site/dev/fuzz/coverage-data.json
    cp -r docs/book _site/docs

# Serve the site locally on port 8080 (requires: cargo install miniserve)
site-serve: site-build
    @echo "Serving at http://localhost:8080"
    miniserve _site --port 8080 --index index.html
