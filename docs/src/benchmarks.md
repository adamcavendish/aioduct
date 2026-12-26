# Benchmarks

aioduct includes [criterion](https://github.com/bheisler/criterion.rs) benchmarks comparing HTTP client overhead against popular alternatives.

| Crate | Version | Description |
|-------|---------|-------------|
| **aioduct** | 0.2.6 | This crate — hyper 1.x HTTP/1.1 + built-in Sans-IO HTTP/2, no hyper-util, async-native |
| **reqwest** | 0.12 | The most popular Rust HTTP client, built on hyper + hyper-util + tower |
| **hyper-util** | 0.1 | hyper's official high-level client (`legacy::Client`), minimal wrapper |
| **isahc** | 1.8 | Built on libcurl via curl-sys, independent HTTP stack |

## Setup

All benchmarks hit a **local hyper server** on loopback (`127.0.0.1`), eliminating network latency to isolate pure client overhead. Each benchmark reuses a single client and connection pool across iterations, measuring steady-state performance with warm connections.

## Running

```bash
# All benchmarks
cargo bench -p aioduct-bench

# All benchmarks through just
just bench

# Run a benchmark group by Criterion name filter
cargo bench -p aioduct-bench --bench bench_main -- e2e_h1
just bench-group e2e_h1/get_small

# Save and compare local Criterion baselines
just bench-save main
just bench-compare main

# Emit bencher-compatible output for continuous benchmarking
cargo bench -p aioduct-bench --bench bench_main \
  -- --output-format bencher --noplot --color never
```

HTML reports are generated in `target/criterion/`.

## Continuous Benchmarking

The GitHub benchmark workflow runs the full Criterion suite on pushes to
`main`, once per day, and on manual dispatch. It emits
bencher-compatible output for
[`benchmark-action/github-action-benchmark`](https://github.com/benchmark-action/github-action-benchmark),
stores benchmark history in the workflow cache, writes a job summary, and
reports an alert when a benchmark is more than 200% of the previous result for
the same branch. Alerts are informational rather than merge-blocking because
absolute loopback timings on GitHub-hosted runners can vary substantially with
the assigned host. A regression should be confirmed on a stable machine and
against the comparison clients from the same run. After saving the cache, the
benchmark workflow triggers the Pages workflow, which restores the latest
benchmark cache and publishes the chart dashboard at
<https://adamcavendish.github.io/aioduct/dev/bench/>.

## Results

Measured on Linux 5.15, Rust 1.85, release profile. Times are the **mean** of 30–100 samples (lower is better).

### HTTP/1.1 GET Request (bytes)

Simple GET, read entire response as `Bytes`.

| Client | Mean | vs aioduct |
|--------|------|------------|
| **aioduct** | **43.0 µs** | — |
| hyper-util | 44.8 µs | +4.2% |
| reqwest | 48.6 µs | +13.0% |
| isahc | 91.3 µs | +112.3% |

### HTTP/1.1 GET Request (text)

GET, read response as UTF-8 `String`.

| Client | Mean | vs aioduct |
|--------|------|------------|
| **aioduct** | **44.7 µs** | — |
| reqwest | 47.5 µs | +6.3% |

### JSON Deserialization

GET + deserialize a small JSON object (`{"message":"hello","count":42}`).

| Client | Mean | vs aioduct |
|--------|------|------------|
| **aioduct** | **43.6 µs** | — |
| reqwest | 47.4 µs | +8.7% |

### POST with 4 KB Body

POST a 4 KB string, read response bytes.

| Client | Mean | vs aioduct |
|--------|------|------------|
| **aioduct** | **53.3 µs** | — |
| reqwest | 59.8 µs | +12.2% |
| isahc | 76.2 µs | +43.0% |

### Large Body Download (64 KB, HTTP/1.1)

GET a 64 KB response, read as bytes.

| Client | Mean | vs aioduct |
|--------|------|------------|
| hyper-util | **60.1 µs** | -4.0% |
| **aioduct** | 62.6 µs | — |
| reqwest | 64.5 µs | +3.0% |

### Large Body Download (1 MB, HTTP/1.1)

GET a 1 MB response, read as bytes.

| Client | Mean | vs aioduct |
|--------|------|------------|
| **aioduct** | **465.8 µs** | — |
| reqwest | 481.4 µs | +3.3% |

### 10 Concurrent Requests (HTTP/1.1)

10 GET requests dispatched via `tokio::spawn`, all awaited.

| Client | Mean | vs aioduct |
|--------|------|------------|
| **aioduct** | **124.3 µs** | — |
| reqwest | 140.9 µs | +13.4% |

### 50 Concurrent Requests (HTTP/1.1)

50 GET requests dispatched via `tokio::spawn`, all awaited.

| Client | Mean | vs aioduct |
|--------|------|------------|
| **aioduct** | **361.5 µs** | — |
| reqwest | 425.0 µs | +17.6% |

### HTTP/2 Benchmarks (Built-in Sans-IO Engine)

Measured on loopback (macOS arm64, Rust 1.101.0, release profile) with **matching 2 MiB stream / 4 MiB connection flow-control windows and `TCP_NODELAY`** on both `aioduct` and `hyper-util`. Times are Criterion point-estimate **means** (lower is better).

#### HTTP/2 GET Request

GET via h2c (HTTP/2 over cleartext).

| Client | Mean | vs aioduct |
|--------|------|------------|
| hyper-util | **33.5 µs** | -7.1% |
| **aioduct** | 36.0 µs | — |

#### HTTP/2 GET Request (Keep-Alive Enabled)

GET via h2c with `keep_alive_interval(10s)` enabled, verifying lazy timer re-arm adds minimal steady-state overhead.

| Client | Mean |
|--------|------|
| **aioduct** | **35.1 µs** |

#### HTTP/2 POST with 4 KB Body

POST a 4 KB payload via h2c to an echo server.

| Client | Mean | vs aioduct |
|--------|------|------------|
| **aioduct** | **38.8 µs** | — |
| hyper-util | 40.4 µs | +4.3% |

#### HTTP/2 Streaming Small-Chunk Upload (64 × 256 B)

Stream 64 adjacent 256-byte chunks (16 KiB total) to an h2c echo server, exercising outgoing `DATA` frame coalescing.

| Client | Mean | Throughput |
|--------|------|------------|
| **aioduct** | **43.9 µs** | **356.0 MiB/s** |

#### HTTP/2 Download (64 KB)

GET a 64 KB response via h2c.

| Client | Mean | Throughput | vs aioduct |
|--------|------|------------|------------|
| **aioduct** | **44.5 µs** | **1.37 GiB/s** | — |
| hyper-util | 47.7 µs | 1.28 GiB/s | +7.1% |

#### HTTP/2 Download (1 MB)

GET a 1 MB response via h2c.

| Client | Mean | Throughput | vs aioduct |
|--------|------|------------|------------|
| **aioduct** | **274.0 µs** | **3.56 GiB/s** | — |
| hyper-util | 331.2 µs | 2.95 GiB/s | +20.9% |

#### HTTP/2 Tight-Window Multiplexing (10 × 64 KB)

10 concurrent 64 KB downloads over a single h2c connection constrained to a 32 KiB stream / 65,535 B connection receive window (`e2e_h2/multiplex_tight_window_10x64k`), exercising frequent `WINDOW_UPDATE` scheduling.

| Client | Mean (Median) | Throughput |
|--------|---------------|------------|
| **aioduct** | **509.4 µs** (509.2 µs) | **1.20 GiB/s** |

#### HTTP/2 10 Concurrent Requests

10 concurrent requests multiplexed over a single h2c connection.

| Client | Mean | vs aioduct |
|--------|------|------------|
| **aioduct** | **125.0 µs** | — |
| hyper-util | 140.7 µs | +12.6% |

#### HTTP/2 50 Concurrent Requests

50 concurrent requests multiplexed over a single h2c connection.

| Client | Mean | vs aioduct |
|--------|------|------------|
| **aioduct** | **513.3 µs** | — |
| hyper-util | 609.4 µs | +18.7% |

#### HTTP/2 Connection Pool Overhead

Comparison of pooled vs no-pool (fresh h2c connection per request).

| Mode | Mean | Speedup |
|------|------|---------|
| With Pool | **36.5 µs** | **3.0×** |
| No Pool | 108.8 µs | — |

#### HTTP/2 Cross-Runtime (`tokio` / `smol` / `compio`)

| Scenario | `tokio` | `smol` | `compio` |
|----------|---------|--------|----------|
| `runtime/h2_get_small` | 38.6 µs | 38.9 µs | **38.5 µs** |
| `runtime/h2_download_64k` | **42.8 µs** (`1.43 GiB/s`) | 47.9 µs (`1.27 GiB/s`) | 50.8 µs (`1.20 GiB/s`) |

#### HTTP/2 & HPACK Microbenchmarks (`micro_h2`)

Pure in-memory Sans-IO protocol, HPACK, and field-policy benchmarks (zero socket I/O).

| Benchmark | Mean | Notes |
|-----------|------|-------|
| `micro_h2/hpack_encode/steady_12_headers` | **354 ns** | Static `match` + exact dynamic-table hit fast path |
| `micro_h2/hpack_encode/query_paths_x64` | **24.6 µs** | Unindexed query `:path` + 32-bit batched Huffman encode |
| `micro_h2/hpack_decode/literal_12_headers` | **1.73 µs** | Borrowed string slices + cache-line Huffman DFA |
| `micro_h2/hpack_decode/steady_indexed_12_headers` | **234 ns** | Decoder-side validated `(HeaderName, HeaderValue)` cache |
| `micro_h2/proto/roundtrip_control_and_4k_data` | **1.54 µs** | Direct-slice frame parsing + control/DATA roundtrip (`2.47 GiB/s`) |
| `micro_h2/proto/upload_64x256b_chunks` | **1.47 µs** | Per-chunk outgoing framing & buffer reuse (`10.39 GiB/s`) |
| `micro_h2/proto/upload_64x256b_chunks_coalesced` | **1.11 µs** | Batched `queue_data` + `flush_queued_data` coalescing (`13.70 GiB/s`) |
| `micro_h2/field_policy/forbidden_trailer_check_x8` | **20.8 ns** | Compile-time length-switched trailer policy check |

### Connection Pool Overhead (HTTP/1.1)

Comparison of pooled vs no-pool (fresh HTTP/1.1 connection per request; see the HTTP/2 section above for current HTTP/2 pooling results).

| Protocol | With Pool | No Pool | Speedup |
|----------|-----------|---------|---------|
| HTTP/1.1 | **44.8 µs** | 95.4 µs | 2.1× |

### SSE: Consume 100 Events

Parse 100 Server-Sent Events from a single response (aioduct only).

| Client | Mean |
|--------|------|
| **aioduct** | **65.4 µs** |

### Multipart Upload (small)

Multipart form with two text fields.

| Client | Mean | vs aioduct |
|--------|------|------------|
| **aioduct** | **50.8 µs** | — |
| reqwest | 66.6 µs | +31.1% |

### Multipart Upload (1 MB file)

Multipart form with a 1 MB file part.

| Client | Mean | vs aioduct |
|--------|------|------------|
| **aioduct** | **846.3 µs** | — |
| reqwest | 944.9 µs | +11.7% |

### Streaming Upload (1 MB)

Stream a 1 MB body to an echo server.

| Client | Mean | vs aioduct |
|--------|------|------------|
| reqwest | **750.8 µs** | -2.6% |
| **aioduct** | 770.9 µs | — |

### Chunk Download (1 MB)

Parallel range-based download of a 1 MB file.

| Chunks | Mean |
|--------|------|
| 1 chunk | 2,239 µs |
| 4 chunks | 2,308 µs |
| 8 chunks | 2,297 µs |
| Single GET (baseline) | **362.5 µs** |

*(On loopback the overhead of multiple range requests exceeds the parallelism benefit. Chunk download shows gains on real networks with higher latency.)*

### Body Stream (64 KB)

Read a 64 KB response frame-by-frame vs collected as bytes (aioduct only).

| Method | Mean |
|--------|------|
| bytes collect | **56.0 µs** |
| frame by frame | 69.3 µs |

## Analysis

- **aioduct** is the fastest or tied for fastest in most benchmarks, sitting close to or ahead of raw `hyper-util` while providing a much higher-level API (connection pooling, redirects, cookies, retry, etc.).
- **HTTP/2** (`e2e_h2` / `e2e_concurrent/h2_*`): with matching 2 MiB stream / 4 MiB connection windows and `TCP_NODELAY` on both clients, aioduct's built-in Sans-IO HTTP/2 engine beats `hyper-util` on 4 KB POSTs, 64 KB and 1 MB downloads (up to 3.56 GiB/s), and 10×/50× multiplexed concurrency while sitting within ~2.5 µs of bare `hyper-util` on small GETs and remaining runtime-agnostic across `tokio`, `smol`, and `compio`.
- **reqwest** is 3–31% slower than aioduct in most scenarios. The gap widens for concurrent workloads and multipart uploads.
- **isahc** is 43–112% slower due to the libcurl FFI boundary and curl's internal buffering.
- **Connection pooling** provides a consistent ~2–3× speedup over fresh connections for both H1 and H2.

## Caveats

- These benchmarks measure **loopback HTTP client overhead only**. In real-world usage, TLS handshakes and network latency dominate.
- reqwest uses native-tls by default (disabled here since we test plain HTTP).
- isahc uses libcurl which has its own connection pooling; the curl overhead is most visible on small payloads.
- The HTTP/1.1, features, and HTTP/1.1 pooling tables above were captured on Linux 5.15 / Rust 1.85, whereas the HTTP/2 and `micro_h2` tables were captured on macOS arm64 / Rust 1.101.0 with matched flow-control windows on `aioduct` and `hyper-util`. Do not compare absolute numbers across different hosts.
- Results vary by machine, OS, and Rust version. Run the benchmarks yourself for your environment.

## Benchmark Suites

| Suite | Bench File | Scenarios |
|-------|-----------|-----------|
| `e2e_h1` | `benches/bench_main/e2e_h1.rs` | HTTP/1.1 GET bytes/text, POST 4K, download 64K/1M |
| `e2e_h2` | `benches/bench_main/e2e_h2.rs` | HTTP/2 GET, keep-alive GET, POST 4K, 64×256 B upload, download 64K/1M, 10×64K tight-window multiplex |
| `e2e_concurrent` | `benches/bench_main/e2e_concurrent.rs` | HTTP/1.1 and HTTP/2 (10× / 50×) concurrent requests |
| `e2e_features` | `benches/bench_main/e2e_features.rs` | SSE, multipart, upload 1M, chunk download, body stream, JSON |
| `e2e_pooling` | `benches/bench_main/e2e_pooling.rs` | HTTP/1.1 and HTTP/2 with-pool vs no-pool |
| `runtime` | `benches/bench_main/e2e_runtime.rs` | Tokio, smol, and compio runtime comparisons (HTTP/1.1 and HTTP/2) |
| `micro_h2` | `benches/bench_main/micro_h2.rs` | HPACK encode/decode, Sans-IO HTTP/2 proto roundtrip & upload, forbidden trailer policy |
| `micro_pool` | `benches/bench_main/micro_pool.rs` | Pool checkout/check-in and coalescing scans |
| `micro_cookie` | `benches/bench_main/micro_cookie.rs` | Cookie request application and response storage |
| `micro_body` | `benches/bench_main/micro_body.rs` | Body frame polling through transport wrappers |
