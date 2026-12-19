# Parallel Chunk Download

aioduct downloads large files with concurrent HTTP `Range` requests. `.download()` and `.download_into()` write each part directly into one preallocated payload buffer, while `.download_chunks()` and `.download_to_sink()` scale across runtime worker threads without single-buffer zero-fill or reassembly copies. Scheduling state scales with concurrency, and decompression uses additional buffer space. Dropping the download future cancels active parts.

## Basic Usage

```rust,no_run
use aioduct::{Probe, RetryConfig, TokioClient, Validator};

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::new();

    let mut buffer = Vec::new();
    let written = client
        .chunk_download("http://example.com/large-file.bin")
        .probe(Probe::Get)
        .chunk_bytes(16 << 20)
        .concurrency(3)
        .max_bytes(300 << 20)
        .if_range(Validator::StrongEtag)
        .retry(RetryConfig::default().max_retries(2))
        .download_into(&mut buffer)
        .await?;

    println!("Downloaded {written} bytes");
    Ok(())
}
```

Or use `.download()` to receive a `ChunkDownloadResult` directly:

```rust,no_run
use aioduct::TokioClient;

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::new();

    let result = client
        .chunk_download("http://example.com/large-file.bin")
        .chunks(8)
        .download()
        .await?;

    println!("Downloaded {} bytes", result.total_size);
    Ok(())
}
```

### Multi-core zero-reassembly downloads

For multi-gigabyte transfers where single-buffer zero-fill and reassembly would bottleneck one CPU core, use `.download_chunks()` or `.download_to_sink(sink)`:

- **`.download_chunks()`** spawns up to `concurrency` worker tasks across runtime worker threads (on `SendMode`) so each chunk allocates and fills its own buffer in parallel and returns ordered `DownloadedChunk { offset, data }` entries in `ChunkedDownloadResult` without a single-core copy pass.
- **`.download_to_sink(sink)`** delivers received frames directly to `ChunkSink::write_at(offset, data)` on worker threads (on `SendMode`, or concurrently on the local executor on `LocalMode` without `Send`/`Sync` bounds on `sink`) with O(`concurrency`) memory overhead and no whole-object buffer. Returning an error from the sink aborts immediately without retrying the HTTP request. If decompression is enabled and the origin serves a decodable compressed representation (`Content-Encoding`), `.download_to_sink` falls back to a single decoded `GET` streamed from offset `0`.

## How It Works

### Probing and splitting

The downloader omits automatic `Accept-Encoding` on `HEAD` and ranged `GET` requests so they negotiate the same representation (RFC 9110 §14.1.2).

- **`Probe::Head` (default)** checks the `Content-Length` of a `200` or `203` response against `max_bytes`. Parallel downloads require a positive length, `Accept-Ranges: bytes` without `none`, and a suitable validator. If the server rejects `HEAD` or omits the necessary metadata, the downloader falls back to one plain `GET`.
- **`Probe::Get`** works with presigned URLs that authorize only `GET`. With `.chunk_bytes(size)`, the probe requests up to the first `size` bytes. With `.chunks(n)`, the probe requests byte zero to discover the total length. This byte counts toward the first logical part, which may require an additional request.

Both probes use the same part boundaries. Splitting eight bytes into three parts yields `0–1`, `2–3` and `4–7`. The final part includes the remainder. The downloader schedules parts as concurrency slots become available and streams each response into its own slice of the destination buffer.

A `GET` probe accepts `416` with `Content-Range: bytes */0` as an empty representation. One `206` that covers the whole representation needs no validator. An unknown total (`*`) or a missing required validator on an incomplete response triggers a plain `GET`.

### Combining partial responses

Every `206` must have the same final URI as the probe, even when redirects lead to resources with identical validators. The downloader checks `Content-Range`, optional `Content-Length` and the actual byte count. It rejects multipart responses. When the server returns a valid prefix of a requested range, the downloader requests the remainder of that part (RFC 9110 §15.3.7).

The validator policy controls when the downloader combines multiple partial responses (RFC 9110 §§8.8.1, 8.8.2.2, 8.8.3, 13.1.5 and 15.3.7.3).

- **`Validator::Strong` (default)** prefers a strong `ETag`. Only when `ETag` is absent can `Last-Modified` qualify. The probe's `Date` must be at least 60 seconds later than `Last-Modified`. This is aioduct's conservative allowance for clock skew (RFC 9110 §8.8.2.2 and Appendix B.4). A weak or malformed `ETag` rules out this fallback.
- **`Validator::StrongEtag`** requires a strong `ETag`.
- **`Validator::None`** skips validator checks and omits `If-Range`. Use it only for trusted, immutable resources.

If the probe selects a validator, subsequent ranged `GET` requests send it in `If-Range`. A `200` or `203` response replaces the entire download. The downloader cancels the other parts and discards previously assembled bytes before consuming the complete response.

### Size limits, retries and cancellation

`.max_bytes(limit)` applies separately to the encoded representation and the decoded output. The downloader checks known lengths before allocation and enforces the limit while streaming complete responses, including those without `Content-Length`. It discards intermediate redirect and authentication bodies frame by frame. The limit does not cap cumulative network traffic across requests.

The downloader checks `Content-Encoding` across parts. A `206` response to `If-Range` may omit an encoding already established by the probe (RFC 9110 §15.3.7). The downloader decodes the reassembled representation once unless decompression is disabled.

Each logical part shares one retry count across the probe prefix, subsequent prefixes, Digest replays, retryable statuses, transport errors and transient body failures. A valid prefix does not consume a retry or reset the count. The normal request policy handles `421` recovery on coalesced connections. Cancelling during backoff returns the reserved retry token. On failure or cancellation, `.download_into()` restores the original length of the caller's buffer.

## Configuration

Available on `ChunkDownload` across both `SendMode` (`tokio`, `smol`) and `LocalMode` (`compio`):

| Method | Default | Description |
|---|---|---|
| `.probe(Probe)` | `Probe::Head` | Choose `Probe::Head` or `Probe::Get` (ranged `GET` probe) |
| `.chunks(usize)` | `4` | Split into at most `n` nonempty logical parts (replaces `.chunk_bytes`) |
| `.chunk_bytes(u64)` | — | Split into fixed-size parts of at most `size` bytes (replaces `.chunks`) |
| `.concurrency(usize)` | `chunks` count, or `4` in `.chunk_bytes` mode | Maximum in-flight range requests |
| `.max_bytes(u64)` | unlimited | Maximum size of each of the encoded representation and decoded output |
| `.if_range(Validator)` | `Validator::Strong` | Strong-validator and `If-Range` policy (`Strong`, `StrongEtag`, `None`) |
| `.retry(RetryConfig)` | client default | Per-download retry policy covering probe, fallback, and per-part send/body errors |
| `.no_decompression()` | disabled | Skip post-reassembly and fallback `GET` decompression and return raw transfer bytes |
| `.download()` | — | Download into a fresh buffer and return `ChunkDownloadResult` |
| `.download_into(&mut Vec<u8>)` | — | Append downloaded bytes into a caller-owned buffer and return appended byte count |
| `.download_chunks()` | — | Fetch parts across parallel workers and return ordered `ChunkedDownloadResult` chunks without single-buffer reassembly |
| `.download_to_sink(ChunkSink)` | — | Deliver received frames directly to `ChunkSink::write_at(offset, data)` on parallel workers with O(`concurrency`) memory overhead |

The last call to `.chunks(n)` or `.chunk_bytes(size)` selects the sizing mode. The selected value and any explicit concurrency must be positive. For example, `.chunks(0).chunk_bytes(4096)` uses 4 KiB parts. A byte limit of `.max_bytes(0)` is valid and allows only empty downloads.

## Errors

- `AioductError::ZeroLimit { field }` — the final `chunks`, `chunk_bytes` or `concurrency` value was zero. All four terminal download methods reject it before sending a request, calling `ChunkSink::prepare`, or modifying the output buffer.
- `AioductError::DownloadTooLarge { limit_bytes, actual_bytes }` (`err.is_download_too_large()`) — download exceeded `.max_bytes(limit)`.
- `AioductError::Redirect` — a `206` targets a different final URI than the probe.
- `AioductError::ChunkDownload(ChunkDownloadError::ValidatorMismatch { header, kind, expected, actual })` (`err.is_validator_mismatch()`) — a `206` part returned a mismatched validator or omitted the expected strong `ETag`.
- `AioductError::ChunkDownload(_)` (`err.is_chunk_download()`, `err.chunk_download()`) — structured range-download framing, `Content-Range`, worker, or opt-in `ChunkDownloadError::Sink` failures (`ChunkSink` errors propagate verbatim as `AioductError`, so custom sinks may return `AioductError::Io` or `ChunkDownloadError::Sink`).
- `AioductError::Status(StatusCode)` (`err.is_status()`) — terminal non-2xx HTTP status (e.g., on fallback `GET`, `Probe::Get`, or non-retryable part failure).

## Server Requirements

For parallel ranged downloading to activate (under default `Validator::Strong`), the origin must:

- Support `Range: bytes=start-end` and respond with single-part `206 Partial Content` carrying a valid `Content-Range` (RFC 9110 §§14.4, 15.3.7.1)
- Provide a strong `ETag` (or, with no `ETag`, a `Last-Modified` header alongside a `Date` header at least 60 seconds later), unless the caller explicitly opts into `.if_range(Validator::None)`
- When using `Probe::Head`, respond to `HEAD` with `200`/`203`, `Accept-Ranges: bytes`, and positive `Content-Length`

## Custom Engine Providers

By default, `HttpEngine::chunk_download` executes all probe and range requests on a single `HttpEngine`. Multi-engine or sharded clients can implement `ChunkEngineProvider` and construct a downloader with `ChunkDownload::from_provider(provider, url)`.

Each probe, byte-range part, prefix continuation, and body-read retry calls `ChunkEngineProvider::checkout` to obtain an engine lease (`Deref<Target = HttpEngine<...>>`) and holds that lease inside the response body until the body reaches end-of-stream, encounters an error, or is dropped on cancellation. This keeps per-shard in-flight load accurate across the entire chunk body transfer and lets fast shards dynamically steal remaining parts from the shared queue while retries fail over onto healthy shards.
