# Bandwidth Limiting

aioduct provides a token-bucket bandwidth limiter for throttling download speed. Unlike the [`RateLimiter`](https://docs.rs/aioduct/latest/aioduct/struct.RateLimiter.html) which limits requests per second, the bandwidth limiter limits bytes per second.

## Usage

Set a maximum download speed at the client level:

```rust,no_run
use aioduct::TokioClient;

let client = TokioClient::builder()
    .max_download_speed(1_048_576) // 1 MB/s
    .build()?;

let resp = client
    .get("https://example.com/large-file.tar.gz")?
    .send()
    .await?;
```

## How It Works

The bucket starts full and holds up to one second of the configured rate.
Each read consumes tokens for the bytes it delivers. If a data frame exceeds
the available tokens, the client delivers the portion covered by the bucket
and keeps the remaining bytes for subsequent reads.

If the bucket runs out before the frame is complete, the client waits for
enough tokens to deliver the next small batch. This avoids returning a
stream of tiny fragments at high rates. The client checks the shared bucket
again when it wakes up, since another download may have used the tokens.
Trailers follow the final data bytes without consuming tokens.

For example, a client limited to 4 KiB/s can deliver the first 4 KiB of a
5 KiB frame immediately from a full bucket. The last 1 KiB arrives in
batches over about 250 ms when no other request is using the bucket.

## API

The `BandwidthLimiter` type is also available standalone for manual use cases (e.g., upload throttling):

```rust,no_run
use aioduct::BandwidthLimiter;

let limiter = BandwidthLimiter::new(100_000)?; // 100 KB/s (ZeroLimit if 0)

// Try to consume bytes (non-blocking)
let granted = limiter.try_consume(8192);

// Check how long to wait for more bytes
let wait = limiter.wait_duration(8192);
# Ok::<(), aioduct::AioductError>(())
```

| Method | Description |
|--------|-------------|
| `try_consume(n)` | Consume up to `n` bytes, returns bytes actually granted (may be 0) |
| `wait_duration(n)` | Duration to wait before `n` bytes become available |

## Shared State & Clock Domains

`BandwidthLimiter<D>` and `RateLimiter<D>` each use a single internal `Arc`, so
cloning shares the same token bucket and monotonic timeline across concurrent
requests and clients.

- **Runtime-bound (`D = R`)**: Created with `BandwidthLimiter::for_runtime(...)`
  / `RateLimiter::for_runtime(...)` (or via builder shortcuts
  `.max_download_speed(...)` / `.max_requests_per_sec(...)`), and attached with
  `.bandwidth_limiter(...)` / `.rate_limiter(...)`. They lazily anchor to `R`'s
  monotonic clock and sleep on `R`'s timer, so paused/virtual clocks such as
  `tokio::time::pause()` work deterministically.
- **Cross-runtime system clock (`D = SystemClock`)**: Created with
  `BandwidthLimiter::new(...)` / `RateLimiter::new(...)` and attached explicitly
  with `.system_bandwidth_limiter(...)` / `.system_rate_limiter(...)`. They
  sample the process-global OS monotonic clock and sleep on OS-monotonic timers,
  so one limiter can be shared safely across Tokio (including
  `BlockingTokioClient` and paused runtimes), `smol`, `compio`, and standalone
  callers without clock conflation or busy-spinning.
- **Attached store handle (`D = AttachedClock`)**: Returned by
  `HttpEngine::bandwidth_limiter()` and `HttpEngine::rate_limiter()` for
  inspection or standalone operations without permitting re-attachment (even
  after cloning) to another builder.

All constructors are fallible: zero limits return `AioductError::ZeroLimit`, and
rate limits exceeding 1 token per nanosecond return
`AioductError::InvalidConfig`. Do **not** use `tokio::time::pause()` when
sharing a runtime-bound limiter across multiple Tokio runtimes; paused Tokio
clocks are only supported for single-runtime tests.
