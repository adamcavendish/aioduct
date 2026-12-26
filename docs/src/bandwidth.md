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
use std::time::Duration;

let limiter = BandwidthLimiter::new(100_000); // 100 KB/s

// Try to consume bytes (non-blocking)
let granted = limiter.try_consume(8192);

// Check how long to wait for more bytes
let wait = limiter.wait_duration(8192);
```

| Method | Description |
|--------|-------------|
| `try_consume(n)` | Consume up to `n` bytes, returns bytes actually granted (may be 0) |
| `wait_duration(n)` | Duration to wait before `n` bytes become available |

## Shared State

`BandwidthLimiter` uses `Arc` internally, so cloning shares the same token bucket. This means the limit is enforced globally across all concurrent requests on the same client.

Both `BandwidthLimiter` and `RateLimiter` share one continuous OS monotonic
clock across multi-thread Tokio (`RuntimeFlavor::MultiThread`),
`BlockingTokioClient`, `smol`, `compio`, and standalone calls
(`try_consume` / `try_acquire` / `wait_duration`). Calls driven on a
`current_thread` Tokio runtime (whether paused or unpaused) are scoped to that
runtime instance: standalone calls made inside that same runtime stay on its
clock, whereas interleaving with another runtime or external-thread standalone
calls re-anchors without crediting inter-call elapsed time and can starve
refills. Use multi-thread Tokio, `BlockingTokioClient`, `smol`, or `compio`
when concurrently sharing a limiter across runtimes or with external threads,
and do **not** use `tokio::time::pause()` when sharing a `BandwidthLimiter` or
`RateLimiter` across multiple clients or runtimes; paused Tokio clocks are only
supported for single-client, single-runtime tests.
