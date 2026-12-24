# HTTP/2 Tuning

aioduct automatically negotiates HTTP/2 when the server supports it via ALPN during TLS. You can fine-tune HTTP/2 connection parameters using `Http2Config` or the flat `HttpEngineBuilder::http2_*` setters.

All parameter bounds are validated lazily by `Http2Config::validate()` and `HttpEngineBuilder::build()`, returning `AioductError::InvalidConfig` for out-of-range RFC 9113 settings and `AioductError::ZeroLimit` for positive-only settings set to zero.

## Usage

```rust,no_run
use aioduct::{TokioClient, Http2Config};
use std::time::Duration;

let client = TokioClient::builder()
    .tls(aioduct::tls::RustlsConnector::with_webpki_roots())
    .http2(
        Http2Config::new()
            .initial_stream_window_size(2 * 1024 * 1024)
            .initial_connection_window_size(4 * 1024 * 1024)
            .max_frame_size(32_768)
            .adaptive_window(true)
            .keep_alive_interval(Some(Duration::from_secs(20)))
            .keep_alive_timeout(Duration::from_secs(10))
            .keep_alive_while_idle(true)
            .max_concurrent_reset_streams(128),
    )
    .build()?;
# Ok::<(), aioduct::AioductError>(())
```

Blocking clients for Tokio, smol, and compio use the same engine configuration
as async clients. Build the runtime client with the HTTP/2 options you need,
then wrap it:

```rust,no_run
use aioduct::{BlockingTokioClient, TokioClient};
use std::time::Duration;

let async_client = TokioClient::builder()
    .http2_keep_alive_interval(Some(Duration::from_secs(30)))
    .http2_keep_alive_timeout(Duration::from_secs(10))
    .http2_keep_alive_while_idle(true)
    .build()?;
let client = BlockingTokioClient::new(async_client)?;
# Ok::<(), aioduct::AioductError>(())
```

## Available Options

| Method | Valid Range | Description |
|--------|-------------|-------------|
| `initial_stream_window_size(u32)` | `1..=2_147_483_647` | Per-stream flow control window in bytes (RFC 9113 §§6.5.2, 6.9.1) |
| `initial_connection_window_size(u32)` | `65_535..=2_147_483_647` | Connection-level flow control window in bytes (RFC 9113 §§6.9.1, 6.9.2) |
| `max_frame_size(u32)` | `16_384..=16_777_215` | Max HTTP/2 frame payload in bytes (RFC 9113 §§4.2, 6.5.2) |
| `adaptive_window(bool)` | `true` / `false` | Auto-tune window sizes based on BDP estimates |
| `keep_alive_interval(Option<Duration>)` | `None` or `> 0` | Send `PING` frames at this interval (`None` disables keep-alive) |
| `keep_alive_timeout(Duration)` | `> 0` | Close connection if `PING` not ACK'd within this time (default: 20s) |
| `keep_alive_while_idle(bool)` | `true` / `false` | Send `PING`s even when no active streams |
| `max_header_list_size(u32)` | `>= 1` | Max size of received header list in bytes (default: 16 KiB) |
| `max_send_buf_size(usize)` | `>= 1` | Max write buffer size per stream in bytes (applies to uploads and `CONNECT` tunnels; default: 1 MiB) |
| `max_concurrent_reset_streams(usize)` | `>= 0` | Max locally-reset streams tracked for late-frame tolerance (`0` disables tracking; default: 128) |

## Flow Control Window Sizing

HTTP/2 uses flow control to prevent a fast sender from overwhelming a slow receiver. RFC 9113 starts connections at 65,535 bytes; aioduct defaults to larger windows (2 MiB stream / 5 MiB connection). When `initial_connection_window_size` is left unset, the default 5 MiB connection window is automatically raised to at least `initial_stream_window_size` so widening the stream window alone is not throttled by the default connection cap. When `initial_connection_window_size` is set explicitly (`65_535..=2_147_483_647`), it is applied independently of `initial_stream_window_size` (effective per-stream receive flow control is bounded by `min(stream_window, connection_window)`):

```rust,no_run
# use aioduct::Http2Config;
let config = Http2Config::new()
    .initial_stream_window_size(1024 * 1024)       // 1 MB per stream
    .initial_connection_window_size(2 * 1024 * 1024) // 2 MB total
    .adaptive_window(true);                         // auto-tune
config.validate()?;
# Ok::<(), aioduct::AioductError>(())
```

## Keep-Alive

HTTP/2 PING frames detect dead connections before the OS does. This is especially useful for long-lived connections behind load balancers:

```rust,no_run
# use aioduct::Http2Config;
# use std::time::Duration;
let config = Http2Config::new()
    .keep_alive_interval(Some(Duration::from_secs(30)))
    .keep_alive_timeout(Duration::from_secs(10))
    .keep_alive_while_idle(true);
config.validate()?;
# Ok::<(), aioduct::AioductError>(())
```

## Reset Stream State

aioduct's HTTP/2 transport keeps recently locally-reset HTTP/2 streams in memory
for a short period so late frames on those streams can be ignored as required by
the protocol. Use `max_concurrent_reset_streams` to bound that per-connection
state:

```rust,no_run
# use aioduct::Http2Config;
let config = Http2Config::new()
    .max_concurrent_reset_streams(128);
config.validate()?;
# Ok::<(), aioduct::AioductError>(())
```

## When to Use

- **Default (no config)**: Fine for most use cases
- **Large downloads/uploads**: Increase window sizes
- **High-latency links**: Enable adaptive window
- **Long-lived connections**: Enable keep-alive PINGs
- **Behind aggressive LBs/proxies**: Short keep-alive intervals
- **Reset-heavy workloads**: Bound locally-reset stream state
