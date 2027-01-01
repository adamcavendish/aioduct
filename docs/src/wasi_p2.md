# WASI Preview 2 guest

Enable `wasi-p2` on `wasm32-wasip2` to send HTTP requests from a component
through `wasi:http/outgoing-handler`. The host supplies this interface and
controls which destinations the component can reach.

```rust,no_run
use std::time::Duration;
use aioduct::{AioductError, WasiClient};

fn read_status(url: &str) -> Result<String, AioductError> {
    WasiClient::new()
        .get(url)?
        .timeout(Duration::from_secs(5))
        .send()?
        .error_for_status()?
        .text()
}
```

The [Wasmtime host adapter](wasmtime_host.md) lets a native application provide
this interface using Tokio, smol, or compio. Its example runs a guest against
a local HTTP server and injects credentials on the host. Enable `wasmtime`
only in the native application.

## Guest capabilities

| Area | Behavior |
|------|----------|
| Requests | Standard method helpers and `request()` for custom methods, default and per-request headers, Basic and Bearer auth, query and form pairs |
| Uploads | Buffered bytes or JSON with the `json` feature. No streaming upload or multipart builder |
| Responses | Status, visible headers, `content_range()`, `error_for_status()`, bytes, text, and optional JSON |
| Streaming | `into_bytes_stream()` and `into_sse_stream()` read synchronously from the host |
| Redirects and retries | The guest returns the host response without a redirect or retry loop |
| Cookies and compression | No automatic cookie jar, content negotiation for compression, or decoding in the guest |
| Signatures | Use the [message signature helpers](http_message_signatures.md) with explicit headers. The guest has no automatic signing or digest hooks |
| Observability | Request, response body, and SSE events are visible to the guest. Physical connection and negotiated protocol details stay with the host |

The host controls DNS, proxy routing, TLS, connection reuse, and HTTP version.
The guest rejects client-side load balancing at `build()` and explicit HTTP
version selection at `send()` with `AioductError::Unsupported`. Native-only
optional features such as `http3`, `rustls`, and native async runtimes keep
their dependencies scoped to `cfg(not(target_arch = "wasm32"))`, so workspace
feature unification enabling `http3` or `rustls` alongside `wasi-p2` still
compiles cleanly for `wasm32-wasip2` without pulling in native TLS or QUIC
crates.

## Blocking and timeouts

`WasiClient` uses synchronous host operations for uploads, response headers,
and body reads. Polling a future from the generic client, byte stream, or SSE
traits can block the calling thread. Account for this when scheduling other
work in the component.

The host enforces the timeouts in WASI request options. The guest maps
`timeout()` to the connect, first-byte, and between-bytes intervals.
`connect_timeout()` overrides the connect interval and `read_timeout()`
overrides the between-bytes interval. These intervals can each elapse during
one request. For a deadline covering the whole exchange, configure the
[host policy](wasmtime_host.md#policy-boundary).
