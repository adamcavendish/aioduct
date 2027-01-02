# HTTP Upgrade (WebSocket)

aioduct supports HTTP/1.1 protocol upgrades (`101 Switching Protocols`), HTTP/2 `CONNECT` and extended `CONNECT` (RFC 9113 §8.5, RFC 8441), and HTTP/3 `CONNECT` and extended `CONNECT` (RFC 9114 §4.4, RFC 9220), commonly used for WebSocket connections. After a successful handshake, you get a bidirectional IO stream.

## Basic Usage (HTTP/1.1)

```rust,no_run
use aioduct::TokioClient;

# async fn example() -> Result<(), aioduct::AioductError> {
let client = TokioClient::new();

let resp = client
    .get("http://example.com/ws")?
    .upgrade()  // sets Connection: Upgrade, Upgrade: websocket, Sec-WebSocket-Version: 13, OS-entropy Sec-WebSocket-Key, HTTP/1.1
    .send()
    .await?;

assert_eq!(resp.status(), http::StatusCode::SWITCHING_PROTOCOLS);

let upgraded = resp.upgrade().await?;
// `upgraded` implements aioduct::io::PollRead + PollWrite
// With the `tokio` feature, it also implements tokio::io::AsyncRead + AsyncWrite
# Ok(())
# }
```

## HTTP/2 and HTTP/3 Extended CONNECT (RFC 8441 / RFC 9220)

Use `RequestBuilder::protocol(...)` (or `OwnedRequestBuilder::protocol(...)`)
with `CONNECT` to send an Extended `CONNECT` stream over HTTP/2 or HTTP/3. For
forwarded requests, insert a `Protocol` extension into the `http::Request`.

```rust,no_run
use aioduct::TokioClient;
use http::{Method, Version};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let client = TokioClient::with_http3()?;
let resp = client
    .request(Method::CONNECT, "https://example.com/ws/chat")?
    .protocol("websocket")
    .version(Version::HTTP_3) // or Version::HTTP_2
    .send()
    .await?;
assert!(resp.status().is_success());

let upgraded = resp.upgrade().await?;
// Bidirectional tunnel over the H3 or H2 stream
# Ok(())
# }
```

For proxy/gateway use cases, see [Request Forwarding](request_forwarding.md) which auto-detects HTTP/1.1 upgrades as well as HTTP/2 and HTTP/3 Extended `CONNECT` (including cross-version `H2 ↔ H3` forwarding).

## How It Works

1. **HTTP/1.1**: Call `.upgrade()` on `RequestBuilder` to set the required headers (`Connection: Upgrade`,
   `Upgrade: websocket`, `Sec-WebSocket-Version: 13`, and a 16-byte OS-entropy `Sec-WebSocket-Key`) and force HTTP/1.1. If the OS entropy source fails, the error is deferred on the builder and returned as `AioductError::Entropy` from `build()` or `send()` without emitting a fallback key.
2. **HTTP/2 & HTTP/3**: Call `.protocol("websocket")` on a `CONNECT` `RequestBuilder` (or insert a `Protocol` extension into a forwarded `CONNECT` request). The server must advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`.
3. Send the request and check for `101` (H1) or any `2xx` status (H1/H2/H3 CONNECT).
4. Consume the native aioduct response with `response.upgrade().await?`. On
   Send runtimes this gives you an `Upgraded` (`Upgraded<SendMode>`). On Local
   runtimes you get an `Upgraded<LocalMode>`.
5. An HTTP/1 tunnel occupies the whole TCP connection through transport
   disposal. An HTTP/2 or HTTP/3 CONNECT tunnel occupies one stream on the
   shared multiplexed connection.

Read any response metadata you need before calling `response.upgrade().await?`.
The returned handle owns the tunnel and, on a pooled H2 or H3 connection,
carries its stream reservation. Calling `upgraded.into_inner()` detaches channel
observation and keeps the reservation with the I/O handle. A claimed H2 or H3
tunnel remains usable after you drop the client while its runtime is running.

Dropping the aioduct response or converting it with `into_http_response()`
abandons an unclaimed tunnel. For HTTP/1 this requests connection closure.
For ordinary and extended HTTP/2 or HTTP/3 CONNECT it abandons that stream
(resetting the QUIC stream with `H3_REQUEST_CANCELLED` on HTTP/3). Other live
streams on the same connection continue. Callers that previously used
`hyper::upgrade::on(&mut converted_response)` should claim the tunnel
directly from the aioduct response. Cloning the HTTP extensions leaves the
right to claim the tunnel with the aioduct response.

### HTTP/1.1 CONNECT with status 204

HTTP/1.1 CONNECT establishes a tunnel on any 2xx response. In aioduct 0.3
with Hyper 1.13.0, Tokio and smol cannot claim the tunnel after a 204. On
Compio the handoff can fail if the peer sends tunnel data with the headers.
If you control the peer, returning `200 Connection Established` works
across all three runtimes.
[RFC 9110 §9.3.6](https://www.rfc-editor.org/rfc/rfc9110#section-9.3.6)

## The Upgraded Type

`Upgraded<M = SendMode>` is a bidirectional IO stream (`Upgraded` defaults to
`SendMode` and is `Send`; `Upgraded<LocalMode>` is `!Send` for completion-based
runtimes):

- Implements `aioduct::io::PollRead` and `aioduct::io::PollWrite` (always available)
- Implements `tokio::io::AsyncRead` and `tokio::io::AsyncWrite` (when the `tokio` feature is enabled)
- Calling `.into_inner()` detaches channel observation and returns a
  `RawUpgraded<M>` handle implementing `aioduct::io::PollRead` and
  `aioduct::io::PollWrite`. With the `tokio` feature it also implements Tokio's
  async I/O traits.
- On `SendMode`, can be constructed from `hyper::upgrade::Upgraded` via `Upgraded::from()`

Code that used `downcast::<T>()` or `RawUpgradedParts<T>::read_buf` can read and
write through the handle directly. Reads deliver any bytes Hyper read past
the HTTP headers first. When the pool retires a native HTTP/1 tunnel, a
pending read wakes and the retired handle reports `NotConnected`.

## Using with WebSocket Libraries

Pass the `Upgraded` stream to your WebSocket library of choice. For example, with `tokio-tungstenite`:

```rust,ignore
let upgraded = resp.upgrade().await?;
let ws_stream = tokio_tungstenite::WebSocketStream::from_raw_socket(
    upgraded,
    tokio_tungstenite::tungstenite::protocol::Role::Client,
    None,
).await;
```

## Notes

- HTTP/1.1 upgrades use `Connection: Upgrade` + `Upgrade: websocket` headers → 101
- HTTP/2 and HTTP/3 extended CONNECT use `CONNECT` method + `:protocol` pseudo-header → any `2xx` status (commonly `200`)
- `.upgrade()` generates a fresh 16-byte OS-entropy `Sec-WebSocket-Key` automatically (failing closed with `AioductError::Entropy` on OS entropy failure); you can still set additional WebSocket headers (such as `Sec-WebSocket-Protocol` or a custom `Sec-WebSocket-Key` override) after `.upgrade()` via `.header_str()`
