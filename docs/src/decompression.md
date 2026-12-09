# Response Decompression

aioduct can automatically decompress response bodies based on the `Content-Encoding` header. Each compression algorithm is gated behind its own feature flag.

## Feature Flags

| Feature   | Codec    | Crate   |
|-----------|----------|---------|
| `gzip`    | gzip     | flate2  |
| `deflate` | deflate  | flate2  |
| `brotli`  | br       | brotli  |
| `zstd`    | zstd     | zstd    |

```toml
[dependencies]
aioduct = { version = "0.2.6", features = ["tokio", "rustls", "rustls-ring", "gzip", "brotli"] }
```

## How It Works

When any decompression feature is enabled:

1. The client adds an `Accept-Encoding` header to outgoing requests listing the enabled codecs (unless you already set one, called `no_decompression()`, or sent a `Range` header).
2. If the response has a matching `Content-Encoding`, the body is transparently decompressed.
3. The `Content-Encoding` and `Content-Length` headers are removed from the decompressed response.

Per RFC 9110, responses that do not carry a complete decodable representation are never automatically decompressed and keep their `Content-Encoding` and `Content-Length` headers intact:

- `206 Partial Content` (byte ranges apply to the encoded representation, so individual fragments are not independently decodable; RFC 9110 §14.1.2, §15.3.7)
- `HEAD` responses (representation metadata without a body; RFC 9110 §9.3.2)
- `204 No Content` and `304 Not Modified` responses (no body; RFC 9110 §15.3.5, §15.4.5)

If an origin ignores a `Range` request and responds with `200 OK` and a `Content-Encoding`, the full response body is still decompressed normally unless `no_decompression()` was set.

```rust,no_run
use aioduct::TokioClient;

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    // With the `gzip` feature enabled, gzip responses are decompressed automatically
    let client = TokioClient::with_rustls();

    let text = client.get("https://httpbin.org/gzip")?
        .send().await?
        .text().await?;
    println!("{text}");
    Ok(())
}
```

## Disabling Decompression

Use `no_decompression()` on the builder to disable all automatic decompression. The raw compressed bytes are returned as-is.

```rust,no_run
# use aioduct::TokioClient;
let client = TokioClient::builder()
    .no_decompression()
    .build()?;
```

## Supported Encodings

The `Accept-Encoding` header is built from the enabled features. For example, with `gzip` and `brotli` enabled, outgoing requests include:

```text
Accept-Encoding: zstd, gzip, deflate, br
```

Only codecs whose feature flag is compiled in will appear. If you set `Accept-Encoding` manually on a request, the client will not overwrite it.
