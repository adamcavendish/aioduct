# Streaming Uploads

aioduct supports streaming request bodies for large file uploads without buffering the entire content in memory. This is useful for uploading files larger than available RAM or when the content size isn't known upfront.

## RequestBody

Internally, request bodies are represented as `RequestBody<M = SendMode>`, which has two variants:

- **Buffered** — an in-memory `Bytes` buffer (used by `.body()`, `.json()`, `.form()`, and buffered `.multipart()`)
- **Streaming** — a `StreamingBody<M>` that produces chunks on demand:
  - `StreamingBody::new(body)` boxes any `Send` `http_body::Body<Data = Bytes>` whose error converts into `AioductError` (including `Infallible`, `std::io::Error`, `hyper::Error`, and `AioductError`) for `SendMode` runtimes (`TokioClient`, `SmolClient`).
  - `StreamingBody::local(body)` boxes any thread-local (`!Send`) `http_body::Body<Data = Bytes>` for `LocalMode` runtimes (`CompioClient`). `CompioClient::body_stream` also accepts `StreamingBody<SendMode>` via `From` / `.into_local()`.

Buffered bodies can be replayed when the [retry policy](retry.md) or a
redirect permits it. A configured retry cannot resend a consumed streaming
body. Following a 307 or 308 redirect that requires replaying a one-shot
body returns `AioductError::Redirect`.

Use `write_timeout()` to limit gaps in upload progress. On native HTTP/1.1,
HTTP/2, and HTTP/3, a stalled body source or a transport that stops accepting
request headers or body data returns `WriteTimeout`. Progress is measured as
the engine takes data, including slices of large buffered bodies. Once it has
accepted the whole body, use `timeout()` to bound the wait for response headers.
Connection setup and response body reads have separate timeouts.

```rust,no_run
use std::time::Duration;
use aioduct::TokioClient;

let client = TokioClient::builder()
    .write_timeout(Duration::from_secs(10))
    .build()?;
```

## Basic Streaming Upload

```rust,no_run
use aioduct::{TokioClient, body::StreamingBody};
use bytes::Bytes;
use http_body_util::StreamBody;
use futures_util::stream;

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::new();

    // Create a stream of body frames
    let chunks = vec![
        Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(Bytes::from("chunk 1 "))),
        Ok(hyper::body::Frame::data(Bytes::from("chunk 2 "))),
        Ok(hyper::body::Frame::data(Bytes::from("chunk 3"))),
    ];
    let body = StreamingBody::new(StreamBody::new(stream::iter(chunks)));

    let resp = client
        .post("http://httpbin.org/post")?
        .body_stream(body)
        .send()
        .await?;

    println!("status: {}", resp.status());
    Ok(())
}
```

## Streaming from a File

```rust,no_run
use aioduct::{TokioClient, body::StreamingBody};
use http_body_util::StreamBody;

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::with_webpki_roots())
        .build()?;

    let file = tokio::fs::File::open("large_file.bin").await.unwrap();
    let reader = tokio::io::BufReader::new(file);
    let stream = tokio_util::io::ReaderStream::new(reader);
    let mapped = futures_util::StreamExt::map(stream, |result| {
        result.map(hyper::body::Frame::data)
    });
    let body = StreamingBody::new(StreamBody::new(mapped));

    let resp = client
        .put("https://httpbin.org/put")?
        .body_stream(body)
        .send()
        .await?;

    println!("status: {}", resp.status());
    Ok(())
}
```

## Buffered vs Streaming

| Feature | `.body()` (Buffered) | `.body_stream()` (Streaming) |
|---------|---------------------|------------------------------|
| Memory  | Entire body in RAM  | Chunk at a time              |
| Retry   | Full retry support  | First attempt only           |
| Redirect (307/308) | Body preserved | Error (`AioductError::Redirect`, cannot replay) |
| Redirect (301/302) | `POST` dropped (`GET`); other methods preserved | `POST` dropped (`GET`); other methods error |
| Redirect (303) | Body dropped (`GET`, except `HEAD`) | Body dropped (`GET`, except `HEAD`) |

## When to Use Streaming

- Uploading files larger than available memory
- Proxying data from one source to another
- Generating body content dynamically (e.g., from a database cursor)

For small payloads, `.body()` is simpler and supports automatic retries.
