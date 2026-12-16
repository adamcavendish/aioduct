# Streaming Uploads

aioduct supports streaming request bodies for large file uploads without buffering the entire content in memory. This is useful for uploading files larger than available RAM or when the content size isn't known upfront.

## RequestBody

Internally, request bodies are represented as `RequestBody`, which has two variants:

- **Buffered** — an in-memory `Bytes` buffer (used by `.body()`, `.json()`, `.form()`, `.multipart()`)
- **Streaming** — a `StreamingBody` that produces chunks on demand

Buffered bodies can be retried and redirected automatically. Streaming bodies are consumed on first use — retries and 307/308 redirects that preserve the body will send an empty body on subsequent attempts.

Use `write_timeout()` to limit gaps in upload progress. On native HTTP/1.1
and HTTP/2, a stalled body source or an engine that stops accepting body
data returns `WriteTimeout`. Progress is measured as the engine takes data,
including slices of large buffered bodies. Once it has accepted the whole
body, use `timeout()` to bound the wait for response headers. Connection
setup and response body reads have separate timeouts.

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
use http_body_util::{BodyExt, StreamBody};
use futures_util::stream;

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::new();

    // Create a stream of body frames
    let chunks = vec![
        Ok(hyper::body::Frame::data(Bytes::from("chunk 1 "))),
        Ok(hyper::body::Frame::data(Bytes::from("chunk 2 "))),
        Ok(hyper::body::Frame::data(Bytes::from("chunk 3"))),
    ];
    let body: StreamingBody = StreamBody::new(stream::iter(chunks)).boxed_unsync();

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
use bytes::Bytes;
use http_body_util::{BodyExt, StreamBody};
use tokio::io::AsyncReadExt;

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::with_webpki_roots())
        .build()?;

    let file = tokio::fs::File::open("large_file.bin").await.unwrap();
    let reader = tokio::io::BufReader::new(file);
    let stream = tokio_util::io::ReaderStream::new(reader);
    let mapped = futures_util::StreamExt::map(stream, |result| {
        result
            .map(|bytes| hyper::body::Frame::data(bytes))
            .map_err(|e| aioduct::AioductError::Io(e))
    });
    let body: StreamingBody = StreamBody::new(mapped).boxed_unsync();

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
