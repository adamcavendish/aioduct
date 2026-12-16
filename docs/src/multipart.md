# Multipart/Form-Data

aioduct supports building `multipart/form-data` request bodies for file uploads and mixed form submissions.

## Basic Usage

```rust,no_run
use aioduct::{TokioClient, Multipart};

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::new();

    let form = Multipart::new()
        .text("username", "alice")
        .text("description", "Profile photo");

    let resp = client
        .post("http://example.com/upload")?
        .multipart(form)
        .send()
        .await?;

    println!("status: {}", resp.status());
    Ok(())
}
```

## Text Fields

Add plain text form fields with `.text(name, value)`:

```rust
# use aioduct::Multipart;
let form = Multipart::new()
    .text("field1", "value1")
    .text("field2", "value2");
```

## File Parts

Add file parts with `.file(name, filename, content_type, data)`:

```rust
# use aioduct::Multipart;
let form = Multipart::new()
    .text("description", "My document")
    .file("document", "report.pdf", "application/pdf", include_bytes!("../../Cargo.toml").as_slice());
```

The `data` parameter accepts anything that implements `Into<Bytes>` — `&[u8]`, `Vec<u8>`, `String`, `Bytes`, etc.

## Boundary and Subtype

By default, each `Multipart` value generates a safe `multipart/form-data`
boundary. When interoperating with protocols that require a fixed boundary or a
different multipart subtype, configure both explicitly:

```rust
# use aioduct::Multipart;
# fn build() -> Result<Multipart, aioduct::AioductError> {
let form = Multipart::new()
    .with_boundary("WebKitFormBoundaryABC123")?
    .subtype("mixed")?
    .text("metadata", "example");
# Ok(form)
# }
```

Custom boundaries are validated against the RFC 2046 character and length
limits before a request is sent.

## Mixed Forms

Combine text fields and file parts freely:

```rust,no_run
use aioduct::{TokioClient, Multipart};

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::new();

    let image_data = std::fs::read("photo.jpg").unwrap();

    let form = Multipart::new()
        .text("title", "Vacation photo")
        .text("album", "Summer 2025")
        .file("photo", "photo.jpg", "image/jpeg", image_data);

    let resp = client
        .post("http://example.com/api/photos")?
        .multipart(form)
        .send()
        .await?;

    println!("uploaded: {}", resp.status());
    Ok(())
}
```

## Streaming Parts and Execution Modes

Use `Part::stream(name, body)` to stream large part payloads without buffering
them in memory:

- `Multipart::new()` constructs a `Multipart<SendMode>` for poll-based clients
  (`TokioClient`, `SmolClient`) using `StreamingBody::new(...)`.
- `Multipart::local()` constructs a `Multipart<LocalMode>` for thread-local
  clients (`CompioClient`) so `!Send` parts wrapped with
  `StreamingBody::local(...)` can be combined freely with buffered parts and
  `SendMode` parts. `CompioClient::multipart(...)` also accepts a `Multipart<SendMode>`
  directly via `From`.

## Wire Format

The generated body follows RFC 2046 multipart encoding:

```text
------aioduct<boundary>\r\n
Content-Disposition: form-data; name="field1"\r\n
\r\n
value1\r\n
------aioduct<boundary>\r\n
Content-Disposition: form-data; name="file"; filename="photo.jpg"\r\n
Content-Type: image/jpeg\r\n
\r\n
<binary data>\r\n
------aioduct<boundary>--\r\n
```

The boundary is auto-generated per `Multipart` instance. The `Content-Type` header is set automatically when using `.multipart()` on the request builder.
