# Parallel Chunk Download

aioduct supports parallel chunk download for large files by splitting the download into multiple HTTP Range requests fetched concurrently. This can significantly improve download speed when the server supports range requests.

## Basic Usage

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
    // result.data contains the reassembled file
    Ok(())
}
```

## How It Works

1. **HEAD request** — checks `Accept-Ranges: bytes` and `Content-Length` headers without injecting automatic `Accept-Encoding`
2. **Range splitting** — divides the file into N equal-sized chunks
3. **Parallel fetch** — spawns concurrent `Range` requests via the runtime without per-fragment decompression, validating that each chunk returns a single-part `206 Partial Content` (never `multipart/byteranges`) with a `Content-Range` matching the requested byte span and known total length (accepting `*` unknown complete length per RFC 9110 §14.4), matching optional `Content-Length`, and exact received byte length (RFC 9110 §§14.4, 14.6, 15.3.7)
4. **Reassembly and decoding** — collects chunks in order, verifies total reassembled length and `Content-Encoding` consistency across fragments (and `HEAD` when present), concatenates the slices, and decodes the complete stream once when the origin served a content-encoded representation and decompression is enabled (RFC 9110 §8.4, §15.3.7.3)

If the server rejects `HEAD` (any status other than `200 OK` / `203 Non-Authoritative Information`, such as `403`, `405`, or `501` on `GET`-only signed URLs) or doesn't advertise valid range support (missing `Accept-Ranges: bytes`, `Accept-Ranges: none`, or missing/zero/invalid `Content-Length`), the download falls back to a single `GET` request. If the fallback `GET` itself returns a non-2xx status, `download()` returns `AioductError::Status` wrapped with the request URL context.

## Configuration

| Method | Default | Description |
|--------|---------|-------------|
| `.chunks(n)` | 4 | Number of parallel range requests |
| `.no_decompression()` | disabled | Skip post-reassembly (and fallback GET) decompression and return raw transfer bytes |

## Result

`ChunkDownloadResult` contains:

- `total_size: u64` — the final length of `data` in bytes (decoded length when decompressed, raw encoded length when decompression is disabled)
- `data: Bytes` — the complete downloaded content

## Server Requirements

For parallel download to activate, the server must:

- Respond to HEAD with `Accept-Ranges: bytes`
- Include a `Content-Length` header
- Support `Range: bytes=start-end` requests and respond with single-part `206 Partial Content` carrying a matching `Content-Range` header (RFC 9110 §§14.4, 15.3.7.1) and the exact requested bytes

## Example: Download and Save to File

```rust,no_run
use aioduct::TokioClient;
use tokio::io::AsyncWriteExt;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = TokioClient::new();

    let result = client
        .chunk_download("http://example.com/large-file.zip")
        .chunks(8)
        .download()
        .await?;

    let mut file = tokio::fs::File::create("large-file.zip").await?;
    file.write_all(&result.data).await?;

    println!("Downloaded {} bytes", result.total_size);
    Ok(())
}
```

## Notes

- The client is cloned (cheaply — all internal state is behind `Arc`) for each parallel task
- If any chunk request fails, the entire download fails
- The number of chunks is capped at the total file size (1-byte minimum per chunk)
