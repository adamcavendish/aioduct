# Server-Sent Events (SSE)

aioduct has built-in support for consuming [Server-Sent Events](https://html.spec.whatwg.org/multipage/server-sent-events.html) streams (WHATWG HTML Living Standard §9.2.5–§9.2.6). SSE is a standard for servers to push events to clients over HTTP, commonly used by LLM APIs (OpenAI, Anthropic) for streaming responses.

## Basic Usage

```rust,no_run
use aioduct::{SseEvent, TokioClient};

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::new();

    let resp = client
        .get("http://example.com/events")?
        .send()
        .await?;

    let mut sse = resp.into_sse_stream();
    while let Some(event) = sse.next().await {
        match event? {
            SseEvent::Message(msg) => {
                println!(
                    "event: {}, id: {}, data: {}",
                    msg.event, msg.last_event_id, msg.data
                );
            }
            SseEvent::Retry(ms) => {
                println!("server requested retry interval: {ms}ms");
            }
        }
    }

    Ok(())
}
```

## `SseEvent` and `SseMessage`

`SseStream::next()` yields `Option<Result<SseEvent, AioductError>>`:

- `SseEvent::Message(SseMessage)` — a dispatched event containing:
  | Field | Type | Description |
  |-------|------|-------------|
  | `event` | `String` | Event type (defaults to `"message"` when omitted or empty) |
  | `data` | `String` | Event payload (multiple `data:` lines joined with `\n`) |
  | `last_event_id` | `Arc<str>` | Current `Last-Event-ID` committed up to this event |
- `SseEvent::Retry(u64)` — server-requested reconnection delay in milliseconds from a valid ASCII-digits `retry:` field.

## SSE Wire Format

Events are separated by blank lines (`\n\n`, `\r\n\r\n`, or `\r\r`):

```text
event: greeting
data: hello

data: line1
data: line2

event: done
data: bye
id: 42
retry: 5000

```

This produces four `SseEvent` items in order:
1. `SseEvent::Message(SseMessage { event: "greeting", data: "hello", last_event_id: "" })`
2. `SseEvent::Message(SseMessage { event: "message", data: "line1\nline2", last_event_id: "" })`
3. `SseEvent::Retry(5000)`
4. `SseEvent::Message(SseMessage { event: "done", data: "bye", last_event_id: "42" })`

When a single block carries both `retry:` and `data:`, `SseDecoder` emits `SseEvent::Retry(ms)` first and queues the `SseEvent::Message` for the immediately following `next()` call, matching WHATWG §9.2.6 field-processing order so neither event is dropped.

## Payload Size Limit

`SseDecoder` enforces a default 512 KiB per-event limit (`AioductError::SseEventTooLarge`) and drains oversized blocks until the next event boundary so subsequent events can still be decoded. Configure or disable the limit with `with_max_payload_size(bytes)` (`0` disables the cap).

## Comments

Lines starting with `:` are comments and are ignored:

```text
: this is a heartbeat comment
data: actual event

```

## Example: Streaming LLM API

```rust,no_run
use aioduct::{SseEvent, TokioClient};

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::with_rustls();

    let resp = client
        .post("https://api.example.com/v1/chat/completions")?
        .bearer_auth("sk-...")
        .header_str("content-type", "application/json")?
        .body(r#"{"model":"gpt-4","stream":true,"messages":[{"role":"user","content":"Hi"}]}"#)
        .send()
        .await?;

    let mut sse = resp.into_sse_stream();
    while let Some(event) = sse.next().await {
        if let SseEvent::Message(msg) = event? {
            if msg.data == "[DONE]" {
                break;
            }
            print!("{}", msg.data);
        }
    }

    Ok(())
}
```
