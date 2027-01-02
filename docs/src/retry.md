# Retry with Backoff

aioduct supports automatic retries with configurable exponential backoff. Retries can be set at the client level (applied to all requests) or per-request.

The runnable [`timeout-and-retry`](https://github.com/adamcavendish/aioduct/tree/main/examples/tokio/timeout-and-retry)
example contrasts replayable buffered request bodies with one-shot streaming
bodies. Equivalent examples are available for
[smol](https://github.com/adamcavendish/aioduct/tree/main/examples/smol/timeout-and-retry)
and [compio](https://github.com/adamcavendish/aioduct/tree/main/examples/compio/timeout-and-retry).

## Basic Usage

```rust,no_run
use std::time::Duration;
use aioduct::{TokioClient, RetryConfig};

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::new();

    let resp = client
        .get("http://example.com/api")?
        .retry(RetryConfig::default())
        .send()
        .await?;

    println!("status: {}", resp.status());
    Ok(())
}
```

## RetryConfig

| Field               | Type       | Default  | Description                                  |
|---------------------|------------|----------|----------------------------------------------|
| `max_retries`       | `u32`      | `3`      | Maximum number of retry attempts             |
| `initial_backoff`   | `Duration` | `100ms`  | Delay before the first retry                 |
| `max_backoff`       | `Duration` | `30s`    | Upper bound on backoff delay                 |
| `backoff_multiplier`| `f64`      | `2.0`    | Multiplier applied to backoff each attempt   |
| `retry_on_status`   | `bool`     | `true`   | Whether to retry on retryable HTTP statuses  |
| `budget`            | `Option<RetryBudget>` | `None` | Token-bucket budget to prevent retry storms |

The delay for attempt *n* (0-indexed) is:

```text
delay = min(initial_backoff * multiplier^n, max_backoff)
```

## What Gets Retried

By default, aioduct retries on:
- **Connection and transient protocol errors** — I/O errors, transient `HttpProtocolError` failures (socket I/O, connection closed, canceled, incomplete message, dispatch termination, protocol timeouts, remote HTTP/2 resets and `GOAWAY` (`PeerOrigin::Remote`), HTTP/3 `GOAWAY`/stream resets and remote closes other than `H3_VERSION_FALLBACK`, local HTTP/3 `H3_NO_ERROR`-equivalent closes, QUIC stateless resets and local closes, QUIC `CONNECTION_REFUSED`, QUIC driver stop and retryable driver socket I/O); framing/parse errors, oversized headers, request-body errors, locally initiated HTTP/2 resets/`GOAWAY` (`PeerOrigin::Local`), HTTP/2 protocol errors, HTTP/3 stream/ambiguous-rejection/local-error closes, QUIC connect/TLS-alert/protocol/version-mismatch/CID-exhaustion errors, non-retryable driver socket I/O, and `H3_VERSION_FALLBACK` are never retried
- **Transient proxy transport failures** — retryable `ProxyError::Io` kinds (such as `ConnectionReset`, `ConnectionRefused`, `TimedOut`, `UnexpectedEof`) and transient SOCKS4/SOCKS5 target failures (`Socks4ReplyCode::RequestRejectedOrFailed`, `Socks5ReplyCode::NetworkUnreachable`, `HostUnreachable`, `ConnectionRefused`, `TtlExpired`); proxy configuration, authentication, protocol, non-retryable `ProxyError::Io` kinds (such as `PermissionDenied`), `ProxyError::NoUsableTargetAddress`, `Socks5ReplyCode::GeneralFailure` / `ConnectionNotAllowed` / `AddressTypeNotSupported`, and HTTP `CONNECT` rejection errors are never retried
- **Transient TLS transport drops** — `TlsError::UnexpectedEof` and retryable `TlsError::Io` kinds (such as `ConnectionReset`, `ConnectionAborted`, `BrokenPipe`, `TimedOut`); certificate, peer-alert, ALPN, handshake protocol, configuration, and PEM `TlsError` failures are never retried
- **Transient DNS errors** — DNS timeouts (including `DnsQuicKind::TimedOut` and `DnsHttpKind::TimedOut`), `SERVFAIL`, transient upstream I/O/EOF failures, retryable DoH/DoH3 HTTP failures (`408`/`425`/`429`/`5xx`, `GOAWAY`, `RST_STREAM`/`RESET_STREAM` other than `H3_VERSION_FALLBACK`, cancellation/transport aborts), and transient DoQ/DoH3 QUIC failures (`StatelessReset`, `Closed`, `StreamReset`, `Transport` codes `0..=2`, and non-`DOQ_PROTOCOL_ERROR` `ApplicationClose`); permanent DNS failures (`Entropy`, `DnssecValidation`, wire/framing, TLS, `REFUSED`, invalid server targets, `ForbiddenPlaintextPort`, `H3_VERSION_FALLBACK`, and QUIC `Protocol` / `StreamStopped` / `VersionMismatch` / `DOQ_PROTOCOL_ERROR` `ApplicationClose` / `Transport` codes `>= 3`) are never retried
- **Timeouts** — overall request, connect, response read-gap, and request
  upload write-gap timeouts
- **5xx server errors** — 500, 502, 503, etc. (when `retry_on_status` is true)
- **429 Too Many Requests** — rate limiting responses (when `retry_on_status` is true)
- **408 Request Timeout** and **425 Too Early** — retried for idempotent requests (when `retry_on_status` is true)

These status rules apply to idempotent methods (GET, HEAD, PUT, DELETE, OPTIONS and TRACE). A configured policy with status retries enabled also allows one recovery from a **421 Misdirected Request** received on a coalesced HTTP/2 or HTTP/3 connection or an HTTP/3 `Alt-Svc` alternative service. An empty or buffered body can be sent on a different eligible connection, remaining alternative service, or origin, including for POST or PATCH. A one-shot upload receives the original 421 and its response body. A second 421 is returned to the caller. [RFC 9110 §15.5.20](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.20) · [RFC 7838 §6](https://www.rfc-editor.org/rfc/rfc7838#section-6)

The classifier can decline recovery. `max_retries` and the shared retry budget apply. With no configured retry policy, the client returns the original 421. In every case the pool remembers which connection rejected that origin. [Connection coalescing](connection_pool.md#connection-coalescing)

### Inspecting the default status predicate

Call `aioduct::retry::is_retryable_status(status)` to check whether an HTTP
status code belongs to aioduct's default retryable status set (`408`, `425`,
`429`, and `5xx`). This lets callers distinguish transient upstream failures
from permanent errors on a final response without duplicating the status list,
and lets custom `classify()` callbacks inspect the built-in status rule:

```rust,no_run
use aioduct::{RetryConfig, TokioClient};

# async fn fetch(client: &TokioClient, url: &str) -> Result<(), aioduct::AioductError> {
let response = client
    .get(url)?
    .retry(RetryConfig::default().max_retries(2))
    .send()
    .await?;

if aioduct::retry::is_retryable_status(response.status()) {
    // Transient upstream failure (408, 425, 429, or 5xx);
    // status, headers (including Retry-After), and body remain intact.
}
# Ok(())
# }
```

`is_retryable_status` classifies the status code alone: it returns `false` for
`421 Misdirected Request` (whose one-shot recovery depends on connection
coalescing state), and a `true` result does not imply that retries were
configured, attempted, or exhausted. Method idempotency, request replayability,
`retry_on_status`, custom classifiers, `max_retries`, and `RetryBudget` still
govern whether another attempt occurs.

### Endpoint discovery errors

`AioductError::EndpointDiscovery { kind, message }` reports a failed initial
lookup and matches `is_dns()`. Match `EndpointDiscoveryErrorKind` to decide
what to do. The diagnostic `message` is for display.

| Kind | Default behavior when retries are enabled |
| --- | --- |
| `Io(kind)` | Retry transient I/O errors. `Io(ErrorKind::TimedOut)` also matches `is_timeout()`. |
| `Timeout` | Retry. Also matches `is_timeout()`. |
| `ServFail` or `Transient` | Retry, subject to the normal request policy and budget. |
| `Permanent` | Stop, including for unclassified failures. |

Code that previously matched `EndpointDiscovery { source }` should use
`kind` instead. Each caller receives its own message and request context.
The error chain ends at `EndpointDiscovery`. Direct calls to
`Resolve::resolve_endpoints` still return the original resolver errors.

`NoAvailableEndpoints` stops default retries. Its `NoEndpointsReason`
distinguishes a confirmed empty answer, expired stale addresses, failed
readiness checks, isolation and an address-family mismatch.

With [client-side load balancing](runtime.md#endpoint-discovery-and-client-side-load-balancing),
address races, [TCP handshake failover](request_dispatch.md#direct-endpoint-selection)
and [automatic fallback to TCP](http3.md#endpoint-selection) before submission
consume no HTTP retry attempts. Even with retries disabled, a one-shot POST
can use another endpoint if setup fails before the body is handed to HTTP.
Once submitted, the usual method, body and budget rules apply.

With [attempt observation](connection_pool.md#tracing-endpoint-selection)
enabled, an HTTP/2 or HTTP/3 rejection that causes a request rebuild emits
`AttemptEvent::Failed`, followed by `RetryScheduled` with
`RetryReason::Error`. This also covers HTTP/3 version fallback. A replay after an ambiguous
stale-connection failure reports `RetryReason::StaleConnection`. The
observer reports a status-based retry with `RetryReason::ResponseStatus`.

A resolver without endpoint discovery returns `Unsupported`. The default
classifier stops there and `stale-if-error` cannot hide that error.

### Endpoint selection on retry

With [client-side load balancing](runtime.md#endpoint-discovery-and-client-side-load-balancing)
enabled, a retry prefers an eligible address that has not served this
request hop yet. For example, if A returns 503 with `Retry-After: 2` and
the policy permits another attempt, the client waits two seconds before
trying B. A 503 alone does not isolate A. If B has no available capacity
and the pool cannot dial, the retry may still use A.

The pool remembers the actual senders, including any used during
[transport recovery](request_dispatch.md#endpoint-selection-during-transport-recovery).
TCP and QUIC keep separate preferences. DNS withdrawal and re-addition give
an address a new generation. A forced address stays pinned. Switching peers
does not add attempts, override a classifier or relax body replay rules.

## Custom Classifier

For policies the built-in rules do not cover, attach a classifier with
`classify()`. The closure receives a `RetryContext` describing the outcome (a
response status or a transport error), the request method, and the attempt
counters, and returns a `RetryDecision`:

- `RetryDecision::Retry` — retry, still bounded by `max_retries` and any
  `budget`. This is an explicit opt-in, so it applies even to non-idempotent
  methods like POST.
- `RetryDecision::DoNotRetry` — stop and return the response or error.
- `RetryDecision::UseDefault` — defer to the built-in classification.

```rust,no_run
use aioduct::{TokioClient, RetryConfig, RetryDecision, RetryOutcome};

# fn build() -> Result<(), aioduct::AioductError> {
let client = TokioClient::builder()
    .retry(RetryConfig::default().classify(|ctx| match ctx.outcome() {
        // Retry a normally-final 404 (e.g. eventually-consistent resource).
        RetryOutcome::Status(s) if s.as_u16() == 404 => RetryDecision::Retry,
        // Never retry 503 for this client.
        RetryOutcome::Status(s) if s.as_u16() == 503 => RetryDecision::DoNotRetry,
        // Everything else keeps the built-in behavior.
        _ => RetryDecision::UseDefault,
    }))
    .build()?;
# let _ = client;
# Ok(())
# }
```

Returning `UseDefault` for every outcome leaves behavior identical to having no
classifier. The classifier runs before the built-in rules on every attempt, for
both status responses and transport errors.

## Retry-After Header

When a server responds with a `Retry-After` header on a retryable status response (common on 429 and 503 responses), aioduct uses the server's requested delay instead of its own exponential backoff for that attempt. Both formats are supported:

- **Seconds**: `Retry-After: 120` — wait until 120 seconds after response receipt
- **HTTP-date**: `Retry-After: Wed, 21 Oct 2026 07:28:00 GMT` — wait until the specified time

The seconds form accepts decimal digits only (saturating on `u64` overflow).
HTTP dates may use IMF-fixdate, RFC 850, or asctime format; a date in the past
yields a zero delay, matching `Retry-After: 0`. A missing value, a signed number
such as `+10`, an invalid calendar date, or multiple `Retry-After` header lines
uses the normal backoff delay.

Server `Retry-After` delays are anchored at response receipt (`retry_at = received_at + delay`),
so time spent on response cleanup and observer callbacks before backoff counts
toward the requested wait and an already-elapsed `Retry-After` proceeds without
extra sleep. Configured exponential backoff continues to start after cleanup.
`AttemptEvent::Backoff` reports the remaining inter-attempt wait duration.

`Retry-After` is only considered after a retryable status response. Transport
errors and timeout retries use the configured exponential backoff.

## Policy Boundaries

A configured retry replays the finalized request for the hop that failed.
After a redirect this means the effective target and method of that hop.
If [HSTS](hsts.md) learns a valid policy for a plaintext `http://` hop before
the next attempt (including during retry backoff or while draining a cleartext
`401` Digest challenge), aioduct upgrades that hop to `https://` per RFC 6797
§8.3 (`:80` → `:443`, preserving non-80 ports, and failing closed on TLS errors
without downgrading to HTTP), reconciles an authority-matching `Host` header,
drops cleartext HTTP cache state and cleartext Digest challenge credentials,
refreshes `Secure` cookies and `.netrc`, re-signs automatic RFC 9421
signatures, and exits adaptive `h2c`. One-shot streaming bodies are never
replayed. Following a new redirect clears the endpoint history. Independent
requests on the same client never inherit it.

Ordinary configured retries get a fresh `timeout()` per attempt, so backoff and
later attempts can extend total time. A coalesced 421 recovery shares the deadline
of the attempt that received the 421. Backoff, including `Retry-After`, pool
waiting, re-signing and the replacement dispatch all consume its remaining
time: recovery proceeds only when both the current time and the target retry
instant fall strictly before the inherited deadline (leaving a non-empty
`[max(now, retry_at), deadline)` recovery window), and otherwise fails with
`AioductError::Timeout` at the deadline (or immediately if already elapsed). A shared retry budget reserves a token during recovery. An error or
cancellation before transport submission returns the token to the budget.
An intact request already returned by the HTTP/1.1 or HTTP/2 transport counts as unsent even if the
caller cancels before polling that result. On HTTP/3 the first positive
HEADERS write spends the token, including a partial write.

A Digest challenge during 421 recovery uses the same deadline for draining
the response and signing the authenticated retry. Each configured replay of
that authenticated request gets a fresh nonce count for its challenge.

Streaming request bodies are not replayed after they have been consumed. Use a
buffered body when a request must be safely replayable, or use a custom
classifier only when the application can prove the operation is safe to repeat.

## Retry Budget

A `RetryBudget` prevents retry storms by limiting the total retry rate across all requests. Each successful (non-retried) request deposits tokens; each retry attempt withdraws one. When the budget is exhausted, retries are suppressed.

```rust,no_run
use std::time::Duration;
use aioduct::{TokioClient, RetryConfig, RetryBudget};

let client = TokioClient::builder()
    .retry(
        RetryConfig::default()
            .budget(RetryBudget::new(10, 1)),  // max 10 tokens, +1 per success
    )
    .build()?;
```

## Client-Level Retry

Set a default retry policy for all requests:

```rust,no_run
use std::time::Duration;
use aioduct::{TokioClient, RetryConfig};

let client = TokioClient::builder()
    .retry(
        RetryConfig::default()
            .max_retries(5)
            .initial_backoff(Duration::from_millis(200))
            .max_backoff(Duration::from_secs(10)),
    )
    .build()?;
```

## Per-Request Override

A retry config on a request takes precedence over the client default:

```rust,no_run
# use std::time::Duration;
# use aioduct::{TokioClient, RetryConfig};
# let client = TokioClient::new();
let resp = client
    .post("http://example.com/idempotent-endpoint")?
    .retry(RetryConfig::default().max_retries(1))
    .body("payload")
    .send()
    .await?;
# Ok::<_, aioduct::AioductError>(())
```

## Example: Resilient LLM API Client

```rust,no_run
use std::time::Duration;
use aioduct::{TokioClient, RetryConfig};

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::builder()
        .retry(
            RetryConfig::default()
                .max_retries(3)
                .initial_backoff(Duration::from_millis(500))
                .backoff_multiplier(2.0),
        )
        .timeout(Duration::from_secs(30))
        .build()?;

    let resp = client
        .post("https://api.example.com/v1/chat/completions")?
        .bearer_auth("sk-...")
        .header_str("content-type", "application/json")?
        .body(r#"{"model":"gpt-4","messages":[{"role":"user","content":"Hi"}]}"#)
        .send()
        .await?;

    println!("{}", resp.text().await?);
    Ok(())
}
```
