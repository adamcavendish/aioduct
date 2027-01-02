# Digest Authentication

aioduct supports HTTP Digest Authentication (RFC 7616). When configured, the client automatically handles the 401 challenge-response flow — no manual header construction needed.

## How It Works

1. The client sends the initial request without credentials.
2. If the server responds with `401 Unauthorized` and a `WWW-Authenticate: Digest ...` header, the client parses the challenge.
3. The client computes the digest response using the selected algorithm (SHA-256 / SHA-256-sess or MD5 / MD5-sess), the request method, URI, and the server-provided nonce.
4. The request is retried with the `Authorization: Digest ...` header.

This is a single automatic retry — if the second request also returns 401, it is returned as-is.

## Usage

Configure digest auth at the client level:

```rust,no_run
use aioduct::TokioClient;

let client = TokioClient::builder()
    .digest_auth("username", "password")
    .build()?;

// The client handles the 401 → retry flow automatically
let resp = client
    .get("https://example.com/protected")?
    .send()
    .await?;
```

## Supported Features

| Feature | Status |
|---------|--------|
| MD5 / MD5-sess algorithms | Supported |
| SHA-256 / SHA-256-sess algorithms | Supported |
| `qop=auth` | Supported |
| `opaque` parameter | Supported |
| `userhash=true` / `username*` (RFC 5987) | Supported |
| Nonce counting (`nc`) scoped by `(origin, realm, nonce)` | Supported |
| Client nonce (`cnonce`) | Supported |
| `qop=auth-int` | Not supported |

## Implementation Notes

- The MD5 and SHA-256 implementations are pure Rust with no external dependency.
- Nonce counts (`nc`) are tracked per `(origin, realm, nonce)` under an internal mutex (bounded to 64 active entries without evicting an entry being reused), preventing one origin or protection space from advancing or exhausting another's counter.
- Client-level `digest_auth` automatically answers `401 Unauthorized` Digest challenges on the initial origin and on same-origin redirects. Once a redirect crosses an RFC 6454 origin boundary (scheme, host, or port), automatic Digest authentication is refused for the remainder of the redirect chain (including retries of the redirected hop) and the `401` response is returned as-is.
- The client nonce (`cnonce`) is generated from OS cryptographic entropy (`getrandom`), failing closed with `AioductError::Entropy` without advancing `nc` if the OS entropy source fails.
