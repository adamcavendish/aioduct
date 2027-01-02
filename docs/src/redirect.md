# Redirect Policy

aioduct follows HTTP redirects automatically by default (up to 10 hops). You can customize this behavior with `RedirectPolicy`.

## Policies

| Policy | Behavior |
|--------|----------|
| `RedirectPolicy::default()` | Follow up to 10 redirects |
| `RedirectPolicy::none()` | Never follow redirects — return the 3xx response as-is |
| `RedirectPolicy::limited(n)` | Follow up to `n` redirects |
| `RedirectPolicy::custom(fn)` | User callback decides per-redirect |

## Method Handling

Regardless of policy, aioduct follows RFC 9110 §15.4 semantics for method changes:

- **301, 302** → `POST` changes to `GET`, its body is dropped, and content-specific headers (`Content-Encoding`, `Content-Language`, `Content-Location`, `Content-Type`, `Content-Length`, `Digest`, `Last-Modified`) are stripped (RFC 9110 §§15.4.2, 15.4.3). Every other method (`GET`, `HEAD`, `PUT`, `DELETE`, `PATCH`, `OPTIONS`, custom) preserves its method, body, and content headers; a one-shot streaming body cannot be replayed and returns `AioductError::Redirect` without contacting the redirect target.
- **303** → `GET` and `HEAD` are preserved (with no body); all other methods change to `GET`, drop their body, and strip the seven content-specific headers (RFC 9110 §15.4.4).
- **307, 308** → method, body, and content headers are always preserved for every method (RFC 9110 §§15.4.8, 15.4.9); a one-shot streaming body cannot be replayed and returns `AioductError::Redirect` without contacting the redirect target.

Sensitive headers (`Authorization`, `Cookie`, `Proxy-Authorization`) are automatically stripped when redirecting to a different origin. Headers whose `HeaderValue` is marked sensitive with `set_sensitive(true)` are stripped as well. Once a redirect crosses an origin boundary, client-level `digest_auth` refuses automatic `401` Digest challenges and `.netrc` suppresses `default` fallback credentials for the remainder of the redirect chain (including retries of the redirected hop); an HTTPS→HTTP downgrade disables all `.netrc` injection (even to loopback or later HTTPS hops), and traversing any non-loopback host blocks plaintext loopback `.netrc` injection as well.

## No Redirects

```rust,no_run
use aioduct::{TokioClient, RedirectPolicy};

let client = TokioClient::builder()
    .redirect_policy(RedirectPolicy::none())
    .build()?;
```

## Limited Redirects

```rust,no_run
use aioduct::{TokioClient, RedirectPolicy};

// Also available via the shorthand:
let client = TokioClient::builder()
    .max_redirects(5)
    .build()?;

// Equivalent to:
let client = TokioClient::builder()
    .redirect_policy(RedirectPolicy::limited(5))
    .build()?;
```

## Custom Policy

The custom callback receives the current URI, next (redirect target) URI, status code, and HTTP method. Return `RedirectAction::Follow` to follow the redirect, or `RedirectAction::Stop` to stop and return the redirect response.

```rust,no_run
use aioduct::{TokioClient, RedirectAction, RedirectPolicy};

let client = TokioClient::builder()
    .redirect_policy(RedirectPolicy::custom(|current, next, status, method| {
        // Only follow redirects that stay on the same host
        if current.host() == next.host() {
            RedirectAction::Follow
        } else {
            RedirectAction::Stop
        }
    }))
    .build()?;
```

### Use Cases for Custom Policies

- **Same-origin only**: prevent redirects to external domains
- **HTTPS-only**: reject downgrades from HTTPS to HTTP
- **Logging**: log each redirect decision while still following
- **Domain allowlist**: only follow redirects to trusted domains

## Referer Header

By default, aioduct does **not** set a `Referer` header on redirect hops. Enable it on the client builder:

```rust,no_run
use aioduct::TokioClient;

let client = TokioClient::builder()
    .referer(true)
    .build()?;
```

When enabled, each redirect sets the `Referer` header to the URI of the previous request. For cross-origin hops the `Referer` is reduced to the scheme and authority (no path). Following [RFC 9110 §10.1.3](https://www.rfc-editor.org/rfc/rfc9110#section-10.1.3), aioduct never sends `Referer` on an HTTPS→HTTP downgrade, so a secure source URL is not leaked into a plaintext request.

## URL Fragments

Per [RFC 9110 §10.2.2](https://www.rfc-editor.org/rfc/rfc9110#section-10.2.2), aioduct preserves the URL fragment across redirects:

- If the `Location` header carries its own fragment, that fragment wins.
- If `Location` has no fragment, the original request's fragment is inherited by the redirect target.

Fragments are not sent to servers (they are client-side per RFC 9110 §7.1), so `http::Uri` strips them. aioduct tracks the effective fragment separately and exposes it on the final response via `Response::fragment()`.
