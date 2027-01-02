# Cookie Jar

aioduct supports automatic cookie management through a `CookieJar`. When enabled, cookies from `Set-Cookie` response headers are stored and automatically sent in subsequent requests to the same domain.

## Enabling Cookies

Create a `CookieJar` and pass it to the client builder:

```rust,no_run
use aioduct::{TokioClient, CookieJar};

let jar = CookieJar::new();
let client = TokioClient::builder()
    .cookie_jar(jar)
    .build()?;
```

## How It Works

1. When a response contains `Set-Cookie` headers, the jar stores each cookie keyed by domain
2. On subsequent requests, matching cookies are sent in the `Cookie` header
3. Cookies with the `Secure` flag are only sent over HTTPS
4. A new cookie replaces an existing one with the same name, domain, and path.
5. A valid `Max-Age` takes precedence over `Expires` regardless of attribute order.
6. A missing, empty, or relative `Path` defaults to the request directory.
7. Cookies without `Domain` are scoped to the exact request host.

## Example: Session-Based API

```rust,no_run
use aioduct::{TokioClient, CookieJar};

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::builder()
        .cookie_jar(CookieJar::new())
        .build()?;

    // Login — server sets session cookie
    client
        .post("http://example.com/login")?
        .form(&[("user", "alice"), ("pass", "secret")])
        .send()
        .await?;

    // Subsequent requests automatically include the session cookie
    let resp = client
        .get("http://example.com/dashboard")?
        .send()
        .await?;

    println!("{}", resp.text().await?);
    Ok(())
}
```

## Clearing Cookies

```rust
# use aioduct::CookieJar;
let jar = CookieJar::new();
// ... use jar with client ...
jar.clear(); // remove all stored cookies
```

## Without Cookie Jar

By default, no cookie jar is configured. Responses with `Set-Cookie` headers are ignored, and no `Cookie` header is sent automatically. You can still manage cookies manually via `header_str("cookie", "...")`.

## Inspecting Cookies

The `CookieJar` and `Cookie` types are public, allowing inspection of stored cookies:

```rust
# use aioduct::CookieJar;
let jar = CookieJar::new();
// ... use jar with client ...

for cookie in jar.cookies() {
    println!("{} = {}", cookie.name(), cookie.value());
    if let Some(domain) = cookie.domain() {
        println!("  domain: {domain}");
    }
    println!("  path: {}", cookie.path());
    println!("  secure: {}", cookie.secure());
    println!("  http_only: {}", cookie.http_only());
}
```

### Cookie Accessors

| Method | Return Type | Description |
|--------|-------------|-------------|
| `name()` | `&str` | Cookie name |
| `value()` | `&str` | Cookie value |
| `domain()` | `Option<&str>` | Domain attribute (defaults to request domain) |
| `path()` | `&str` | Effective path |
| `secure()` | `bool` | Whether the cookie requires HTTPS |
| `http_only()` | `bool` | Whether the cookie is HTTP-only |
| `same_site()` | `Option<&SameSite>` | SameSite attribute (Strict, Lax, or None) |

## SameSite Cookies

aioduct parses the `SameSite` attribute from `Set-Cookie` headers per the RFC 6265bis draft and determines site boundaries by comparing registrable domains (eTLD+1) against the Mozilla Public Suffix List (both ICANN and private sections). Sibling subdomains under a multi-label or private public suffix (such as `a.co.uk` vs `b.co.uk`, or `a.github.io` vs `b.github.io`) and distinct IP literals are treated as cross-site:

- **`Strict`** — cookie is only sent in first-party context (same-site requests)
- **`Lax`** — the client treats cross-site requests as unsafe and has no top-level navigation exception
- **`None`** — allows cross-site requests subject to the usual domain, path, and transport checks

```rust
# use aioduct::cookie::SameSite;
# use aioduct::CookieJar;
let jar = CookieJar::new();
// ... use jar with client ...
for cookie in jar.cookies() {
    match cookie.same_site() {
        Some(SameSite::Strict) => println!("{}: strict", cookie.name()),
        Some(SameSite::Lax) => println!("{}: lax", cookie.name()),
        Some(SameSite::None) => println!("{}: none", cookie.name()),
        None => println!("{}: not set", cookie.name()),
    }
}
```

## Cookie Prefixes

aioduct enforces cookie prefix validation per RFC 6265bis:

- **`__Host-`** — requires `Secure`, no `Domain` attribute, and an explicit `Path=/`
- **`__Secure-`** — requires `Secure` flag

Cookies that fail prefix validation are silently rejected.

## Cookie Attributes

### Domain Matching

The `Domain` attribute controls subdomain matching.

- A cookie with `Domain=example.com` matches requests to `example.com` and `sub.example.com`
- A cookie stored for `sub.example.com` does **not** match `example.com` or `other.example.com`
- Leading dots in the `Domain` attribute are stripped (`Domain=.example.com` becomes `example.com`)
- Public suffixes from the Mozilla Public Suffix List (both ICANN registries like `com` and `co.uk`, and private suffixes like `github.io` or `cloudfront.net`) as well as unlisted single-label domains are enforced per RFC 6265 §5.3 Step 5: a subdomain setting a public suffix as `Domain` is rejected, while an exact match (such as `localhost` setting `Domain=localhost`) is downgraded to a host-only cookie
- IPv4 and IPv6 literal origins never participate in subdomain matching; even an exact matching `Domain` attribute (such as `Domain=127.0.0.1` from `127.0.0.1`) is stored as host-only and will not match hostnames like `evil.127.0.0.1`

### Path Scoping

A cookie path matches exactly or at a directory boundary. For example, this cookie covers `/api/users` and excludes `/apix`.

```text
Set-Cookie: token=abc; Path=/api
```

- `/api` — cookie sent
- `/api/users` — cookie sent
- `/` — cookie **not** sent
- `/other` — cookie **not** sent

### Expiration

The last valid `Max-Age` determines the lifetime. Zero and negative values
remove the matching cookie. If no valid `Max-Age` is present, a past `Expires`
date removes it. Invalid dates are ignored. The jar skips expired cookies
when building request headers.
