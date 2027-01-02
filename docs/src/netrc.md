# Netrc Support

aioduct can read `.netrc` files and automatically inject credentials into requests. This follows the same convention used by curl, wget, and other HTTP tools.

## What is `.netrc`?

A `.netrc` file maps hostnames to login credentials:

```text
machine api.example.com
  login myuser
  password mytoken

machine registry.npmjs.org
  login npm_user
  password npm_pass

default
  login anonymous
  password guest
```

The file is typically located at `~/.netrc` (or `%USERPROFILE%\_netrc` on Windows). The `$NETRC` environment variable overrides the default path.

## Configuring a Native Client

Load credentials explicitly, then configure the native client with `.netrc(netrc)`. The client never reads a credential file automatically:

```rust,no_run
use aioduct::TokioClient;
use aioduct::Netrc;

let client = TokioClient::builder()
    .netrc(Netrc::load_default()?)
    .build()?;

// Requests to api.example.com automatically get Basic Auth
let resp = client
    .get("https://api.example.com/data")?
    .send()
    .await?;
```

## Loading from a Specific Path

```rust,no_run
use std::path::Path;
use aioduct::Netrc;

let netrc = Netrc::load(Path::new("/etc/netrc"))?;
```

## Parsing Directly

You can also use the `Netrc` type directly for credential lookup:

```rust,no_run
use aioduct::Netrc;

let netrc = Netrc::parse(
    "machine example.com login user1 password pass1\n\
     default login anon password anon\n"
);
```

## Behavior

- If a request already has an `Authorization` header, netrc does not overwrite it.
- Machine names are matched exactly against the request URI's host.
- The `default` entry matches any host not explicitly listed.
- Both `password` and `passwd` keywords are accepted.
- The `account` and `macdef` keywords are recognized and skipped.

- Credentials are sent only over HTTPS or loopback HTTP. Plaintext loopback HTTP injection also requires the redirect chain not to have traversed a non-loopback host, preventing remote cleartext origins from pivoting into local services with loopback `.netrc` credentials.
- Cross-origin redirects clear the old `Authorization` field before matching the new destination.
- After a cross-origin redirect, `.netrc` `default` fallback credentials are suppressed so untrusted redirect targets cannot harvest default logins; an explicit `machine <host>` entry still applies on non-downgraded HTTPS (or loopback-only HTTP) destinations.
- After an HTTPS-to-HTTP redirect downgrade, `.netrc` credential injection (both explicit `machine` and `default`) is disabled for the remainder of the redirect chain, even if the downgraded target is loopback or a later hop returns to HTTPS.
- Same-target retries reuse prepared authentication (and preserve cross-origin / downgrade restrictions); Digest authentication is not overwritten.
- Native Tokio, smol, compio and their blocking wrappers share this configuration.
  WASI guests can use the portable parser and lookup functions to supply
  credentials explicitly.
