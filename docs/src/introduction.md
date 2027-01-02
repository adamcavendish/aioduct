# Introduction

**aioduct** is an async-native Rust HTTP client built directly on [hyper 1.x](https://hyper.rs/) — with no hyper-util dependency and no legacy APIs.

## Motivation

The Rust HTTP client ecosystem has a gap:

- **reqwest** depends on hyper-util's `legacy::Client`, which wraps hyper 0.x-style patterns over hyper 1.x. It carries years of backwards-compatibility baggage.
- **hyper-util** itself labels its client as "legacy" — the hyper team acknowledges it's not the right long-term answer.
- **hyper 1.x** was redesigned to be a minimal HTTP protocol engine with clean connection-level primitives (`hyper::client::conn::http1`), while aioduct drives HTTP/2 directly with its own built-in runtime-agnostic HTTP/2 engine (zero `h2` / zero `tokio` runtime dependency).

aioduct fills this gap: a production-quality HTTP client that uses hyper 1.x **the way it was intended** — as a protocol engine you drive yourself, with your own connection pool, TLS, and runtime integration.

## Design Principles

1. **No hyper-util** — thin, zero-`unsafe` IO adapters implementing aioduct's own `aioduct::io::{PollRead, PollWrite}` traits (~50 lines each, zero legacy baggage).
2. **No default runtime** — the core crate is pure types, traits, and logic. Opt into a runtime via feature flags.
3. **No default TLS** — plain HTTP works out of the box. Enable `rustls` for HTTPS.
4. **Runtime-agnostic core** — `HttpEngine<R, C, O, M>` is generic over runtime, connector, observer, and execution mode (`SendMode` / `LocalMode`). All pool, TLS, and HTTP logic works with any conforming runtime.
5. **HTTP/3 as experimental** — built-in HTTP/3 engine and thin multi-runtime QUIC driver directly over `quinn-proto` + `quinn-udp`
   behind a feature flag, with unsupported protocol edges failing closed.

## Comparison with reqwest

| Feature             | reqwest                       | aioduct                       |
|---------------------|-------------------------------|-------------------------------|
| hyper version       | 1.x via hyper-util legacy     | 1.x direct                    |
| hyper-util          | Required                      | Not used                      |
| Native async runtimes | tokio                       | tokio / smol / compio         |
| TLS                 | rustls or native-tls          | rustls (`native-tls` reserved) |
| HTTP/3              | Experimental                  | Experimental                  |
| io_uring            | No                            | Via compio feature             |
| Connection pool     | hyper-util legacy              | Custom, built for h1/h2/h3   |
| Cookie jar          | Yes                           | Yes                           |
| SSE streaming       | No (manual)                   | Built-in                      |
| Rate limiting       | No                            | Built-in                      |
| HTTP caching        | No                            | Built-in                      |
| Connector layers    | Via tower                     | Via tower                     |
| Happy Eyeballs     | No                            | RFC 6555                      |
| Digest auth        | No                            | Built-in                      |
| Bandwidth limiter  | No                            | Built-in                      |
| Netrc              | No                            | Built-in                      |
| Request timings    | No                            | Observer                      |
