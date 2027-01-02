# Security Controls

aioduct keeps security-sensitive HTTP behavior explicit and feature-scoped. This page summarizes the built-in controls and the areas intentionally left to callers or host platforms.

## Built-In Controls

| Area | Behavior |
| --- | --- |
| HTTP cache | Opt-in `HttpCache` follows cacheable methods/statuses, `Cache-Control`, `Expires`, validators, `Vary`, `stale-while-revalidate`, and `stale-if-error`. The stale window does not schedule background refresh. Unsafe methods invalidate matching entries. |
| HSTS | Opt-in `HstsStore` records `Strict-Transport-Security` only from HTTPS responses, upgrades later HTTP requests, handles `includeSubDomains`, `max-age=0`, UTS #46 / IDNA normalization (Unicode/Punycode, ASCII case, ideographic dot separators), a single trailing dot, and host inputs with a single port suffix. It ignores IP literals (including shorthand, hex/integer, percent-encoded, and fullwidth forms) and malformed policies. |
| Alt-Svc HTTP/3 upgrade | Opt-in `Http3Mode::AltSvc` (or `Http3Mode::Prefer`) caches `h3` advertisements by origin, respects `ma`, supports `clear`, and keeps the original request host for TLS SNI when the alternate service uses a different endpoint. |
| HTTPS DNS service bindings | Enabled by default via `.https_service_binding(true)` (opt out with `.https_service_binding(false)`) when the configured resolver implements `Resolve::resolve_service_binding`. Keeps TLS SNI, certificate validation, and HTTP `Host`/`:authority` anchored to the original URI authority, disables lookup when proxied (RFC 9460 §3.2) or when TLS SNI is disabled (RFC 9460 §9.4), ignores `mandatory=ech` endpoints until ECH support is enabled, and never implicitly upgrades cleartext `http://` requests. |
| DNSSEC validation | Opt-in via the `dnssec` feature and `DnsConfig::with_dnssec(DnssecPolicy::Validate)` (anchored at IANA root keys by default or custom `DnssecTrustAnchor`s). Forces `DO=1` + `CD=1` with `AD=0`, verifies RSA/ECDSA/Ed25519 signatures and NSEC/NSEC3 proofs locally without trusting upstream `AD`, fails closed with `DnsError::DnssecValidation` across `Resolve`, `EndpointQuery`, and `ServiceBindingQuery` without caching bogus answers or serving stale, and ignores unvalidated Additional-section SVCB/HTTPS glue. |
| Header safety | Request construction uses typed `http` header parsing and rejects invalid header names/values through builder errors. Cross-origin redirects strip built-in credential headers plus request headers whose values are marked sensitive. |
| HTTP/1.1 framing | Rejects HTTP/1.0 responses carrying `Transfer-Encoding` and responses with invalid or conflicting `Content-Length` values. For HTTP/1.1 responses carrying both `Transfer-Encoding: chunked` and `Content-Length`, delegates response framing to Hyper, which strips `Content-Length` and decodes chunked framing per RFC 9112 §6.3 (see [HTTP/1.1 Framing Boundary](#http11-framing-boundary)). |
| HTTP Message Signatures | `message_signatures` builds RFC 9421 request and response signature bases, covers caller-supplied trailer fields with `;tr`, formats `Signature-Input` / `Signature` headers for caller-provided signature bytes, parses and formats `Accept-Signature`, converts accepted signature requests into concrete signing configs, applies verification policy checks, verifies covered SHA-256 `Content-Digest` fields when body bytes are attached, can generate buffered request and bounded forward response SHA-256 `Content-Digest` fields, automatically signs finalized native request attempts, and can automatically sign forwarded downstream responses. |
| QUIC/TLS dependency line | HTTP/3 uses crates.io `quinn-proto` and `quinn-udp` directly through the `http3` and `rustls` feature set, while DNS-over-QUIC (`doq`) and DNS-over-HTTP/3 (`doh3`) use `quinn-proto` directly over per-session runtime UDP sockets (no `quinn-udp` and no `quinn` runtime dependency); dependency updates are handled through normal Cargo resolution and security review. |
| TLS verification & resumption | `RustlsConnector` strictly verifies DNS-IDs and IPv4/IPv6 IP-IDs (omitting SNI for IP literals per RFC 6066 §3), enforces configured CRLs, isolates session resumption caches across forked `config_mut()` configs, HTTPS proxies, baseline HTTP/3, and encrypted DNS, and refuses resumption across differing verifiers or mTLS client identities. |
| Proxy/environment settings | Client configuration is an immutable snapshot. Reusing a client keeps its configured proxy/cache/HSTS/Alt-Svc state; rebuild a client to re-read environment proxy variables or apply different proxy policy. Proxy `Proxy-Authorization` / `CONNECT` headers and origin request headers are isolated bidirectionally across hops, redirects, and sequential proxy routes. |

## Request Signing

RFC 9421 request and response signature-base generation is available through `MessageSignatureConfig`. Callers choose the signing algorithm, sign the generated base, then attach the formatted `Signature-Input` and `Signature` headers manually on any runtime. Response bases can cover `@status`, caller-supplied trailer fields with `;tr`, and related request components with `;req`.

For incoming signed messages, `MessageSignatureVerificationPolicy` parses a selected request or response signature, enforces required covered components, accepted `alg` and `keyid` metadata, timestamp expiry, clock skew, and maximum signature age, verifies covered SHA-256 `Content-Digest` fields when body bytes are attached, then calls the caller-owned verifier with the rebuilt base and decoded signature bytes. Response verification can bind selected related request components with `;req`; trailer components require caller-attached trailer maps. If a selected signature carries `created` or `expires`, the policy requires a configured validation time and fails closed without one. Callers still own cryptographic verification and trust decisions.

`AcceptSignature` parses and formats requested signature dictionaries, validates whether covered components target a request, response, or response with related request, and turns accepted entries into concrete `MessageSignatureConfig` values. Fulfillment remains explicit: callers own request selection, key selection, timestamp generation, cryptography, and attaching the resulting `Signature-Input` / `Signature` fields.

Native tokio, smol, and compio clients can also use `HttpEngineBuilder::automatic_content_digest(true)` to insert SHA-256 `Content-Digest` for buffered bodies, then `HttpEngineBuilder::message_signature(config, signer)` for sync signing or `message_signature_async(config, signer)` for async signing (`MessageSignatureAsyncSigner` on `SendMode`, `MessageSignatureLocalAsyncSigner` on `LocalMode`) after default headers, cookies, cache validators, digest-auth retry headers, forwarding request rewrites, and framing cleanup have finalized each request attempt. Existing `Content-Digest` headers are preserved. Streaming bodies are not buffered automatically; set `Content-Digest` explicitly for those requests, using the SHA-256 value helpers when useful. Signer errors abort the request rather than sending an unsigned request.

Forward builders can generate a bounded downstream response `Content-Digest` and
sign the downstream response with sync or async signers after upstream response
hop-by-hop cleanup and `on_response`. Related-request components bind the inbound
request snapshot, not the rewritten upstream request. Response finalization is
fail-closed for signer errors, malformed existing signature dictionaries,
unsupported trailer components, response digest bodies over the configured cap,
`CONNECT`, known upgrade requests, and HTTP/1.1 `101 Switching Protocols`
responses. Synthesized response digest fields are skipped for bodyless responses
such as `HEAD`, `204`, `205`, and `304`. Automatic trailer generation remains
Future Work because request and response trailer transport semantics are not yet
consistent across native HTTP/1, HTTP/2, HTTP/3, WASI, and
forwarding paths.

## HTTP/1.1 Framing Boundary

Native HTTP/1.x client framing delegates response head parsing to Hyper:

- HTTP/1.0 responses containing `Transfer-Encoding` are rejected as parse errors.
- Responses without `Transfer-Encoding` that carry malformed or conflicting `Content-Length` values are rejected as parse errors.
- HTTP/1.1 responses whose final `Transfer-Encoding` is not `chunked` are decoded as close-delimited and are not kept alive.
- HTTP/1.1 responses containing both `Transfer-Encoding: chunked` and `Content-Length` follow RFC 9112 §6.3 precedence: Hyper strips `Content-Length` before constructing the response (preventing downstream forwarding of ambiguous framing headers), decodes the body using `Transfer-Encoding: chunked`, and leaves the connection eligible for reuse once the chunked stream finishes cleanly.

aioduct does not insert a separate raw-wire parser ahead of Hyper to reject or force-close HTTP/1.1 responses that originally carried both `Transfer-Encoding: chunked` and `Content-Length`. Internal connection-persistence helpers still treat simultaneous `Transfer-Encoding` and `Content-Length` as non-persistent defense-in-depth whenever both fields appear on a header map.

## WASI Preview 2

The `wasi-p2` guest delegates TLS verification and network policy to the host.
The guest validates the request and headers before submitting them to the host.
