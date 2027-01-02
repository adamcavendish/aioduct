//! Async-native HTTP client built directly on hyper 1.x.
//!
//! aioduct is runtime-agnostic: enable `tokio`, `smol`, or `compio` via feature flags.
//! For HTTPS, enable the `rustls` feature.

// Internal async dispatch stacks exceed Rust's default trait-solver recursion
// depth of 128 on nightly (rust-lang/rust#159228); public `send()` erases its
// boxed dispatch future in `request::driver` so downstream crates stay under 128.
#![recursion_limit = "256"]
#![deny(missing_docs)]
#![deny(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]
#![cfg_attr(target_arch = "wasm32", allow(dead_code))]

#[cfg(not(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    feature = "wasi-p2",
    feature = "wasmtime",
    feature = "__internal-no-runtime",
    doc
)))]
compile_error!("aioduct: enable at least one runtime feature: tokio, smol, compio, or wasi-p2");

#[cfg(all(
    not(target_arch = "wasm32"),
    feature = "http3",
    not(feature = "rustls")
))]
compile_error!("aioduct: the `http3` feature currently requires the `rustls` TLS backend feature");

#[cfg(all(
    not(target_arch = "wasm32"),
    any(feature = "rustls", feature = "dnssec"),
    not(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))
))]
compile_error!(
    "aioduct: `rustls` and `dnssec` require either the `rustls-ring` or `rustls-aws-lc-rs` crypto provider feature"
);

#[cfg(all(
    not(target_arch = "wasm32"),
    any(feature = "rustls", feature = "dnssec"),
    feature = "rustls-ring",
    feature = "rustls-aws-lc-rs"
))]
compile_error!(
    "aioduct: `rustls` and `dnssec` require exactly one crypto provider; enable either `rustls-ring` or `rustls-aws-lc-rs`, not both"
);

#[cfg(all(feature = "wasmtime", target_arch = "wasm32"))]
compile_error!("aioduct: the `wasmtime` host adapter feature is only supported on native targets");

#[cfg(all(
    feature = "wasmtime",
    not(target_arch = "wasm32"),
    not(any(feature = "tokio", feature = "smol", feature = "compio"))
))]
compile_error!(
    "aioduct: the `wasmtime` host adapter feature requires one native host runtime feature: tokio, smol, or compio"
);

// ── Portable modules (available on all targets including wasm32) ─────────────

/// Address-family preference for DNS-resolved connections.
pub mod address_family;
/// Deterministic request transport selection.
pub mod auto_tune;
/// Token-bucket bandwidth limiter for throttling download throughput.
pub mod bandwidth;
/// Request and response body types.
pub mod body;
pub use auto_tune::AutoTuneConfig;
/// HTTP response caching with conditional validation.
pub mod cache;
mod client_side_load_balancing;
mod clock;
/// `Content-Range` header parsing (RFC 9110 §14.4).
pub mod content_range;
/// Cookie storage and automatic cookie handling.
pub mod cookie;
mod core;
mod decompress;
mod digest_auth;
mod digest_fields;
/// Runtime-agnostic DNS resolver and configuration types.
#[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
pub mod dns;
#[cfg(all(
    not(all(feature = "dns", not(target_arch = "wasm32"))),
    any(feature = "__fuzz", all(test, not(target_arch = "wasm32")))
))]
pub(crate) mod dns;
mod endpoint_discovery;
mod entropy;
/// Error types for HTTP operations.
pub mod error;
/// Forwarded header builder and parser (RFC 7239).
pub mod forwarded;
mod h2_h3_field_policy;
mod h2_proto;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod h2_transport;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod h2c_probe;
/// HSTS (HTTP Strict Transport Security) store.
pub mod hsts;
/// HTTP/2 connection configuration.
pub mod http2;
mod http_date;
mod http_field;
/// Runtime-agnostic poll-based byte-stream I/O traits.
pub mod io;
/// Link header parsing (RFC 8288).
pub mod link;
mod message_framing;
/// RFC 9421 HTTP Message Signatures helpers.
pub mod message_signatures;
/// Execution mode markers distinguishing `Send` and `!Send` carriers.
pub mod mode;
/// Multipart/form-data request body builder.
pub mod multipart;
/// Netrc credential file parsing and authentication.
pub mod netrc;
/// Real-time request lifecycle observer for load testing and tracing.
pub mod observer;
/// HTTP and SOCKS proxy configuration.
pub mod proxy;
/// Credential resolver trait and built-in implementations.
pub mod proxy_credential;
/// Redirect policy configuration.
pub mod redirect;
/// Automatic retry with exponential backoff.
pub mod retry;
mod sha256;
/// Server-Sent Events (SSE) stream parser.
pub mod sse;
mod structured_fields;
/// Token-bucket rate limiter for throttling requests.
pub mod throttle;
/// Consumer-facing client trait and extension traits.
pub mod traits;

/// RFC 9457 Problem Details for HTTP APIs.
#[cfg(feature = "json")]
pub mod problem;

// ── Native-only modules (require OS networking) ──────────────────────────────

/// Blocking (synchronous) HTTP client wrapper.
#[cfg(all(feature = "blocking", not(target_arch = "wasm32")))]
pub mod blocking;
/// Parallel range-request file downloader.
#[cfg(not(target_arch = "wasm32"))]
pub mod chunk_download;
/// HTTP client with connection pooling and redirect handling.
#[cfg(not(target_arch = "wasm32"))]
pub mod client;
/// Tower-based connector layer support.
#[cfg(all(feature = "tower", not(target_arch = "wasm32")))]
pub mod connector;
/// Request forwarding for proxy/gateway use cases.
#[cfg(not(target_arch = "wasm32"))]
pub mod forward;
#[cfg(not(target_arch = "wasm32"))]
mod happy_eyeballs;
/// Internal connection pool for HTTP keep-alive.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod pool;
/// Request builder for configuring and sending HTTP requests.
#[cfg(not(target_arch = "wasm32"))]
pub mod request;
/// HTTP response type with status, headers, and body.
#[cfg(not(target_arch = "wasm32"))]
pub mod response;
/// Async runtime abstraction layer.
#[cfg(not(target_arch = "wasm32"))]
pub mod runtime;
#[cfg(not(target_arch = "wasm32"))]
mod timeout;
/// TLS error types, configuration, and connector abstractions.
pub mod tls;
/// HTTP upgrade (e.g., WebSocket) support.
#[cfg(not(target_arch = "wasm32"))]
pub mod upgrade;

// ── Platform-specific client modules ─────────────────────────────────────────

/// WASI Preview 2 HTTP client using wasi:http/outgoing-handler.
#[cfg(feature = "wasi-p2")]
pub mod wasi_p2;

/// Host-side Wasmtime WASI HTTP adapter backed by native aioduct transports.
#[cfg(all(feature = "wasmtime", not(target_arch = "wasm32")))]
pub mod wasmtime;
#[cfg(all(
    not(all(feature = "wasmtime", not(target_arch = "wasm32"))),
    any(feature = "__fuzz", all(test, not(target_arch = "wasm32")))
))]
pub(crate) mod wasmtime;

#[cfg(any(
    all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")),
    feature = "__fuzz"
))]
mod alt_svc;
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test)
))]
mod h3_admission;
#[cfg(any(
    all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")),
    all(feature = "doh3", not(target_arch = "wasm32")),
    feature = "__fuzz",
    test
))]
mod h3_proto;
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
pub(crate) mod h3_transport;
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
/// HTTP/3 (QUIC) transport configuration.
pub mod http3;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod quic;

// ── Re-exports: portable ─────────────────────────────────────────────────────

pub use address_family::AddressFamily;
pub use bandwidth::BandwidthLimiter;
pub use body::RequestBody;
pub use cache::{
    CacheConfig, CacheEntry, CacheStore, HttpCache, HttpCacheBuilder, InMemoryCacheStore,
};
pub use client_side_load_balancing::ClientSideLoadBalancingConfig;
pub use clock::{AttachedClock, SystemClock};
pub use content_range::ContentRange;
pub use cookie::{Cookie, CookieJar, SameSite};
pub use core::time::MonoTime;
pub use digest_fields::{
    CONTENT_DIGEST, insert_sha256_content_digest, sha256_content_digest_value,
    sha256_content_digest_value_from_digest,
};
pub use endpoint_discovery::types::EndpointFamilies;
pub use error::{
    AioductError, BodyDecodeKind, BodyEncodeKind, ChunkDownloadError, ChunkWorkerFailureKind,
    ContentRangeErrorKind, DecompressEncoding, EndpointDiscoveryErrorKind, Http2ErrorScope,
    HttpProtocolError, HttpProtocolVersion, IoError, JsonErrorCategory, NoEndpointsReason,
    PeerOrigin, PoolLimitKind, QuicCloseKind, QuicConnectErrorKind, QuicDriverErrorKind,
    ValidatorHeader, ValidatorMismatchKind,
};
#[cfg(feature = "wasi-p2")]
pub use error::{WasiError, WasiRequestOption, WasiResourceOperation};
pub use forwarded::ForwardedElement;
pub use hsts::HstsStore;
pub use http2::Http2Config;
pub use link::Link;
pub use message_signatures::{
    AcceptSignature, AcceptSignatureEntry, AcceptSignatureFulfillment, AcceptSignatureParams,
    MessageSignature, MessageSignatureAsyncSigner, MessageSignatureAsyncSigningFuture,
    MessageSignatureBase, MessageSignatureComponent, MessageSignatureComponentParameter,
    MessageSignatureConfig, MessageSignatureError, MessageSignatureHeaders,
    MessageSignatureLocalAsyncSigner, MessageSignatureLocalAsyncSigningFuture,
    MessageSignatureParams, MessageSignatureRequestContext, MessageSignatureResponseContext,
    MessageSignatureSigner, MessageSignatureVerificationInput, MessageSignatureVerificationPolicy,
    MessageSignatureVerifier,
};
pub use mode::{ExecutionMode, LocalMode, SendMode};
pub use multipart::{Multipart, Part};
pub use netrc::Netrc;
pub use observer::{
    AttemptEvent, BackoffState, ChannelDetachReason, ChannelHandoffInfo, ChannelHandoffMode,
    ChannelIoEvent, ChannelIoOperation, CleanupState, ConnectAttempt, ConnectionAcquisitionEvent,
    ConnectionAcquisitionPhase, ConnectionAcquisitionResource, ConnectionAssociation,
    ConnectionEstablishmentPhase, ConnectionObservation, ConnectionObservationEvent,
    DialAssociation, EndpointEvent, EndpointEventKind, EndpointIdentity, EndpointIsolationReason,
    Interest, NoopConnectionObservation, NoopContext, NoopObserver, NoopRequestObservation,
    Observer, PhaseSkipReason, PoolLookupResult, RateLimitState, RequestBodyEvent, RequestFinish,
    RequestFinishReason, RequestInfo, RequestObservation, RequestStart, ResponseBodyEvent,
    ResponseChannelHandoffEvent, ResponseDisposition, ResponseHeaders, ResponseInfo,
    ResponseSource, ResponseSseEvent, RetryReason, SseStatisticsSnapshot, TimingPrecision,
    TransportKind,
};
#[cfg(not(target_arch = "wasm32"))]
pub use pool::{PoolHostStats, PoolStats};
pub use proxy::{
    NoProxy, ProxyChain, ProxyConfig, ProxyConnectResponseKind, ProxyError, ProxyProtocol,
    ProxySettings, Socks4ReplyCode, Socks5AuthFailure, Socks5ReplyCode, SocksProtocolKind,
};
pub use proxy_credential::{CompositeResolver, CredentialResolver, EnvCredentialResolver};
pub use redirect::{RedirectAction, RedirectPolicy};
pub use retry::{RetryBudget, RetryConfig, RetryContext, RetryDecision, RetryOutcome};
pub use sse::{SseDecoder, SseEvent, SseMessage};
pub use throttle::RateLimiter;
pub use traits::{
    ByteStreamExt, HttpClient, RequestBuilderExt, ResponseExt, SseResponseExt, SseStreamExt,
};

#[cfg(feature = "json")]
pub use problem::ProblemDetails;

// ── Re-exports: native-only ──────────────────────────────────────────────────

#[cfg(not(target_arch = "wasm32"))]
pub use body::{BodyNext, BodyStream};
#[cfg(not(target_arch = "wasm32"))]
pub use chunk_download::{
    ChunkDownload, ChunkDownloadResult, ChunkEngineProvider, ChunkSink, ChunkedDownloadResult,
    DownloadedChunk, EngineLease, Probe, Validator,
};
#[cfg(not(target_arch = "wasm32"))]
pub use client::{HttpEngine, HttpEngineBuilder};
#[cfg(all(feature = "tower", not(target_arch = "wasm32")))]
pub use connector::{ConnectInfo, ConnectorService};
#[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
pub use dns::{
    DnsConfig, DnsEncryptedProtocol, DnsError, DnsFramingKind, DnsHttpKind, DnsQuicKind,
    DnsRdataLengthExpectation, DnsResolver, DnsResolverBuilder, DnsResponseMismatchKind,
    DnsSection, DnsTlsKind, DnsWireKind, DnssecValidationKind,
};
#[cfg(all(
    not(all(feature = "dns", not(target_arch = "wasm32"))),
    any(feature = "__fuzz", all(test, not(target_arch = "wasm32")))
))]
#[doc(hidden)]
pub use dns::{
    DnsEncryptedProtocol, DnsError, DnsFramingKind, DnsHttpKind, DnsQuicKind,
    DnsRdataLengthExpectation, DnsResponseMismatchKind, DnsSection, DnsTlsKind, DnsWireKind,
    DnssecValidationKind,
};

#[cfg(not(target_arch = "wasm32"))]
pub use forward::ForwardBuilder;
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
pub use http3::{Http3Config, Http3CongestionControl, Http3Mode};
#[cfg(not(target_arch = "wasm32"))]
pub use mode::{ChunkDownloadMode, ChunkParallelMode, ChunkSinkMode, EngineMode};
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
pub use quic::wrap_h3_udp_socket;
#[cfg(not(target_arch = "wasm32"))]
pub use quic::{
    EcnCodepoint, H3UdpSender, H3UdpSocket, H3UdpSocketFactory, QuicConnectionStats, QuicUdpStats,
    UdpRecvMeta, UdpTransmit,
};
#[cfg(not(target_arch = "wasm32"))]
pub use request::RequestBuilder;

#[cfg(not(target_arch = "wasm32"))]
pub use response::{Response, ResponseBody};
#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    not(target_arch = "wasm32")
))]
pub use runtime::SystemResolver;
#[cfg(not(target_arch = "wasm32"))]
pub use runtime::{
    BlockingRuntime, ConnectorLocal, ConnectorSend, EndpointAnswer, EndpointAnswers,
    EndpointOutcome, EndpointPlan, EndpointPlanStream, EndpointQuery, EndpointScope,
    EndpointSelection, EndpointView, FallbackResolver, Resolve, ResolvePlan, ResolvePlanFuture,
    ResolveRequest, RuntimeCompletion, RuntimeLocal, RuntimePoll, ServiceBindingAnswer,
    ServiceBindingPlan, ServiceBindingPlanFuture, ServiceBindingQuery, ServiceBindingScheme,
    ServiceEndpoint, SocketConfig, StaticResolver, TransportLifetime,
};
#[cfg(not(target_arch = "wasm32"))]
pub use sse::{SseNext, SseStream};
#[cfg(not(target_arch = "wasm32"))]
pub use traits::OwnedRequestBuilder;
#[cfg(feature = "wasi-p2")]
pub use traits::OwnedWasiRequestBuilder;

#[cfg(not(target_arch = "wasm32"))]
pub use upgrade::{RawUpgraded, Upgraded};

/// Convenience alias for [`HttpEngine`] using the Tokio runtime in [`SendMode`].
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
pub type TokioClient<O = NoopObserver> =
    HttpEngine<runtime::tokio_rt::TokioRuntime, runtime::tokio_rt::TcpConnector, O, SendMode>;

/// Alias for [`TokioClient`].
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
pub type TokioEngine<O = NoopObserver> = TokioClient<O>;

/// Convenience alias for [`HttpEngine`] using the smol runtime in [`SendMode`].
#[cfg(all(feature = "smol", not(target_arch = "wasm32")))]
pub type SmolClient<O = NoopObserver> =
    HttpEngine<runtime::smol_rt::SmolRuntime, runtime::smol_rt::TcpConnector, O, SendMode>;

/// Alias for [`SmolClient`].
#[cfg(all(feature = "smol", not(target_arch = "wasm32")))]
pub type SmolEngine<O = NoopObserver> = SmolClient<O>;

/// Convenience alias for [`HttpEngine`] using the compio runtime in [`LocalMode`].
#[cfg(all(feature = "compio", not(target_arch = "wasm32")))]
pub type CompioClient<O = NoopObserver> =
    HttpEngine<runtime::compio_rt::CompioRuntime, runtime::compio_rt::TcpConnector, O, LocalMode>;

/// Alias for [`CompioClient`].
#[cfg(all(feature = "compio", not(target_arch = "wasm32")))]
pub type CompioEngine<O = NoopObserver> = CompioClient<O>;

/// Convenience alias for the WASI Preview 2 HTTP client.
#[cfg(feature = "wasi-p2")]
pub type WasiClient<O = NoopObserver> = wasi_p2::WasiClient<O>;

/// Blocking client backed by the tokio runtime.
#[cfg(all(feature = "blocking", feature = "tokio", not(target_arch = "wasm32")))]
pub type BlockingTokioClient<O = NoopObserver> =
    blocking::BlockingClient<TokioClient<O>, runtime::tokio_rt::TokioRuntime>;

/// Blocking client backed by the smol runtime.
#[cfg(all(feature = "blocking", feature = "smol", not(target_arch = "wasm32")))]
pub type BlockingSmolClient<O = NoopObserver> =
    blocking::BlockingClient<SmolClient<O>, runtime::smol_rt::SmolRuntime>;

/// Blocking client backed by the compio runtime.
#[cfg(all(feature = "blocking", feature = "compio", not(target_arch = "wasm32")))]
pub type BlockingCompioClient<O = NoopObserver> =
    blocking::BlockingClient<CompioClient<O>, runtime::compio_rt::CompioRuntime>;

pub use tls::TlsError;
#[cfg(not(target_arch = "wasm32"))]
pub use tls::TlsInfo;
#[cfg(not(target_arch = "wasm32"))]
pub use tls::TlsVersion;
#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
pub use tls::{Certificate, Identity};

pub use http::{HeaderMap, Method, StatusCode, Uri, Version};
pub use http2::Protocol;

#[cfg(all(feature = "__bench", feature = "tokio", not(target_arch = "wasm32")))]
#[doc(hidden)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
pub mod __bench;

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub mod __fuzz;
