//! Async-native HTTP client built directly on hyper 1.x.
//!
//! aioduct is runtime-agnostic: enable `tokio`, `smol`, or `compio` via feature flags.
//! For HTTPS, enable the `rustls` feature.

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

#[cfg(all(feature = "http3", not(feature = "rustls")))]
compile_error!("aioduct: the `http3` feature currently requires the `rustls` TLS backend feature");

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
mod decompress;
mod digest_auth;
mod digest_fields;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod dns;
mod endpoint_discovery;
/// Error types for HTTP operations.
pub mod error;
/// Forwarded header builder and parser (RFC 7239).
pub mod forwarded;
mod h2_h3_field_policy;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod h2c_probe;
/// HSTS (HTTP Strict Transport Security) store.
pub mod hsts;
/// HTTP/2 connection configuration.
pub mod http2;
mod http_date;
mod http_field;
/// Link header parsing (RFC 8288).
pub mod link;
mod message_framing;
/// RFC 9421 HTTP Message Signatures helpers.
pub mod message_signatures;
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
/// Hickory DNS resolver integration.
#[cfg(all(feature = "hickory-dns", not(target_arch = "wasm32")))]
pub mod hickory;
/// Execution mode markers distinguishing `Send` and `!Send` carriers.
#[cfg(not(target_arch = "wasm32"))]
pub mod mode;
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
mod socks4;
#[cfg(not(target_arch = "wasm32"))]
mod socks5;
#[cfg(not(target_arch = "wasm32"))]
mod timeout;
/// TLS configuration and connector types.
#[cfg(not(target_arch = "wasm32"))]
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

#[cfg(any(
    all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")),
    feature = "__fuzz"
))]
mod alt_svc;
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
/// HTTP/3 transport layer using QUIC.
pub mod h3_transport;
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
/// HTTP/3 (QUIC) transport configuration.
pub mod http3;

// ── Re-exports: portable ─────────────────────────────────────────────────────

pub use address_family::AddressFamily;
pub use bandwidth::BandwidthLimiter;
pub use body::RequestBody;
pub use cache::{CacheConfig, CacheEntry, CacheStore, HttpCache, InMemoryCacheStore};
pub use client_side_load_balancing::ClientSideLoadBalancingConfig;
pub use content_range::ContentRange;
pub use cookie::{Cookie, CookieJar, SameSite};
pub use digest_fields::{
    CONTENT_DIGEST, insert_sha256_content_digest, sha256_content_digest_value,
    sha256_content_digest_value_from_digest,
};
pub use error::{AioductError, EndpointDiscoveryErrorKind, NoEndpointsReason, PoolLimitKind};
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
pub use multipart::{Multipart, Part};
pub use netrc::Netrc;
pub use observer::{
    AttemptEvent, BackoffState, ChannelDetachReason, ChannelHandoffInfo, ChannelHandoffMode,
    ChannelIoEvent, ChannelIoOperation, CleanupState, ConnectAttempt, ConnectionAcquisitionEvent,
    ConnectionAcquisitionPhase, ConnectionAcquisitionResource, ConnectionAssociation,
    ConnectionEstablishmentPhase, ConnectionObservation, ConnectionObservationEvent, Interest,
    NoopConnectionObservation, NoopContext, NoopObserver, NoopRequestObservation, Observer,
    PhaseSkipReason, PoolLookupResult, RateLimitState, RequestBodyEvent, RequestFinish,
    RequestFinishReason, RequestInfo, RequestObservation, RequestStart, ResponseBodyEvent,
    ResponseChannelHandoffEvent, ResponseDisposition, ResponseHeaders, ResponseInfo,
    ResponseSource, ResponseSseEvent, RetryReason, SseStatisticsSnapshot, TransportKind,
};
#[cfg(not(target_arch = "wasm32"))]
pub use pool::{PoolHostStats, PoolStats};
pub use proxy::{NoProxy, ProxyChain, ProxyConfig, ProxySettings};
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
pub use chunk_download::{ChunkDownload, ChunkDownloadResult, Probe, Validator};
#[cfg(not(target_arch = "wasm32"))]
pub use client::{HttpEngine, HttpEngineBuilder};
#[cfg(all(feature = "tower", not(target_arch = "wasm32")))]
pub use connector::{ConnectInfo, ConnectorService};

#[cfg(not(target_arch = "wasm32"))]
pub use forward::ForwardBuilder;
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
pub use h3_transport::H3UdpSocketFactory;
#[cfg(all(feature = "hickory-dns", not(target_arch = "wasm32")))]
pub use hickory::HickoryResolver;
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
pub use http3::Http3Config;
#[cfg(not(target_arch = "wasm32"))]
pub use mode::{EngineMode, ExecutionMode, LocalMode, SendMode};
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
    EndpointFamilies, EndpointOutcome, EndpointPlan, EndpointPlanStream, EndpointQuery,
    EndpointScope, EndpointSelection, EndpointView, FallbackResolver, Resolve, ResolvePlan,
    ResolvePlanFuture, ResolveRequest, RuntimeCompletion, RuntimeLocal, RuntimePoll, SocketConfig,
    StaticResolver, TransportLifetime,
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

#[cfg(not(target_arch = "wasm32"))]
pub use tls::TlsInfo;
#[cfg(not(target_arch = "wasm32"))]
pub use tls::TlsVersion;
#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
pub use tls::{Certificate, Identity, TlsPemBundleError};

pub use http::{HeaderMap, Method, StatusCode, Uri, Version};
#[cfg(not(target_arch = "wasm32"))]
pub use hyper::ext::Protocol;

#[cfg(all(feature = "__bench", feature = "tokio", not(target_arch = "wasm32")))]
#[doc(hidden)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
pub mod __bench {
    use std::net::SocketAddr;
    use std::time::Duration;

    use http::uri::{Authority, Scheme};

    use crate::body::StreamingBody;
    use crate::pool::{ConnectionPool, PoolKey, PooledConnection};
    use crate::runtime::TokioRuntime;

    pub struct BenchPool(ConnectionPool<StreamingBody>);
    pub struct BenchConn(PooledConnection<StreamingBody>);
    pub struct BenchKey(PoolKey);

    pub fn new_pool(max_idle: usize, timeout: Duration) -> BenchPool {
        BenchPool(
            ConnectionPool::new()
                .without_reaper()
                .with_max_idle_per_host(max_idle)
                .with_idle_timeout(timeout),
        )
    }

    pub async fn make_h2_conn() -> BenchConn {
        use crate::runtime::tokio_rt::TokioIo;
        let (client_io, server_io) = tokio::io::duplex(65536);

        tokio::spawn(async move {
            use hyper::server::conn::http2::Builder;
            use hyper::service::service_fn;
            let io = TokioIo::new(server_io);
            let _ = Builder::new(crate::runtime::executor::poll_executor::<TokioRuntime>())
                .serve_connection(
                    io,
                    service_fn(|_req| async {
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(
                            http_body_util::Empty::<bytes::Bytes>::new(),
                        ))
                    }),
                )
                .await;
        });

        let conn = crate::TokioClient::new()
            .connect_h2_prior_knowledge_with_observation(
                TokioIo::new(client_io),
                None,
                Default::default(),
            )
            .await
            .expect("h2 handshake");
        BenchConn(conn)
    }

    pub fn pool_key(host: &str) -> BenchKey {
        BenchKey(PoolKey::new(
            Scheme::HTTPS,
            host.parse::<Authority>().unwrap(),
        ))
    }

    pub fn set_sans(conn: &mut BenchConn, sans: Vec<String>) {
        conn.0.sans = std::sync::Arc::from(sans);
    }

    pub fn set_remote_addr(conn: &mut BenchConn, addr: SocketAddr) {
        conn.0.remote_addr = Some(addr);
    }

    pub fn checkin(pool: &BenchPool, key: BenchKey, mut conn: BenchConn) {
        tokio::spawn(pool.0.track_exchanges(&key.0, &mut conn.0, true));
        let first = conn
            .0
            .take_active_stream_permit()
            .expect("registered H2 exchange");
        pool.0.checkin(key.0, conn.0);
        drop(first);
    }

    pub fn checkout_coalesced(
        pool: &BenchPool,
        target_host: &str,
        resolved_addr: SocketAddr,
    ) -> bool {
        pool.0
            .checkout_coalesced(target_host, resolved_addr, &crate::pool::ProxyRoute::DIRECT)
            .is_some()
    }

    pub fn checkout(pool: &BenchPool, key: &BenchKey) -> Option<BenchConn> {
        pool.0.checkout(&key.0).map(BenchConn)
    }

    pub fn wrap_read_timeout_body(
        body: crate::body::StreamingBody,
        duration: Duration,
    ) -> crate::body::StreamingBody {
        use http_body_util::BodyExt;
        crate::timeout::ReadTimeoutBody::<_, TokioRuntime>::new(body, duration)
            .map_err(|e| e)
            .boxed_unsync()
    }

    pub fn wrap_bandwidth_body(
        body: crate::body::StreamingBody,
        limiter: crate::bandwidth::BandwidthLimiter,
    ) -> crate::body::StreamingBody {
        use http_body_util::BodyExt;
        crate::bandwidth::BandwidthBody::<_, TokioRuntime>::new(body, limiter).boxed_unsync()
    }

    pub fn make_full_body(total_size: usize) -> crate::body::StreamingBody {
        use http_body_util::BodyExt;
        http_body_util::Full::new(bytes::Bytes::from(vec![b'X'; total_size]))
            .map_err(|never| match never {})
            .boxed_unsync()
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub mod __fuzz {
    pub mod alt_svc {
        pub use crate::alt_svc::fuzz_harness::{
            MAX_ALTERNATIVES, ParsedAltSvcEntry, parse_alt_svc, parse_alt_svc_headers,
            parse_authority,
        };
    }

    pub mod content_range {
        pub use crate::content_range::fuzz_harness::{
            from_response, is_multipart_byteranges, parse,
        };
    }

    pub mod digest_auth {
        pub use crate::digest_auth::fuzz_harness::{
            StructuredChallengeSpec, StructuredDigestInput, check_raw_digest_auth,
            check_structured_digest_auth,
        };
    }

    pub mod digest_fields {
        pub use crate::digest_fields::fuzz_harness::{
            check_byte_sequence_member, check_dictionary_roundtrip, compute_sha256, encode_base64,
            has_content_digest, verify_sha256_content_digest,
        };
    }

    pub mod dns_wire {
        pub use crate::dns::wire::fuzz_harness::{
            StructuredWireInput, check_name_from_ascii, check_raw_packet,
            check_structured_roundtrip, check_tcp_framing,
        };
    }
}
