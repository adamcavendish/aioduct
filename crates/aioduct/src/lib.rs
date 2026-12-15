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
    feature = "wasm",
    feature = "wasi-p2",
    feature = "wasmtime",
    feature = "__internal-no-runtime",
    doc
)))]
compile_error!(
    "aioduct: enable at least one runtime feature: tokio, smol, compio, wasm, or wasi-p2"
);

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
#[cfg(feature = "blocking")]
pub mod blocking;
/// Parallel range-request file downloader.
#[cfg(not(target_arch = "wasm32"))]
pub mod chunk_download;
/// HTTP client with connection pooling and redirect handling.
#[cfg(not(target_arch = "wasm32"))]
pub mod client;
/// Tower-based connector layer support.
#[cfg(feature = "tower")]
pub mod connector;
/// Request forwarding for proxy/gateway use cases.
#[cfg(not(target_arch = "wasm32"))]
pub mod forward;
#[cfg(not(target_arch = "wasm32"))]
mod happy_eyeballs;
/// Hickory DNS resolver integration.
#[cfg(feature = "hickory-dns")]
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

/// Compatible WebAssembly browser and worker runtime support.
#[cfg(feature = "wasm")]
pub mod wasm;

/// WASI Preview 2 HTTP client using wasi:http/outgoing-handler.
#[cfg(feature = "wasi-p2")]
pub mod wasi_p2;

/// Host-side Wasmtime WASI HTTP adapter backed by native aioduct transports.
#[cfg(all(feature = "wasmtime", not(target_arch = "wasm32")))]
pub mod wasmtime;

#[cfg(all(feature = "http3", feature = "rustls"))]
mod alt_svc;
#[cfg(all(feature = "http3", feature = "rustls"))]
/// HTTP/3 transport layer using QUIC.
pub mod h3_transport;
#[cfg(all(feature = "http3", feature = "rustls"))]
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
#[cfg(all(feature = "http3", feature = "rustls"))]
pub use h3_transport::H3UdpSocketFactory;
pub use hsts::HstsStore;
pub use http2::Http2Config;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub use http3::Http3Config;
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
pub use chunk_download::{ChunkDownloadLocal, ChunkDownloadSend, Probe, Validator};
#[cfg(not(target_arch = "wasm32"))]
pub use client::HttpEngineBuilder;
#[cfg(not(target_arch = "wasm32"))]
pub use client::HttpEngineCore;
#[cfg(not(target_arch = "wasm32"))]
pub use client::HttpEngineLocal;
#[cfg(not(target_arch = "wasm32"))]
pub use client::HttpEngineSend;

#[cfg(not(target_arch = "wasm32"))]
pub use forward::ForwardBuilderSend;
#[cfg(not(target_arch = "wasm32"))]
pub use forward::forward_local::ForwardBuilderLocal;
#[cfg(feature = "hickory-dns")]
pub use hickory::HickoryResolver;
#[cfg(not(target_arch = "wasm32"))]
pub use mode::{ExecutionMode, LocalMode, SendMode};
#[cfg(not(target_arch = "wasm32"))]
pub use request::RequestBuilderLocal;
#[cfg(not(target_arch = "wasm32"))]
pub use request::RequestBuilderSend;

#[cfg(not(target_arch = "wasm32"))]
pub use response::{Response, ResponseBody};
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
pub use runtime::SystemResolver;
#[cfg(not(target_arch = "wasm32"))]
pub use runtime::{
    BlockingRuntime, ConnectorLocal, ConnectorSend, EndpointAnswer, EndpointAnswers,
    EndpointFamilies, EndpointOutcome, EndpointPlan, EndpointPlanStream, EndpointQuery,
    EndpointScope, EndpointSelection, EndpointView, FallbackResolver, Resolve, ResolvePlan,
    ResolvePlanFuture, ResolveRequest, RuntimeCompletion, RuntimeLocal, RuntimePoll, SocketConfig,
    StaticResolver,
};
#[cfg(not(target_arch = "wasm32"))]
pub use sse::{SseNext, SseStream};
#[cfg(feature = "wasi-p2")]
pub use traits::OwnedWasiRequestBuilder;
#[cfg(feature = "wasm")]
pub use traits::OwnedWasmRequestBuilder;
#[cfg(not(target_arch = "wasm32"))]
pub use traits::{OwnedRequestBuilderLocal, OwnedRequestBuilderSend};

#[cfg(not(target_arch = "wasm32"))]
pub use upgrade::{RawUpgraded, Upgraded};

/// Convenience alias for [`HttpEngineSend`] using the Tokio runtime.
#[cfg(feature = "tokio")]
pub type TokioClient<O = NoopObserver> =
    HttpEngineSend<runtime::tokio_rt::TokioRuntime, runtime::tokio_rt::TcpConnector, O>;

/// Alias for [`TokioClient`].
#[cfg(feature = "tokio")]
pub type TokioEngine<O = NoopObserver> = TokioClient<O>;

/// Convenience alias for [`HttpEngineSend`] using the smol runtime.
#[cfg(feature = "smol")]
pub type SmolClient<O = NoopObserver> =
    HttpEngineSend<runtime::smol_rt::SmolRuntime, runtime::smol_rt::TcpConnector, O>;

/// Alias for [`SmolClient`].
#[cfg(feature = "smol")]
pub type SmolEngine<O = NoopObserver> = SmolClient<O>;

/// Convenience alias for [`HttpEngineLocal`] using the compio runtime.
#[cfg(feature = "compio")]
pub type CompioClient<O = NoopObserver> =
    HttpEngineLocal<runtime::compio_rt::CompioRuntime, runtime::compio_rt::TcpConnector, O>;

/// Alias for [`CompioClient`].
#[cfg(feature = "compio")]
pub type CompioEngine<O = NoopObserver> = CompioClient<O>;

/// Convenience alias for the compatible WebAssembly host Fetch API client.
#[cfg(feature = "wasm")]
pub type WasmClient<O = NoopObserver> = wasm::WasmClient<O>;

/// Convenience alias for the WASI Preview 2 HTTP client.
#[cfg(feature = "wasi-p2")]
pub type WasiClient<O = NoopObserver> = wasi_p2::WasiClient<O>;

/// Blocking client backed by the tokio runtime.
#[cfg(all(feature = "blocking", feature = "tokio"))]
pub type BlockingTokioClient<O = NoopObserver> =
    blocking::BlockingClient<TokioClient<O>, runtime::tokio_rt::TokioRuntime>;

/// Blocking client backed by the smol runtime.
#[cfg(all(feature = "blocking", feature = "smol"))]
pub type BlockingSmolClient<O = NoopObserver> =
    blocking::BlockingClient<SmolClient<O>, runtime::smol_rt::SmolRuntime>;

/// Blocking client backed by the compio runtime.
#[cfg(all(feature = "blocking", feature = "compio"))]
pub type BlockingCompioClient<O = NoopObserver> =
    blocking::BlockingClient<CompioClient<O>, runtime::compio_rt::CompioRuntime>;

#[cfg(not(target_arch = "wasm32"))]
pub use tls::TlsInfo;
#[cfg(not(target_arch = "wasm32"))]
pub use tls::TlsVersion;
#[cfg(feature = "rustls")]
pub use tls::{Certificate, Identity, TlsPemBundleError};

pub use http::{HeaderMap, Method, StatusCode, Uri, Version};
#[cfg(not(target_arch = "wasm32"))]
pub use hyper::ext::Protocol;

#[cfg(feature = "__bench")]
#[doc(hidden)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
pub mod __bench {
    use std::net::SocketAddr;
    use std::time::Duration;

    use crate::body::RequestBodySend;
    use crate::pool::{ConnectionPool, PoolKey, PooledConnection};
    use crate::runtime::TokioRuntime;
    use http::uri::{Authority, Scheme};

    pub struct BenchPool(ConnectionPool<RequestBodySend>);
    pub struct BenchConn(PooledConnection<RequestBodySend>);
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
        body: crate::body::RequestBodySend,
        duration: Duration,
    ) -> crate::body::RequestBodySend {
        use http_body_util::BodyExt;
        crate::timeout::ReadTimeoutBody::<_, TokioRuntime>::new(body, duration)
            .map_err(|e| e)
            .boxed_unsync()
    }

    pub fn wrap_bandwidth_body(
        body: crate::body::RequestBodySend,
        limiter: crate::bandwidth::BandwidthLimiter,
    ) -> crate::body::RequestBodySend {
        use http_body_util::BodyExt;
        crate::bandwidth::BandwidthBody::<_, TokioRuntime>::new(body, limiter).boxed_unsync()
    }

    pub fn make_full_body(total_size: usize) -> crate::body::RequestBodySend {
        use http_body_util::BodyExt;
        http_body_util::Full::new(bytes::Bytes::from(vec![b'X'; total_size]))
            .map_err(|never| match never {})
            .boxed_unsync()
    }
}
