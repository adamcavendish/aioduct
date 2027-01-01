mod auto_tune;
mod builder;
mod connect_handshake;
mod connect_protocol;
mod connection_deadline;
mod connection_lifecycle;
mod direct;
mod discovery;
mod dispatch;
mod dispatch_common;
mod dispatch_machine;
mod dyn_io;
mod execute_driver;
mod execute_machine;
mod h2_peer_settings;
mod proxy_connect;
#[cfg(feature = "rustls")]
mod proxy_tls;
mod replay;
mod request_flow;
mod request_replay;
mod resolve;
#[cfg(any(feature = "rustls", test, feature = "__fuzz"))]
mod service_binding;
mod tcp_dial;

pub use builder::HttpEngineBuilder;
#[cfg(feature = "__fuzz")]
pub(crate) use connect_handshake::fuzz_harness as connect_handshake_fuzz_harness;
pub(crate) use connection_deadline::{AttemptTimeouts, ConnectionDeadline, DispatchDeadline};
#[cfg(feature = "__fuzz")]
pub(crate) use connection_lifecycle::fuzz_harness as connection_lifecycle_fuzz_harness;
pub(crate) use connection_lifecycle::{H1Body, LocalH1Returns, SendH1Returns};
#[cfg(feature = "__fuzz")]
pub(crate) use dispatch_machine::fuzz_harness as dispatch_machine_fuzz_harness;
pub(crate) use dyn_io::DynIoLocal;
pub(crate) use execute_driver::{ExecuteDriverMode, ExecuteSingleContext};
pub(crate) use execute_machine::ExecuteInput;
#[cfg(feature = "__fuzz")]
pub(crate) use execute_machine::fuzz_harness as execute_machine_fuzz_harness;
pub(crate) use replay::AltSvcMisdirected;
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod flow_fuzz_harness;
#[cfg(feature = "__fuzz")]
pub(crate) use h2_peer_settings::fuzz_harness as h2_peer_settings_fuzz_harness;
#[cfg(feature = "__fuzz")]
pub(crate) use proxy_connect::proxy_connect_fuzz_harness;
#[cfg(feature = "__fuzz")]
pub(crate) use service_binding::fuzz_harness as service_binding_fuzz_harness;

/// Internal marker stamped before `finish_response_with_receipt`'s optional H1
/// keep-alive `pending.await` on retry-eligible responses carrying
/// `Retry-After` (or `304 Not Modified`), then stripped inside
/// [`execute_machine::ExecuteMachine`].
#[derive(Clone, Copy, Debug)]
pub(in crate::client) struct RetryAfterReceivedAt(
    pub(in crate::client) crate::core::time::MonoTime,
);

/// Controls whether `HttpEngine::finish_response_with_receipt` stamps
/// [`RetryAfterReceivedAt`] before awaiting H1 keep-alive completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::client) enum RetryAfterReceipt {
    Skip,
    Capture,
}

/// Private response extension marker stamped by `finish_response_with_receipt`
/// when a response arrived over a proxied hop, then stripped by
/// [`execute_machine::ExecuteMachine`] and `forward::driver` so proxied
/// responses never populate the direct `Alt-Svc` cache, leak internal markers,
/// or re-invoke dynamic proxy callbacks post-response.
#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProxiedResponse;

impl RetryAfterReceipt {
    #[inline]
    pub(in crate::client) fn from_bool(capture: bool) -> Self {
        if capture { Self::Capture } else { Self::Skip }
    }
}

/// A selected candidate whose body has not entered client response processing.
/// Configured retry decides whether to accept it before decoding or pre-reading.
#[derive(Debug)]
pub(crate) struct PendingResponse<M: ExecutionMode = SendMode> {
    pub(crate) response: crate::response::Response<crate::response::ResponseBody<M>>,
    pub(crate) source: crate::observer::ResponseSource,
    pub(crate) processing: Option<Box<ResponseProcessing>>,
    pub(crate) processing_deadline: Option<crate::core::time::MonoTime>,
    /// Monotonic receipt timestamp captured on retry-eligible responses
    /// (`Transport`, `CacheRevalidated`, `CacheStaleIfError`) carrying
    /// `Retry-After` so server `delay-seconds` anchors at response receipt
    /// rather than after post-receipt H1 return, cache updates, or cleanup.
    pub(crate) received_at: Option<crate::core::time::MonoTime>,
    pub(crate) awaiting_handoff: bool,
}

#[derive(Debug)]
pub(crate) struct ResponseProcessing {
    pub(crate) method: http::Method,
    pub(crate) uri: http::Uri,
    pub(crate) request_headers: http::HeaderMap,
    pub(crate) cache_receipt: Option<crate::cache::CacheReceipt>,
    pub(crate) read_timeout: Option<std::time::Duration>,
    pub(crate) no_decompression: bool,
    pub(crate) bypass_cache: bool,
}

impl<M: ExecutionMode> PendingResponse<M> {
    pub(crate) fn ready(
        response: crate::response::Response<crate::response::ResponseBody<M>>,
        source: crate::observer::ResponseSource,
    ) -> Self {
        Self {
            response,
            source,
            processing: None,
            processing_deadline: None,
            received_at: None,
            awaiting_handoff: false,
        }
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn with_received_at(mut self, received_at: crate::core::time::MonoTime) -> Self {
        self.received_at = Some(received_at);
        self
    }

    pub(crate) fn info(&self) -> crate::observer::ResponseInfo {
        crate::observer::ResponseInfo {
            status: self.response.status(),
            version: Some(self.response.version()),
            source: self.source,
        }
    }

    pub(crate) fn status(&self) -> http::StatusCode {
        self.response.status()
    }

    pub(crate) fn headers(&self) -> &http::HeaderMap {
        self.response.headers()
    }

    pub(crate) fn with_remaining_timeout(mut self, timeouts: AttemptTimeouts) -> Self {
        self.processing_deadline = timeouts.request_deadline().end();
        self
    }
}

use std::marker::PhantomData;
use std::net::IpAddr;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
#[cfg(test)]
use http::Method;
use http::header::HeaderMap;
use http::header::HeaderName;
use http::{StatusCode, Uri};
use std::collections::HashSet;

pub(crate) use replay::{
    BodyReplayability, FinalizedRequestState, FreshConnectionRequired, ReplayReason,
    RequestReplayPolicy, RetryDispatch,
};
#[cfg(any(test, feature = "__fuzz"))]
pub(crate) use replay::{FinalizedCacheState, FinalizedRequestSnapshot};

use crate::cache::HttpCache;
use crate::clock::{AttachedClock, LazyMonoClock};
use crate::cookie::CookieJar;
use crate::error::AioductError;
use crate::h2c_probe::H2cProbeCache;
use crate::http2::Http2Config;
use crate::mode::{EngineMode, ExecutionMode, LocalMode, SendMode};
use crate::pool::ConnectionPool;
use crate::proxy::{ProxyChain, ProxySettings};
use crate::redirect::RedirectPolicy;
use crate::retry::RetryConfig;
use crate::runtime::{Resolve, RuntimeCompletion};

const DEFAULT_USER_AGENT: &str = concat!("aioduct/", env!("CARGO_PKG_VERSION"));

/// Shared configuration for HTTP engines.
///
/// Contains connection pooling, TLS, timeouts, headers, proxy, authentication, and
/// other settings shared across [`HttpEngine`] execution modes.
///
/// Generic over `B`, the body type stored in the connection pool:
/// - `SendMode` uses `B = BoxBodySend` (inner body is `Send`)
/// - `LocalMode` uses `B = BoxBodyLocal` (inner body may be `!Send`)
pub(crate) struct HttpEngineCore<B> {
    pub(crate) clock: LazyMonoClock,
    pub(crate) pool: ConnectionPool<B>,
    pub(crate) wall_now: fn() -> std::time::SystemTime,
    pub(crate) fill_random: fn(&mut [u8]) -> Result<(), AioductError>,
    pub(crate) base_url: Option<Arc<url::Url>>,
    pub(crate) address_family: crate::address_family::AddressFamily,
    pub(crate) redirect_policy: RedirectPolicy,
    pub(crate) timeout: Option<Duration>,
    pub(crate) connect_timeout: Option<Duration>,
    pub(crate) read_timeout: Option<Duration>,
    pub(crate) write_timeout: Option<Duration>,
    pub(crate) tcp_keepalive: Option<Duration>,
    pub(crate) tcp_keepalive_interval: Option<Duration>,
    pub(crate) tcp_keepalive_retries: Option<u32>,
    pub(crate) local_address: Option<IpAddr>,
    #[cfg(target_os = "linux")]
    pub(crate) interface: Option<String>,
    #[cfg(unix)]
    pub(crate) unix_socket: Option<PathBuf>,
    pub(crate) https_only: bool,
    pub(crate) https_service_binding: bool,
    pub(crate) referer: bool,
    pub(crate) no_connection_reuse: bool,
    pub(crate) tcp_fast_open: bool,
    pub(crate) accept_encoding: crate::decompress::AcceptEncoding,
    pub(crate) accept_encoding_header: Option<http::HeaderValue>,
    pub(crate) default_headers: Arc<HeaderMap>,
    pub(crate) default_headers_with_accept_encoding: Arc<HeaderMap>,
    pub(crate) default_headers_has_framing: bool,
    pub(crate) retry: Option<RetryConfig>,
    pub(crate) cookie_jar: Option<CookieJar>,
    pub(crate) proxy: Option<ProxySettings>,
    pub(crate) proxy_chain: Option<ProxyChain>,
    client_side_load_balancing: bool,
    pub(crate) resolver: Option<Arc<dyn Resolve>>,
    pub(crate) auto_tune: Option<crate::auto_tune::AutoTuneConfig>,
    pub(crate) http2: Option<Http2Config>,
    pub(crate) netrc: Option<crate::netrc::Netrc>,
    pub(crate) rate_limiter: Option<crate::throttle::RateLimiter<AttachedClock>>,
    pub(crate) bandwidth_limiter: Option<crate::bandwidth::BandwidthLimiter<AttachedClock>>,
    pub(crate) digest_auth: Option<crate::digest_auth::DigestAuth>,
    pub(crate) message_signature: Option<crate::message_signatures::AutomaticMessageSignature>,
    pub(crate) automatic_content_digest: bool,
    pub(crate) cache: Option<HttpCache<AttachedClock>>,
    pub(crate) hsts: Option<crate::hsts::HstsStore<AttachedClock>>,
    pub(crate) adaptive_h2c: bool,
    pub(crate) h2c_probe_cache: H2cProbeCache,
    pub(crate) connection_coalescing: bool,
    pub(crate) sensitive_headers: HashSet<HeaderName>,
    #[cfg(feature = "rustls")]
    pub(crate) tls: Option<Arc<crate::tls::RustlsConnector>>,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) h3_enabled: bool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) prefer_h3: bool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) alt_svc_cache: crate::alt_svc::AltSvcCache,
}

impl<B: 'static> Clone for HttpEngineCore<B> {
    fn clone(&self) -> Self {
        Self {
            clock: self.clock.clone(),
            pool: self.pool.clone(),
            wall_now: self.wall_now,
            fill_random: self.fill_random,
            base_url: self.base_url.clone(),
            address_family: self.address_family,
            redirect_policy: self.redirect_policy.clone(),
            timeout: self.timeout,
            connect_timeout: self.connect_timeout,
            read_timeout: self.read_timeout,
            write_timeout: self.write_timeout,
            tcp_keepalive: self.tcp_keepalive,
            tcp_keepalive_interval: self.tcp_keepalive_interval,
            tcp_keepalive_retries: self.tcp_keepalive_retries,
            local_address: self.local_address,
            #[cfg(target_os = "linux")]
            interface: self.interface.clone(),
            #[cfg(unix)]
            unix_socket: self.unix_socket.clone(),
            https_only: self.https_only,
            https_service_binding: self.https_service_binding,
            referer: self.referer,
            no_connection_reuse: self.no_connection_reuse,
            tcp_fast_open: self.tcp_fast_open,
            accept_encoding: self.accept_encoding.clone(),
            accept_encoding_header: self.accept_encoding_header.clone(),
            default_headers: self.default_headers.clone(),
            default_headers_with_accept_encoding: self.default_headers_with_accept_encoding.clone(),
            default_headers_has_framing: self.default_headers_has_framing,
            retry: self.retry.clone(),
            cookie_jar: self.cookie_jar.clone(),
            proxy: self.proxy.clone(),
            proxy_chain: self.proxy_chain.clone(),
            client_side_load_balancing: self.client_side_load_balancing,
            resolver: self.resolver.clone(),
            auto_tune: self.auto_tune,
            http2: self.http2.clone(),
            netrc: self.netrc.clone(),
            rate_limiter: self.rate_limiter.clone(),
            bandwidth_limiter: self.bandwidth_limiter.clone(),
            digest_auth: self.digest_auth.clone(),
            message_signature: self.message_signature.clone(),
            automatic_content_digest: self.automatic_content_digest,
            cache: self.cache.clone(),
            hsts: self.hsts.clone(),
            adaptive_h2c: self.adaptive_h2c,
            h2c_probe_cache: self.h2c_probe_cache.clone(),
            connection_coalescing: self.connection_coalescing,
            sensitive_headers: self.sensitive_headers.clone(),
            #[cfg(feature = "rustls")]
            tls: self.tls.clone(),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_enabled: self.h3_enabled,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            prefer_h3: self.prefer_h3,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            alt_svc_cache: self.alt_svc_cache.clone(),
        }
    }
}

/// Observer-erased internal engine backing [`HttpEngine`].
///
/// Keeping `O` off every internal execution, dispatch, protocol-handshake,
/// proxy, and discovery path collapses monomorphization across distinct
/// observer implementations into a single `(R, C, M)` instantiation.
pub(crate) struct HttpEngineInner<R, C, M: ExecutionMode = SendMode> {
    pub(crate) core: HttpEngineCore<M::BoxBody>,
    pub(in crate::client) discovery:
        Option<Arc<discovery::Discovery<M::BoxBody, M::DiscoveryAnswers>>>,
    pub(in crate::client) h1_returns: M::H1Returns,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) h3_endpoint: Option<M::H3Endpoints>,
    pub(crate) connector: C,
    pub(crate) connection_observer: Option<Arc<dyn crate::observer::ConnectionObserverFactory>>,
    pub(crate) timing_precision: crate::observer::TimingPrecision,
    #[cfg(feature = "tower")]
    pub(crate) tower_connector: Option<M::TowerConnectorSlot>,
    pub(crate) _phantom: PhantomData<R>,
}

impl<R, C: Clone, M: ExecutionMode> Clone for HttpEngineInner<R, C, M> {
    fn clone(&self) -> Self {
        Self {
            core: self.core.clone(),
            discovery: self.discovery.clone(),
            h1_returns: self.h1_returns.clone(),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_endpoint: self.h3_endpoint.clone(),
            connector: self.connector.clone(),
            connection_observer: self.connection_observer.clone(),
            timing_precision: self.timing_precision,
            #[cfg(feature = "tower")]
            tower_connector: self.tower_connector.clone(),
            _phantom: PhantomData,
        }
    }
}

impl<R, C, M: ExecutionMode> HttpEngineInner<R, C, M> {
    pub(crate) fn pool_stats(&self) -> crate::pool::PoolStats {
        self.core.pool_stats()
    }

    pub(crate) fn default_timeout(&self) -> Option<Duration> {
        self.core.timeout
    }

    pub(crate) fn default_connect_timeout(&self) -> Option<Duration> {
        self.core.connect_timeout
    }

    pub(crate) fn default_write_timeout(&self) -> Option<Duration> {
        self.core.write_timeout
    }

    pub(crate) fn default_read_timeout(&self) -> Option<Duration> {
        self.core.read_timeout
    }

    pub(crate) fn default_retry(&self) -> Option<&RetryConfig> {
        self.core.retry.as_ref()
    }
}

/// HTTP client engine parameterized by runtime, connector, observer, and execution mode.
///
/// Defaults to [`SendMode`] for poll-based runtimes (`tokio`, `smol`), keeping
/// the client and its request futures `Send`. Completion-based runtimes (`compio`)
/// use [`LocalMode`], which avoids `+ Send` bounds while sharing the same
/// unified request and builder API.
pub struct HttpEngine<R, C, O = crate::observer::NoopObserver, M: ExecutionMode = SendMode> {
    pub(crate) inner: HttpEngineInner<R, C, M>,
    pub(crate) observer: Arc<O>,
}

impl<R, C: Clone, O, M: ExecutionMode> Clone for HttpEngine<R, C, O, M> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            observer: self.observer.clone(),
        }
    }
}

impl<R, C, O, M: ExecutionMode> std::fmt::Debug for HttpEngine<R, C, O, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpEngine").finish()
    }
}

// ── Pool diagnostics and unified engine methods ───────────────────────────────

impl<B: 'static> HttpEngineCore<B> {
    /// Take a snapshot of connection pool statistics.
    pub(crate) fn pool_stats(&self) -> crate::pool::PoolStats {
        self.pool.snapshot()
    }
}

impl<B> HttpEngineCore<B> {
    /// Sample this engine's runtime UTC wall clock as a [`UnixTime`](crate::core::time::UnixTime).
    #[inline]
    pub(crate) fn wall_now_unix(&self) -> crate::core::time::UnixTime {
        crate::core::time::UnixTime::from_system_time_saturating((self.wall_now)())
    }
}

impl<R, C: Default, M: EngineMode<R, C, crate::observer::NoopObserver>> Default
    for HttpEngine<R, C, crate::observer::NoopObserver, M>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<R, C: Default, M: ExecutionMode> HttpEngine<R, C, crate::observer::NoopObserver, M> {
    /// Create a new [`HttpEngineBuilder`] with default settings and the default connector.
    pub fn builder() -> HttpEngineBuilder<R, C, crate::observer::NoopObserver, M> {
        Self::builder_with_connector(C::default())
    }

    /// Create a new client with default settings and the default connector.
    pub fn new() -> Self
    where
        M: EngineMode<R, C, crate::observer::NoopObserver>,
    {
        Self::with_connector(C::default())
    }

    #[cfg(feature = "rustls")]
    /// Create a client with rustls TLS using WebPKI root certificates.
    pub fn with_rustls() -> Self
    where
        M: EngineMode<R, C, crate::observer::NoopObserver>,
    {
        Self::with_rustls_connector(C::default())
    }

    #[cfg(feature = "rustls-native-roots")]
    /// Create a client with rustls TLS using the system's native root certificates.
    pub fn with_native_roots() -> Self
    where
        M: EngineMode<R, C, crate::observer::NoopObserver>,
    {
        Self::with_native_roots_connector(C::default())
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Create a client configured for HTTP/3 with rustls.
    ///
    /// Shared OS UDP sockets bind eagerly and attach lazily to the active
    /// runtime on the first HTTP/3 dial, so this constructor works outside an
    /// active async runtime (including with blocking client wrappers).
    pub fn with_http3() -> Result<Self, AioductError>
    where
        M: EngineMode<R, C, crate::observer::NoopObserver>,
    {
        Self::with_http3_connector(C::default())
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Create a client that upgrades to HTTP/3 via Alt-Svc discovery.
    ///
    /// Shared OS UDP sockets bind eagerly and attach lazily to the active
    /// runtime on the first HTTP/3 dial, so this constructor works outside an
    /// active async runtime (including with blocking client wrappers).
    pub fn with_alt_svc_h3() -> Result<Self, AioductError>
    where
        M: EngineMode<R, C, crate::observer::NoopObserver>,
    {
        Self::with_alt_svc_h3_connector(C::default())
    }
}

impl<R, C, M: ExecutionMode> HttpEngine<R, C, crate::observer::NoopObserver, M> {
    /// Create a new [`HttpEngineBuilder`] with a specific connector.
    pub fn builder_with_connector(
        connector: C,
    ) -> HttpEngineBuilder<R, C, crate::observer::NoopObserver, M> {
        HttpEngineBuilder::new(connector)
    }

    /// Create a new client with default settings and a specific connector.
    #[allow(clippy::expect_used)]
    pub fn with_connector(connector: C) -> Self
    where
        M: EngineMode<R, C, crate::observer::NoopObserver>,
    {
        Self::builder_with_connector(connector)
            .build()
            .expect("default build")
    }

    #[cfg(feature = "rustls")]
    #[allow(clippy::expect_used)]
    /// Create a client with rustls TLS using WebPKI root certificates and a specific connector.
    pub fn with_rustls_connector(connector: C) -> Self
    where
        M: EngineMode<R, C, crate::observer::NoopObserver>,
    {
        Self::builder_with_connector(connector)
            .tls(crate::tls::RustlsConnector::with_webpki_roots())
            .build()
            .expect("rustls build")
    }

    #[cfg(feature = "rustls-native-roots")]
    #[allow(clippy::expect_used)]
    /// Create a client with rustls TLS using native root certificates and a specific connector.
    pub fn with_native_roots_connector(connector: C) -> Self
    where
        M: EngineMode<R, C, crate::observer::NoopObserver>,
    {
        Self::builder_with_connector(connector)
            .tls(crate::tls::RustlsConnector::with_native_roots())
            .build()
            .expect("native-roots build")
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Create a client configured for HTTP/3 with rustls and a specific connector.
    pub fn with_http3_connector(connector: C) -> Result<Self, AioductError>
    where
        M: EngineMode<R, C, crate::observer::NoopObserver>,
    {
        Self::builder_with_connector(connector).http3(true).build()
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Create a client that upgrades to HTTP/3 via Alt-Svc discovery with a specific connector.
    pub fn with_alt_svc_h3_connector(connector: C) -> Result<Self, AioductError>
    where
        M: EngineMode<R, C, crate::observer::NoopObserver>,
    {
        Self::builder_with_connector(connector)
            .alt_svc_h3(true)
            .build()
    }
}

impl<R, C, O, M: ExecutionMode> HttpEngine<R, C, O, M> {
    /// Take a snapshot of connection pool statistics.
    pub fn pool_stats(&self) -> crate::pool::PoolStats {
        self.inner.pool_stats()
    }

    /// Returns the attached HTTP cache, if one was configured.
    pub fn cache(&self) -> Option<&HttpCache<AttachedClock>> {
        self.inner.core.cache.as_ref()
    }

    /// Returns the attached HSTS store, if one was configured.
    pub fn hsts(&self) -> Option<&crate::hsts::HstsStore<AttachedClock>> {
        self.inner.core.hsts.as_ref()
    }

    /// Returns the attached rate limiter, if one was configured.
    pub fn rate_limiter(&self) -> Option<&crate::throttle::RateLimiter<AttachedClock>> {
        self.inner.core.rate_limiter.as_ref()
    }

    /// Returns the attached bandwidth limiter, if one was configured.
    pub fn bandwidth_limiter(&self) -> Option<&crate::bandwidth::BandwidthLimiter<AttachedClock>> {
        self.inner.core.bandwidth_limiter.as_ref()
    }

    /// Start a parallel chunk download for the given URL.
    pub fn chunk_download(&self, url: &str) -> crate::chunk_download::ChunkDownload<R, C, O, M>
    where
        C: Clone,
    {
        crate::chunk_download::ChunkDownload::new(self.clone(), url.to_owned())
    }

    fn resolve_url(&self, uri: &str) -> Result<(Uri, Option<String>), AioductError> {
        resolve_request_url(self.inner.core.base_url.as_deref(), uri)
    }
}

impl<R: RuntimeCompletion, C, O, M: ExecutionMode> HttpEngine<R, C, O, M> {
    /// Resolve a hostname to all socket addresses using the configured DNS resolver.
    ///
    /// Returns every address the resolver provides. This enables service discovery
    /// and custom load-balancing: resolve once, select an address with your
    /// strategy (round-robin, least-connections, consistent hashing), then send the
    /// request to the chosen address via
    /// [`crate::RequestBuilder::force_addr`].
    ///
    /// For a host that is already an IP literal, this returns a single-element vec
    /// without consulting any resolver.
    pub async fn resolve_all(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<std::net::SocketAddr>, AioductError> {
        self.inner
            .core
            .resolve_all_authority_raw::<R>(host, port)
            .await
    }
}

impl<R, C, O: crate::observer::Observer, M: ExecutionMode> HttpEngine<R, C, O, M> {
    /// Start a GET request to the given URL.
    pub fn get(
        &self,
        uri: &str,
    ) -> Result<crate::request::RequestBuilder<'_, R, C, O, M>, AioductError> {
        let (uri, fragment) = self.resolve_url(uri)?;
        Ok(crate::request::RequestBuilder::new(
            self,
            http::Method::GET,
            uri,
            fragment,
        ))
    }

    /// Start a HEAD request to the given URL.
    pub fn head(
        &self,
        uri: &str,
    ) -> Result<crate::request::RequestBuilder<'_, R, C, O, M>, AioductError> {
        let (uri, fragment) = self.resolve_url(uri)?;
        Ok(crate::request::RequestBuilder::new(
            self,
            http::Method::HEAD,
            uri,
            fragment,
        ))
    }

    /// Start a POST request to the given URL.
    pub fn post(
        &self,
        uri: &str,
    ) -> Result<crate::request::RequestBuilder<'_, R, C, O, M>, AioductError> {
        let (uri, fragment) = self.resolve_url(uri)?;
        Ok(crate::request::RequestBuilder::new(
            self,
            http::Method::POST,
            uri,
            fragment,
        ))
    }

    /// Start a PUT request to the given URL.
    pub fn put(
        &self,
        uri: &str,
    ) -> Result<crate::request::RequestBuilder<'_, R, C, O, M>, AioductError> {
        let (uri, fragment) = self.resolve_url(uri)?;
        Ok(crate::request::RequestBuilder::new(
            self,
            http::Method::PUT,
            uri,
            fragment,
        ))
    }

    /// Start a PATCH request to the given URL.
    pub fn patch(
        &self,
        uri: &str,
    ) -> Result<crate::request::RequestBuilder<'_, R, C, O, M>, AioductError> {
        let (uri, fragment) = self.resolve_url(uri)?;
        Ok(crate::request::RequestBuilder::new(
            self,
            http::Method::PATCH,
            uri,
            fragment,
        ))
    }

    /// Start a DELETE request to the given URL.
    pub fn delete(
        &self,
        uri: &str,
    ) -> Result<crate::request::RequestBuilder<'_, R, C, O, M>, AioductError> {
        let (uri, fragment) = self.resolve_url(uri)?;
        Ok(crate::request::RequestBuilder::new(
            self,
            http::Method::DELETE,
            uri,
            fragment,
        ))
    }

    /// Start a request with the given method and URL.
    pub fn request(
        &self,
        method: http::Method,
        uri: &str,
    ) -> Result<crate::request::RequestBuilder<'_, R, C, O, M>, AioductError> {
        let (uri, fragment) = self.resolve_url(uri)?;
        Ok(crate::request::RequestBuilder::new(
            self, method, uri, fragment,
        ))
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) fn is_uri_proxied_for(
    proxy: Option<&ProxySettings>,
    proxy_chain: Option<&ProxyChain>,
    uri: &http::Uri,
) -> bool {
    if proxy_chain.is_some() {
        return true;
    }
    let Some(settings) = proxy else {
        return false;
    };
    // Fail closed: if proxy policy validation fails, treat as proxied so
    // direct QUIC never bypasses a broken proxy configuration.
    settings.selects_proxy_for(uri).unwrap_or(true)
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) fn alt_svc_target_is_direct_for(
    proxy: Option<&ProxySettings>,
    proxy_chain: Option<&ProxyChain>,
    original_uri: &http::Uri,
    origin_host: &str,
    alt_host: Option<&str>,
    alt_port: u16,
) -> bool {
    if proxy_chain.is_none() && proxy.is_none() {
        return true;
    }
    let host = alt_host.unwrap_or(origin_host);
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{alt_port}")
    } else {
        format!("{host}:{alt_port}")
    };
    let path_and_query = original_uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let Ok(alt_uri) = http::Uri::builder()
        .scheme("https")
        .authority(authority.as_str())
        .path_and_query(path_and_query)
        .build()
    else {
        return false;
    };
    !is_uri_proxied_for(proxy, proxy_chain, &alt_uri)
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B> HttpEngineCore<B> {
    pub(crate) fn alt_svc_target_is_direct(
        &self,
        original_uri: &http::Uri,
        origin_host: &str,
        alt_host: Option<&str>,
        alt_port: u16,
    ) -> bool {
        alt_svc_target_is_direct_for(
            self.proxy.as_ref(),
            self.proxy_chain.as_ref(),
            original_uri,
            origin_host,
            alt_host,
            alt_port,
        )
    }
}

impl<R, C, O: crate::observer::Observer> HttpEngine<R, C, O, SendMode> {
    /// Forward an incoming HTTP request to an upstream server on a [`SendMode`] runtime.
    pub fn forward<B>(
        &self,
        request: http::Request<B>,
    ) -> crate::forward::ForwardBuilder<'_, R, C, B, O, SendMode>
    where
        B: http_body::Body<Data = bytes::Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        crate::forward::ForwardBuilder::new(self, request)
    }
}

impl<R, C, O: crate::observer::Observer> HttpEngine<R, C, O, LocalMode> {
    /// Forward an incoming HTTP request to an upstream server on a [`LocalMode`] runtime.
    pub fn forward<B>(
        &self,
        request: http::Request<B>,
    ) -> crate::forward::ForwardBuilder<'_, R, C, B, O, LocalMode>
    where
        B: http_body::Body<Data = bytes::Bytes> + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        crate::forward::ForwardBuilder::new(self, request)
    }
}

/// Internal type aliases preserving concise signatures across internal Send/Local tests.
#[cfg(test)]
pub(crate) type HttpEngineSend<R, C, O = crate::observer::NoopObserver> =
    HttpEngine<R, C, O, SendMode>;
#[cfg(all(test, feature = "compio"))]
pub(crate) type HttpEngineLocal<R, C, O = crate::observer::NoopObserver> =
    HttpEngine<R, C, O, LocalMode>;

// ── Shared free functions ────────────────────────────────────────────────────

pub(super) fn precompute_default_headers(
    default_headers: HeaderMap,
    accept_encoding_header: Option<&http::HeaderValue>,
) -> (Arc<HeaderMap>, Arc<HeaderMap>, bool) {
    let has_framing = default_headers.contains_key(http::header::TRANSFER_ENCODING)
        || default_headers.contains_key(http::header::CONTENT_LENGTH);
    let default_headers = Arc::new(default_headers);
    let with_accept_encoding = match accept_encoding_header {
        Some(value)
            if !default_headers.contains_key(http::header::RANGE)
                && !default_headers.contains_key(http::header::ACCEPT_ENCODING) =>
        {
            let mut merged = (*default_headers).clone();
            merged.insert(http::header::ACCEPT_ENCODING, value.clone());
            Arc::new(merged)
        }
        _ => Arc::clone(&default_headers),
    };
    (default_headers, with_accept_encoding, has_framing)
}

/// Extract the URL fragment from a raw URL string.
///
/// Uses `url::Url` because `http::Uri` strips fragments per RFC 7230.
/// Returns `None` if parsing fails or the URL has no fragment.
pub(crate) fn extract_fragment(raw_url: &str) -> Option<String> {
    if !raw_url.as_bytes().contains(&b'#') {
        return None;
    }
    url::Url::parse(raw_url)
        .ok()
        .and_then(|u| u.fragment().map(|f| f.to_owned()))
}

/// Resolve a request input URL against an optional client base URL.
///
/// When `base` is `None`, the input is parsed as an absolute URL (existing
/// behavior). When `base` is `Some`, the input is resolved against it per
/// RFC 3986: a relative reference (`users`, `/users`, `?q=1`) resolves against
/// the base, while an absolute URL (with scheme and authority) overrides it.
///
/// When a base is set, the resolved URL is validated: its scheme must be
/// `http` or `https` and it must have a host. This rejects an absolute request
/// override like `get("ftp://host/path")` that would otherwise be dispatched as
/// cleartext HTTP. The no-base path is left unchanged.
///
/// Returns the resolved [`Uri`] and the fragment (preserved separately because
/// `http::Uri` strips fragments per RFC 7230).
pub(crate) fn resolve_request_url(
    base: Option<&url::Url>,
    input: &str,
) -> Result<(Uri, Option<String>), AioductError> {
    match base {
        Some(base) => {
            let resolved = base
                .join(input)
                .map_err(|e| AioductError::InvalidUrl(format!("{e}")))?;
            if !matches!(resolved.scheme(), "http" | "https") {
                return Err(AioductError::InvalidUrl(format!(
                    "request URL scheme must be http or https, got `{}`",
                    resolved.scheme()
                )));
            }
            if resolved.host_str().is_none_or(|h| h.is_empty()) {
                return Err(AioductError::InvalidUrl(
                    "request URL must include a host".into(),
                ));
            }
            let fragment = resolved.fragment().map(|f| f.to_owned());
            let uri: Uri = resolved
                .as_str()
                .parse()
                .map_err(|e| AioductError::InvalidUrl(format!("{e}")))?;
            Ok((uri, fragment))
        }
        None => {
            let fragment = extract_fragment(input);
            let uri: Uri = input
                .parse()
                .map_err(|e| AioductError::InvalidUrl(format!("{e}")))?;
            Ok((uri, fragment))
        }
    }
}

fn resolve_redirect(
    base: &Uri,
    location: &str,
    original_fragment: Option<&str>,
) -> Result<(Uri, Option<String>), AioductError> {
    crate::redirect::resolve_redirect(base, location, original_fragment)
}

fn boxed_response_from_bytes<M: ExecutionMode>(
    status: StatusCode,
    headers: &HeaderMap,
    body: Bytes,
) -> http::Response<M::BoxBody> {
    let mut builder = http::Response::builder().status(status);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    // SAFETY: the builder uses a valid status code and headers that were
    // already validated when the response was originally built.
    #[allow(clippy::expect_used)]
    builder
        .body(M::full_body(body))
        .expect("response builder with valid status cannot fail")
}

#[cfg(test)]
mod tests;
