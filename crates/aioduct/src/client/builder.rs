use std::collections::HashSet;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::num::NonZeroUsize;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use http::header::{HeaderMap, HeaderName, HeaderValue, USER_AGENT};

use crate::auto_tune::AutoTuneConfig;
use crate::cache::HttpCache;
use crate::client_side_load_balancing::ClientSideLoadBalancingConfig;
use crate::cookie::CookieJar;
use crate::error::{AioductError, BuilderError};
use crate::http2::Http2Config;
use crate::mode::{EngineMode, ExecutionMode, SendMode};
use crate::proxy::{ProxyChain, ProxySettings};
use crate::redirect::RedirectPolicy;
use crate::retry::RetryConfig;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
use crate::runtime::system_resolver;
use crate::runtime::{Resolve, RuntimeCompletion, StaticResolver};
#[cfg(feature = "rustls")]
use crate::tls::TlsVersion;

use super::DEFAULT_USER_AGENT;

/// Builder for configuring an [`HttpEngine`](super::HttpEngine).
#[must_use = "a HttpEngineBuilder does nothing unless you call `.build()`"]
pub struct HttpEngineBuilder<R, C, O = crate::observer::NoopObserver, M: ExecutionMode = SendMode> {
    pub(super) connector: C,
    pub(super) base_url: Option<Arc<url::Url>>,
    pub(super) address_family: crate::address_family::AddressFamily,
    pub(super) pool_idle_timeout: Duration,
    pub(super) pool_max_lifetime: Option<Duration>,
    pub(super) pool_max_idle_connections_per_key: usize,
    pub(super) pool_wait_timeout: Option<Duration>,
    pub(super) pool_http2_expand_to: usize,
    pub(super) pool_max_waiters: usize,
    pub(super) pool_max_connections_per_key: Option<NonZeroUsize>,
    pub(super) pool_max_in_flight_requests_per_connection: Option<usize>,
    pub(super) no_connection_reuse: bool,
    pub(super) tcp_fast_open: bool,
    pub(super) redirect_policy: RedirectPolicy,
    pub(super) timeout: Option<Duration>,
    pub(super) connect_timeout: Option<Duration>,
    pub(super) read_timeout: Option<Duration>,
    pub(super) write_timeout: Option<Duration>,
    pub(super) tcp_keepalive: Option<Duration>,
    pub(super) tcp_keepalive_interval: Option<Duration>,
    pub(super) tcp_keepalive_retries: Option<u32>,
    pub(super) local_address: Option<IpAddr>,
    #[cfg(target_os = "linux")]
    pub(super) interface: Option<String>,
    #[cfg(unix)]
    pub(super) unix_socket: Option<PathBuf>,
    pub(super) https_only: bool,
    pub(super) referer: bool,
    pub(super) accept_encoding: crate::decompress::AcceptEncoding,
    pub(super) default_headers: HeaderMap,
    pub(super) retry: Option<RetryConfig>,
    pub(super) cookie_jar: Option<CookieJar>,
    pub(super) proxy: Option<ProxySettings>,
    pub(super) proxy_chain: Option<ProxyChain>,
    pub(super) client_side_load_balancing: Option<ClientSideLoadBalancingConfig>,
    pub(super) resolver: Option<Arc<dyn Resolve>>,
    pub(super) static_resolves:
        Option<std::collections::HashMap<String, Vec<std::net::SocketAddr>>>,
    pub(super) auto_tune: Option<AutoTuneConfig>,
    pub(super) http2: Option<Http2Config>,
    pub(super) netrc: Option<crate::netrc::Netrc>,
    pub(super) rate_limiter: Option<crate::throttle::RateLimiter>,
    pub(super) bandwidth_limiter: Option<crate::bandwidth::BandwidthLimiter>,
    pub(super) digest_auth: Option<crate::digest_auth::DigestAuth>,
    pub(super) message_signature: Option<crate::message_signatures::AutomaticMessageSignature>,
    pub(super) automatic_content_digest: bool,
    pub(super) cache: Option<HttpCache>,
    pub(super) hsts: Option<crate::hsts::HstsStore>,
    pub(super) h2c_probe_ttl: Option<Duration>,
    pub(super) connection_coalescing: bool,
    pub(super) sensitive_headers: HashSet<HeaderName>,
    pub(super) observer: O,
    #[cfg(feature = "tower")]
    pub(super) tower_connector: Option<M::TowerConnectorSlot>,
    #[cfg(feature = "rustls")]
    pub(super) tls: Option<Arc<crate::tls::RustlsConnector>>,
    #[cfg(feature = "rustls")]
    pub(super) min_tls_version: Option<TlsVersion>,
    #[cfg(feature = "rustls")]
    pub(super) max_tls_version: Option<TlsVersion>,
    #[cfg(feature = "rustls")]
    pub(super) tls_sni: Option<bool>,
    #[cfg(feature = "rustls")]
    pub(super) extra_root_certs: Vec<crate::tls::Certificate>,
    #[cfg(feature = "rustls")]
    pub(super) client_identity: Option<crate::tls::Identity>,
    #[cfg(feature = "rustls")]
    pub(super) crls: Vec<crate::tls::CertificateRevocationList>,
    #[cfg(feature = "rustls")]
    pub(super) danger_accept_invalid_hostnames: bool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) h3_enabled: bool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) prefer_h3: bool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) h3_zero_rtt: bool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) h3_config: Option<crate::http3::Http3Config>,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) h3_udp_socket_factory: Option<Arc<dyn crate::h3_transport::H3UdpSocketFactory>>,
    pub(super) builder_error: Option<BuilderError>,
    pub(super) _phantom: PhantomData<(R, C, M::ModeMarker)>,
}

impl<R, C, M: ExecutionMode> HttpEngineBuilder<R, C, crate::observer::NoopObserver, M> {
    /// Create a new builder with the given connector and default settings.
    pub fn new(connector: C) -> Self {
        let mut default_headers = HeaderMap::new();
        default_headers.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_USER_AGENT));

        Self {
            connector,
            base_url: None,
            address_family: crate::address_family::AddressFamily::Any,
            pool_idle_timeout: Duration::from_secs(90),
            pool_max_lifetime: None,
            pool_max_idle_connections_per_key: 10,
            pool_wait_timeout: None,
            pool_http2_expand_to: 1,
            pool_max_waiters: crate::pool::DEFAULT_MAX_WAITERS,
            pool_max_connections_per_key: None,
            pool_max_in_flight_requests_per_connection: None,
            no_connection_reuse: false,
            tcp_fast_open: false,
            redirect_policy: RedirectPolicy::default(),
            timeout: None,
            connect_timeout: None,
            read_timeout: None,
            write_timeout: None,
            tcp_keepalive: None,
            tcp_keepalive_interval: None,
            tcp_keepalive_retries: None,
            local_address: None,
            #[cfg(target_os = "linux")]
            interface: None,
            #[cfg(unix)]
            unix_socket: None,
            https_only: false,
            referer: false,
            accept_encoding: crate::decompress::AcceptEncoding::default(),
            default_headers,
            retry: None,
            cookie_jar: None,
            proxy: None,
            proxy_chain: None,
            client_side_load_balancing: None,
            resolver: None,
            static_resolves: None,
            auto_tune: None,
            http2: None,
            netrc: None,
            rate_limiter: None,
            bandwidth_limiter: None,
            digest_auth: None,
            message_signature: None,
            automatic_content_digest: false,
            cache: None,
            hsts: None,
            h2c_probe_ttl: None,
            connection_coalescing: true,
            sensitive_headers: HashSet::new(),
            observer: crate::observer::NoopObserver,
            #[cfg(feature = "tower")]
            tower_connector: None,
            #[cfg(feature = "rustls")]
            tls: None,
            #[cfg(feature = "rustls")]
            min_tls_version: None,
            #[cfg(feature = "rustls")]
            max_tls_version: None,
            #[cfg(feature = "rustls")]
            tls_sni: None,
            #[cfg(feature = "rustls")]
            extra_root_certs: Vec::new(),
            #[cfg(feature = "rustls")]
            client_identity: None,
            #[cfg(feature = "rustls")]
            crls: Vec::new(),
            #[cfg(feature = "rustls")]
            danger_accept_invalid_hostnames: false,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_enabled: false,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            prefer_h3: false,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_zero_rtt: false,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_config: None,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_udp_socket_factory: None,
            builder_error: None,
            _phantom: PhantomData,
        }
    }
}

impl<R, C, O, M: ExecutionMode> HttpEngineBuilder<R, C, O, M> {
    pub(super) fn build_resolver(&mut self) -> Result<Option<Arc<dyn Resolve>>, AioductError>
    where
        R: RuntimeCompletion,
    {
        if let Some(config) = &self.client_side_load_balancing {
            #[cfg(unix)]
            if self.unix_socket.is_some() {
                return Err(AioductError::Unsupported(
                    "client-side load balancing is unavailable over a Unix socket".into(),
                ));
            }
            config.validate(self.address_family, self.local_address)?;
        }

        let fallback = self.resolver.take().or_else(R::default_resolver);
        let resolver: Option<Arc<dyn Resolve>> =
            if let Some(overrides) = self.static_resolves.take() {
                let mut resolver = StaticResolver::new(fallback);
                for (host, addrs) in overrides {
                    resolver.add(host, addrs);
                }
                Some(Arc::new(resolver))
            } else {
                fallback
            };
        #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
        if self.client_side_load_balancing.is_some() {
            return Ok(resolver.map(system_resolver::for_client));
        }
        Ok(resolver)
    }

    pub(super) fn pool_exchange_limit(&self) -> Result<Option<NonZeroUsize>, AioductError> {
        self.pool_max_in_flight_requests_per_connection
            .map(|max| {
                NonZeroUsize::new(max).ok_or(AioductError::ZeroLimit {
                    field: "pool_max_in_flight_requests_per_connection",
                })
            })
            .transpose()
    }

    #[cfg(feature = "rustls")]
    pub(super) fn build_tls(
        &mut self,
    ) -> Result<Option<Arc<crate::tls::RustlsConnector>>, AioductError> {
        let has_version_constraints =
            self.min_tls_version.is_some() || self.max_tls_version.is_some();
        let has_extra_config = !self.extra_root_certs.is_empty() || self.client_identity.is_some();
        let has_crls = !self.crls.is_empty();
        let needs_configured = has_crls || self.danger_accept_invalid_hostnames;
        let needs_sni_update = self.tls_sni == Some(false);

        let mut connector = if self.tls.is_some()
            && !has_version_constraints
            && !has_extra_config
            && !needs_configured
        {
            self.tls.take()
        } else if needs_configured || has_extra_config || has_version_constraints {
            let versions: Vec<&'static rustls::SupportedProtocolVersion> =
                if has_version_constraints {
                    TlsVersion::filter_versions(self.min_tls_version, self.max_tls_version)?
                } else {
                    vec![&rustls::version::TLS12, &rustls::version::TLS13]
                };

            if needs_configured {
                let mut root_store = rustls::RootCertStore::from_iter(
                    webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                );
                for cert in &self.extra_root_certs {
                    // Caller-provided root certificate must be valid DER for TLS setup.
                    #[allow(clippy::expect_used)]
                    root_store
                        .add(cert.der.clone())
                        .expect("invalid extra root certificate");
                }
                let crls: Vec<_> = std::mem::take(&mut self.crls)
                    .into_iter()
                    .map(|c| c.der)
                    .collect();
                let identity = self.client_identity.take().map(|id| (id.certs, id.key));
                Some(Arc::new(
                    #[allow(clippy::expect_used)]
                    crate::tls::RustlsConnector::build_configured(
                        root_store,
                        &versions,
                        crls,
                        self.danger_accept_invalid_hostnames,
                        identity,
                    )
                    .expect("failed to build TLS configuration — check CRLs and client identity"),
                ))
            } else if let Some(identity) = self.client_identity.take() {
                Some(Arc::new(
                    #[allow(clippy::expect_used)]
                    crate::tls::RustlsConnector::with_identity_versioned(
                        &self.extra_root_certs,
                        identity,
                        &versions,
                    )
                    .expect(
                        "failed to build TLS configuration — check client identity (cert/key pair)",
                    ),
                ))
            } else if !self.extra_root_certs.is_empty() {
                Some(Arc::new(
                    crate::tls::RustlsConnector::with_extra_roots_versioned(
                        &self.extra_root_certs,
                        &versions,
                    ),
                ))
            } else {
                Some(Arc::new(
                    crate::tls::RustlsConnector::with_webpki_roots_versioned(&versions),
                ))
            }
        } else {
            Some(Arc::new(crate::tls::RustlsConnector::with_webpki_roots()))
        };

        if needs_sni_update {
            let c = connector
                .get_or_insert_with(|| Arc::new(crate::tls::RustlsConnector::with_webpki_roots()));
            Arc::make_mut(c).config_mut().enable_sni = false;
        }

        Ok(connector)
    }

    /// Replace the observer used by subsequently built clients. Native clients
    /// with client-side load balancing also consult [`crate::Observer::endpoint_interest`]
    /// once at build time.
    ///
    /// The observer type is selected at the builder boundary. It is not
    /// propagated into responses, body streams, SSE streams, or upgrades.
    pub fn observer<O2>(self, observer: O2) -> HttpEngineBuilder<R, C, O2, M> {
        HttpEngineBuilder {
            connector: self.connector,
            base_url: self.base_url,
            address_family: self.address_family,
            pool_idle_timeout: self.pool_idle_timeout,
            pool_max_lifetime: self.pool_max_lifetime,
            pool_max_idle_connections_per_key: self.pool_max_idle_connections_per_key,
            pool_wait_timeout: self.pool_wait_timeout,
            pool_http2_expand_to: self.pool_http2_expand_to,
            pool_max_waiters: self.pool_max_waiters,
            pool_max_connections_per_key: self.pool_max_connections_per_key,
            pool_max_in_flight_requests_per_connection: self
                .pool_max_in_flight_requests_per_connection,
            no_connection_reuse: self.no_connection_reuse,
            tcp_fast_open: self.tcp_fast_open,
            redirect_policy: self.redirect_policy,
            timeout: self.timeout,
            connect_timeout: self.connect_timeout,
            read_timeout: self.read_timeout,
            write_timeout: self.write_timeout,
            tcp_keepalive: self.tcp_keepalive,
            tcp_keepalive_interval: self.tcp_keepalive_interval,
            tcp_keepalive_retries: self.tcp_keepalive_retries,
            local_address: self.local_address,
            #[cfg(target_os = "linux")]
            interface: self.interface,
            #[cfg(unix)]
            unix_socket: self.unix_socket,
            https_only: self.https_only,
            referer: self.referer,
            accept_encoding: self.accept_encoding,
            default_headers: self.default_headers,
            retry: self.retry,
            cookie_jar: self.cookie_jar,
            proxy: self.proxy,
            proxy_chain: self.proxy_chain,
            client_side_load_balancing: self.client_side_load_balancing,
            resolver: self.resolver,
            static_resolves: self.static_resolves,
            auto_tune: self.auto_tune,
            http2: self.http2,
            netrc: self.netrc,
            rate_limiter: self.rate_limiter,
            bandwidth_limiter: self.bandwidth_limiter,
            digest_auth: self.digest_auth,
            message_signature: self.message_signature,
            automatic_content_digest: self.automatic_content_digest,
            cache: self.cache,
            hsts: self.hsts,
            h2c_probe_ttl: self.h2c_probe_ttl,
            connection_coalescing: self.connection_coalescing,
            sensitive_headers: self.sensitive_headers,
            observer,
            #[cfg(feature = "tower")]
            tower_connector: self.tower_connector,
            #[cfg(feature = "rustls")]
            tls: self.tls,
            #[cfg(feature = "rustls")]
            min_tls_version: self.min_tls_version,
            #[cfg(feature = "rustls")]
            max_tls_version: self.max_tls_version,
            #[cfg(feature = "rustls")]
            tls_sni: self.tls_sni,
            #[cfg(feature = "rustls")]
            extra_root_certs: self.extra_root_certs,
            #[cfg(feature = "rustls")]
            client_identity: self.client_identity,
            #[cfg(feature = "rustls")]
            crls: self.crls,
            #[cfg(feature = "rustls")]
            danger_accept_invalid_hostnames: self.danger_accept_invalid_hostnames,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_enabled: self.h3_enabled,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            prefer_h3: self.prefer_h3,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_zero_rtt: self.h3_zero_rtt,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_config: self.h3_config,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_udp_socket_factory: self.h3_udp_socket_factory,
            builder_error: self.builder_error,
            _phantom: PhantomData,
        }
    }
    /// Build the configured [`HttpEngine`](super::HttpEngine).
    pub fn build(self) -> Result<super::HttpEngine<R, C, O, M>, AioductError>
    where
        M: EngineMode<R, C, O>,
    {
        M::build_engine(self)
    }
}

impl<R, C, O, M: ExecutionMode> std::fmt::Debug for HttpEngineBuilder<R, C, O, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpEngineBuilder").finish()
    }
}
