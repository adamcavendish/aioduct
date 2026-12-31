mod mode_setters;
mod setters;
#[cfg(test)]
mod tests;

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
use crate::bandwidth::BandwidthLimiter;
use crate::cache::{CacheConfig, CacheStore, HttpCache};
use crate::client_side_load_balancing::ClientSideLoadBalancingConfig;
use crate::clock::{LazyMonoClock, SystemClock};
use crate::cookie::CookieJar;
use crate::error::AioductError;
use crate::h2c_probe::H2cProbeCache;
use crate::hsts::HstsStore;
use crate::http2::Http2Config;
use crate::mode::{EngineMode, ExecutionMode, LocalMode, SendMode};
use crate::observer::Observer;
use crate::pool::ConnectionPool;
use crate::proxy::{ProxyChain, ProxySettings};
use crate::redirect::RedirectPolicy;
use crate::retry::RetryConfig;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
use crate::runtime::system_resolver;
use crate::runtime::{
    EndpointAnswers, EndpointPlan, LocalEndpointAnswers, Resolve, RuntimeCompletion, RuntimeLocal,
    RuntimePoll, StaticResolver,
};
use crate::throttle::RateLimiter;
#[cfg(feature = "rustls")]
use crate::tls::TlsVersion;

use super::discovery::Discovery;
use super::{DEFAULT_USER_AGENT, HttpEngine, HttpEngineCore, precompute_default_headers};

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) struct H3BuildInputs<'a> {
    enabled: bool,
    tls: Option<&'a crate::tls::RustlsConnector>,
    local_address: Option<IpAddr>,
    #[cfg(target_os = "linux")]
    interface: Option<&'a str>,
    has_max_connections_per_key: bool,
    h3_config: Option<&'a crate::http3::Http3Config>,
    h3_udp_socket_factory: Option<Arc<dyn crate::H3UdpSocketFactory>>,
}

/// Mode-specific assembly hooks used by [`HttpEngineBuilder::build_inner`].
pub(crate) trait BuildEngineMode<R: RuntimeCompletion>: ExecutionMode {
    fn start_reaper() -> fn(&ConnectionPool<Self::BoxBody>);

    fn drive_endpoint_plan(plan: EndpointPlan) -> Self::DiscoveryAnswers;

    #[cfg(unix)]
    fn resolve_unix_socket(unix_socket: Option<PathBuf>) -> Option<PathBuf>;

    fn resolve_connection_coalescing(enabled: bool) -> bool;

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn validate_h3_zero_rtt(h3_zero_rtt: bool) -> Result<(), AioductError>;

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn build_h3_endpoint(
        inputs: H3BuildInputs<'_>,
    ) -> Result<Option<Self::H3Endpoints>, AioductError>;

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn resolve_prefer_h3(prefer_h3: bool) -> bool;
}

impl<R: RuntimePoll> BuildEngineMode<R> for SendMode {
    #[inline]
    fn start_reaper() -> fn(&ConnectionPool<Self::BoxBody>) {
        ConnectionPool::ensure_reaper::<R>
    }

    fn drive_endpoint_plan(plan: EndpointPlan) -> Self::DiscoveryAnswers {
        Box::pin(plan.drive::<R>()) as EndpointAnswers
    }

    #[cfg(unix)]
    #[inline]
    fn resolve_unix_socket(unix_socket: Option<PathBuf>) -> Option<PathBuf> {
        unix_socket
    }

    #[inline]
    fn resolve_connection_coalescing(enabled: bool) -> bool {
        enabled
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn validate_h3_zero_rtt(h3_zero_rtt: bool) -> Result<(), AioductError> {
        if h3_zero_rtt {
            return Err(AioductError::Unsupported(
                "HTTP/3 0-RTT is not supported: peer settings and early-data rejection cannot yet be validated"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn build_h3_endpoint(
        inputs: H3BuildInputs<'_>,
    ) -> Result<Option<crate::h3_transport::Endpoints>, AioductError> {
        if !inputs.enabled {
            return Ok(None);
        }
        let tls = inputs
            .tls
            .ok_or_else(|| AioductError::Tls(crate::tls::TlsError::ConnectorNotConfigured))?;
        let bind = crate::h3_transport::UdpBindOptions::from_local(inputs.local_address);
        #[cfg(target_os = "linux")]
        let bind = bind.with_interface(inputs.interface);
        Ok(Some(crate::h3_transport::Endpoints::new_with::<R>(
            tls.config().clone(),
            bind,
            inputs.has_max_connections_per_key,
            inputs.h3_config,
            inputs.h3_udp_socket_factory,
        )?))
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[inline]
    fn resolve_prefer_h3(prefer_h3: bool) -> bool {
        prefer_h3
    }
}

impl<R: RuntimeLocal> BuildEngineMode<R> for LocalMode {
    #[inline]
    fn start_reaper() -> fn(&ConnectionPool<Self::BoxBody>) {
        ConnectionPool::ensure_reaper_local::<R>
    }

    fn drive_endpoint_plan(plan: EndpointPlan) -> Self::DiscoveryAnswers {
        Box::pin(plan.drive::<R>()) as LocalEndpointAnswers
    }

    #[cfg(unix)]
    #[inline]
    fn resolve_unix_socket(_unix_socket: Option<PathBuf>) -> Option<PathBuf> {
        None
    }

    #[inline]
    fn resolve_connection_coalescing(_enabled: bool) -> bool {
        false
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[inline]
    fn validate_h3_zero_rtt(_h3_zero_rtt: bool) -> Result<(), AioductError> {
        Ok(())
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[inline]
    fn build_h3_endpoint(
        _inputs: H3BuildInputs<'_>,
    ) -> Result<Option<Self::H3Endpoints>, AioductError> {
        Ok(None)
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[inline]
    fn resolve_prefer_h3(_prefer_h3: bool) -> bool {
        false
    }
}

pub(super) enum CacheOption<R> {
    Default,
    Config(CacheConfig),
    Store(Box<dyn CacheStore>),
    Runtime(HttpCache<R>),
    System(HttpCache<SystemClock>),
}

pub(super) enum HstsOption<R> {
    Default,
    Runtime(HstsStore<R>),
    System(HstsStore<SystemClock>),
}

pub(super) enum RateLimitOption<R> {
    PerSec(u64),
    Runtime(RateLimiter<R>),
    System(RateLimiter<SystemClock>),
}

pub(super) enum BandwidthOption<R> {
    BytesPerSec(u64),
    Runtime(BandwidthLimiter<R>),
    System(BandwidthLimiter<SystemClock>),
}

pub(super) enum ResolverOption<R> {
    Custom(Arc<dyn Resolve>, PhantomData<fn(R) -> R>),
    #[cfg(feature = "dns")]
    DnsConfig(Box<crate::dns::DnsConfig>),
    #[cfg(feature = "dns")]
    DnsSystem(crate::dns::system_conf::reloader::SystemConfig),
    #[cfg(feature = "dns")]
    DnsRuntime(crate::dns::DnsResolver<R>),
}

/// Builder for configuring an [`HttpEngine`](super::HttpEngine).
#[must_use = "a HttpEngineBuilder does nothing unless you call `.build()`"]
pub struct HttpEngineBuilder<R, C, O = crate::observer::NoopObserver, M: ExecutionMode = SendMode> {
    connector: C,
    base_url: Option<Arc<url::Url>>,
    address_family: crate::address_family::AddressFamily,
    pool_idle_timeout: Duration,
    pool_max_lifetime: Option<Duration>,
    pool_max_idle_connections_per_key: usize,
    pool_wait_timeout: Option<Duration>,
    pool_http2_expand_to: usize,
    pool_max_waiters: usize,
    pool_max_connections_per_key: Option<NonZeroUsize>,
    pool_max_in_flight_requests_per_connection: Option<usize>,
    no_connection_reuse: bool,
    tcp_fast_open: bool,
    redirect_policy: RedirectPolicy,
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    tcp_keepalive: Option<Duration>,
    tcp_keepalive_interval: Option<Duration>,
    tcp_keepalive_retries: Option<u32>,
    local_address: Option<IpAddr>,
    #[cfg(target_os = "linux")]
    interface: Option<String>,
    #[cfg(unix)]
    unix_socket: Option<PathBuf>,
    https_only: bool,
    https_service_binding: bool,
    referer: bool,
    accept_encoding: crate::decompress::AcceptEncoding,
    default_headers: HeaderMap,
    retry: Option<RetryConfig>,
    cookie_jar: Option<CookieJar>,
    proxy: Option<ProxySettings>,
    proxy_chain: Option<ProxyChain>,
    client_side_load_balancing: Option<ClientSideLoadBalancingConfig>,
    resolver: Option<ResolverOption<R>>,
    static_resolves: Option<std::collections::HashMap<String, Vec<std::net::SocketAddr>>>,
    auto_tune: Option<AutoTuneConfig>,
    http2: Option<Http2Config>,
    netrc: Option<crate::netrc::Netrc>,
    rate_limiter: Option<RateLimitOption<R>>,
    bandwidth_limiter: Option<BandwidthOption<R>>,
    digest_auth: Option<crate::digest_auth::DigestAuth>,
    message_signature: Option<crate::message_signatures::AutomaticMessageSignature>,
    automatic_content_digest: bool,
    cache: Option<CacheOption<R>>,
    hsts: Option<HstsOption<R>>,
    adaptive_h2c: bool,
    h2c_probe_ttl: Option<Duration>,
    connection_coalescing: bool,
    sensitive_headers: HashSet<HeaderName>,
    observer: O,
    #[cfg(feature = "tower")]
    tower_connector: Option<M::TowerConnectorSlot>,
    #[cfg(feature = "rustls")]
    tls: Option<Arc<crate::tls::RustlsConnector>>,
    #[cfg(feature = "rustls")]
    min_tls_version: Option<TlsVersion>,
    #[cfg(feature = "rustls")]
    max_tls_version: Option<TlsVersion>,
    #[cfg(feature = "rustls")]
    tls_sni: Option<bool>,
    #[cfg(feature = "rustls")]
    extra_root_certs: Vec<crate::tls::Certificate>,
    #[cfg(feature = "rustls")]
    client_identity: Option<crate::tls::Identity>,
    #[cfg(feature = "rustls")]
    crls: Vec<crate::tls::CertificateRevocationList>,
    #[cfg(feature = "rustls")]
    danger_accept_invalid_hostnames: bool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    h3_enabled: bool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    alt_svc_h3_enabled: bool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    prefer_h3: bool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    h3_zero_rtt: bool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    h3_config: Option<crate::http3::Http3Config>,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    h3_udp_socket_factory: Option<Arc<dyn crate::H3UdpSocketFactory>>,
    builder_error: Option<AioductError>,
    _phantom: PhantomData<(R, C, M::ModeMarker)>,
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
            https_service_binding: true,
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
            adaptive_h2c: false,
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
            alt_svc_h3_enabled: false,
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
    fn build_resolver(&mut self) -> Result<Option<Arc<dyn Resolve>>, AioductError>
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

        let configured_resolver: Option<Arc<dyn Resolve>> = match self.resolver.take() {
            None => None,
            Some(ResolverOption::Custom(resolver, _)) => Some(resolver),
            #[cfg(feature = "dns")]
            Some(ResolverOption::DnsConfig(config)) => Some(
                crate::dns::DnsResolver::<R>::from_config_for_runtime_internal(*config)
                    .into_attached_resolver(),
            ),
            #[cfg(feature = "dns")]
            Some(ResolverOption::DnsSystem(system_config)) => Some(
                crate::dns::DnsResolver::<R>::from_system_config_for_runtime_internal(
                    system_config,
                )
                .into_attached_resolver(),
            ),
            #[cfg(feature = "dns")]
            Some(ResolverOption::DnsRuntime(resolver)) => Some(resolver.into_attached_resolver()),
        };
        let fallback = configured_resolver.or_else(R::default_resolver);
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

    fn pool_exchange_limit(&self) -> Result<Option<NonZeroUsize>, AioductError> {
        self.pool_max_in_flight_requests_per_connection
            .map(|max| {
                NonZeroUsize::new(max).ok_or(AioductError::ZeroLimit {
                    field: "pool_max_in_flight_requests_per_connection",
                })
            })
            .transpose()
    }

    fn build_pool(
        &self,
        clock: LazyMonoClock,
        start_reaper: fn(&ConnectionPool<M::BoxBody>),
    ) -> Result<ConnectionPool<M::BoxBody>, AioductError>
    where
        R: RuntimeCompletion,
    {
        let exchange_limit = self.pool_exchange_limit()?;
        let pool = if self.no_connection_reuse {
            ConnectionPool::from_lazy_clock(clock).without_connection_reuse()
        } else {
            let pool = ConnectionPool::from_lazy_clock(clock)
                .with_max_idle_per_host(self.pool_max_idle_connections_per_key)
                .with_idle_timeout(self.pool_idle_timeout);
            if let Some(max_lifetime) = self.pool_max_lifetime {
                pool.with_max_lifetime(max_lifetime)
            } else {
                pool
            }
        };
        pool.with_max_active_streams_per_connection(exchange_limit)
            .with_max_active_per_host(self.pool_max_connections_per_key)
            .with_tcp_wait(
                self.pool_wait_timeout,
                self.pool_http2_expand_to,
                self.pool_max_waiters,
                start_reaper,
            )
    }

    #[cfg(feature = "rustls")]
    fn build_tls(&mut self) -> Result<Option<Arc<crate::tls::RustlsConnector>>, AioductError> {
        let has_version_constraints =
            self.min_tls_version.is_some() || self.max_tls_version.is_some();
        let has_extra_config = !self.extra_root_certs.is_empty() || self.client_identity.is_some();
        let has_crls = !self.crls.is_empty();
        let needs_configured =
            has_crls || self.danger_accept_invalid_hostnames || !self.extra_root_certs.is_empty();
        let has_tls_modifiers = needs_configured || has_extra_config || has_version_constraints;

        if self.tls.is_some() && has_tls_modifiers {
            return Err(AioductError::InvalidConfig {
                field: "tls",
                message:
                    "cannot combine a custom `.tls(...)` connector with TLS builder modifiers \
                          (min_tls_version, max_tls_version, add_root_certificates, identity, \
                          add_crls, danger_accept_invalid_hostnames); configure them on the custom \
                          RustlsConnector or omit `.tls(...)`"
                        .to_owned(),
            });
        }

        let mut connector = if self.tls.is_some() {
            self.tls.take()
        } else if has_tls_modifiers {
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
                    root_store.add(cert.der.clone()).map_err(|error| {
                        AioductError::Tls(crate::tls::TlsError::InvalidConfig {
                            message: error.to_string(),
                        })
                    })?;
                }
                let crls: Vec<_> = std::mem::take(&mut self.crls)
                    .into_iter()
                    .map(|c| c.der)
                    .collect();
                let identity = self.client_identity.take().map(|id| (id.certs, id.key));
                Some(Arc::new(crate::tls::RustlsConnector::build_configured(
                    root_store,
                    &versions,
                    crls,
                    self.danger_accept_invalid_hostnames,
                    identity,
                )?))
            } else if let Some(identity) = self.client_identity.take() {
                Some(Arc::new(
                    crate::tls::RustlsConnector::with_identity_versioned(
                        &self.extra_root_certs,
                        identity,
                        &versions,
                    )?,
                ))
            } else {
                Some(Arc::new(
                    crate::tls::RustlsConnector::with_webpki_roots_versioned(&versions),
                ))
            }
        } else {
            Some(Arc::new(crate::tls::RustlsConnector::with_webpki_roots()))
        };

        if let Some(enable_sni) = self.tls_sni {
            let c = connector
                .get_or_insert_with(|| Arc::new(crate::tls::RustlsConnector::with_webpki_roots()));
            Arc::make_mut(c).config_mut().enable_sni = enable_sni;
        }

        Ok(connector)
    }

    /// Replace the request-level observer used by subsequently built clients.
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
            https_service_binding: self.https_service_binding,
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
            adaptive_h2c: self.adaptive_h2c,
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
            alt_svc_h3_enabled: self.alt_svc_h3_enabled,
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
    pub fn build(self) -> Result<HttpEngine<R, C, O, M>, AioductError>
    where
        M: EngineMode<R, C, O>,
    {
        M::build_engine(self)
    }

    pub(crate) fn build_inner(mut self) -> Result<HttpEngine<R, C, O, M>, AioductError>
    where
        R: RuntimeCompletion,
        O: Observer,
        M: BuildEngineMode<R>,
    {
        if let Some(error) = self.builder_error.take() {
            return Err(error);
        }
        #[cfg(target_os = "linux")]
        if let Some(iface) = &self.interface
            && (iface.is_empty() || iface.as_bytes().contains(&0))
        {
            return Err(AioductError::InvalidConfig {
                field: "interface",
                message: "network interface name must be non-empty and must not contain NUL bytes"
                    .to_owned(),
            });
        }
        if let Some(http2) = &self.http2 {
            http2.validate()?;
        }
        #[cfg(all(feature = "http3", feature = "rustls"))]
        {
            if let Some(h3_config) = &self.h3_config {
                h3_config.validate()?;
            }
            M::validate_h3_zero_rtt(self.h3_zero_rtt)?;
        }
        #[cfg(unix)]
        {
            self.unix_socket = M::resolve_unix_socket(self.unix_socket.take());
        }

        let rate_limiter = match self.rate_limiter.take() {
            None => None,
            Some(RateLimitOption::PerSec(n)) => {
                if n == 0 {
                    return Err(AioductError::ZeroLimit {
                        field: "max_requests_per_sec",
                    });
                }
                let one_sec = Duration::from_secs(1);
                if one_sec.as_nanos() < u128::from(n) {
                    return Err(AioductError::InvalidConfig {
                        field: "max_requests_per_sec",
                        message: "must be at most 1_000_000_000 (1 request per nanosecond)"
                            .to_owned(),
                    });
                }
                Some(RateLimiter::for_runtime::<R>(n, one_sec)?.into_attached())
            }
            Some(RateLimitOption::Runtime(limiter)) => Some(limiter.into_attached()),
            Some(RateLimitOption::System(limiter)) => Some(limiter.into_attached()),
        };

        let bandwidth_limiter = match self.bandwidth_limiter.take() {
            None => None,
            Some(BandwidthOption::BytesPerSec(bps)) => {
                if bps == 0 {
                    return Err(AioductError::ZeroLimit {
                        field: "max_download_speed",
                    });
                }
                Some(BandwidthLimiter::for_runtime::<R>(bps)?.into_attached())
            }
            Some(BandwidthOption::Runtime(limiter)) => Some(limiter.into_attached()),
            Some(BandwidthOption::System(limiter)) => Some(limiter.into_attached()),
        };

        let cache = match self.cache.take() {
            None => None,
            Some(CacheOption::Default) => Some(HttpCache::for_runtime::<R>().into_attached()),
            Some(CacheOption::Config(config)) => Some(
                HttpCache::builder()
                    .in_memory_config(config)
                    .build_for_runtime::<R>()
                    .into_attached(),
            ),
            Some(CacheOption::Store(store)) => {
                Some(HttpCache::from_boxed_store_for_runtime::<R>(store).into_attached())
            }
            Some(CacheOption::Runtime(cache)) => Some(cache.into_attached()),
            Some(CacheOption::System(cache)) => Some(cache.into_attached()),
        };

        let hsts = match self.hsts.take() {
            None => None,
            Some(HstsOption::Default) => Some(HstsStore::for_runtime::<R>().into_attached()),
            Some(HstsOption::Runtime(store)) => Some(store.into_attached()),
            Some(HstsOption::System(store)) => Some(store.into_attached()),
        };

        let resolver = self.build_resolver()?;
        let clock = LazyMonoClock::for_runtime::<R>();
        let pool = self.build_pool(clock.clone(), M::start_reaper())?;

        #[cfg(feature = "rustls")]
        let tls = self.build_tls()?;

        #[cfg(all(feature = "http3", feature = "rustls"))]
        if self.alt_svc_h3_enabled
            && !tls
                .as_deref()
                .is_some_and(|connector| connector.config().enable_sni)
        {
            //= references/rfc/rfc7838.txt#section-2.3
            //# A client MUST NOT use a TLS-based alternative service unless the
            //# client supports TLS Server Name Indication (SNI).
            return Err(AioductError::InvalidConfig {
                field: "tls_sni",
                message:
                    "HTTP/3 Alt-Svc requires TLS Server Name Indication (SNI) per RFC 7838 §2.3"
                        .to_owned(),
            });
        }

        #[cfg(all(feature = "http3", feature = "rustls"))]
        let h3_endpoint = M::build_h3_endpoint(H3BuildInputs {
            enabled: self.h3_enabled,
            tls: tls.as_deref(),
            local_address: self.local_address,
            #[cfg(target_os = "linux")]
            interface: self.interface.as_deref(),
            has_max_connections_per_key: self.pool_max_connections_per_key.is_some(),
            h3_config: self.h3_config.as_ref(),
            h3_udp_socket_factory: self.h3_udp_socket_factory,
        })?;

        let accept_encoding_header = self.accept_encoding.header_value();
        let (default_headers, default_headers_with_accept_encoding, default_headers_has_framing) =
            precompute_default_headers(self.default_headers, accept_encoding_header.as_ref());

        let discovery = self
            .client_side_load_balancing
            .map(|config| Discovery::new(clock.clone(), config, M::drive_endpoint_plan))
            .map(Arc::new);
        let has_discovery = discovery.is_some();
        let timing_precision = self.observer.timing_precision();

        let h2c_probe_cache = self
            .h2c_probe_ttl
            .map(|ttl| H2cProbeCache::with_ttl_and_clock(ttl, clock.clone()))
            .unwrap_or_else(|| H2cProbeCache::new_with_clock(clock.clone()));

        Ok(HttpEngine {
            core: HttpEngineCore {
                clock,
                pool,
                wall_now: R::system_time,
                fill_random: crate::entropy::fill_os_random,
                base_url: self.base_url,
                address_family: self.address_family,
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
                https_service_binding: self.https_service_binding,
                referer: self.referer,
                no_connection_reuse: self.no_connection_reuse,
                tcp_fast_open: self.tcp_fast_open,
                accept_encoding_header,
                accept_encoding: self.accept_encoding,
                default_headers,
                default_headers_with_accept_encoding,
                default_headers_has_framing,
                retry: self.retry,
                cookie_jar: self.cookie_jar,
                proxy: self.proxy,
                proxy_chain: self.proxy_chain,
                client_side_load_balancing: has_discovery,
                resolver,
                auto_tune: self.auto_tune,
                http2: self.http2,
                netrc: self.netrc,
                rate_limiter,
                bandwidth_limiter,
                digest_auth: self.digest_auth,
                message_signature: self.message_signature,
                automatic_content_digest: self.automatic_content_digest,
                cache,
                hsts,
                adaptive_h2c: self.adaptive_h2c,
                h2c_probe_cache,
                connection_coalescing: M::resolve_connection_coalescing(self.connection_coalescing),
                sensitive_headers: self.sensitive_headers,
                #[cfg(feature = "rustls")]
                tls,
                #[cfg(all(feature = "http3", feature = "rustls"))]
                h3_enabled: h3_endpoint.is_some(),
                #[cfg(all(feature = "http3", feature = "rustls"))]
                prefer_h3: M::resolve_prefer_h3(self.prefer_h3),
                #[cfg(all(feature = "http3", feature = "rustls"))]
                alt_svc_cache: crate::alt_svc::AltSvcCache::new_with_clock(R::now),
            },
            discovery,
            h1_returns: Default::default(),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_endpoint,
            connector: self.connector,
            observer: Arc::new(self.observer),
            timing_precision,
            #[cfg(feature = "tower")]
            tower_connector: self.tower_connector,
            _phantom: PhantomData,
        })
    }
}

impl<R, C, O, M: ExecutionMode> std::fmt::Debug for HttpEngineBuilder<R, C, O, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpEngineBuilder").finish()
    }
}
