use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use http::header::{HeaderMap, HeaderValue, USER_AGENT};

use crate::auto_tune::AutoTuneConfig;
use crate::client_side_load_balancing::ClientSideLoadBalancingConfig;
use crate::error::AioductError;
use crate::http2::Http2Config;
use crate::mode::ExecutionMode;
use crate::proxy::{ProxyConfig, ProxySettings};
use crate::redirect::RedirectPolicy;
use crate::retry::RetryConfig;
use crate::runtime::Resolve;
#[cfg(feature = "rustls")]
use crate::tls::TlsVersion;

use super::{
    BandwidthOption, CacheOption, HstsOption, HttpEngineBuilder, RateLimitOption, ResolverOption,
};

impl<R, C, O, M: ExecutionMode> HttpEngineBuilder<R, C, O, M> {
    /// Set a base URL that relative request URLs resolve against.
    ///
    /// When set, request URLs are resolved against this base per RFC 3986:
    /// - A relative reference (`"users"`, `"/users"`, `"?q=1"`) resolves against
    ///   the base. A trailing slash matters: base `"https://api.example.com/v1/"`
    ///   joined with `"users"` yields `"https://api.example.com/v1/users"`, while
    ///   base `"https://api.example.com/v1"` joined with `"users"` yields
    ///   `"https://api.example.com/users"`.
    /// - An absolute URL (with scheme and authority) overrides the base entirely.
    ///
    /// Returns an error if the base URL cannot be parsed, is not `http`/`https`,
    /// or has no authority (host).
    pub fn base_url(mut self, base: &str) -> Result<Self, AioductError> {
        if base.bytes().any(|b| b.is_ascii_control()) {
            return Err(AioductError::InvalidUrl(
                "base_url must not contain ASCII control characters".into(),
            ));
        }
        let parsed = url::Url::parse(base).map_err(|e| AioductError::InvalidUrl(format!("{e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(AioductError::InvalidUrl(format!(
                "base_url scheme must be http or https, got `{}`",
                parsed.scheme()
            )));
        }
        if parsed.host_str().is_none_or(|h| h.is_empty()) {
            return Err(AioductError::InvalidUrl(
                "base_url must include a host".into(),
            ));
        }
        self.inner.base_url = Some(parsed);
        Ok(self)
    }

    /// Opt in to client-side load balancing for all HTTP(S) origins addressed by name.
    ///
    /// Disabled by default. The last call replaces the entire policy.
    /// `build()` validates the final refresh intervals and
    /// bind settings. Building the client starts no discovery work.
    ///
    /// Direct native HTTP/1.1, HTTP/2 and HTTP/3 requests choose an eligible address
    /// with the fewest outstanding requests. Ties rotate among peers. The
    /// first request starts discovery, and client clones share the results.
    /// Custom resolvers must implement [`Resolve::resolve_endpoints`](crate::Resolve::resolve_endpoints).
    /// HTTP/3 still requires an enabled QUIC transport. Managed origins
    /// accept HTTP/3 upgrades only on their own host and effective port.
    /// IP literals use ordinary routing. A direct request with `force_addr`
    /// stays pinned until a cross-origin redirect clears the override.
    /// Proxy routes to named origins and Unix sockets are unsupported.
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio")]
    /// # fn main() -> Result<(), aioduct::AioductError> {
    /// use aioduct::{ClientSideLoadBalancingConfig, TokioClient};
    ///
    /// let client = TokioClient::builder()
    ///     .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// # #[cfg(not(feature = "tokio"))]
    /// # fn main() {}
    /// ```
    ///
    /// The option requires a configuration value.
    ///
    /// ```compile_fail,E0308
    /// # fn configure<R, C>(builder: aioduct::HttpEngineBuilder<R, C>) {
    /// let _ = builder.client_side_load_balancing(true);
    /// # }
    /// ```
    pub fn client_side_load_balancing(mut self, config: ClientSideLoadBalancingConfig) -> Self {
        self.inner.client_side_load_balancing = Some(config);
        self
    }

    /// Set the idle connection timeout (default: 90s).
    /// A zero timeout retires a connection as soon as it becomes idle.
    pub fn pool_idle_timeout(mut self, timeout: Duration) -> Self {
        self.inner.pool_idle_timeout = timeout;
        self
    }

    /// Set the maximum lifetime for pooled connections.
    ///
    /// Native connections age from the physical dial candidate's reservation,
    /// including connection setup. At expiry the pool stops granting new
    /// requests on that connection. The initiating request and any HTTP/2 or
    /// HTTP/3 requests already admitted can finish, even while waiting for
    /// the peer to allow another stream.
    pub fn pool_max_lifetime(mut self, lifetime: Duration) -> Self {
        self.inner.pool_max_lifetime = Some(lifetime);
        self
    }

    /// Maximum idle connections kept per lookup key (default 10).
    /// Zero disables idle retention. A ready sender can still pass directly to a waiter.
    pub fn pool_max_idle_connections_per_key(mut self, max: usize) -> Self {
        self.inner.pool_max_idle_connections_per_key = max;
        self
    }

    /// Maximum physical dial candidates and transports per capacity key.
    /// Each Happy Eyeballs candidate occupies a slot through disposal. The owner
    /// key is shared across negotiated protocol hints. Zero (the default) is unlimited.
    pub fn pool_max_connections_per_key(mut self, max: usize) -> Self {
        self.inner.pool_max_connections_per_key = NonZeroUsize::new(max);
        self
    }

    /// Allow up to `max` reusable HTTP/2 connections on a route, including the first.
    ///
    /// With [client-side load balancing](Self::client_side_load_balancing),
    /// this limit applies to each discovered address. The physical connection
    /// cap remains shared across the route.
    ///
    /// The default is one. For long-lived responses such as SSE, use
    /// `.pool_http2_expand_to(4)` to open another connection only when all
    /// existing connections have exhausted their local exchange budgets.
    /// Waiting for peer stream credit alone does not trigger expansion.
    /// A final value of zero makes
    /// `build()` return
    /// [`AioductError::ZeroLimit`](crate::AioductError::ZeroLimit).
    pub fn pool_http2_expand_to(mut self, max: usize) -> Self {
        self.inner.pool_http2_expand_to = max;
        self
    }

    /// Limit how long a request can wait for pool admission.
    ///
    /// By default, reusable HTTP/2 requests wait in FIFO order for negotiation,
    /// a local exchange or a dial slot, with no separate pool deadline. Set
    /// `Duration::ZERO` to fail immediately if none is available. A positive
    /// duration bounds this wait even without a physical connection cap.
    /// HTTP/1 and HTTP/3 queue only with both a physical cap and a positive wait.
    /// Request and connection deadlines still apply. This timer ends at admission.
    pub fn pool_connection_wait_timeout(mut self, timeout: Duration) -> Self {
        self.inner.pool_wait_timeout = Some(timeout);
        self
    }

    /// Maximum queued or assigned, unclaimed waiters across all pool keys.
    /// The default is 256. Zero disables queueing. This bound applies when
    /// pool waiting is enabled.
    pub fn pool_max_waiters(mut self, max: usize) -> Self {
        self.inner.pool_max_waiters = max;
        self
    }

    /// Maximum local exchanges per HTTP/2 or HTTP/3 connection, including the
    /// initiating request. The defaults are 256 for HTTP/2 and 1,024 for HTTP/3.
    /// An explicit limit applies to both protocols. Each HTTP/1 connection
    /// serves one exchange at a time.
    /// An H2 upload, response or tunnel can keep an exchange charged. An opened
    /// H3 stream stays charged until connection disposal, including after EOF.
    /// Once this budget is exhausted and all exchanges end, H3 retires the
    /// connection. A limit of one requires a new handshake for each request.
    ///
    /// A final value of zero makes `build()` return
    /// [`AioductError::ZeroLimit`](crate::AioductError::ZeroLimit).
    pub fn pool_max_in_flight_requests_per_connection(mut self, max: usize) -> Self {
        self.inner.pool_max_in_flight_requests_per_connection = Some(max);
        self
    }

    /// Set the maximum number of redirects to follow (default: 10).
    pub fn max_redirects(mut self, max: usize) -> Self {
        self.inner.redirect_policy = RedirectPolicy::limited(max);
        self
    }

    /// Set a custom redirect policy.
    pub fn redirect_policy(mut self, policy: RedirectPolicy) -> Self {
        self.inner.redirect_policy = policy;
        self
    }

    /// Set a default request timeout.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.inner.timeout = Some(timeout);
        self
    }

    /// Bound connection acquisition, including pool waiting, DNS, transport,
    /// proxy, TLS and protocol setup. This includes adaptive h2c SETTINGS
    /// confirmation on pooled senders. By default there is no connection deadline.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.inner.connect_timeout = Some(timeout);
        self
    }

    /// Set a timeout for gaps between body data chunks.
    ///
    /// This applies **only to response body reads**, not to waiting for
    /// response headers. If no body data arrives within this duration the
    /// request fails with [`AioductError::ReadTimeout`](crate::AioductError::ReadTimeout).
    ///
    /// This is the client default and can be overridden per request with
    /// [`RequestBuilder::read_timeout`](crate::request::RequestBuilder::read_timeout).
    ///
    /// Use [`timeout()`](Self::timeout) to bound one request attempt until
    /// `send()` returns, or [`connect_timeout()`](Self::connect_timeout) for
    /// the TCP + TLS handshake phase.
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.inner.read_timeout = Some(timeout);
        self
    }

    /// Set a timeout for writing (uploading) the request body.
    ///
    /// This applies **only to request body uploads**, not to waiting for
    /// response headers or reading the response body. If the HTTP engine
    /// cannot accept more body data within this duration (e.g., flow-control
    /// backpressure from a slow server), the request fails with
    /// [`AioductError::WriteTimeout`](crate::AioductError::WriteTimeout).
    ///
    /// Use [`timeout()`](Self::timeout) to bound one request attempt until
    /// `send()` returns, or [`read_timeout()`](Self::read_timeout) for the
    /// response body.
    pub fn write_timeout(mut self, timeout: Duration) -> Self {
        self.inner.write_timeout = Some(timeout);
        self
    }

    /// Enable TCP keepalive with the given idle time before first probe.
    pub fn tcp_keepalive(mut self, interval: Duration) -> Self {
        self.inner.tcp_keepalive = Some(interval);
        self
    }

    /// Set the interval between TCP keepalive probes (platform-specific).
    pub fn tcp_keepalive_interval(mut self, interval: Duration) -> Self {
        self.inner.tcp_keepalive_interval = Some(interval);
        self
    }

    /// Set the number of TCP keepalive probes before dropping (platform-specific).
    pub fn tcp_keepalive_retries(mut self, retries: u32) -> Self {
        self.inner.tcp_keepalive_retries = Some(retries);
        self
    }

    /// Bind outgoing connections to a specific local IP address.
    pub fn local_address(mut self, addr: IpAddr) -> Self {
        self.inner.local_address = Some(addr);
        self
    }

    /// Restrict or prefer the IP address family for resolved connections.
    ///
    /// Applied to resolver results before Happy Eyeballs racing. The `*Only`
    /// variants drop the other family (the connection fails if none remain);
    /// the `Prefer*` variants reorder so the preferred family is tried first
    /// while keeping the other as fallback. IP-literal request URLs and
    /// [`force_addr`](crate::request::RequestBuilder::force_addr) bypass
    /// this filter (the address is the caller's deliberate choice). Defaults to
    /// [`AddressFamily::Any`](crate::AddressFamily::Any).
    ///
    /// For HTTP/3, the QUIC endpoint's bound family also constrains reachability:
    /// an IPv4-bound endpoint cannot reach IPv6 peers, so `Ipv6Only` over such an
    /// endpoint yields no usable address.
    pub fn address_family(mut self, family: crate::address_family::AddressFamily) -> Self {
        self.inner.address_family = family;
        self
    }

    #[cfg(target_os = "linux")]
    /// Bind outgoing TCP and HTTP/3 UDP connections to a specific network
    /// interface via `SO_BINDTODEVICE` (Linux only).
    ///
    /// An empty name or a name containing interior NUL bytes fails
    /// [`build`](Self::build) with [`crate::error::AioductError::InvalidConfig`].
    /// Combining `.interface(...)` with `.h3_udp_socket_factory(...)` while
    /// HTTP/3 is enabled fails [`build`](Self::build) with
    /// [`crate::error::AioductError::Unsupported`].
    pub fn interface(mut self, name: impl Into<String>) -> Self {
        self.inner.interface = Some(name.into());
        self
    }

    /// Only allow HTTPS URLs; reject plain HTTP requests with an error.
    pub fn https_only(mut self, enable: bool) -> Self {
        self.inner.https_only = enable;
        self
    }

    /// Enable or disable RFC 9460 `HTTPS` DNS service-binding resolution for
    /// direct `https://` requests (default: `true`).
    ///
    /// Requires the `rustls` feature to take effect (with `dns` for the
    /// built-in `DnsResolver` and `http3` for QUIC `alpn=h3` discovery and
    /// `Alt-Svc` reconciliation). When enabled and the configured [`Resolve`]
    /// implements
    /// [`Resolve::resolve_service_binding`](crate::Resolve::resolve_service_binding)
    /// (for example `DnsResolver` or a custom resolver), the engine consults
    /// `HTTPS` (`TYPE65`) records to honor `TargetName`, `port`, `alpn`,
    /// `no-default-alpn`, `AliasMode` targets, Additional-section glue, and
    /// `ipv4hint`/`ipv6hint` fallback while keeping TLS SNI, certificate
    /// validation, and HTTP `Host`/`:authority` anchored to the original URI
    /// authority (RFC 9460 §9.4).
    ///
    /// `HTTPS` and `TargetName` lookups share the request's `connect_timeout`
    /// and overall `timeout` budgets. When DNS responses are cryptographically
    /// protected (DoT, DoH, or DNSSEC `trust_ad`), `SERVFAIL`, authentication,
    /// transport, or timeout failures fail closed per RFC 9460 §3.1; plaintext
    /// failures fall back to ordinary address resolution.
    ///
    /// Resolvers without service-binding support (such as the default system
    /// resolver) fall back directly to ordinary address resolution with no
    /// extra network traffic. Set this to `false` to bypass `HTTPS` record
    /// queries entirely (for example behind legacy recursive resolvers that
    /// mishandle `TYPE65` queries).
    ///
    /// Disabled automatically for proxied requests (RFC 9460 §3.2), requests
    /// with TLS SNI disabled (RFC 9460 §9.4), IP literals, Unix sockets,
    /// `force_addr`, and client-side load balancing. Plain `http://` requests
    /// are never implicitly upgraded.
    pub fn https_service_binding(mut self, enable: bool) -> Self {
        self.inner.https_service_binding = enable;
        self
    }

    /// Set the User-Agent header for all requests.
    pub fn user_agent(mut self, value: impl AsRef<str>) -> Self {
        match HeaderValue::from_str(value.as_ref()) {
            Ok(val) => {
                self.inner.default_headers.insert(USER_AGENT, val);
            }
            Err(e) => AioductError::set_once(
                &mut self.inner.builder_error,
                AioductError::InvalidHeader(format!("invalid user-agent header value: {e}")),
            ),
        }
        self
    }

    /// Automatically set the `Referer` header on redirects (default: false).
    pub fn referer(mut self, enable: bool) -> Self {
        self.inner.referer = enable;
        self
    }

    /// Disable connection pooling — each request opens a new connection.
    pub fn no_connection_reuse(mut self) -> Self {
        self.inner.no_connection_reuse = true;
        self
    }

    /// Enable TCP Fast Open (RFC 7413) for reduced connection latency.
    ///
    /// On Linux, this sets `TCP_FASTOPEN_CONNECT` which allows the kernel to
    /// send data in the SYN packet for subsequent connections to known hosts.
    pub fn tcp_fast_open(mut self, enable: bool) -> Self {
        self.inner.tcp_fast_open = enable;
        self
    }

    /// Disable automatic response body decompression.
    pub fn no_decompression(mut self) -> Self {
        self.inner.accept_encoding = crate::decompress::AcceptEncoding::none();
        self
    }

    /// Set the maximum decompressed body size in bytes.
    ///
    /// When set, decompressed responses exceeding this limit produce an error
    /// instead of allocating unbounded memory. `None` (the default) means
    /// unlimited.
    pub fn max_decoded_size(mut self, max: impl Into<Option<u64>>) -> Self {
        self.inner.accept_encoding.max_decoded_size = max.into();
        self
    }

    /// Add headers sent with every request.
    pub fn default_headers(mut self, headers: HeaderMap) -> Self {
        self.inner.default_headers.extend(headers);
        self
    }

    /// Clear all default headers including User-Agent.
    pub fn no_default_headers(mut self) -> Self {
        self.inner.default_headers.clear();
        self
    }

    /// Set a default retry configuration for all requests.
    pub fn retry(mut self, config: RetryConfig) -> Self {
        self.inner.retry = Some(config);
        self
    }

    /// Enable cookie storage with the given jar.
    pub fn cookie_jar(mut self, jar: crate::cookie::CookieJar) -> Self {
        self.inner.cookie_jar = Some(jar);
        self
    }

    /// Route requests through an HTTP proxy (used for both HTTP and HTTPS targets).
    pub fn proxy(mut self, config: ProxyConfig) -> Self {
        self.inner.proxy = Some(ProxySettings::all(config));
        self
    }

    /// Route all requests through a chain of proxies.
    ///
    /// Each proxy is reached through the previous one via HTTP CONNECT tunneling.
    /// Currently supports up to 2 hops.
    ///
    /// When both a proxy chain and a single proxy are configured, the chain
    /// takes priority.
    pub fn proxy_chain(mut self, chain: crate::proxy::ProxyChain) -> Self {
        self.inner.proxy_chain = Some(chain);
        self
    }

    /// Use proxy settings from environment variables (HTTP_PROXY, HTTPS_PROXY, NO_PROXY).
    pub fn system_proxy(mut self) -> Self {
        self.inner.proxy = Some(ProxySettings::from_env());
        self
    }

    /// Set detailed proxy settings with separate HTTP/HTTPS proxies and bypass rules.
    pub fn proxy_settings(mut self, settings: ProxySettings) -> Self {
        self.inner.proxy = Some(settings);
        self
    }

    /// Set a custom DNS resolver, overriding the runtime's default.
    ///
    /// Accepts any [`Resolve`] implementation, including (with the `dns`
    /// feature) a cross-runtime `DnsResolver<SystemClock>`. To attach a
    /// runtime-bound `DnsResolver<R>` whose cache TTLs, server backoff, and
    /// reload throttle share this client's runtime clock, use `dns_resolver`.
    pub fn resolver(mut self, resolver: impl Resolve) -> Self {
        self.inner.resolver = Some(ResolverOption::Custom(
            Arc::new(resolver),
            std::marker::PhantomData,
        ));
        self
    }

    /// Attach a runtime-bound [`DnsResolver<R>`](crate::DnsResolver) matching
    /// this client's runtime `R`.
    ///
    /// Create a shared runtime-bound resolver with
    /// [`DnsResolverBuilder::build_for_runtime`](crate::DnsResolverBuilder::build_for_runtime)
    /// (`R` is inferred automatically). Its DNS cache TTLs, server-health
    /// backoff, OS config reload throttle, and mDNS interface cache advance
    /// coherently with runtime `R`'s clock (including `tokio::time::pause()`
    /// and virtual clocks). To attach a cross-runtime
    /// [`DnsResolver<SystemClock>`](crate::DnsResolver), use
    /// [`resolver`](Self::resolver).
    ///
    /// Passing a [`SystemClock`](crate::SystemClock) resolver or a resolver
    /// bound to a different runtime `R2` is rejected at compile time, and
    /// passing a runtime-bound `DnsResolver<R>` to [`resolver`](Self::resolver)
    /// is also rejected at compile time:
    ///
    /// ```compile_fail,E0308
    /// use aioduct::dns::{DnsConfig, DnsResolver, NameServer};
    /// use aioduct::HttpEngineBuilder;
    ///
    /// # fn configure<R, C>(builder: HttpEngineBuilder<R, C>) -> Result<(), aioduct::AioductError> {
    /// let cfg = DnsConfig::from_name_servers([NameServer::udp("1.1.1.1:53".parse().unwrap())?]);
    /// let _ = builder.dns_resolver(DnsResolver::from_config(cfg));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// ```compile_fail,E0308
    /// use aioduct::{DnsResolver, HttpEngineBuilder};
    ///
    /// # fn cross_runtime<R1, R2, C>(builder: HttpEngineBuilder<R2, C>, resolver: DnsResolver<R1>) {
    /// let _ = builder.dns_resolver(resolver);
    /// # }
    /// ```
    ///
    /// ```compile_fail,E0277
    /// use aioduct::{DnsResolver, HttpEngineBuilder, RuntimeCompletion};
    ///
    /// # fn wrong_setter<R: RuntimeCompletion, C>(builder: HttpEngineBuilder<R, C>, resolver: DnsResolver<R>) {
    /// let _ = builder.resolver(resolver);
    /// # }
    /// ```
    #[cfg(feature = "dns")]
    pub fn dns_resolver(mut self, resolver: crate::dns::DnsResolver<R>) -> Self {
        self.inner.resolver = Some(ResolverOption::DnsRuntime(resolver));
        self
    }

    /// Use a client-owned, runtime-bound [`DnsResolver<R>`](crate::DnsResolver)
    /// configured with `config`.
    ///
    /// Requires the `dns` feature. Works across `TokioClient`, `SmolClient`,
    /// `CompioClient`, and blocking clients without requiring Tokio. Supports
    /// ordinary lookups, [`client_side_load_balancing`](Self::client_side_load_balancing),
    /// split-DNS routes, and positive/negative caching bound to this client's
    /// runtime clock.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(feature = "tokio", feature = "dns"))]
    /// # fn main() -> Result<(), aioduct::AioductError> {
    /// use aioduct::dns::{DnsConfig, NameServer};
    /// use aioduct::TokioClient;
    ///
    /// let dns = DnsConfig::from_name_servers([NameServer::udp("1.1.1.1:53".parse().unwrap())?]);
    /// let client = TokioClient::builder().dns(dns).build()?;
    /// # let _ = client;
    /// # Ok(())
    /// # }
    /// # #[cfg(not(all(feature = "tokio", feature = "dns")))]
    /// # fn main() {}
    /// ```
    #[cfg(feature = "dns")]
    pub fn dns(mut self, config: crate::dns::DnsConfig) -> Self {
        self.inner.resolver = Some(ResolverOption::DnsConfig(Box::new(config)));
        self
    }

    /// Use a client-owned, runtime-bound [`DnsResolver<R>`](crate::DnsResolver)
    /// loaded from the operating system's DNS configuration with automatic lazy
    /// reloading.
    ///
    /// Requires the `dns` feature. Works across `TokioClient`, `SmolClient`,
    /// `CompioClient`, and blocking clients without requiring Tokio.
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::Unsupported`](crate::AioductError::Unsupported)
    /// on operating systems without a native DNS configuration reader (such as
    /// Android and iOS), or [`AioductError::Io`](crate::AioductError::Io) if
    /// reading required OS configuration fails.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(feature = "tokio", feature = "dns"))]
    /// # fn main() -> Result<(), aioduct::AioductError> {
    /// use aioduct::TokioClient;
    ///
    /// let client = TokioClient::builder().dns_from_system()?.build()?;
    /// # let _ = client;
    /// # Ok(())
    /// # }
    /// # #[cfg(not(all(feature = "tokio", feature = "dns")))]
    /// # fn main() {}
    /// ```
    #[cfg(feature = "dns")]
    pub fn dns_from_system(mut self) -> Result<Self, crate::error::AioductError> {
        let system_config = crate::dns::system_conf::reloader::SystemConfig::from_system()?;
        self.inner.resolver = Some(ResolverOption::DnsSystem(system_config));
        Ok(self)
    }

    /// Override DNS resolution for a specific hostname.
    ///
    /// All requests to `domain` will connect to the given `addr` instead of
    /// performing DNS resolution. Multiple calls with different domains accumulate.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio")]
    /// # {
    /// # use aioduct::{HttpEngine, runtime::TokioRuntime};
    /// # use aioduct::runtime::tokio_rt::TcpConnector;
    /// let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
    ///     .resolve("example.com", "127.0.0.1:8080".parse().unwrap())
    ///     .build().unwrap();
    /// # }
    /// ```
    pub fn resolve(self, domain: &str, addr: SocketAddr) -> Self {
        self.resolve_to_addrs(domain, &[addr])
    }

    /// Override DNS resolution for a specific hostname with multiple addresses.
    ///
    /// The client will attempt connections to the provided addresses using Happy
    /// Eyeballs (RFC 8305) ordering. Multiple calls with different domains accumulate.
    pub fn resolve_to_addrs(mut self, domain: &str, addrs: &[SocketAddr]) -> Self {
        self.inner
            .static_resolves
            .get_or_insert_with(Default::default)
            .insert(domain.to_owned(), addrs.to_vec());
        self
    }

    #[cfg(any(feature = "doh", feature = "doh3"))]
    fn default_doh_endpoint_url(server_name: &str) -> Result<String, AioductError> {
        let validated_host = crate::dns::config::parse_tls_server_name(server_name)?;
        let normalized_host = validated_host.as_str();
        let url_host = if normalized_host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{normalized_host}]")
        } else {
            normalized_host.to_owned()
        };
        Ok(format!("https://{url_host}/dns-query"))
    }

    /// Use a client-owned, runtime-bound [`DnsResolver<R>`](crate::DnsResolver)
    /// over native DNS-over-HTTPS (RFC 8484) with parallel AAAA and A queries.
    ///
    /// Requires the `doh` feature (and a `rustls` crypto provider). Works across
    /// `TokioClient`, `SmolClient`, `CompioClient`, and blocking clients without
    /// requiring Tokio. Connects to `server_ip` on port 443 and sends `POST`
    /// queries to `https://<server_name>/dns-query` using standard WebPKI root
    /// certificates (independent of origin TLS settings such as
    /// [`danger_accept_invalid_certs`](Self::danger_accept_invalid_certs)).
    ///
    /// For custom DoH ports, endpoint paths, or trust roots, configure a
    /// [`DnsResolverBuilder`](crate::DnsResolverBuilder) from
    /// [`NameServer::doh`](crate::dns::NameServer::doh) with
    /// [`DnsResolverBuilder::tls`](crate::DnsResolverBuilder::tls), then pass a
    /// cross-runtime resolver via [`resolver`](Self::resolver) or a
    /// runtime-bound resolver via [`dns_resolver`](Self::dns_resolver).
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidUrl`](crate::AioductError::InvalidUrl) if
    /// `server_ip` is unspecified or `server_name` is empty or not a valid TLS
    /// hostname or IP address.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(feature = "tokio", feature = "doh"))]
    /// # fn main() -> Result<(), aioduct::AioductError> {
    /// let client = aioduct::TokioClient::builder()
    ///     .dns_over_https("1.1.1.1".parse().unwrap(), "cloudflare-dns.com")?
    ///     .build()?;
    /// # let _ = client;
    /// # Ok(())
    /// # }
    /// # #[cfg(not(all(feature = "tokio", feature = "doh")))]
    /// # fn main() {}
    /// ```
    #[cfg(feature = "doh")]
    pub fn dns_over_https(
        self,
        server_ip: std::net::IpAddr,
        server_name: &str,
    ) -> Result<Self, crate::error::AioductError> {
        let endpoint_url = Self::default_doh_endpoint_url(server_name)?;
        let server = crate::dns::NameServer::doh(
            SocketAddr::new(server_ip, crate::dns::config::DEFAULT_DOH_PORT),
            endpoint_url,
        )?;
        let config = crate::dns::DnsConfig::from_name_servers([server]);
        Ok(self.dns(config))
    }

    /// Use a client-owned, runtime-bound [`DnsResolver<R>`](crate::DnsResolver)
    /// over native DNS-over-HTTP/3 (RFC 8484 over RFC 9114 HTTP/3 and QUIC)
    /// with parallel AAAA and A queries.
    ///
    /// Requires the `doh3` feature (and a `rustls` crypto provider). Works
    /// across `TokioClient`, `SmolClient`, `CompioClient`, and blocking clients
    /// without requiring Tokio. Connects over QUIC + TLS 1.3 to `server_ip` on
    /// UDP port 443 using ALPN `"h3"` and sends HTTP/3 `POST` queries to
    /// `https://<server_name>/dns-query` using standard WebPKI root
    /// certificates (independent of origin TLS settings such as
    /// [`danger_accept_invalid_certs`](Self::danger_accept_invalid_certs)).
    ///
    /// Strictly fail-closed: never silently downgrades to TCP DoH or plaintext
    /// DNS. For custom DoH3 ports, endpoint paths, fallback server lists (such
    /// as `[NameServer::doh3(..), NameServer::doh(..)]`), or trust roots,
    /// configure a [`DnsResolverBuilder`](crate::DnsResolverBuilder) from
    /// [`NameServer::doh3`](crate::dns::NameServer::doh3) with
    /// [`DnsResolverBuilder::tls`](crate::DnsResolverBuilder::tls), then pass a
    /// cross-runtime resolver via [`resolver`](Self::resolver) or a
    /// runtime-bound resolver via [`dns_resolver`](Self::dns_resolver).
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidUrl`](crate::AioductError::InvalidUrl) if
    /// `server_ip` is unspecified or `server_name` is empty or not a valid TLS
    /// hostname or IP address.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(feature = "tokio", feature = "doh3"))]
    /// # fn main() -> Result<(), aioduct::AioductError> {
    /// let client = aioduct::TokioClient::builder()
    ///     .dns_over_http3("1.1.1.1".parse().unwrap(), "cloudflare-dns.com")?
    ///     .build()?;
    /// # let _ = client;
    /// # Ok(())
    /// # }
    /// # #[cfg(not(all(feature = "tokio", feature = "doh3")))]
    /// # fn main() {}
    /// ```
    #[cfg(feature = "doh3")]
    pub fn dns_over_http3(
        self,
        server_ip: IpAddr,
        server_name: &str,
    ) -> Result<Self, AioductError> {
        let endpoint_url = Self::default_doh_endpoint_url(server_name)?;
        let server = crate::dns::NameServer::doh3(
            SocketAddr::new(server_ip, crate::dns::config::DEFAULT_DOH_PORT),
            endpoint_url,
        )?;
        let config = crate::dns::DnsConfig::from_name_servers([server]);
        Ok(self.dns(config))
    }

    /// Use a client-owned, runtime-bound [`DnsResolver<R>`](crate::DnsResolver)
    /// over native DNS-over-TLS (RFC 7858) with parallel AAAA and A queries.
    ///
    /// Requires the `dot` feature (and a `rustls` crypto provider). Works across
    /// `TokioClient`, `SmolClient`, `CompioClient`, and blocking clients without
    /// requiring Tokio. Connects to `server_ip` on port 853 using ALPN `"dot"`
    /// and verifies the server certificate against `server_name` with standard
    /// WebPKI root certificates (independent of origin TLS settings such as
    /// [`danger_accept_invalid_certs`](Self::danger_accept_invalid_certs)).
    ///
    /// For custom DoT ports or trust roots, configure a
    /// [`DnsResolverBuilder`](crate::DnsResolverBuilder) from
    /// [`NameServer::dot`](crate::dns::NameServer::dot) with
    /// [`DnsResolverBuilder::tls`](crate::DnsResolverBuilder::tls), then pass a
    /// cross-runtime resolver via [`resolver`](Self::resolver) or a
    /// runtime-bound resolver via [`dns_resolver`](Self::dns_resolver).
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidUrl`](crate::AioductError::InvalidUrl) if
    /// `server_ip` is unspecified or `server_name` is empty or not a valid TLS
    /// hostname or IP address.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(feature = "tokio", feature = "dot"))]
    /// # fn main() -> Result<(), aioduct::AioductError> {
    /// let client = aioduct::TokioClient::builder()
    ///     .dns_over_tls("1.1.1.1".parse().unwrap(), "cloudflare-dns.com")?
    ///     .build()?;
    /// # let _ = client;
    /// # Ok(())
    /// # }
    /// # #[cfg(not(all(feature = "tokio", feature = "dot")))]
    /// # fn main() {}
    /// ```
    #[cfg(feature = "dot")]
    pub fn dns_over_tls(
        self,
        server_ip: std::net::IpAddr,
        server_name: &str,
    ) -> Result<Self, crate::error::AioductError> {
        let server = crate::dns::NameServer::dot(
            SocketAddr::new(server_ip, crate::dns::config::DEFAULT_DOT_PORT),
            server_name,
        )?;
        let config = crate::dns::DnsConfig::from_name_servers([server]);
        Ok(self.dns(config))
    }

    /// Use a client-owned, runtime-bound [`DnsResolver<R>`](crate::DnsResolver)
    /// over native DNS-over-QUIC (RFC 9250) with parallel AAAA and A queries.
    ///
    /// Requires the `doq` feature (and a `rustls` crypto provider). Works across
    /// `TokioClient`, `SmolClient`, `CompioClient`, and blocking clients without
    /// requiring Tokio. Establishes a QUIC + TLS 1.3 connection to `server_ip`
    /// on UDP port 853 using ALPN `"doq"` and verifies the server certificate
    /// against `server_name` with standard WebPKI root certificates (independent
    /// of origin TLS settings such as
    /// [`danger_accept_invalid_certs`](Self::danger_accept_invalid_certs)).
    ///
    /// For custom DoQ ports or trust roots, configure a
    /// [`DnsResolverBuilder`](crate::DnsResolverBuilder) from
    /// [`NameServer::doq`](crate::dns::NameServer::doq) with
    /// [`DnsResolverBuilder::tls`](crate::DnsResolverBuilder::tls), then pass a
    /// cross-runtime resolver via [`resolver`](Self::resolver) or a
    /// runtime-bound resolver via [`dns_resolver`](Self::dns_resolver).
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidUrl`](crate::AioductError::InvalidUrl) if
    /// `server_ip` is unspecified or `server_name` is empty or not a valid TLS
    /// hostname or IP address.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(feature = "tokio", feature = "doq"))]
    /// # fn main() -> Result<(), aioduct::AioductError> {
    /// let client = aioduct::TokioClient::builder()
    ///     .dns_over_quic("94.140.14.14".parse().unwrap(), "dns.adguard-dns.com")?
    ///     .build()?;
    /// # let _ = client;
    /// # Ok(())
    /// # }
    /// # #[cfg(not(all(feature = "tokio", feature = "doq")))]
    /// # fn main() {}
    /// ```
    #[cfg(feature = "doq")]
    pub fn dns_over_quic(self, server_ip: IpAddr, server_name: &str) -> Result<Self, AioductError> {
        let server = crate::dns::NameServer::doq(
            SocketAddr::new(server_ip, crate::dns::config::DEFAULT_DOQ_PORT),
            server_name,
        )?;
        let config = crate::dns::DnsConfig::from_name_servers([server]);
        Ok(self.dns(config))
    }

    /// Configure HTTP/2 connection parameters (window sizes, keepalive, frame size).
    ///
    /// Invalid values are validated when [`build`](Self::build) is called,
    /// returning [`AioductError::InvalidConfig`] or [`AioductError::ZeroLimit`].
    pub fn http2(mut self, config: Http2Config) -> Self {
        self.inner.http2 = Some(config);
        self
    }

    /// Enable deterministic transport selection for known large request bodies.
    ///
    /// Requests with an exact body size at or above the configured threshold
    /// use HTTP/1.1. Unknown-length bodies and smaller bodies keep the normal
    /// automatic protocol selection. Explicit request protocol settings take
    /// precedence.
    pub fn auto_tune(mut self, config: AutoTuneConfig) -> Self {
        self.inner.auto_tune = Some(config);
        self
    }

    fn update_http2(mut self, f: impl FnOnce(Http2Config) -> Http2Config) -> Self {
        let config = f(self.inner.http2.take().unwrap_or_default());
        self.inner.http2 = Some(config);
        self
    }

    /// Set the HTTP/2 initial stream-level flow-control window size (bytes).
    ///
    /// Valid range: `1..=2_147_483_647` (RFC 9113 §§6.5.2, 6.9.1). Out-of-range
    /// values fail [`build`](Self::build) with [`AioductError::InvalidConfig`].
    pub fn http2_initial_stream_window_size(self, size: u32) -> Self {
        self.update_http2(|cfg| cfg.initial_stream_window_size(size))
    }

    /// Set the HTTP/2 initial connection-level flow-control window size (bytes).
    ///
    /// Valid range: `65_535..=2_147_483_647` (RFC 9113 §§6.9.1, 6.9.2).
    /// Out-of-range values fail [`build`](Self::build) with
    /// [`AioductError::InvalidConfig`].
    pub fn http2_initial_connection_window_size(self, size: u32) -> Self {
        self.update_http2(|cfg| cfg.initial_connection_window_size(size))
    }

    /// Set the HTTP/2 max frame size (bytes).
    ///
    /// Valid range: `16_384..=16_777_215` (RFC 9113 §§4.2, 6.5.2).
    /// Out-of-range values fail [`build`](Self::build) with
    /// [`AioductError::InvalidConfig`].
    pub fn http2_max_frame_size(self, size: u32) -> Self {
        self.update_http2(|cfg| cfg.max_frame_size(size))
    }

    /// Enable or disable HTTP/2 adaptive flow-control window sizing.
    pub fn http2_adaptive_window(self, enabled: bool) -> Self {
        self.update_http2(|cfg| cfg.adaptive_window(enabled))
    }

    /// Set the HTTP/2 `PING` keep-alive interval, or `None` to disable.
    ///
    /// `Some(Duration::ZERO)` fails [`build`](Self::build) with
    /// [`AioductError::ZeroLimit`].
    pub fn http2_keep_alive_interval(self, interval: Option<Duration>) -> Self {
        self.update_http2(|cfg| cfg.keep_alive_interval(interval))
    }

    /// Set the HTTP/2 `PING` acknowledgement timeout.
    ///
    /// `Duration::ZERO` fails [`build`](Self::build) with
    /// [`AioductError::ZeroLimit`].
    pub fn http2_keep_alive_timeout(self, timeout: Duration) -> Self {
        self.update_http2(|cfg| cfg.keep_alive_timeout(timeout))
    }

    /// Send HTTP/2 keep-alive `PING`s even when idle.
    pub fn http2_keep_alive_while_idle(self, enabled: bool) -> Self {
        self.update_http2(|cfg| cfg.keep_alive_while_idle(enabled))
    }

    /// Set the HTTP/2 max header list size (bytes).
    ///
    /// Zero fails [`build`](Self::build) with [`AioductError::ZeroLimit`].
    pub fn http2_max_header_list_size(self, size: u32) -> Self {
        self.update_http2(|cfg| cfg.max_header_list_size(size))
    }

    /// Set the HTTP/2 max send buffer size per stream (bytes).
    ///
    /// Zero fails [`build`](Self::build) with [`AioductError::ZeroLimit`].
    pub fn http2_max_send_buf_size(self, size: usize) -> Self {
        self.update_http2(|cfg| cfg.max_send_buf_size(size))
    }

    /// Set the max number of HTTP/2 locally-reset streams retained for late-frame
    /// tolerance.
    pub fn http2_max_concurrent_reset_streams(self, max: usize) -> Self {
        self.update_http2(|cfg| cfg.max_concurrent_reset_streams(max))
    }

    /// Enable adaptive HTTP/2 for ordinary cleartext TCP requests (default: off).
    ///
    /// This preference applies to every eligible hop, including cross-origin
    /// redirects and retries. Each route and endpoint has its own probe result.
    /// Enable this only when you have out-of-band knowledge of HTTP/2 support
    /// for those targets (RFC 9113 §3.3). This is not in-band discovery.
    /// Before sending the request, try the HTTP/2 preface and wait up to
    /// 200 ms for peer SETTINGS on a fresh probe. A rejected
    /// probe costs a new HTTP/1.1 connection within the same connect deadline.
    /// On reuse, waiting for SETTINGS uses the remaining acquisition budget
    /// without the probe timer. HTTPS and forwarding keep their own protocol
    /// selection. An adaptive probe over a Unix socket returns
    /// [`AioductError::Unsupported`](crate::AioductError::Unsupported).
    /// Override this default with [`RequestBuilder::adaptive_h2c`](crate::RequestBuilder::adaptive_h2c).
    pub fn adaptive_h2c(mut self, enabled: bool) -> Self {
        self.inner.adaptive_h2c = enabled;
        self
    }

    /// Set the TTL for adaptive h2c probe results (default: 5 minutes).
    /// This does not enable probing by itself.
    pub fn h2c_probe_ttl(mut self, ttl: Duration) -> Self {
        self.inner.h2c_probe_ttl = Some(ttl);
        self
    }

    /// Enable or disable HTTP/2 and HTTP/3 connection coalescing across HTTPS
    /// origins that share a resolved IP address and a certificate valid for
    /// both hosts (default: `true`, RFC 9113 §9.1.1 / RFC 9114 §3.3).
    ///
    /// Applies only to direct HTTPS requests using a verifying TLS connector
    /// (disabled automatically when `danger_accept_invalid_certs` or
    /// `danger_accept_invalid_hostnames` is set, or when proxying / client-side
    /// load balancing / `force_addr` is active).
    pub fn connection_coalescing(mut self, enabled: bool) -> Self {
        self.inner.connection_coalescing = enabled;
        self
    }

    /// Mark a header as sensitive so it is stripped on cross-origin redirects.
    ///
    /// The standard headers `Authorization`, `Cookie`, and `Proxy-Authorization`
    /// are always stripped. Use this for custom headers like `X-Api-Key`.
    pub fn sensitive_header(mut self, name: http::header::HeaderName) -> Self {
        self.inner.sensitive_headers.insert(name);
        self
    }

    /// Apply explicitly loaded netrc credentials to matching request hosts.
    ///
    /// Existing Authorization fields take precedence. Credentials are only sent
    /// over HTTPS or loopback HTTP. No credential file is loaded automatically.
    pub fn netrc(mut self, netrc: crate::netrc::Netrc) -> Self {
        self.inner.netrc = Some(netrc);
        self
    }

    /// Set a runtime-bound rate limiter to throttle outgoing requests.
    ///
    /// Accepts a [`RateLimiter<R>`](crate::RateLimiter) matching this client's
    /// runtime `R` (created with
    /// [`RateLimiter::for_runtime`](crate::RateLimiter::for_runtime); `R` is
    /// inferred automatically). To attach a cross-runtime
    /// [`SystemClock`](crate::SystemClock) limiter created with
    /// [`RateLimiter::new`](crate::RateLimiter::new), use
    /// [`system_rate_limiter`](Self::system_rate_limiter).
    ///
    /// Passing a [`SystemClock`](crate::SystemClock) limiter directly is
    /// rejected at compile time:
    ///
    /// ```compile_fail,E0308
    /// use std::time::Duration;
    /// use aioduct::{HttpEngineBuilder, RateLimiter};
    ///
    /// # fn configure<R, C>(builder: HttpEngineBuilder<R, C>) -> Result<(), aioduct::AioductError> {
    /// let limiter = RateLimiter::new(10, Duration::from_secs(1))?;
    /// let _ = builder.rate_limiter(limiter);
    /// # Ok(())
    /// # }
    /// ```
    pub fn rate_limiter(mut self, limiter: crate::throttle::RateLimiter<R>) -> Self {
        self.inner.rate_limiter = Some(RateLimitOption::Runtime(limiter));
        self
    }

    /// Set a cross-runtime [`SystemClock`](crate::SystemClock) rate limiter to
    /// throttle outgoing requests.
    ///
    /// Uses the process-global OS monotonic clock and OS-monotonic async
    /// timers so the same limiter can be shared safely across multiple
    /// runtimes.
    pub fn system_rate_limiter(
        mut self,
        limiter: crate::throttle::RateLimiter<crate::clock::SystemClock>,
    ) -> Self {
        self.inner.rate_limiter = Some(RateLimitOption::System(limiter));
        self
    }

    /// Set a maximum number of requests per second for outgoing requests.
    ///
    /// Constructs a runtime-bound [`RateLimiter<R>`](crate::RateLimiter) with a
    /// 1-second window when [`build`](Self::build) is called. Zero fails
    /// [`build`](Self::build) with [`AioductError::ZeroLimit`], and rates above
    /// `1_000_000_000` (sub-nanosecond refill interval) fail with
    /// [`AioductError::InvalidConfig`]. For full control over token-bucket
    /// parameters or sharing across clients, use
    /// [`rate_limiter`](Self::rate_limiter) or
    /// [`system_rate_limiter`](Self::system_rate_limiter).
    pub fn max_requests_per_sec(mut self, n: u64) -> Self {
        self.inner.rate_limiter = Some(RateLimitOption::PerSec(n));
        self
    }

    /// Set a runtime-bound bandwidth limiter to throttle download throughput.
    ///
    /// Accepts a [`BandwidthLimiter<R>`](crate::BandwidthLimiter) matching this
    /// client's runtime `R` (created with
    /// [`BandwidthLimiter::for_runtime`](crate::BandwidthLimiter::for_runtime);
    /// `R` is inferred automatically). To attach a cross-runtime
    /// [`SystemClock`](crate::SystemClock) limiter created with
    /// [`BandwidthLimiter::new`](crate::BandwidthLimiter::new), use
    /// [`system_bandwidth_limiter`](Self::system_bandwidth_limiter).
    ///
    /// Passing a [`SystemClock`](crate::SystemClock) limiter directly is
    /// rejected at compile time:
    ///
    /// ```compile_fail,E0308
    /// use aioduct::{BandwidthLimiter, HttpEngineBuilder};
    ///
    /// # fn configure<R, C>(builder: HttpEngineBuilder<R, C>) -> Result<(), aioduct::AioductError> {
    /// let limiter = BandwidthLimiter::new(1024)?;
    /// let _ = builder.bandwidth_limiter(limiter);
    /// # Ok(())
    /// # }
    /// ```
    pub fn bandwidth_limiter(mut self, limiter: crate::bandwidth::BandwidthLimiter<R>) -> Self {
        self.inner.bandwidth_limiter = Some(BandwidthOption::Runtime(limiter));
        self
    }

    /// Set a cross-runtime [`SystemClock`](crate::SystemClock) bandwidth
    /// limiter to throttle download throughput.
    ///
    /// Uses the process-global OS monotonic clock and OS-monotonic async
    /// timers so the same limiter can be shared safely across multiple
    /// runtimes.
    pub fn system_bandwidth_limiter(
        mut self,
        limiter: crate::bandwidth::BandwidthLimiter<crate::clock::SystemClock>,
    ) -> Self {
        self.inner.bandwidth_limiter = Some(BandwidthOption::System(limiter));
        self
    }

    /// Set a bandwidth limiter to throttle download throughput (bytes per second).
    ///
    /// Constructs a runtime-bound
    /// [`BandwidthLimiter<R>`](crate::BandwidthLimiter) when
    /// [`build`](Self::build) is called. Zero fails [`build`](Self::build) with
    /// [`AioductError::ZeroLimit`]. For sharing across clients, use
    /// [`bandwidth_limiter`](Self::bandwidth_limiter) or
    /// [`system_bandwidth_limiter`](Self::system_bandwidth_limiter).
    pub fn max_download_speed(mut self, bytes_per_sec: u64) -> Self {
        self.inner.bandwidth_limiter = Some(BandwidthOption::BytesPerSec(bytes_per_sec));
        self
    }

    /// Enable HTTP Digest Authentication with the given credentials.
    ///
    /// When a server responds with `401 Unauthorized` and a `WWW-Authenticate: Digest`
    /// challenge, the client will automatically retry the request with digest credentials.
    pub fn digest_auth(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.inner.digest_auth = Some(crate::digest_auth::DigestAuth::new(
            username.into(),
            password.into(),
        ));
        self
    }

    /// Enable automatic RFC 9421 request signing for native requests.
    ///
    /// The signer runs after default headers, cookies, cache validators,
    /// and digest-auth retry headers have finalized each request
    /// attempt. When configured, it owns and replaces only its configured label
    /// in `Signature-Input` and `Signature` on every dispatch.
    pub fn message_signature(
        mut self,
        config: crate::message_signatures::MessageSignatureConfig,
        signer: impl crate::message_signatures::MessageSignatureSigner,
    ) -> Self {
        self.inner.message_signature = Some(
            crate::message_signatures::AutomaticMessageSignature::new(config, Arc::new(signer)),
        );
        self
    }

    /// Enable or disable automatic `Content-Digest` generation.
    ///
    /// When enabled, native dispatch inserts `Content-Digest: sha-256=:...:`
    /// for buffered request bodies that do not already have a `Content-Digest`
    /// header. The digest is inserted before automatic
    /// message signing, so signatures that cover `content-digest` cover the
    /// generated value. Streaming bodies are never
    /// buffered automatically; set `Content-Digest` explicitly for those
    /// requests.
    pub fn automatic_content_digest(mut self, enable: bool) -> Self {
        self.inner.automatic_content_digest = enable;
        self
    }

    /// Enable HTTP response caching with a client-owned, runtime-bound
    /// [`HttpCache<R>`](crate::HttpCache) using default settings (256 max
    /// entries, in-memory store).
    pub fn with_default_cache(mut self) -> Self {
        self.inner.cache = Some(CacheOption::Default);
        self
    }

    /// Enable HTTP response caching with a client-owned, runtime-bound
    /// [`HttpCache<R>`](crate::HttpCache) using custom [`CacheConfig`](crate::CacheConfig).
    pub fn with_cache_config(mut self, config: crate::cache::CacheConfig) -> Self {
        self.inner.cache = Some(CacheOption::Config(config));
        self
    }

    /// Enable HTTP response caching with a client-owned, runtime-bound
    /// [`HttpCache<R>`](crate::HttpCache) backed by a custom
    /// [`CacheStore`](crate::CacheStore).
    pub fn with_cache_store(mut self, store: impl crate::cache::CacheStore) -> Self {
        self.inner.cache = Some(CacheOption::Store(Box::new(store)));
        self
    }

    /// Enable HTTP response caching with a runtime-bound
    /// [`HttpCache<R>`](crate::HttpCache) matching this client's runtime `R`.
    ///
    /// Create a shared runtime-bound cache with
    /// [`HttpCache::for_runtime`](crate::HttpCache::for_runtime) or
    /// [`HttpCacheBuilder::build_for_runtime`](crate::HttpCacheBuilder::build_for_runtime)
    /// (`R` is inferred automatically). To attach a cross-runtime
    /// [`SystemClock`](crate::SystemClock) cache created with
    /// [`HttpCache::new`](crate::HttpCache::new), use
    /// [`system_cache`](Self::system_cache).
    ///
    /// Passing a [`SystemClock`](crate::SystemClock) cache, an
    /// [`AttachedClock`](crate::AttachedClock) cache, or a cache bound to a
    /// different runtime `R2` is rejected at compile time:
    ///
    /// ```compile_fail,E0308
    /// use aioduct::{HttpCache, HttpEngineBuilder};
    ///
    /// # fn configure<R, C>(builder: HttpEngineBuilder<R, C>) {
    /// let _ = builder.cache(HttpCache::new());
    /// # }
    /// ```
    ///
    /// ```compile_fail,E0308
    /// use aioduct::{HttpEngine, HttpEngineBuilder};
    ///
    /// # fn reattach<R, C>(engine: &HttpEngine<R, C>, builder: HttpEngineBuilder<R, C>) {
    /// let attached = engine.cache().unwrap().clone();
    /// let _ = builder.cache(attached);
    /// # }
    /// ```
    ///
    /// ```compile_fail,E0308
    /// use aioduct::{HttpCache, HttpEngineBuilder};
    ///
    /// # fn cross_runtime<R1, R2, C>(builder: HttpEngineBuilder<R2, C>, cache: HttpCache<R1>) {
    /// let _ = builder.cache(cache);
    /// # }
    /// ```
    pub fn cache(mut self, cache: crate::cache::HttpCache<R>) -> Self {
        self.inner.cache = Some(CacheOption::Runtime(cache));
        self
    }

    /// Enable HTTP response caching with a cross-runtime
    /// [`SystemClock`](crate::SystemClock) [`HttpCache`](crate::HttpCache).
    ///
    /// Passing an [`AttachedClock`](crate::AttachedClock) cache is rejected at
    /// compile time:
    ///
    /// ```compile_fail,E0308
    /// use aioduct::{HttpEngine, HttpEngineBuilder};
    ///
    /// # fn reattach_system<R, C>(engine: &HttpEngine<R, C>, builder: HttpEngineBuilder<R, C>) {
    /// let attached = engine.cache().unwrap().clone();
    /// let _ = builder.system_cache(attached);
    /// # }
    /// ```
    pub fn system_cache(
        mut self,
        cache: crate::cache::HttpCache<crate::clock::SystemClock>,
    ) -> Self {
        self.inner.cache = Some(CacheOption::System(cache));
        self
    }

    /// Enable HSTS (HTTP Strict Transport Security) auto-upgrade with a
    /// client-owned, runtime-bound [`HstsStore<R>`](crate::HstsStore).
    pub fn with_hsts(mut self) -> Self {
        self.inner.hsts = Some(HstsOption::Default);
        self
    }

    /// Enable HSTS (HTTP Strict Transport Security) auto-upgrade with a
    /// runtime-bound [`HstsStore<R>`](crate::HstsStore) matching this client's
    /// runtime `R`.
    ///
    /// Create a shared runtime-bound store with
    /// [`HstsStore::for_runtime`](crate::HstsStore::for_runtime) (`R` is
    /// inferred automatically). To attach a cross-runtime
    /// [`SystemClock`](crate::SystemClock) store created with
    /// [`HstsStore::new`](crate::HstsStore::new), use
    /// [`system_hsts`](Self::system_hsts).
    ///
    /// Passing a [`SystemClock`](crate::SystemClock) store directly is rejected
    /// at compile time:
    ///
    /// ```compile_fail,E0308
    /// use aioduct::{HstsStore, HttpEngineBuilder};
    ///
    /// # fn configure<R, C>(builder: HttpEngineBuilder<R, C>) {
    /// let _ = builder.hsts(HstsStore::new());
    /// # }
    /// ```
    pub fn hsts(mut self, store: crate::hsts::HstsStore<R>) -> Self {
        self.inner.hsts = Some(HstsOption::Runtime(store));
        self
    }

    /// Enable HSTS (HTTP Strict Transport Security) auto-upgrade with a
    /// cross-runtime [`SystemClock`](crate::SystemClock)
    /// [`HstsStore`](crate::HstsStore).
    pub fn system_hsts(mut self, store: crate::hsts::HstsStore<crate::clock::SystemClock>) -> Self {
        self.inner.hsts = Some(HstsOption::System(store));
        self
    }

    #[cfg(feature = "rustls")]
    /// Set a custom TLS connector for HTTPS and HTTP/3.
    ///
    /// Combining `.tls(...)` with TLS builder modifiers
    /// ([`min_tls_version`](Self::min_tls_version),
    /// [`max_tls_version`](Self::max_tls_version),
    /// [`add_root_certificates`](Self::add_root_certificates),
    /// [`identity`](Self::identity), [`add_crls`](Self::add_crls), or
    /// [`danger_accept_invalid_hostnames`](Self::danger_accept_invalid_hostnames))
    /// fails [`build`](Self::build) with
    /// [`crate::error::AioductError::InvalidConfig`] rather than silently
    /// discarding the custom connector. [`tls_sni`](Self::tls_sni) updates
    /// `enable_sni` in place on the custom connector.
    pub fn tls(mut self, connector: crate::tls::RustlsConnector) -> Self {
        self.inner.tls = Some(connector);
        self
    }

    #[cfg(feature = "rustls")]
    /// Set the minimum TLS version to allow (default: TLS 1.2).
    pub fn min_tls_version(mut self, version: TlsVersion) -> Self {
        self.inner.min_tls_version = Some(version);
        self
    }

    #[cfg(feature = "rustls")]
    /// Set the maximum TLS version to allow (default: TLS 1.3).
    pub fn max_tls_version(mut self, version: TlsVersion) -> Self {
        self.inner.max_tls_version = Some(version);
        self
    }

    #[cfg(feature = "rustls")]
    /// Control whether to send the TLS Server Name Indication (SNI) extension
    /// (default: `true`).
    ///
    /// Disabling SNI is incompatible with `Alt-Svc` HTTP/3 upgrades (RFC 7838
    /// §2.3): combining `.tls_sni(false)` with `.http3(Http3Mode::AltSvc)` fails
    /// [`build`](Self::build) with
    /// [`crate::error::AioductError::InvalidConfig`] (`field: "tls_sni"`).
    /// Direct HTTP/3 requests to domain names also fail closed with
    /// `InvalidConfig` before dialing when SNI is disabled (RFC 9114 §3.2),
    /// whereas IP-literal HTTP/3 targets remain permitted.
    pub fn tls_sni(mut self, enable: bool) -> Self {
        self.inner.tls_sni = Some(enable);
        self
    }

    #[cfg(feature = "rustls")]
    /// Accept invalid TLS certificates (INSECURE — for testing/dev only).
    ///
    /// This installs a custom [`crate::tls::RustlsConnector`] via
    /// [`tls`](Self::tls), so combining it with TLS builder modifiers fails
    /// [`build`](Self::build) with
    /// [`crate::error::AioductError::InvalidConfig`].
    pub fn danger_accept_invalid_certs(self) -> Self {
        self.tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
    }

    #[cfg(feature = "rustls")]
    /// Add custom trusted CA certificates alongside the default WebPKI roots.
    pub fn add_root_certificates(mut self, certs: &[crate::tls::Certificate]) -> Self {
        self.inner.extra_root_certs.extend(
            certs
                .iter()
                .map(|c| crate::tls::Certificate { der: c.der.clone() }),
        );
        self
    }

    #[cfg(feature = "rustls")]
    /// Parse and add a PEM CA bundle as custom trusted roots.
    ///
    /// This is the fallible operator-config path. It rejects empty input,
    /// private keys, unsupported PEM sections, malformed input, and
    /// certificates rustls will not accept as trust roots.
    pub fn add_root_certificates_pem_bundle(self, pem: &[u8]) -> Result<Self, crate::AioductError> {
        let certs = crate::tls::Certificate::from_pem_bundle(pem)?;
        Ok(self.add_root_certificates(&certs))
    }

    #[cfg(feature = "rustls")]
    /// Set a client identity (certificate + key) for mutual TLS authentication.
    ///
    /// Connections authenticated with a client certificate disable cross-origin
    /// connection coalescing and use exact-origin pooling (RFC 9001 §4.4,
    /// RFC 9114 §3.3).
    pub fn identity(mut self, identity: crate::tls::Identity) -> Self {
        self.inner.client_identity = Some(identity);
        self
    }

    #[cfg(feature = "rustls")]
    /// Add certificate revocation lists for TLS revocation checking.
    pub fn add_crls(
        mut self,
        crls: impl IntoIterator<Item = crate::tls::CertificateRevocationList>,
    ) -> Self {
        self.inner.crls.extend(crls);
        self
    }

    #[cfg(feature = "rustls")]
    /// Accept TLS certificates with mismatched hostnames (INSECURE — testing only).
    ///
    /// This is separate from `danger_accept_invalid_certs`: the certificate chain
    /// is still validated, but hostname verification is skipped.
    pub fn danger_accept_invalid_hostnames(mut self, accept: bool) -> Self {
        self.inner.danger_accept_invalid_hostnames = accept;
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Configure the HTTP/3 protocol selection and TCP fallback policy for
    /// direct HTTPS requests (default: [`Http3Mode::Disabled`](crate::http3::Http3Mode::Disabled)).
    ///
    /// - [`Http3Mode::Disabled`](crate::http3::Http3Mode::Disabled): do not bind
    ///   QUIC UDP endpoints; use TCP only.
    /// - [`Http3Mode::AltSvc`](crate::http3::Http3Mode::AltSvc): start on TCP and
    ///   opportunistically upgrade via `Alt-Svc` (RFC 7838) or `HTTPS` DNS
    ///   service bindings (RFC 9460), falling back to TCP on connectivity
    ///   failures or `H3_VERSION_FALLBACK`. Requires TLS SNI at [`build`](Self::build)
    ///   per RFC 7838 §2.3.
    /// - [`Http3Mode::Prefer`](crate::http3::Http3Mode::Prefer): attempt HTTP/3
    ///   directly on the first automatic direct HTTPS request and fall back to
    ///   TCP on connectivity-level QUIC failures or `H3_VERSION_FALLBACK`.
    ///   TLS certificate, identity, ALPN, and configuration errors still fail
    ///   closed, explicit `.version(Version::HTTP_3)` requests never fall back,
    ///   and `CONNECT`, `Upgrade`, and `OPTIONS *` stay on TCP.
    /// - [`Http3Mode::Strict`](crate::http3::Http3Mode::Strict): require HTTP/3
    ///   for automatic direct HTTPS requests with no TCP fallback. Explicit
    ///   HTTP/1.x and HTTP/2 requests and `.upgrade()` still use TCP.
    ///
    /// HTTP/3 uses the builder's configured TLS settings (defaulting to WebPKI
    /// roots, or custom TLS modifiers / `.tls(...)`) when [`build`](Self::build)
    /// runs. Per RFC 9114 §3.2, direct HTTP/3 requests targeting a domain name
    /// require TLS SNI; when SNI is disabled via [`tls_sni`](Self::tls_sni) or
    /// a custom [`RustlsConnector`](crate::tls::RustlsConnector), domain-name
    /// HTTP/3 requests fail closed before dialing with
    /// [`AioductError::InvalidConfig`](crate::error::AioductError::InvalidConfig)
    /// (`field: "tls_sni"`), while IP-literal HTTP/3 targets remain allowed.
    pub fn http3(mut self, mode: crate::http3::Http3Mode) -> Self {
        self.inner.h3_mode = mode;
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Bind the shared HTTP/3 UDP endpoint to a fixed local UDP port.
    ///
    /// Pass `0` (the default) to let the operating system (or custom
    /// [`H3UdpSocketFactory`](crate::H3UdpSocketFactory)) assign an ephemeral
    /// port. Setting a non-zero port together with a finite
    /// [`pool_max_connections_per_key`](Self::pool_max_connections_per_key)
    /// fails [`build`](Self::build) with
    /// [`AioductError::InvalidConfig`](crate::error::AioductError::InvalidConfig)
    /// (`field: "http3_local_port"`) because finite-cap mode binds exclusive
    /// per-connection UDP sockets.
    pub fn http3_local_port(mut self, port: u16) -> Self {
        self.inner.h3_local_port = port;
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Enable or disable HTTP/3 0-RTT (early data) for repeat QUIC connections
    /// (RFC 8470, RFC 9001 §4.6, RFC 9114 §7.2.4.2, RFC 9204 §3.2.3).
    ///
    /// When enabled alongside a non-disabled [`http3`](Self::http3) mode:
    /// - Only safe, replayable requests (`GET`, `HEAD`, `OPTIONS`, `TRACE` with
    ///   an empty or buffered body) are sent in 0-RTT; unsafe methods,
    ///   streaming/one-shot bodies, and forwarded requests (`ForwardBuilder`)
    ///   always use 1-RTT.
    /// - Direct origin requests do not emit an `Early-Data: 1` header
    ///   (RFC 8470 §5.1).
    /// - QUIC TLS 1.3 resumption tickets and remembered peer HTTP/3 `SETTINGS`
    ///   are stored in a bounded QUIC-only cache isolated from TCP TLS sessions,
    ///   and post-handshake peer `SETTINGS` are validated per RFC 9114 §7.2.4.2
    ///   and RFC 9204 §3.2.3.
    /// - Early-data rejection or a `425 Too Early` response to a request sent in
    ///   0-RTT is automatically retried once at 1-RTT without backoff.
    ///
    /// Has no effect unless HTTP/3 is also enabled via [`http3`](Self::http3).
    pub fn h3_zero_rtt(mut self, enable: bool) -> Self {
        self.inner.h3_zero_rtt = enable;
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Configure HTTP/3 (QUIC) transport parameters such as flow-control windows,
    /// congestion control, initial congestion window, keep-alive interval, idle
    /// timeout, MTU settings, and `max_field_section_size`.
    ///
    /// Invalid values are validated when [`build`](Self::build) is called,
    /// returning [`crate::error::AioductError::InvalidConfig`] or
    /// [`crate::error::AioductError::ZeroLimit`].
    pub fn http3_config(mut self, config: crate::http3::Http3Config) -> Self {
        self.inner.h3_config = Some(config);
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Configure a custom UDP socket factory for HTTP/3 QUIC endpoints.
    ///
    /// When set, aioduct delegates both shared and exclusive QUIC socket
    /// creation to `factory` instead of binding OS UDP sockets directly.
    /// On Linux, combining a custom factory with `.interface(...)` while
    /// HTTP/3 is enabled fails [`build`](Self::build) with
    /// [`crate::error::AioductError::Unsupported`] because custom factories
    /// cannot enforce `SO_BINDTODEVICE`.
    pub fn h3_udp_socket_factory(mut self, factory: impl crate::H3UdpSocketFactory) -> Self {
        self.inner.h3_udp_socket_factory = Some(Arc::new(factory));
        self
    }
}
