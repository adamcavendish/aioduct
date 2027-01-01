//! Public runtime-agnostic [`DnsResolver`] and [`DnsResolverBuilder`].

#![forbid(unsafe_code)]

use std::fmt;
use std::marker::PhantomData;
use std::mem;
use std::sync::Arc;
#[cfg(any(test, feature = "__fuzz"))]
use std::sync::OnceLock;
#[cfg(test)]
use std::time::Instant;

use super::cache::{DnsCache, DnsCacheConfig, SharedDnsCache};
use super::config::{DnsConfig, SystemConfigSnapshot};
use super::driver::MdnsInterfaceCache;
use super::driver::pool::DnsConnPool;
#[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
use super::driver::tls::DnsTlsConfig;
use super::machine::lookup::LookupMachineConfig;
use super::servers::{ServerTracker, SharedServerTracker};
use super::system_conf::reloader::SystemConfig;
use crate::AioductError;
use crate::clock::{OnceMonoClock, SystemClock};
#[cfg(any(test, feature = "__fuzz"))]
use crate::core::time::Timeline;
use crate::runtime::{
    EndpointPlan, EndpointPlanStream, EndpointQuery, Resolve, ResolvePlan, ResolvePlanFuture,
    ResolveRequest, RuntimeCompletion, ServiceBindingPlan, ServiceBindingPlanFuture,
    ServiceBindingQuery,
};

/// Persistent clock domain for [`DnsResolverState`].
pub(super) enum ResolverClock {
    /// Cross-runtime [`SystemClock`] resolver: persistent cache, server-health
    /// tracker, OS config reloader, and mDNS interface cache use
    /// `MonoClock::system()`, while per-lookup execution deadlines run on the
    /// driving transport's own clock.
    System,
    /// Runtime-bound resolver (`DnsResolver<R>`): persistent state and
    /// per-lookup execution deadlines share one inline, lazily-anchored
    /// [`OnceMonoClock::for_runtime`].
    Runtime(OnceMonoClock),
    /// Synthetic test/fuzz `DnsTransport` harness without a
    /// [`RuntimeCompletion`] type: lazily anchors one transport [`Timeline`]
    /// shared across execution and store.
    #[cfg(any(test, feature = "__fuzz"))]
    TransportLazy(OnceLock<Timeline>),
}

/// Shared synchronous state owned by [`DnsResolver`] and referenced by
/// [`ResolvePlan`], [`EndpointPlan`], and [`ServiceBindingPlan`] while a lookup
/// is driven on a runtime.
///
/// Always `Send + Sync + 'static`: holds no runtime handles; pooled TCP, DoT,
/// DoH, DoQ, and DoH3 connections live inside [`DnsConnPool`] scoped to the
/// resolver and calling runtime and are torn down automatically on resolver or
/// runtime drop.
pub(crate) struct DnsResolverState {
    pub(crate) system_config: SystemConfig,
    pub(crate) cache: SharedDnsCache,
    pub(crate) tracker: SharedServerTracker,
    pub(crate) machine_config: LookupMachineConfig,
    pub(crate) pool: DnsConnPool,
    pub(crate) mdns_interfaces: MdnsInterfaceCache,
    pub(super) clock: ResolverClock,
    #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
    pub(crate) tls: DnsTlsConfig,
}

impl AsRef<MdnsInterfaceCache> for DnsResolverState {
    fn as_ref(&self) -> &MdnsInterfaceCache {
        &self.mdns_interfaces
    }
}

impl DnsResolverState {
    /// Assert in debug builds that a runtime-bound resolver is driven only on
    /// its matching [`RuntimeCompletion`] `R`, without forcing lazy clock
    /// anchoring.
    pub(crate) fn assert_drive_runtime<R: RuntimeCompletion>(&self) {
        if let ResolverClock::Runtime(clock) = &self.clock {
            clock.assert_runtime::<R>();
        }
    }

    #[cfg(test)]
    pub(super) fn anchored_timeline(&self) -> Option<Timeline> {
        match &self.clock {
            ResolverClock::System => None,
            ResolverClock::Runtime(clock) => clock.anchored_timeline(),
            ResolverClock::TransportLazy(lock) => lock.get().copied(),
        }
    }

    #[cfg(test)]
    pub(super) fn anchor_transport_timeline(&self, origin: Instant) -> Timeline {
        match &self.clock {
            ResolverClock::TransportLazy(lock) => *lock.get_or_init(|| Timeline::new(origin)),
            ResolverClock::Runtime(clock) => clock
                .resolve_with_timeline()
                .1
                .expect("runtime clock must carry a Timeline"),
            ResolverClock::System => OnceMonoClock::system()
                .anchored_timeline()
                .expect("system clock must carry a Timeline"),
        }
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn from_snapshot_for_harness(
        snapshot: SystemConfigSnapshot,
        cache_max_entries: usize,
    ) -> Arc<Self> {
        Self::from_snapshot_with_machine_config(
            snapshot,
            cache_max_entries,
            LookupMachineConfig::default(),
        )
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn from_snapshot_with_machine_config(
        snapshot: SystemConfigSnapshot,
        cache_max_entries: usize,
        machine_config: LookupMachineConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            system_config: SystemConfig::from_snapshot(snapshot),
            cache: SharedDnsCache::new(
                DnsCacheConfig::default().with_max_entries(cache_max_entries),
            ),
            tracker: SharedServerTracker::new(),
            machine_config,
            pool: DnsConnPool::new(),
            mdns_interfaces: MdnsInterfaceCache::new(),
            clock: ResolverClock::TransportLazy(OnceLock::new()),
            #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
            tls: DnsTlsConfig::default_lazy(),
        })
    }

    /// Acquire cache and server-health locks in canonical order (`cache` then
    /// `tracker`) for a short synchronous state-machine step, dropping both
    /// guards immediately before any `.await`.
    pub(crate) fn with_shared_state<R>(
        &self,
        f: impl FnOnce(&mut DnsCache, &mut ServerTracker) -> R,
    ) -> R {
        self.cache
            .with_cache(|cache| self.tracker.with_tracker(|tracker| f(cache, tracker)))
    }

    /// Return `true` when `request` will initially route over cryptographically
    /// protected DNS (`DnssecPolicy::Validate`, `trust_ad`, DoT, DoH, DoQ, or
    /// DoH3) per RFC 9460 §3.1.
    #[cfg(feature = "rustls")]
    pub(crate) fn is_resolve_pre_query_protected(&self, request: &ResolveRequest) -> bool {
        let current = self.system_config.current();
        super::machine::lookup::is_resolve_pre_query_protected(
            request,
            &current.snapshot,
            &current.view,
        )
    }

    /// Return `true` when `query` will initially route over cryptographically
    /// protected DNS (`DnssecPolicy::Validate`, `trust_ad`, DoT, DoH, DoQ, or
    /// DoH3) per RFC 9460 §3.1.
    #[cfg(feature = "rustls")]
    pub(crate) fn is_service_binding_pre_query_protected(
        &self,
        query: &ServiceBindingQuery,
    ) -> bool {
        let current = self.system_config.current();
        super::machine::lookup::is_service_binding_pre_query_protected(
            query,
            &current.snapshot,
            &current.view,
        )
    }

    /// Return `true` when ordinary non-SVCB resolution of `origin_host` tries
    /// `dns_target` as its first lookup candidate.
    #[cfg(feature = "rustls")]
    pub(crate) fn origin_resolves_directly(&self, origin_host: &str, dns_target: &str) -> bool {
        let current = self.system_config.current();
        super::machine::lookup::origin_resolves_directly(
            origin_host,
            dns_target,
            &current.snapshot,
            &current.view,
        )
    }
}

/// Builder for configuring a [`DnsResolver`].
///
/// Defaults to the operating system's DNS configuration with lazy, async-safe
/// reloading (at most once every 5 seconds). Call [`config`](Self::config) to
/// supply an explicit static [`DnsConfig`], and (with the `dot`, `doh`, `doq`,
/// or `doh3` feature) `tls` to supply a custom TLS connector for encrypted DNS
/// transports.
///
/// Finish with [`build`](Self::build) for a portable cross-runtime
/// `DnsResolver<SystemClock>` (implementing [`Resolve`]), or
/// [`build_for_runtime`](Self::build_for_runtime) for a runtime-bound
/// `DnsResolver<R>` whose DNS cache TTLs, server backoff, OS config reloader,
/// and mDNS interface cache advance coherently with runtime `R`'s clock (such
/// as `tokio::time::pause()` or a virtual clock).
#[must_use = "a DnsResolverBuilder does nothing unless you call `.build()` or `.build_for_runtime()`"]
pub struct DnsResolverBuilder {
    config: Option<Box<DnsConfig>>,
    #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
    tls: Option<crate::tls::RustlsConnector>,
}

impl Default for DnsResolverBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for DnsResolverBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut dbg = f.debug_struct("DnsResolverBuilder");
        match &self.config {
            None => {
                dbg.field("source", &"system");
            }
            Some(config) => {
                dbg.field("config", config);
            }
        }
        #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
        dbg.field("custom_tls", &self.tls.is_some());
        dbg.finish()
    }
}

impl DnsResolverBuilder {
    /// Start a new builder defaulting to the operating system's DNS
    /// configuration.
    pub fn new() -> Self {
        Self {
            config: None,
            #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
            tls: None,
        }
    }

    /// Use an explicit, static [`DnsConfig`] instead of loading and lazily
    /// reloading OS DNS configuration.
    pub fn config(mut self, config: DnsConfig) -> Self {
        self.config = Some(Box::new(config));
        self
    }

    /// Configure the TLS connector used for encrypted DNS transports
    /// (DNS-over-TLS, DNS-over-HTTPS, DNS-over-QUIC, and DNS-over-HTTP/3).
    ///
    /// Requires the `dot`, `doh`, `doq`, or `doh3` feature. By default,
    /// encrypted DNS queries use standard WebPKI root certificates
    /// independently of any origin HTTP client TLS settings. Protocol-specific
    /// ALPN values (`dot` for DoT; `h2`/`http/1.1` for DoH; `doq` for DoQ;
    /// `h3` for DoH3) are derived automatically from `connector`.
    #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
    pub fn tls(mut self, connector: crate::tls::RustlsConnector) -> Self {
        self.tls = Some(connector);
        self
    }

    /// Build a cross-runtime [`DnsResolver<SystemClock>`] implementing
    /// [`Resolve`].
    ///
    /// # Errors
    ///
    /// When using the default OS DNS configuration, returns
    /// [`AioductError::Unsupported`] on operating systems without a native DNS
    /// configuration reader (such as Android and iOS), or [`AioductError::Io`]
    /// if reading required OS DNS configuration fails. Static [`Self::config`]
    /// builds are infallible.
    pub fn build(self) -> Result<DnsResolver<SystemClock>, AioductError> {
        self.build_with_clock(ResolverClock::System)
    }

    /// Build a runtime-bound [`DnsResolver<R>`] lazily anchored to runtime
    /// `R`'s monotonic clock.
    ///
    /// Clock anchoring is lazy: `R::now()` is not called until the first lookup
    /// executes on `R`, so construction succeeds outside an entered runtime
    /// context. Attach the returned resolver to a matching client with
    /// [`HttpEngineBuilder::dns_resolver`](crate::HttpEngineBuilder::dns_resolver)
    /// or drive lookups directly via [`DnsResolver::resolve`],
    /// [`DnsResolver::resolve_endpoints`], and
    /// [`DnsResolver::resolve_service_binding`].
    ///
    /// # Errors
    ///
    /// When using the default OS DNS configuration, returns
    /// [`AioductError::Unsupported`] on operating systems without a native DNS
    /// configuration reader (such as Android and iOS), or [`AioductError::Io`]
    /// if reading required OS DNS configuration fails. Static [`Self::config`]
    /// builds are infallible.
    pub fn build_for_runtime<R: RuntimeCompletion>(self) -> Result<DnsResolver<R>, AioductError> {
        self.build_with_clock(ResolverClock::Runtime(OnceMonoClock::for_runtime::<R>()))
    }

    fn build_with_clock<D>(self, clock: ResolverClock) -> Result<DnsResolver<D>, AioductError> {
        let (system_config, cache_max_entries) = match self.config {
            None => {
                let system_config = SystemConfig::from_system()?;
                let cache_max_entries = system_config.current().snapshot.config.cache_max_entries;
                (system_config, cache_max_entries)
            }
            Some(boxed) => static_system_config(*boxed),
        };

        #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
        let tls = match self.tls {
            Some(connector) => DnsTlsConfig::from_connector(&connector),
            None => DnsTlsConfig::default_lazy(),
        };

        Ok(DnsResolver::from_parts(
            system_config,
            cache_max_entries,
            clock,
            #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
            tls,
        ))
    }
}

fn static_system_config(mut config: DnsConfig) -> (SystemConfig, usize) {
    let cache_max_entries = config.cache_max_entries;
    let hosts = mem::take(&mut config.hosts);
    let snapshot = SystemConfigSnapshot { config, hosts };
    (SystemConfig::from_snapshot(snapshot), cache_max_entries)
}

/// Runtime-agnostic DNS stub resolver supporting UDP, automatic TCP
/// fallback, optional Multicast DNS, optional DNS-over-TLS (`dot`),
/// DNS-over-HTTPS (`doh`), DNS-over-QUIC (`doq`), DNS-over-HTTP/3 (`doh3`),
/// and client-side DNSSEC validation (`dnssec`), positive/negative/zone-trust
/// caching, split-DNS routing, streaming endpoint discovery, and RFC 9460
/// SVCB / HTTPS service-binding resolution.
///
/// `DnsResolver<D>` holds no runtime handles and is always
/// `Clone + Send + Sync + 'static`. Pooled TCP, DoT, DoH, DoQ, and DoH3
/// connections are managed internally per resolver and calling runtime scope
/// and torn down on resolver or runtime drop.
///
/// # Clock Domain
///
/// The type parameter `D` marks which monotonic clock domain owns this
/// resolver's persistent cache TTLs, server-health backoff, OS config reload
/// throttle, and mDNS interface cache:
///
/// - `DnsResolver` (default `D = SystemClock`), created with
///   [`DnsResolver::from_system`], [`DnsResolver::from_config`], or
///   [`DnsResolverBuilder::build`], uses the process-global OS monotonic clock
///   for persistent state while keeping per-lookup execution deadlines on the
///   driving runtime's clock. It implements [`Resolve`], so it can be shared
///   across any combination of `TokioClient`, `SmolClient`, `CompioClient`,
///   blocking clients, [`FallbackResolver`](crate::FallbackResolver), or
///   [`StaticResolver`](crate::StaticResolver), and attached via
///   [`HttpEngineBuilder::resolver`](crate::HttpEngineBuilder::resolver).
/// - `DnsResolver<R>`, created with
///   [`DnsResolverBuilder::build_for_runtime`], lazily anchors both persistent
///   store state and execution deadlines to runtime `R`'s monotonic clock so
///   cache TTLs, backoff, reload throttling, and mDNS interface caching advance
///   coherently under `tokio::time::pause()` or virtual clocks. `DnsResolver<R>`
///   does **not** implement [`Resolve`] (preventing accidental cross-runtime
///   sharing at compile time); attach it to a matching client with
///   [`HttpEngineBuilder::dns_resolver`](crate::HttpEngineBuilder::dns_resolver),
///   or drive lookups directly via [`DnsResolver::resolve`],
///   [`DnsResolver::resolve_endpoints`], and
///   [`DnsResolver::resolve_service_binding`].
///
/// Passing a runtime-bound `DnsResolver<R>` to combinators that require
/// [`Resolve`] is rejected at compile time:
///
/// ```compile_fail,E0277
/// use aioduct::{DnsResolver, FallbackResolver, Resolve, RuntimeCompletion};
///
/// # fn reject_fallback<R: RuntimeCompletion>(
/// #     resolver: DnsResolver<R>,
/// #     fallback: impl Resolve,
/// # ) {
/// let _ = FallbackResolver::new(resolver, fallback);
/// # }
/// ```
///
/// ```compile_fail,E0277
/// use std::sync::Arc;
/// use aioduct::{DnsResolver, RuntimeCompletion, StaticResolver};
///
/// # fn reject_static<R: RuntimeCompletion>(resolver: DnsResolver<R>) {
/// let _ = StaticResolver::new(Some(Arc::new(resolver)));
/// # }
/// ```
///
/// # Runtime Transport Selection and Connection Reuse
///
/// On built-in runtimes (`TokioRuntime`, `SmolRuntime`, and `CompioRuntime`),
/// `DnsResolver` uses each runtime's native UDP and TCP sockets directly
/// (`Send` on `TokioRuntime`/`SmolRuntime`, `!Send` on `CompioRuntime`) and
/// pools persistent connections per runtime scope:
/// - **DoH (RFC 8484 §5.2)**: HTTP/2 connections coalesce concurrent cold
///   dials and multiplex concurrent `AAAA`/`A` queries, CNAME hops, and
///   follow-up lookups over one TLS session, automatically retiring on
///   `GOAWAY` or idle timeout; HTTP/1.1 DoH connections reuse keep-alive
///   sessions sequentially.
/// - **DoH3 (RFC 8484 over RFC 9114)**: QUIC + HTTP/3 connections coalesce
///   concurrent cold dials, multiplex independent DNS `POST` queries onto
///   separate client-initiated bidirectional QUIC streams using ALPN `"h3"`,
///   retire cleanly on `GOAWAY` or idle timeout while allowing in-flight
///   streams below `last_stream_id` to complete, and cancel individual
///   timed-out streams with `STOP_SENDING` (`H3_REQUEST_CANCELLED`).
/// - **DoQ (RFC 9250 §§4.2, 5.5.1)**: QUIC connections coalesce concurrent
///   cold dials, multiplex independent DNS transactions onto separate
///   client-initiated bidirectional QUIC streams without head-of-line
///   blocking, cancel individual timed-out streams with `STOP_SENDING`
///   (`DOQ_REQUEST_CANCELLED`), pad queries with EDNS(0) Padding (RFC 7830 /
///   RFC 8467), and retire cleanly on idle timeout or resolver drop.
/// - **DoT (RFC 7858 §3.4) and TCP (RFC 7766 §6.2 / §7)**: pipelined
///   connections coalesce concurrent cold dials, enforce in-flight Message ID
///   uniqueness, demultiplex out-of-order responses, and transparently retry
///   once on a fresh connection when a reused or pipelined peer closes early.
/// - **Runtime isolation**: `TokioRuntime` buckets are scoped by Tokio runtime
///   ID and `CompioRuntime` buckets live in thread-local runtime-scoped
///   storage, so distinct `Blocking*Client` sessions or runtimes sharing one
///   `DnsResolver` never cross-pollinate or stall, and dropping a runtime or
///   resolver tears down its pooled connections promptly.
///
/// Custom or wrapper [`RuntimeCompletion`](crate::runtime::RuntimeCompletion)
/// implementations (including newtype wrappers around a built-in runtime) fall
/// back to an internal `async-io` socket adapter that performs UDP and TCP I/O
/// via `async-io` while driving all clocks, deadlines, and timers through
/// `R::now` and `R::sleep_until`. Because `RuntimeCompletion` does not require
/// a task spawner, the fallback adapter reuses idle TCP, DoT, and DoH
/// connections sequentially without spawning detached background tasks.
///
/// # Paused Tokio Time Limitation
///
/// Do **not** use `tokio::time::pause()` when sharing a runtime-bound
/// `DnsResolver<TokioRuntime>` across multiple Tokio runtimes; paused Tokio
/// clocks are only supported for single-runtime tests.
pub struct DnsResolver<D = SystemClock> {
    state: Arc<DnsResolverState>,
    _clock: PhantomData<fn(D) -> D>,
}

impl<D> Clone for DnsResolver<D> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            _clock: PhantomData,
        }
    }
}

impl DnsResolver<SystemClock> {
    /// Start a [`DnsResolverBuilder`] to configure static or OS DNS settings,
    /// custom encrypted-DNS TLS roots, or a runtime-bound clock domain.
    pub fn builder() -> DnsResolverBuilder {
        DnsResolverBuilder::new()
    }

    /// Construct a cross-runtime resolver backed by the operating system's DNS
    /// configuration with lazy, async-safe reloading (at most once every 5
    /// seconds).
    ///
    /// When upstream name servers or split-DNS routes change across a reload
    /// (for example on network or VPN switches), cached entries and server
    /// health state are cleared automatically and [`EndpointView`](crate::EndpointView)
    /// rotates to isolate the new DNS view.
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::Unsupported`] on operating systems without a
    /// native DNS configuration reader (such as Android and iOS), or
    /// [`AioductError::Io`] if reading required OS DNS configuration fails.
    pub fn from_system() -> Result<Self, AioductError> {
        Self::builder().build()
    }

    /// Construct a cross-runtime resolver backed by an explicit, static
    /// [`DnsConfig`].
    ///
    /// Uses a dedicated stable [`EndpointView`](crate::EndpointView) and
    /// performs no automatic OS configuration reloading.
    pub fn from_config(config: DnsConfig) -> Self {
        let (system_config, cache_max_entries) = static_system_config(config);
        Self::from_parts(
            system_config,
            cache_max_entries,
            ResolverClock::System,
            #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
            DnsTlsConfig::default_lazy(),
        )
    }

    #[cfg(test)]
    pub(crate) fn from_system_config_for_test(system_config: SystemConfig) -> Self {
        let cache_max_entries = system_config.current().snapshot.config.cache_max_entries;
        Self::from_parts(
            system_config,
            cache_max_entries,
            ResolverClock::System,
            #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
            DnsTlsConfig::default_lazy(),
        )
    }
}

impl<R: RuntimeCompletion> DnsResolver<R> {
    /// Resolve a hostname to socket addresses directly on runtime `R`
    /// (runtime-bound equivalent of [`Resolve::resolve`]).
    ///
    /// The returned [`ResolvePlanFuture<R>`] is `Send` when `R::Mode` is
    /// [`SendMode`](crate::mode::SendMode) and `R::Sleep: Send`
    /// (`TokioRuntime`, `SmolRuntime`), and `!Send` when `R::Mode` is
    /// [`LocalMode`](crate::mode::LocalMode) (`CompioRuntime`).
    ///
    /// # Errors
    ///
    /// The returned future resolves to [`AioductError::Timeout`] if
    /// `request.timeout` elapses, [`AioductError::Dns`] if DNS resolution
    /// fails, or [`AioductError::Io`] if no addresses match
    /// `request.address_family` or the query is rejected (such as `.onion.`).
    pub fn resolve(&self, request: ResolveRequest) -> ResolvePlanFuture<R> {
        ResolvePlan::sans_io(Arc::clone(&self.state), request).drive::<R>()
    }

    /// Stream per-family endpoint discovery answers directly on runtime `R`
    /// (runtime-bound equivalent of [`Resolve::resolve_endpoints`]).
    ///
    /// The returned [`EndpointPlanStream<R>`] is `Send + Unpin` when `R::Mode`
    /// is [`SendMode`](crate::mode::SendMode) and `R::Sleep: Send`, and
    /// `!Send + Unpin` when `R::Mode` is [`LocalMode`](crate::mode::LocalMode).
    ///
    /// # Errors
    ///
    /// The returned stream yields [`AioductError::Timeout`] if `query.timeout`
    /// elapses before any answer is delivered, or [`AioductError::Dns`] /
    /// [`AioductError::Io`] on unscoped lookup errors.
    pub fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlanStream<R> {
        EndpointPlan::sans_io(Arc::clone(&self.state), query).drive::<R>()
    }

    /// Resolve RFC 9460 SVCB / HTTPS service-binding records directly on
    /// runtime `R` (runtime-bound equivalent of
    /// [`Resolve::resolve_service_binding`]).
    ///
    /// The returned [`ServiceBindingPlanFuture<R>`] is `Send` when `R::Mode`
    /// is [`SendMode`](crate::mode::SendMode) and `R::Sleep: Send`, and
    /// `!Send` when `R::Mode` is [`LocalMode`](crate::mode::LocalMode).
    ///
    /// # Errors
    ///
    /// The returned future resolves to [`AioductError::Timeout`] if
    /// `query.timeout` elapses, [`AioductError::InvalidConfig`] for invalid
    /// RFC 9460 §9 `SVCB` schemes, [`AioductError::Dns`] if DNS resolution
    /// fails, or [`AioductError::Io`] if the query is rejected (such as
    /// `.onion.`).
    pub fn resolve_service_binding(
        &self,
        query: ServiceBindingQuery,
    ) -> ServiceBindingPlanFuture<R> {
        ServiceBindingPlan::sans_io(Arc::clone(&self.state), query).drive::<R>()
    }

    /// Infallible internal constructor used by `HttpEngineBuilder::dns`,
    /// `dns_over_https`, `dns_over_http3`, `dns_over_tls`, and `dns_over_quic`
    /// to create a client-owned runtime-bound resolver.
    pub(crate) fn from_config_for_runtime_internal(config: DnsConfig) -> Self {
        let (system_config, cache_max_entries) = static_system_config(config);
        Self::from_parts(
            system_config,
            cache_max_entries,
            ResolverClock::Runtime(OnceMonoClock::for_runtime::<R>()),
            #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
            DnsTlsConfig::default_lazy(),
        )
    }

    /// Internal constructor used by `HttpEngineBuilder::dns_from_system` after
    /// eagerly loading the OS [`SystemConfig`].
    pub(crate) fn from_system_config_for_runtime_internal(system_config: SystemConfig) -> Self {
        let cache_max_entries = system_config.current().snapshot.config.cache_max_entries;
        Self::from_parts(
            system_config,
            cache_max_entries,
            ResolverClock::Runtime(OnceMonoClock::for_runtime::<R>()),
            #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
            DnsTlsConfig::default_lazy(),
        )
    }
}

impl<D> DnsResolver<D> {
    fn from_parts(
        system_config: SystemConfig,
        cache_max_entries: usize,
        clock: ResolverClock,
        #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
        tls: DnsTlsConfig,
    ) -> Self {
        let cache =
            SharedDnsCache::new(DnsCacheConfig::default().with_max_entries(cache_max_entries));
        let tracker = SharedServerTracker::new();
        let state = Arc::new(DnsResolverState {
            system_config,
            cache,
            tracker,
            machine_config: LookupMachineConfig::default(),
            pool: DnsConnPool::new(),
            mdns_interfaces: MdnsInterfaceCache::new(),
            clock,
            #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
            tls,
        });
        Self {
            state,
            _clock: PhantomData,
        }
    }

    /// Convert a compile-time-verified [`DnsResolver<R>`] into an internal
    /// [`Resolve`] trait object for storage inside `HttpEngineBuilder`.
    pub(crate) fn into_attached_resolver(self) -> Arc<dyn Resolve> {
        Arc::new(AttachedDnsResolver { state: self.state })
    }

    #[cfg(test)]
    pub(crate) fn state_for_test(&self) -> Arc<DnsResolverState> {
        Arc::clone(&self.state)
    }

    #[cfg(test)]
    pub(crate) fn anchored_timeline_for_test(&self) -> Option<Timeline> {
        self.state.anchored_timeline()
    }

    #[cfg(all(test, feature = "tokio"))]
    pub(crate) fn seed_positive_cache_for_test(
        &self,
        key: super::cache::CacheKey,
        input: super::cache::PositiveEntryInput,
    ) {
        let now = match &self.state.clock {
            ResolverClock::System => crate::clock::MonoClock::system().now(),
            ResolverClock::Runtime(clock) => clock.now(),
            ResolverClock::TransportLazy(_) => crate::core::time::MonoTime::ZERO,
        };
        self.state.cache.insert_positive(key, input, now);
    }
}

impl<D> fmt::Debug for DnsResolver<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let current = self.state.system_config.current();
        let mut dbg = f.debug_struct("DnsResolver");
        dbg.field("name_servers", &current.snapshot.config.name_servers)
            .field("search", &current.snapshot.config.search)
            .field("domain_routes", &current.snapshot.config.domain_routes)
            .field("mdns_policy", &current.snapshot.config.mdns_policy);
        #[cfg(any(
            feature = "dnssec",
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        dbg.field("dnssec_policy", &current.snapshot.config.dnssec_policy);
        dbg.field("generation", &current.generation)
            .field("cached_entries", &self.state.cache.len())
            .finish()
    }
}

/// Internal [`Resolve`] adapter for a [`DnsResolver<R>`] whose clock domain
/// `R` has already been statically verified by
/// [`HttpEngineBuilder`](crate::HttpEngineBuilder).
struct AttachedDnsResolver {
    state: Arc<DnsResolverState>,
}

macro_rules! impl_dns_resolve {
    ($ty:ty) => {
        impl Resolve for $ty {
            fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
                ResolvePlan::sans_io(Arc::clone(&self.state), request)
            }

            fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
                EndpointPlan::sans_io(Arc::clone(&self.state), query)
            }

            fn resolve_service_binding(&self, query: ServiceBindingQuery) -> ServiceBindingPlan {
                ServiceBindingPlan::sans_io(Arc::clone(&self.state), query)
            }

            #[cfg(feature = "rustls")]
            fn __supports_service_binding(
                &self,
                _token: crate::runtime::ResolveInternalToken,
            ) -> bool {
                true
            }

            #[cfg(feature = "rustls")]
            fn __is_resolve_pre_query_protected(
                &self,
                request: &ResolveRequest,
                _token: crate::runtime::ResolveInternalToken,
            ) -> Option<bool> {
                Some(self.state.is_resolve_pre_query_protected(request))
            }

            #[cfg(feature = "rustls")]
            fn __is_service_binding_pre_query_protected(
                &self,
                query: &ServiceBindingQuery,
                _token: crate::runtime::ResolveInternalToken,
            ) -> Option<bool> {
                Some(self.state.is_service_binding_pre_query_protected(query))
            }

            #[cfg(feature = "rustls")]
            fn __origin_resolves_directly(
                &self,
                origin_host: &str,
                dns_target: &str,
                _token: crate::runtime::ResolveInternalToken,
            ) -> bool {
                self.state.origin_resolves_directly(origin_host, dns_target)
            }
        }
    };
}

impl_dns_resolve!(AttachedDnsResolver);
impl_dns_resolve!(DnsResolver<SystemClock>);

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;
    use crate::dns::{DnsConfig, NameServer};
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

    #[test]
    fn resolver_and_builder_are_send_sync_unpin_even_for_local_runtime() {
        fn assert_send_sync_unpin<T: Send + Sync + Unpin + 'static>() {}

        assert_send_sync_unpin::<DnsResolverBuilder>();
        assert_send_sync_unpin::<DnsResolver>();
        assert_send_sync_unpin::<DnsResolver<FakeRuntime>>();
        assert_send_sync_unpin::<DnsResolver<FakeLocalRuntime>>();
    }

    #[test]
    fn from_config_debug_and_clone_reflect_configured_servers() {
        let udp = NameServer::udp(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53))).unwrap();
        let config = DnsConfig::from_name_servers([udp]);
        let resolver = DnsResolver::from_config(config);
        assert!(matches!(resolver.state.clock, ResolverClock::System));
        let cloned = resolver.clone();
        let debug = format!("{cloned:?}");
        assert!(debug.contains("DnsResolver"));
        assert!(debug.contains("192.0.2.1:53"));
    }

    #[test]
    fn builder_configures_system_and_runtime_bound_resolvers_lazily() {
        let udp = NameServer::udp(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53))).unwrap();
        let builder = DnsResolver::builder().config(DnsConfig::from_name_servers([udp.clone()]));
        assert!(format!("{builder:?}").contains("DnsResolverBuilder"));

        // Building outside an entered FakeRuntime context succeeds and stays unanchored.
        let rt_resolver: DnsResolver<FakeRuntime> = DnsResolver::builder()
            .config(DnsConfig::from_name_servers([udp.clone()]))
            .build_for_runtime()
            .unwrap();
        assert!(
            rt_resolver.state.anchored_timeline().is_none(),
            "build_for_runtime must not eagerly anchor its runtime clock"
        );
        let rt_cloned = rt_resolver.clone();
        assert!(Arc::ptr_eq(&rt_resolver.state, &rt_cloned.state));
        assert!(format!("{rt_cloned:?}").contains("192.0.2.1:53"));

        let sys_resolver = DnsResolver::builder()
            .config(DnsConfig::from_name_servers([udp]))
            .build()
            .unwrap();
        assert!(matches!(sys_resolver.state.clock, ResolverClock::System));
    }

    #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
    #[test]
    fn builder_with_tls_configures_system_and_runtime_resolvers() {
        let server = NameServer::udp(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53))).unwrap();
        let builder = DnsResolver::builder()
            .config(DnsConfig::from_name_servers([server.clone()]))
            .tls(crate::tls::RustlsConnector::with_webpki_roots());
        let dbg = format!("{builder:?}");
        assert!(dbg.contains("custom_tls: true"));

        let sys = builder.build().unwrap();
        assert!(matches!(sys.state.clock, ResolverClock::System));
        assert!(format!("{sys:?}").contains("192.0.2.1:53"));

        let rt: DnsResolver<FakeRuntime> = DnsResolver::builder()
            .config(DnsConfig::from_name_servers([server]))
            .tls(crate::tls::RustlsConnector::with_webpki_roots())
            .build_for_runtime()
            .unwrap();
        assert!(rt.state.anchored_timeline().is_none());
        assert!(format!("{rt:?}").contains("192.0.2.1:53"));
    }

    #[test]
    fn from_system_smoke_loads_live_os_configuration() {
        let res = DnsResolver::from_system();
        #[cfg(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "windows",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            let resolver = res.expect("system DnsResolver should construct on desktop/server OS");
            assert!(format!("{resolver:?}").contains("DnsResolver"));
            let rt_resolver = DnsResolver::builder()
                .build_for_runtime::<FakeRuntime>()
                .expect("runtime-bound system DnsResolver should construct lazily outside runtime");
            assert!(rt_resolver.state.anchored_timeline().is_none());
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "windows",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        {
            assert!(matches!(res, Err(AioductError::Unsupported(_))));
        }
    }
}
