//! Public runtime-agnostic Sans-IO [`DnsResolver`] implementing [`Resolve`].

#![forbid(unsafe_code)]

use std::fmt;
use std::mem;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use super::cache::{DnsCache, DnsCacheConfig, SharedDnsCache};
use super::config::{DnsConfig, SystemConfigSnapshot};
use super::driver::MdnsInterfaceCache;
use super::driver::pool::DnsConnPool;
#[cfg(any(feature = "dot", feature = "doh"))]
use super::driver::tls::DnsTlsConfig;
use super::machine::lookup::LookupMachineConfig;
use super::servers::{ServerTracker, SharedServerTracker};
use super::system_conf::reloader::SystemConfig;
use crate::AioductError;
use crate::core::time::Timeline;
use crate::runtime::{
    EndpointPlan, EndpointQuery, Resolve, ResolvePlan, ResolveRequest, ServiceBindingPlan,
    ServiceBindingQuery,
};

/// Shared synchronous state owned by [`DnsResolver`] and referenced by
/// [`ResolvePlan`], [`EndpointPlan`], and [`ServiceBindingPlan`] while a lookup
/// is driven on a runtime.
///
/// Always `Send + Sync + 'static`: holds no runtime handles; pooled TCP, DoT,
/// and DoH connections live inside [`DnsConnPool`] scoped to the resolver and
/// calling runtime and are torn down automatically on resolver or runtime drop.
pub(crate) struct DnsResolverState {
    pub(crate) system_config: SystemConfig,
    pub(crate) cache: SharedDnsCache,
    pub(crate) tracker: SharedServerTracker,
    pub(crate) machine_config: LookupMachineConfig,
    pub(crate) pool: Arc<DnsConnPool>,
    pub(crate) mdns_interfaces: Arc<MdnsInterfaceCache>,
    timeline: OnceLock<Timeline>,
    #[cfg(any(feature = "dot", feature = "doh"))]
    pub(crate) tls: Arc<DnsTlsConfig>,
}

impl DnsResolverState {
    /// Return this resolver's monotonic [`Timeline`], lazily anchoring it at
    /// `sample_now()` on first use so construction never reads an ambient
    /// clock before entering a runtime.
    pub(super) fn timeline(&self, sample_now: impl FnOnce() -> Instant) -> Timeline {
        *self.timeline.get_or_init(|| Timeline::new(sample_now()))
    }

    #[cfg(test)]
    pub(super) fn anchored_timeline(&self) -> Option<Timeline> {
        self.timeline.get().copied()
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
            pool: Arc::new(DnsConnPool::new()),
            mdns_interfaces: Arc::new(MdnsInterfaceCache::new()),
            timeline: OnceLock::new(),
            #[cfg(any(feature = "dot", feature = "doh"))]
            tls: Arc::new(DnsTlsConfig::default_lazy()),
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
    /// protected DNS (`DnssecPolicy::Validate`, `trust_ad`, DoT, DoH, or DoQ)
    /// per RFC 9460 §3.1.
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
    /// protected DNS (`DnssecPolicy::Validate`, `trust_ad`, DoT, DoH, or DoQ)
    /// per RFC 9460 §3.1.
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

/// Runtime-agnostic Sans-IO DNS stub resolver supporting UDP, automatic TCP
/// fallback, optional Multicast DNS, optional DNS-over-TLS (`dot`),
/// DNS-over-HTTPS (`doh`), and client-side DNSSEC validation (`dnssec`),
/// positive/negative/zone-trust caching, split-DNS routing, streaming endpoint
/// discovery, and RFC 9460 SVCB / HTTPS service-binding resolution.
///
/// `DnsResolver` holds no runtime handles and is always
/// `Clone + Send + Sync + 'static`. Pooled TCP, DoT, and DoH connections are
/// managed internally per resolver and calling runtime scope and torn down on
/// resolver or runtime drop. The same resolver instance can be used on
/// `TokioClient`, `SmolClient`, `CompioClient`, blocking clients, or driven
/// directly via [`ResolvePlan::drive`], [`EndpointPlan::drive`], and
/// [`ServiceBindingPlan::drive`].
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
/// Do **not** use `tokio::time::pause()` when sharing a `DnsResolver` across
/// multiple clients or runtimes; paused Tokio clocks are only supported for
/// single-client, single-runtime tests.
#[derive(Clone)]
pub struct DnsResolver {
    state: Arc<DnsResolverState>,
}

impl DnsResolver {
    /// Construct a resolver backed by the operating system's DNS configuration
    /// with lazy, async-safe reloading (at most once every 5 seconds).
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
        let system_config = SystemConfig::from_system()?;
        let cache_max_entries = system_config.current().snapshot.config.cache_max_entries;
        Ok(Self::from_parts(system_config, cache_max_entries))
    }

    /// Construct a resolver backed by an explicit, static [`DnsConfig`].
    ///
    /// Uses a dedicated stable [`EndpointView`](crate::EndpointView) and
    /// performs no automatic OS configuration reloading.
    pub fn from_config(mut config: DnsConfig) -> Self {
        let cache_max_entries = config.cache_max_entries;
        let hosts = mem::take(&mut config.hosts);
        let snapshot = SystemConfigSnapshot { config, hosts };
        let system_config = SystemConfig::from_snapshot(snapshot);
        Self::from_parts(system_config, cache_max_entries)
    }

    fn from_parts(system_config: SystemConfig, cache_max_entries: usize) -> Self {
        let cache =
            SharedDnsCache::new(DnsCacheConfig::default().with_max_entries(cache_max_entries));
        let tracker = SharedServerTracker::new();
        let state = Arc::new(DnsResolverState {
            system_config,
            cache,
            tracker,
            machine_config: LookupMachineConfig::default(),
            pool: Arc::new(DnsConnPool::new()),
            mdns_interfaces: Arc::new(MdnsInterfaceCache::new()),
            timeline: OnceLock::new(),
            #[cfg(any(feature = "dot", feature = "doh"))]
            tls: Arc::new(DnsTlsConfig::default_lazy()),
        });
        Self { state }
    }

    /// Configure the TLS connector used for encrypted DNS transports
    /// (DNS-over-TLS and DNS-over-HTTPS).
    ///
    /// Requires the `dot` or `doh` feature. By default, encrypted DNS queries
    /// use standard WebPKI root certificates independently of any origin HTTP
    /// client TLS settings. Protocol-specific ALPN values (`dot` for DoT;
    /// `h2`/`http/1.1` for DoH) are derived automatically from `connector`.
    ///
    /// Works identically on both [`DnsResolver::from_config`] and
    /// [`DnsResolver::from_system`]. Always resets the DNS cache,
    /// server-health tracker, and internal connection pool, rotates
    /// [`EndpointView`](crate::EndpointView) (and isolates topology
    /// generation), and allocates independent state if this resolver was
    /// previously cloned so cached answers, pooled encrypted connections,
    /// failure penalties, and endpoint discovery views never leak across TLS
    /// trust configurations.
    #[cfg(any(feature = "dot", feature = "doh"))]
    #[must_use = "returns the modified DnsResolver without mutating in place"]
    pub fn with_tls(self, connector: crate::tls::RustlsConnector) -> Self {
        let tls = Arc::new(DnsTlsConfig::from_connector(&connector));
        let state = match Arc::try_unwrap(self.state) {
            Ok(mut owned) => {
                owned.system_config = owned.system_config.fork_with_new_view();
                owned.cache.clear();
                owned.cache.sync_generation(0);
                owned.tracker = SharedServerTracker::new();
                owned.pool = Arc::new(DnsConnPool::new());
                owned.mdns_interfaces = Arc::new(MdnsInterfaceCache::new());
                owned.timeline = OnceLock::new();
                owned.tls = tls;
                Arc::new(owned)
            }
            Err(shared) => {
                let cache_max_entries = shared
                    .system_config
                    .current()
                    .snapshot
                    .config
                    .cache_max_entries;
                Arc::new(DnsResolverState {
                    system_config: shared.system_config.fork_with_new_view(),
                    cache: SharedDnsCache::new(
                        DnsCacheConfig::default().with_max_entries(cache_max_entries),
                    ),
                    tracker: SharedServerTracker::new(),
                    machine_config: shared.machine_config.clone(),
                    pool: Arc::new(DnsConnPool::new()),
                    mdns_interfaces: Arc::new(MdnsInterfaceCache::new()),
                    timeline: OnceLock::new(),
                    tls,
                })
            }
        };
        Self { state }
    }
}

impl fmt::Debug for DnsResolver {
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

impl Resolve for DnsResolver {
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
    fn __supports_service_binding(&self, _token: crate::runtime::ResolveInternalToken) -> bool {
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

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;
    #[cfg(any(feature = "dot", feature = "doh"))]
    use crate::core::time::{MonoTime, UnixTime};
    #[cfg(any(feature = "dot", feature = "doh"))]
    use crate::dns::cache::{CacheEntryMeta, CacheKey, CacheScope, PositiveEntryInput};
    #[cfg(any(feature = "dot", feature = "doh"))]
    use crate::dns::wire::{DnsClass, Name, Rdata, Record, RecordType};
    use crate::dns::{DnsConfig, NameServer};

    #[test]
    fn from_config_debug_and_clone_reflect_configured_servers() {
        let udp = NameServer::udp(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53))).unwrap();
        let config = DnsConfig::from_name_servers([udp]);
        let resolver = DnsResolver::from_config(config);
        assert!(
            resolver.state.anchored_timeline().is_none(),
            "DnsResolver::from_config must not eagerly anchor its timeline"
        );
        let cloned = resolver.clone();
        let debug = format!("{cloned:?}");
        assert!(debug.contains("DnsResolver"));
        assert!(debug.contains("192.0.2.1:53"));
    }

    #[cfg(any(feature = "dot", feature = "doh"))]
    #[test]
    fn with_tls_resets_cache_tracker_and_rotates_endpoint_view_on_static_and_dynamic() {
        let server = NameServer::udp(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53))).unwrap();
        let now = MonoTime::ZERO;
        let anchor_origin = Instant::now();
        let name = Name::from_ascii("cached.example.test.").unwrap();
        let key = CacheKey::new(name.clone(), RecordType::A, CacheScope::Global);
        let input = PositiveEntryInput {
            records: vec![Record::new(
                name,
                DnsClass::In,
                60,
                Rdata::A(Ipv4Addr::new(192, 0, 2, 10)),
            )],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: server.addr,
                trust_negative_responses: true,
                authenticated_data: false,
            },
        };
        let is_backed_off = |resolver: &DnsResolver| {
            resolver
                .state
                .tracker
                .with_tracker(|tracker| tracker.is_backed_off(&server, now))
        };

        // 1. Cloned Static path: isolates new resolver with empty cache, clean
        //    tracker, reset timeline, and distinct EndpointView, leaving original untouched.
        let base = DnsResolver::from_config(DnsConfig::from_name_servers([server.clone()]));
        assert!(base.state.anchored_timeline().is_none());
        let _ = base.state.timeline(|| anchor_origin);
        assert_eq!(
            base.state.anchored_timeline().map(Timeline::origin),
            Some(anchor_origin)
        );
        let base_view = base.state.system_config.current().view;
        base.state
            .cache
            .insert_positive(key.clone(), input.clone(), now);
        base.state.cache.with_cache(|cache| {
            cache.insert_zone_trust(
                &CacheScope::Global,
                &[crate::dns::dnssec::VerifiedZoneUpdate {
                    zone: Name::root(),
                    class: DnsClass::In,
                    trust: crate::dns::dnssec::ZoneTrust::Insecure {
                        reason: crate::dns::dnssec::InsecureReason::NoTrustAnchor,
                        ttl: 300,
                    },
                }],
                now,
                UnixTime::from_secs(1_700_000_000),
            );
        });
        base.state.tracker.record_failure(&server, now);
        assert_eq!(base.state.cache.len(), 1);
        assert_eq!(
            base.state.cache.with_cache(|cache| cache.zone_trust_len()),
            1
        );
        assert!(is_backed_off(&base));

        let cloned_with_tls = base
            .clone()
            .with_tls(crate::tls::RustlsConnector::with_webpki_roots());
        assert!(!Arc::ptr_eq(&base.state, &cloned_with_tls.state));
        assert_eq!(cloned_with_tls.state.cache.len(), 0);
        assert_eq!(
            cloned_with_tls
                .state
                .cache
                .with_cache(|cache| cache.zone_trust_len()),
            0
        );
        assert!(!is_backed_off(&cloned_with_tls));
        assert!(
            cloned_with_tls.state.anchored_timeline().is_none(),
            "cloned with_tls must reset lazy timeline anchor"
        );
        assert_ne!(
            cloned_with_tls.state.system_config.current().view,
            base_view
        );
        assert_eq!(cloned_with_tls.state.system_config.current().generation, 0);
        // Original retains prior cache, tracker, pool, timeline, and EndpointView state.
        assert_eq!(base.state.cache.len(), 1);
        assert!(is_backed_off(&base));
        assert_eq!(
            base.state.anchored_timeline().map(Timeline::origin),
            Some(anchor_origin)
        );
        assert_eq!(base.state.system_config.current().view, base_view);
        assert!(!Arc::ptr_eq(&cloned_with_tls.state.pool, &base.state.pool));
        assert!(!Arc::ptr_eq(
            &cloned_with_tls.state.mdns_interfaces,
            &base.state.mdns_interfaces
        ));

        // 2. Unique/owned Static Arc path: also resets cache/tracker/pool/timeline and rotates EndpointView.
        let unique = DnsResolver::from_config(DnsConfig::from_name_servers([server.clone()]));
        let _ = unique.state.timeline(|| anchor_origin);
        assert!(unique.state.anchored_timeline().is_some());
        let unique_view = unique.state.system_config.current().view;
        let unique_pool = Arc::clone(&unique.state.pool);
        let unique_mdns_if = Arc::clone(&unique.state.mdns_interfaces);
        unique.state.cache.insert_positive(key, input, now);
        unique.state.cache.with_cache(|cache| {
            cache.insert_zone_trust(
                &CacheScope::Global,
                &[crate::dns::dnssec::VerifiedZoneUpdate {
                    zone: Name::root(),
                    class: DnsClass::In,
                    trust: crate::dns::dnssec::ZoneTrust::Insecure {
                        reason: crate::dns::dnssec::InsecureReason::NoTrustAnchor,
                        ttl: 300,
                    },
                }],
                now,
                UnixTime::from_secs(1_700_000_000),
            );
        });
        unique.state.tracker.record_failure(&server, now);
        assert_eq!(unique.state.cache.len(), 1);
        assert_eq!(
            unique
                .state
                .cache
                .with_cache(|cache| cache.zone_trust_len()),
            1
        );
        assert!(is_backed_off(&unique));

        let updated = unique.with_tls(crate::tls::RustlsConnector::with_webpki_roots());
        assert_eq!(updated.state.cache.len(), 0);
        assert_eq!(
            updated
                .state
                .cache
                .with_cache(|cache| cache.zone_trust_len()),
            0
        );
        assert!(!is_backed_off(&updated));
        assert!(
            updated.state.anchored_timeline().is_none(),
            "owned with_tls must reset lazy timeline anchor"
        );
        assert!(!Arc::ptr_eq(&updated.state.pool, &unique_pool));
        assert!(!Arc::ptr_eq(
            &updated.state.mdns_interfaces,
            &unique_mdns_if
        ));
        assert_ne!(updated.state.system_config.current().view, unique_view);
        assert_eq!(updated.state.system_config.current().generation, 0);
        assert!(format!("{updated:?}").contains("192.0.2.1:53"));

        // 3. Dynamic (`from_system`) path: starts unanchored, and both cloned
        //    and owned `with_tls` reset timeline, rotate EndpointView, and isolate pool.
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
            let sys_base = DnsResolver::from_system().unwrap();
            assert!(sys_base.state.anchored_timeline().is_none());
            let _ = sys_base.state.timeline(|| anchor_origin);
            let sys_base_view = sys_base.state.system_config.current().view;
            let sys_base_pool = Arc::clone(&sys_base.state.pool);
            let sys_base_mdns_if = Arc::clone(&sys_base.state.mdns_interfaces);
            let sys_cloned = sys_base
                .clone()
                .with_tls(crate::tls::RustlsConnector::with_webpki_roots());
            assert!(sys_cloned.state.anchored_timeline().is_none());
            assert_ne!(sys_cloned.state.system_config.current().view, sys_base_view);
            assert!(!Arc::ptr_eq(&sys_cloned.state.pool, &sys_base_pool));
            assert!(!Arc::ptr_eq(
                &sys_cloned.state.mdns_interfaces,
                &sys_base_mdns_if
            ));
            assert_eq!(sys_cloned.state.system_config.current().generation, 0);
            assert_eq!(sys_base.state.system_config.current().view, sys_base_view);
            assert_eq!(
                sys_base.state.anchored_timeline().map(Timeline::origin),
                Some(anchor_origin)
            );

            let sys_owned = sys_base.with_tls(crate::tls::RustlsConnector::with_webpki_roots());
            assert!(sys_owned.state.anchored_timeline().is_none());
            assert_ne!(sys_owned.state.system_config.current().view, sys_base_view);
            assert!(!Arc::ptr_eq(&sys_owned.state.pool, &sys_base_pool));
            assert!(!Arc::ptr_eq(&sys_owned.state.pool, &sys_cloned.state.pool));
            assert!(!Arc::ptr_eq(
                &sys_owned.state.mdns_interfaces,
                &sys_base_mdns_if
            ));
            assert!(!Arc::ptr_eq(
                &sys_owned.state.mdns_interfaces,
                &sys_cloned.state.mdns_interfaces
            ));
            assert_ne!(
                sys_owned.state.system_config.current().view,
                sys_cloned.state.system_config.current().view
            );
            assert_eq!(sys_owned.state.system_config.current().generation, 0);
        }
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
