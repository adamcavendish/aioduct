//! Public runtime-agnostic Sans-IO [`DnsResolver`] implementing [`Resolve`].

#![forbid(unsafe_code)]

use std::fmt;
use std::mem;
use std::sync::Arc;
use std::time::Instant;

use super::cache::{DnsCache, DnsCacheConfig, SharedDnsCache};
use super::config::{DnsConfig, SystemConfigSnapshot, UnhandledOsPolicy};
#[cfg(any(feature = "dot", feature = "doh"))]
use super::driver::tls::DnsTlsConfig;
use super::machine::lookup::LookupMachineConfig;
use super::servers::{ServerTracker, SharedServerTracker};
use super::system_conf::reloader::SystemConfig;
use crate::AioductError;
use crate::runtime::{EndpointPlan, EndpointQuery, Resolve, ResolvePlan, ResolveRequest};

/// Shared synchronous state owned by [`DnsResolver`] and referenced by
/// [`ResolvePlan`] / [`EndpointPlan`] while a lookup is driven on a runtime.
///
/// Always `Send + Sync + 'static`: holds zero sockets and zero runtime handles.
pub(crate) struct DnsResolverState {
    pub(crate) system_config: SystemConfig,
    pub(crate) cache: SharedDnsCache,
    pub(crate) tracker: SharedServerTracker,
    pub(crate) machine_config: LookupMachineConfig,
    #[cfg(any(feature = "dot", feature = "doh"))]
    pub(crate) tls: Arc<DnsTlsConfig>,
}

impl DnsResolverState {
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
}

/// Runtime-agnostic Sans-IO DNS stub resolver supporting UDP, automatic TCP
/// fallback, optional DNS-over-TLS (`dot`) and DNS-over-HTTPS (`doh`),
/// positive/negative caching, split-DNS routing, and streaming endpoint
/// discovery.
///
/// `DnsResolver` holds no runtime handles or open sockets and is always
/// `Clone + Send + Sync + 'static`. The same resolver instance can be used on
/// `TokioClient`, `SmolClient`, `CompioClient`, blocking clients, or driven
/// directly via [`ResolvePlan::drive`] and [`EndpointPlan::drive`].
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
        let system_config = SystemConfig::from_system(Instant::now())?;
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
        let snapshot = SystemConfigSnapshot {
            config,
            hosts,
            unhandled_policy: UnhandledOsPolicy::default(),
        };
        let system_config = SystemConfig::from_snapshot(snapshot, Instant::now());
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
    /// [`DnsResolver::from_system`]. Always resets the DNS cache and
    /// server-health tracker (and allocates isolated state if this resolver was
    /// previously cloned) so cached answers and failure penalties never leak
    /// across TLS trust configurations.
    #[cfg(any(feature = "dot", feature = "doh"))]
    #[must_use = "returns the modified DnsResolver without mutating in place"]
    pub fn with_tls(self, connector: crate::tls::RustlsConnector) -> Self {
        let tls = Arc::new(DnsTlsConfig::from_connector(&connector));
        let state = match Arc::try_unwrap(self.state) {
            Ok(mut owned) => {
                owned.cache.clear();
                owned.tracker = SharedServerTracker::new();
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
                    system_config: shared.system_config.clone(),
                    cache: SharedDnsCache::new(
                        DnsCacheConfig::default().with_max_entries(cache_max_entries),
                    ),
                    tracker: SharedServerTracker::new(),
                    machine_config: shared.machine_config.clone(),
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
        f.debug_struct("DnsResolver")
            .field("name_servers", &current.snapshot.config.name_servers)
            .field("search", &current.snapshot.config.search)
            .field("domain_routes", &current.snapshot.config.domain_routes)
            .field("generation", &current.generation)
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
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;
    use crate::dns::{DnsConfig, NameServer};

    #[test]
    fn from_config_debug_and_clone_reflect_configured_servers() {
        let udp = NameServer::udp(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53)));
        let config = DnsConfig::from_name_servers([udp]);
        let resolver = DnsResolver::from_config(config);
        let cloned = resolver.clone();
        let debug = format!("{cloned:?}");
        assert!(debug.contains("DnsResolver"));
        assert!(debug.contains("192.0.2.1:53"));
    }

    #[cfg(any(feature = "dot", feature = "doh"))]
    #[test]
    fn with_tls_resets_cache_and_tracker_on_both_unique_and_cloned_paths() {
        use std::time::Instant;

        use crate::dns::cache::{CacheEntryMeta, CacheKey, CacheScope, PositiveEntryInput};
        use crate::dns::wire::{DnsClass, Name, Rdata, Record, RecordType};

        let server = NameServer::udp(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53)));
        let now = Instant::now();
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

        // 1. Cloned path: isolates new resolver with empty cache & clean tracker,
        //    leaving original resolver's cache & tracker untouched.
        let base = DnsResolver::from_config(DnsConfig::from_name_servers([server.clone()]));
        base.state
            .cache
            .insert_positive(key.clone(), input.clone(), now);
        base.state.tracker.record_failure(&server, now);
        assert_eq!(base.state.cache.len(), 1);
        assert!(is_backed_off(&base));

        let cloned_with_tls = base
            .clone()
            .with_tls(crate::tls::RustlsConnector::with_webpki_roots());
        assert!(!Arc::ptr_eq(&base.state, &cloned_with_tls.state));
        assert_eq!(cloned_with_tls.state.cache.len(), 0);
        assert!(!is_backed_off(&cloned_with_tls));
        // Original retains prior cache & tracker state.
        assert_eq!(base.state.cache.len(), 1);
        assert!(is_backed_off(&base));

        // 2. Unique Arc path: also resets prior cache entries & tracker penalties.
        let unique = DnsResolver::from_config(DnsConfig::from_name_servers([server.clone()]));
        unique.state.cache.insert_positive(key, input, now);
        unique.state.tracker.record_failure(&server, now);
        assert_eq!(unique.state.cache.len(), 1);
        assert!(is_backed_off(&unique));

        let updated = unique.with_tls(crate::tls::RustlsConnector::with_webpki_roots());
        assert_eq!(updated.state.cache.len(), 0);
        assert!(!is_backed_off(&updated));
        assert!(format!("{updated:?}").contains("192.0.2.1:53"));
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
