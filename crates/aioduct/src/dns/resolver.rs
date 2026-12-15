//! Public runtime-agnostic Sans-IO [`DnsResolver`] implementing [`Resolve`].

#![forbid(unsafe_code)]

use std::fmt;
use std::mem;
use std::sync::Arc;
use std::time::Instant;

use super::cache::{DnsCache, DnsCacheConfig, SharedDnsCache};
use super::config::{DnsConfig, SystemConfigSnapshot, UnhandledOsPolicy};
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
/// fallback, positive/negative caching, split-DNS routing, and streaming
/// endpoint discovery.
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
        });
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
