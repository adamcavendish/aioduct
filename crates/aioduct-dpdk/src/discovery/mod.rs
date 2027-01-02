//! Dynamic service discovery and DPDK-vs-kernel routing bridge for `aioduct`.
//!
//! [`DpdkEndpointDirectory`] unifies control-plane endpoint snapshots (such as Kubernetes
//! `EndpointSlice`, xDS, or Consul watchers) with both:
//! 1. [`aioduct::Resolve`] (including [`aioduct::Resolve::resolve_endpoints`] for
//!    [`aioduct::ClientSideLoadBalancingConfig`] rolling updates, graceful connection
//!    draining, and passive endpoint isolation), and
//! 2. Per-endpoint DPDK-vs-kernel transport routing shared by [`crate::HybridTcpConnector`],
//!    [`crate::HybridUdpSocket`], and [`crate::HybridH3SocketFactory`].

mod state;

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aioduct::{
    AddressFamily, AioductError, EndpointFamilies, EndpointPlan, EndpointQuery, EndpointSelection,
    IoError, Resolve, ResolvePlan, ResolveRequest, ServiceBindingAnswer, ServiceBindingPlan,
    ServiceBindingQuery,
};
use futures_util::stream;
use parking_lot::RwLock;

use crate::config::Ipv4Cidr;
use crate::error::AioductDpdkError;
use state::{
    DirectoryState, EndpointLookupDisposition, FallbackPresence, validate_service_binding_scheme,
};
pub use state::{DpdkEndpoint, EndpointTransport, ServiceSnapshot};
pub(crate) use state::{canonical_socket_addr, to_ipv4_socket_addr};

fn unmanaged_host_error(host: &str, port: u16) -> AioductError {
    AioductError::Io(IoError::new(
        io::ErrorKind::AddrNotAvailable,
        format!("no DPDK endpoint directory entry or fallback resolver for {host}:{port}"),
    ))
}

struct DirectoryInner {
    state: RwLock<DirectoryState>,
    fallback: Option<Arc<dyn Resolve>>,
}

/// Shared, thread-safe dynamic service-discovery directory and transport routing table.
///
/// Cloning a [`DpdkEndpointDirectory`] shares the underlying directory state so a
/// control-plane watcher can publish atomic service snapshots via [`Self::replace_service`]
/// while all [`crate::DpdkClient`] shards (and standalone [`aioduct::HttpEngine`]s)
/// consume updated endpoints and transport policies without restarting.
///
/// Unmanaged hostnames transparently delegate to the optional `fallback` [`Resolve`]
/// implementation (for example [`aioduct::SystemResolver`] or `aioduct::DnsResolver`),
/// while non-DPDK destinations automatically fall back to the OS kernel stack.
#[derive(Clone)]
pub struct DpdkEndpointDirectory {
    inner: Arc<DirectoryInner>,
}

impl Default for DpdkEndpointDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for DpdkEndpointDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.inner.state.read();
        f.debug_struct("DpdkEndpointDirectory")
            .field("services", &guard.service_count())
            .field("revision", &guard.revision())
            .field("dpdk_enabled", &guard.dpdk_enabled())
            .field("default_cidrs", &guard.default_cidrs())
            .field("has_fallback", &self.inner.fallback.is_some())
            .finish()
    }
}

impl DpdkEndpointDirectory {
    /// Create an empty directory with no default DPDK CIDRs and no fallback resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::build(Vec::new(), None)
    }

    /// Create a directory with fallback `dpdk_cidrs` used for addresses without an explicit
    /// per-endpoint rule (for example IP-literal requests or fallback-resolved hosts).
    #[must_use]
    pub fn with_dpdk_cidrs(dpdk_cidrs: Vec<Ipv4Cidr>) -> Self {
        Self::build(dpdk_cidrs, None)
    }

    /// Create a directory that delegates unmanaged hostnames to `fallback`.
    ///
    /// Fallback resolvers must honor [`EndpointQuery::address_family`] on `Initial` lookups per
    /// `aioduct`'s [`Resolve::resolve_endpoints`] contract. Note that because
    /// `DpdkEndpointDirectory` is an external [`Resolve`] wrapper, crate-sealed `DnsResolver`
    /// hooks (`__origin_resolves_directly` for search-list retries and nested `FallbackResolver`
    /// pre-query protection checks) are not forwarded through `fallback`; direct `SansIo`
    /// protected-DNS plans are still preserved across `.with_timeout(...)`.
    #[must_use]
    pub fn with_fallback(fallback: impl Resolve) -> Self {
        Self::build(Vec::new(), Some(Arc::new(fallback)))
    }

    /// Create a directory with both `dpdk_cidrs` and an optional `fallback` resolver.
    ///
    /// See [`Self::with_fallback`] for fallback resolver contract and external-wrapper notes.
    #[must_use]
    pub fn with_cidrs_and_fallback(
        dpdk_cidrs: Vec<Ipv4Cidr>,
        fallback: Option<Arc<dyn Resolve>>,
    ) -> Self {
        Self::build(dpdk_cidrs, fallback)
    }

    /// Attach a default TTL advertised in [`aioduct::EndpointAnswer::ttl`] for services
    /// published without an explicit per-service TTL.
    ///
    /// Takes effect on subsequent discovery refreshes. Returns the current monotonic directory
    /// revision (incremented only when the value changes).
    pub fn set_default_ttl(&self, ttl: Option<Duration>) -> u64 {
        self.inner.state.write().set_default_ttl(ttl)
    }

    /// Atomically replace the endpoint snapshot for `host`.
    ///
    /// Hostnames are normalized to ASCII lowercase with a single trailing DNS root dot
    /// stripped. Passing an empty iterator keeps `host` managed with an authoritative empty
    /// endpoint set so clients drain removed backends and fail new requests with
    /// [`AioductError::NoAvailableEndpoints`] until fresh endpoints are published.
    ///
    /// Note: if a client previously adopted a live fallback resolver view before `host` was
    /// added to the directory, `aioduct`'s discovery state machine does not replace a live
    /// foreign view with an empty set; similarly, if a client is pinned in `ConfirmedEmpty` on a
    /// fallback view, `aioduct` ignores foreign views while pinned. Pair either transition with
    /// [`crate::DpdkClient::rotate_all_shards`] to start fresh engines against the directory.
    ///
    /// Returns the new monotonic directory revision on success.
    ///
    /// # Errors
    ///
    /// Returns [`AioductDpdkError::InvalidConfig`] if `host` is empty, `"."`, or contains ASCII
    /// whitespace or control characters.
    pub fn replace_service(
        &self,
        host: &str,
        endpoints: impl IntoIterator<Item = DpdkEndpoint>,
    ) -> Result<u64, AioductDpdkError> {
        self.replace_service_with_ttl(host, endpoints, None)
    }

    /// Atomically replace the endpoint snapshot for `host` with an explicit [`Duration`] TTL
    /// advertised in [`aioduct::EndpointAnswer::ttl`].
    ///
    /// Returns the new monotonic directory revision on success.
    ///
    /// # Errors
    ///
    /// Returns [`AioductDpdkError::InvalidConfig`] if `host` is empty, `"."`, or contains ASCII
    /// whitespace or control characters.
    pub fn replace_service_with_ttl(
        &self,
        host: &str,
        endpoints: impl IntoIterator<Item = DpdkEndpoint>,
        ttl: Option<Duration>,
    ) -> Result<u64, AioductDpdkError> {
        self.inner
            .state
            .write()
            .replace_service(host, endpoints, ttl)
    }

    /// Remove `host` from the managed directory so future lookups delegate to the optional
    /// fallback resolver (or fail with `AddrNotAvailable` when no fallback is configured).
    ///
    /// Note: if clients are currently pinned in `ConfirmedEmpty` after an authoritative-empty
    /// snapshot (`replace_service(host, [])`), pair `remove_service` with
    /// [`crate::DpdkClient::rotate_all_shards`] so engines drop their pinned empty scope and
    /// resolve fresh endpoints from the fallback resolver.
    ///
    /// Returns the removed [`ServiceSnapshot`] if `host` was present.
    pub fn remove_service(&self, host: &str) -> Option<ServiceSnapshot> {
        self.inner.state.write().remove_service(host)
    }

    /// Enable or disable DPDK routing globally (circuit-breaker / emergency fallback switch).
    ///
    /// When set to `false`, [`Self::should_use_dpdk`] returns `false` for every destination so
    /// all new connections and datagrams fall back to the OS kernel immediately. Pair with
    /// [`crate::DpdkClient::rotate_all_shards`] to drain existing pooled DPDK connections onto
    /// the kernel path without aborting in-flight work.
    ///
    /// Returns the current monotonic directory revision (incremented only when the flag changes).
    pub fn set_dpdk_enabled(&self, enabled: bool) -> u64 {
        self.inner.state.write().set_dpdk_enabled(enabled)
    }

    /// Replace the fallback DPDK CIDRs used for addresses without an explicit per-endpoint
    /// rule.
    ///
    /// Returns the current monotonic directory revision (incremented only when the CIDRs change).
    pub fn set_dpdk_cidrs(&self, cidrs: Vec<Ipv4Cidr>) -> u64 {
        self.inner.state.write().set_dpdk_cidrs(cidrs)
    }

    /// Return whether DPDK routing is globally enabled.
    #[must_use]
    pub fn is_dpdk_enabled(&self) -> bool {
        self.inner.state.read().dpdk_enabled()
    }

    /// Return the current monotonic directory revision.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.inner.state.read().revision()
    }

    /// Snapshot the current endpoints and metadata for `host`, if managed.
    #[must_use]
    pub fn snapshot(&self, host: &str) -> Option<ServiceSnapshot> {
        self.inner.state.read().snapshot(host)
    }

    /// Return the effective [`EndpointTransport`] selected for `dest`.
    #[must_use]
    pub fn transport_for(&self, dest: SocketAddr) -> EndpointTransport {
        self.inner.state.read().transport_for(dest)
    }

    /// Return `true` when new connections or datagrams to `dest` should use DPDK.
    #[must_use]
    pub fn should_use_dpdk(&self, dest: SocketAddr) -> bool {
        self.inner.state.read().should_use_dpdk(dest)
    }

    fn build(default_cidrs: Vec<Ipv4Cidr>, fallback: Option<Arc<dyn Resolve>>) -> Self {
        Self {
            inner: Arc::new(DirectoryInner {
                state: RwLock::new(DirectoryState::new(default_cidrs)),
                fallback,
            }),
        }
    }
}

impl Resolve for DpdkEndpointDirectory {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        let timeout = request.timeout;
        if let Some(result) = self.inner.state.read().resolve_host(&request) {
            return ResolvePlan::ready(result).with_timeout(timeout);
        }
        if let Some(fallback) = &self.inner.fallback {
            return fallback.resolve(request).with_timeout(timeout);
        }
        ResolvePlan::ready(Err(unmanaged_host_error(&request.host, request.port)))
            .with_timeout(timeout)
    }

    fn resolve_endpoints(&self, mut query: EndpointQuery) -> EndpointPlan {
        let timeout = query.timeout;
        let fallback_presence = if self.inner.fallback.is_some() {
            FallbackPresence::Present
        } else {
            FallbackPresence::Absent
        };
        match self
            .inner
            .state
            .read()
            .resolve_endpoints(&query, fallback_presence)
        {
            EndpointLookupDisposition::Answered(result) => {
                return EndpointPlan::from_stream(stream::iter([result])).with_timeout(timeout);
            }
            EndpointLookupDisposition::DelegateToFallbackFresh(scope_families) => {
                query.selection = EndpointSelection::Initial;
                if scope_families == EndpointFamilies::Both
                    && matches!(
                        query.address_family,
                        AddressFamily::Ipv4Only | AddressFamily::Ipv6Only
                    )
                {
                    query.address_family = AddressFamily::Any;
                }
            }
            EndpointLookupDisposition::DelegateToFallback => {}
        }
        if let Some(fallback) = &self.inner.fallback {
            return fallback.resolve_endpoints(query).with_timeout(timeout);
        }
        EndpointPlan::from_stream(stream::iter([Err(unmanaged_host_error(
            &query.host,
            query.port,
        ))]))
        .with_timeout(timeout)
    }

    fn resolve_service_binding(&self, query: ServiceBindingQuery) -> ServiceBindingPlan {
        let timeout = query.timeout;
        if let Err(err) = validate_service_binding_scheme(&query.scheme) {
            return ServiceBindingPlan::ready(Err(err)).with_timeout(timeout);
        }
        if self.inner.state.read().contains_host(&query.host) {
            return ServiceBindingPlan::ready(Ok(ServiceBindingAnswer::default()))
                .with_timeout(timeout);
        }
        if let Some(fallback) = &self.inner.fallback {
            return fallback
                .resolve_service_binding(query)
                .with_timeout(timeout);
        }
        ServiceBindingPlan::unsupported().with_timeout(timeout)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use aioduct::runtime::TokioRuntime;
    use aioduct::{
        AddressFamily, AioductError, EndpointAnswer, EndpointFamilies, EndpointOutcome,
        EndpointPlan, EndpointQuery, EndpointScope, EndpointSelection, EndpointView, Resolve,
        ResolvePlan, ResolveRequest, ServiceBindingAnswer, ServiceBindingPlan, ServiceBindingQuery,
        SystemResolver,
    };
    use futures_util::{StreamExt, stream};
    use parking_lot::Mutex;

    use super::{DpdkEndpoint, DpdkEndpointDirectory};
    use crate::config::Ipv4Cidr;

    struct CountingFallback {
        resolve_polls: AtomicUsize,
        endpoint_queries: Mutex<Vec<(EndpointSelection, AddressFamily)>>,
        svcb_polls: AtomicUsize,
        view: EndpointView,
    }

    impl CountingFallback {
        fn new() -> Self {
            Self {
                resolve_polls: AtomicUsize::new(0),
                endpoint_queries: Mutex::new(Vec::new()),
                svcb_polls: AtomicUsize::new(0),
                view: EndpointView::new(),
            }
        }
    }

    impl Resolve for CountingFallback {
        fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
            self.resolve_polls.fetch_add(1, Ordering::Relaxed);
            ResolvePlan::from_future(async {
                Ok(vec![SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::LOCALHOST,
                    8080,
                ))])
            })
        }

        fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
            self.endpoint_queries
                .lock()
                .push((query.selection, query.address_family));
            let scope = EndpointScope {
                fqdn: None,
                view: self.view.clone(),
                families: EndpointFamilies::Both,
            };
            EndpointPlan::from_stream(stream::iter([Ok(EndpointAnswer {
                scope,
                families: EndpointFamilies::Both,
                outcome: EndpointOutcome::Addresses(vec![SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::LOCALHOST,
                    query.port,
                ))]),
                ttl: None,
            })]))
        }

        fn resolve_service_binding(&self, _query: ServiceBindingQuery) -> ServiceBindingPlan {
            self.svcb_polls.fetch_add(1, Ordering::Relaxed);
            ServiceBindingPlan::ready(Ok(ServiceBindingAnswer::default()))
        }
    }

    #[tokio::test]
    async fn constructors_zero_timeout_pinned_foreign_view_and_remove_service_transitions() {
        // Direct coverage of `with_dpdk_cidrs` and `with_fallback`.
        let cidr: Ipv4Cidr = "10.88.0.0/24".parse().unwrap();
        let cidr_dir = DpdkEndpointDirectory::with_dpdk_cidrs(vec![cidr]);
        assert!(cidr_dir.should_use_dpdk(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(10, 88, 0, 9),
            80,
        ))));
        assert!(!cidr_dir.should_use_dpdk(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(192, 168, 0, 9),
            80,
        ))));

        // `SystemResolver` fallback returns `Unsupported` for SVCB (preserving
        // `ServiceBindingPlan::into_client_plan()`'s no-op fast path) and expires immediately
        // when driven with `Duration::ZERO`.
        let sys_dir = DpdkEndpointDirectory::with_fallback(SystemResolver);
        assert!(matches!(
            sys_dir
                .resolve_service_binding(
                    ServiceBindingQuery::https("unmanaged.svc", 443)
                        .with_timeout(Some(Duration::ZERO))
                )
                .drive::<TokioRuntime>()
                .await,
            Err(AioductError::Timeout)
        ));
        assert!(matches!(
            sys_dir
                .resolve_service_binding(ServiceBindingQuery::https("unmanaged.svc", 443))
                .drive::<TokioRuntime>()
                .await,
            Err(AioductError::Unsupported(_))
        ));

        let fb = Arc::new(CountingFallback::new());
        let fb_view = fb.view.clone();
        let dir = DpdkEndpointDirectory::with_cidrs_and_fallback(Vec::new(), Some(fb.clone()));
        dir.replace_service(
            "managed.svc",
            [DpdkEndpoint::dpdk(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(10, 77, 0, 2),
                443,
            )))],
        )
        .unwrap();

        // Zero timeout expires immediately on first poll for all three plan types.
        assert!(matches!(
            dir.resolve(
                ResolveRequest::new("unmanaged.svc", 443).with_timeout(Some(Duration::ZERO))
            )
            .drive::<TokioRuntime>()
            .await,
            Err(AioductError::Timeout)
        ));
        let mut ep_stream = dir
            .resolve_endpoints(EndpointQuery {
                host: "unmanaged.svc".to_owned(),
                port: 443,
                address_family: AddressFamily::Any,
                selection: EndpointSelection::Initial,
                timeout: Some(Duration::ZERO),
            })
            .drive::<TokioRuntime>();
        assert!(matches!(
            ep_stream.next().await,
            Some(Err(AioductError::Timeout))
        ));
        assert!(matches!(
            dir.resolve_service_binding(
                ServiceBindingQuery::https("unmanaged.svc", 443).with_timeout(Some(Duration::ZERO))
            )
            .drive::<TokioRuntime>()
            .await,
            Err(AioductError::Timeout)
        ));

        // Managed host returns empty ServiceBindingAnswer without calling fallback; invalid SVCB
        // scheme fails closed per RFC 9460 §9 before checking managed overrides.
        let svcb_before = fb.svcb_polls.load(Ordering::Relaxed);
        assert_eq!(
            dir.resolve_service_binding(ServiceBindingQuery::https("managed.svc", 443))
                .drive::<TokioRuntime>()
                .await
                .unwrap(),
            ServiceBindingAnswer::default()
        );
        assert_eq!(fb.svcb_polls.load(Ordering::Relaxed), svcb_before);
        assert!(matches!(
            dir.resolve_service_binding(ServiceBindingQuery::svcb("https", "managed.svc"))
                .drive::<TokioRuntime>()
                .await,
            Err(AioductError::InvalidConfig {
                field: "service_binding.scheme",
                ..
            })
        ));

        // Capture directory's own scope before testing pinned foreign delegation and removal.
        let mut managed_stream = dir
            .resolve_endpoints(EndpointQuery {
                host: "managed.svc".to_owned(),
                port: 443,
                address_family: AddressFamily::Any,
                selection: EndpointSelection::Initial,
                timeout: None,
            })
            .drive::<TokioRuntime>();
        let managed_scope = managed_stream.next().await.unwrap().unwrap().scope;

        // Pinned foreign scope belonging to fallback delegates to fallback even after the host
        // becomes managed in the directory.
        let mut pinned = dir
            .resolve_endpoints(EndpointQuery {
                host: "managed.svc".to_owned(),
                port: 443,
                address_family: AddressFamily::Any,
                selection: EndpointSelection::Pinned(EndpointScope {
                    fqdn: None,
                    view: fb_view,
                    families: EndpointFamilies::Both,
                }),
                timeout: None,
            })
            .drive::<TokioRuntime>();
        let ans = pinned.next().await.unwrap().unwrap();
        assert_eq!(
            ans.outcome,
            EndpointOutcome::Addresses(vec![SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                443
            ))])
        );

        // Removing the managed service rewrites a partial IPv4-only Refresh(dir_scope { Both })
        // to Initial + AddressFamily::Any so fallback restores full dual-stack coverage cleanly.
        assert!(dir.remove_service("managed.svc").is_some());
        let mut after_remove = dir
            .resolve_endpoints(EndpointQuery {
                host: "managed.svc".to_owned(),
                port: 443,
                address_family: AddressFamily::Ipv4Only,
                selection: EndpointSelection::Refresh(managed_scope),
                timeout: None,
            })
            .drive::<TokioRuntime>();
        let fallback_ans = after_remove.next().await.unwrap().unwrap();
        assert_eq!(
            fallback_ans.outcome,
            EndpointOutcome::Addresses(vec![SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                443
            ))])
        );
        assert!(matches!(
            fb.endpoint_queries.lock().last(),
            Some((EndpointSelection::Initial, AddressFamily::Any))
        ));
    }
}
