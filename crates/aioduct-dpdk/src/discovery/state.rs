//! Pure Sans-IO state and routing policy for [`super::DpdkEndpointDirectory`].
//!
//! Performs zero network I/O, reads no ambient clocks, and forbids `unsafe` code so
//! service-discovery reconciliation, address-family filtering, `EndpointSelection`
//! semantics, and DPDK-vs-kernel routing decisions are exhaustively testable
//! deterministically.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use aioduct::{
    AddressFamily, AioductError, EndpointAnswer, EndpointFamilies, EndpointOutcome, EndpointQuery,
    EndpointScope, EndpointSelection, EndpointView, IoError, ResolveRequest, ServiceBindingScheme,
};

use crate::config::Ipv4Cidr;
use crate::error::AioductDpdkError;

/// Transport path selected for a discovered backend endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EndpointTransport {
    /// Route IPv4 (and IPv4-mapped IPv6) traffic through the DPDK user-space stack.
    Dpdk,
    /// Route traffic through the OS kernel network stack.
    Kernel,
}

/// A backend socket address paired with its preferred transport path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DpdkEndpoint {
    /// Backend socket address (`ip:port`).
    ///
    /// A port of `0` acts as an IP-level wildcard: hostname resolution substitutes the
    /// request URI's effective port, and routing matches any destination port on that IP
    /// unless overridden by an exact `ip:port` entry.
    pub addr: SocketAddr,
    /// Whether new connections to this endpoint should use DPDK or the OS kernel.
    ///
    /// Non-IPv4-mapped IPv6 addresses always route through the OS kernel regardless of
    /// this setting because the DPDK packet engine handles IPv4 only.
    pub transport: EndpointTransport,
}

impl DpdkEndpoint {
    /// Construct an endpoint with an explicit [`EndpointTransport`].
    #[must_use]
    pub const fn new(addr: SocketAddr, transport: EndpointTransport) -> Self {
        Self { addr, transport }
    }

    /// Construct a DPDK-capable endpoint for a concrete `ip:port`.
    #[must_use]
    pub fn dpdk(addr: impl Into<SocketAddr>) -> Self {
        Self {
            addr: addr.into(),
            transport: EndpointTransport::Dpdk,
        }
    }

    /// Construct an OS-kernel endpoint for a concrete `ip:port`.
    #[must_use]
    pub fn kernel(addr: impl Into<SocketAddr>) -> Self {
        Self {
            addr: addr.into(),
            transport: EndpointTransport::Kernel,
        }
    }

    /// Construct a port-agnostic DPDK-capable IPv4 endpoint (`port = 0`).
    ///
    /// During hostname resolution, the request's effective port is attached to `ip`.
    /// During routing, all ports on `ip` route over DPDK unless a more specific
    /// `ip:port` entry overrides them.
    #[must_use]
    pub const fn dpdk_ip(ip: Ipv4Addr) -> Self {
        Self {
            addr: SocketAddr::V4(SocketAddrV4::new(ip, 0)),
            transport: EndpointTransport::Dpdk,
        }
    }

    /// Construct a port-agnostic OS-kernel endpoint (`port = 0`).
    #[must_use]
    pub const fn kernel_ip(ip: IpAddr) -> Self {
        Self {
            addr: SocketAddr::new(ip, 0),
            transport: EndpointTransport::Kernel,
        }
    }
}

/// Point-in-time snapshot of one managed service in [`super::DpdkEndpointDirectory`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceSnapshot {
    /// Canonical lowercase hostname (without trailing DNS root dot).
    pub host: String,
    /// Deduplicated, canonicalized backend endpoints in publication order.
    pub endpoints: Vec<DpdkEndpoint>,
    /// Optional per-service TTL advertised in [`EndpointAnswer::ttl`].
    pub ttl: Option<Duration>,
    /// Monotonic directory revision when this service was last updated.
    pub revision: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TransportRefCounts {
    dpdk: u32,
    kernel: u32,
}

impl TransportRefCounts {
    fn add(&mut self, transport: EndpointTransport) {
        match transport {
            EndpointTransport::Dpdk => self.dpdk = self.dpdk.saturating_add(1),
            EndpointTransport::Kernel => self.kernel = self.kernel.saturating_add(1),
        }
    }

    fn remove(&mut self, transport: EndpointTransport) {
        match transport {
            EndpointTransport::Dpdk => self.dpdk = self.dpdk.saturating_sub(1),
            EndpointTransport::Kernel => self.kernel = self.kernel.saturating_sub(1),
        }
    }

    fn is_empty(self) -> bool {
        self.dpdk == 0 && self.kernel == 0
    }

    /// Conservative multi-service conflict resolution: if any active service marks an
    /// address as kernel-only, keep it on the kernel path to avoid blackholing traffic.
    fn effective_transport(self) -> EndpointTransport {
        if self.kernel > 0 {
            EndpointTransport::Kernel
        } else {
            EndpointTransport::Dpdk
        }
    }
}

#[derive(Clone, Debug)]
struct ServiceRecord {
    endpoints: Vec<DpdkEndpoint>,
    ttl: Option<Duration>,
    revision: u64,
}

/// Canonicalize an IPv4 or IPv4-mapped IPv6 [`SocketAddr`] to [`SocketAddrV4`].
pub(crate) fn to_ipv4_socket_addr(addr: SocketAddr) -> Option<SocketAddrV4> {
    match addr {
        SocketAddr::V4(v4) => Some(v4),
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map(|ip4| SocketAddrV4::new(ip4, v6.port())),
    }
}

/// Canonicalize a socket address (IPv4-mapped IPv6 -> IPv4; zero IPv6 flowinfo).
pub(crate) fn canonical_socket_addr(mut addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = &mut addr {
        if let Some(ip4) = v6.ip().to_ipv4_mapped() {
            return SocketAddr::V4(SocketAddrV4::new(ip4, v6.port()));
        }
        v6.set_flowinfo(0);
    }
    addr
}

fn normalize_host(host: &str) -> Option<Cow<'_, str>> {
    let stripped = host.strip_suffix('.').unwrap_or(host);
    if stripped.is_empty()
        || stripped
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    if stripped.bytes().any(|b| b.is_ascii_uppercase()) {
        Some(Cow::Owned(stripped.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(stripped))
    }
}

/// Validate [`ServiceBindingScheme`] syntax and RFC 9460 §9 restrictions so
/// `DpdkEndpointDirectory::resolve_service_binding` matches `aioduct::StaticResolver`.
pub(super) fn validate_service_binding_scheme(
    scheme: &ServiceBindingScheme,
) -> Result<(), AioductError> {
    match scheme {
        ServiceBindingScheme::Https => Ok(()),
        ServiceBindingScheme::Svcb { scheme, .. } => {
            let Some((&first, rest)) = scheme.as_bytes().split_first() else {
                return Err(AioductError::InvalidConfig {
                    field: "service_binding.scheme",
                    message: "SVCB scheme must not be empty".to_owned(),
                });
            };
            if scheme.len() > 62 {
                return Err(AioductError::InvalidConfig {
                    field: "service_binding.scheme",
                    message: "SVCB scheme exceeds maximum Attrleaf label length (62 octets)"
                        .to_owned(),
                });
            }
            if !first.is_ascii_alphabetic()
                || !rest
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            {
                return Err(AioductError::InvalidConfig {
                    field: "service_binding.scheme",
                    message: format!(
                        "invalid SVCB scheme `{scheme}`: expected RFC 3986 ASCII scheme syntax"
                    ),
                });
            }
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
                return Err(AioductError::InvalidConfig {
                    field: "service_binding.scheme",
                    message: format!(
                        "RFC 9460 §9 forbids generic SVCB queries for `{scheme}`; use ServiceBindingQuery::https"
                    ),
                });
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Whether [`super::DpdkEndpointDirectory`] has an optional fallback resolver configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FallbackPresence {
    Present,
    Absent,
}

/// Outcome of consulting [`DirectoryState::resolve_endpoints`].
#[derive(Debug)]
pub(super) enum EndpointLookupDisposition {
    /// Directory answered the query directly (either a valid answer or a scope/family error).
    Answered(Result<EndpointAnswer, AioductError>),
    /// Forward the original query unchanged to the fallback resolver.
    DelegateToFallback,
    /// Forward the query to the fallback resolver with `EndpointSelection::Initial` (and
    /// restoring `AddressFamily::Any` if the directory-owned scope covered `Both`) because the
    /// caller's refresh scope belonged to this directory, which no longer manages the host.
    DelegateToFallbackFresh(EndpointFamilies),
}

fn families_from_policy(policy: AddressFamily) -> EndpointFamilies {
    match policy {
        AddressFamily::Ipv4Only => EndpointFamilies::Ipv4,
        AddressFamily::Ipv6Only => EndpointFamilies::Ipv6,
        AddressFamily::Any | AddressFamily::PreferIpv4 | AddressFamily::PreferIpv6 | _ => {
            EndpointFamilies::Both
        }
    }
}

fn apply_address_family(policy: AddressFamily, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    match policy {
        AddressFamily::Ipv4Only => addrs
            .into_iter()
            .filter_map(|addr| {
                let canonical = SocketAddr::new(addr.ip().to_canonical(), addr.port());
                canonical.is_ipv4().then_some(canonical)
            })
            .collect(),
        AddressFamily::Ipv6Only => addrs
            .into_iter()
            .filter(|addr| addr.is_ipv6() && addr.ip().to_canonical().is_ipv6())
            .collect(),
        AddressFamily::PreferIpv4 => {
            let (v4, v6): (Vec<_>, Vec<_>) = addrs
                .into_iter()
                .partition(|addr| addr.ip().to_canonical().is_ipv4());
            v4.into_iter().chain(v6).collect()
        }
        AddressFamily::PreferIpv6 => {
            let (v6, v4): (Vec<_>, Vec<_>) = addrs
                .into_iter()
                .partition(|addr| addr.ip().to_canonical().is_ipv6());
            v6.into_iter().chain(v4).collect()
        }
        AddressFamily::Any | _ => addrs,
    }
}

fn materialize_addr(addr: SocketAddr, query_port: u16) -> SocketAddr {
    if addr.port() == 0 {
        SocketAddr::new(addr.ip(), query_port)
    } else {
        addr
    }
}

fn families_contains(superset: EndpointFamilies, subset: EndpointFamilies) -> bool {
    superset == EndpointFamilies::Both || superset == subset
}

fn materialize_unique_addrs(endpoints: &[DpdkEndpoint], query_port: u16) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(endpoints.len());
    for ep in endpoints {
        let addr = materialize_addr(ep.addr, query_port);
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

/// Pure Sans-IO state backing [`super::DpdkEndpointDirectory`].
#[derive(Debug)]
pub(super) struct DirectoryState {
    view: EndpointView,
    revision: u64,
    dpdk_enabled: bool,
    default_cidrs: Vec<Ipv4Cidr>,
    default_ttl: Option<Duration>,
    services: HashMap<String, ServiceRecord>,
    routes: HashMap<SocketAddrV4, TransportRefCounts>,
}

impl DirectoryState {
    pub(super) fn new(default_cidrs: Vec<Ipv4Cidr>) -> Self {
        Self {
            view: EndpointView::new(),
            revision: 0,
            dpdk_enabled: true,
            default_cidrs,
            default_ttl: None,
            services: HashMap::new(),
            routes: HashMap::new(),
        }
    }

    pub(super) fn revision(&self) -> u64 {
        self.revision
    }

    pub(super) fn dpdk_enabled(&self) -> bool {
        self.dpdk_enabled
    }

    pub(super) fn default_cidrs(&self) -> &[Ipv4Cidr] {
        &self.default_cidrs
    }

    pub(super) fn set_dpdk_enabled(&mut self, enabled: bool) -> u64 {
        if self.dpdk_enabled != enabled {
            self.dpdk_enabled = enabled;
            self.bump_revision();
        }
        self.revision
    }

    pub(super) fn set_dpdk_cidrs(&mut self, cidrs: Vec<Ipv4Cidr>) -> u64 {
        if self.default_cidrs != cidrs {
            self.default_cidrs = cidrs;
            self.bump_revision();
        }
        self.revision
    }

    pub(super) fn set_default_ttl(&mut self, ttl: Option<Duration>) -> u64 {
        if self.default_ttl != ttl {
            self.default_ttl = ttl;
            self.bump_revision();
        }
        self.revision
    }

    pub(super) fn contains_host(&self, host: &str) -> bool {
        normalize_host(host).is_some_and(|key| self.services.contains_key(key.as_ref()))
    }

    pub(super) fn service_count(&self) -> usize {
        self.services.len()
    }

    pub(super) fn snapshot(&self, host: &str) -> Option<ServiceSnapshot> {
        let key = normalize_host(host)?;
        let record = self.services.get(key.as_ref())?;
        Some(ServiceSnapshot {
            host: key.into_owned(),
            endpoints: record.endpoints.clone(),
            ttl: record.ttl.or(self.default_ttl),
            revision: record.revision,
        })
    }

    pub(super) fn replace_service(
        &mut self,
        host: &str,
        endpoints: impl IntoIterator<Item = DpdkEndpoint>,
        ttl: Option<Duration>,
    ) -> Result<u64, AioductDpdkError> {
        let Some(key) = normalize_host(host) else {
            return Err(AioductDpdkError::InvalidConfig(format!(
                "invalid service hostname `{host}`: must be non-empty without whitespace or control characters"
            )));
        };
        let key = key.into_owned();

        // Canonicalize and deduplicate endpoints in insertion order (last transport wins for
        // duplicate canonical addresses within the same snapshot).
        let mut deduped: Vec<DpdkEndpoint> = Vec::new();
        let mut positions: HashMap<SocketAddr, usize> = HashMap::new();
        for mut ep in endpoints {
            ep.addr = canonical_socket_addr(ep.addr);
            if let Some(&idx) = positions.get(&ep.addr) {
                deduped[idx].transport = ep.transport;
            } else {
                positions.insert(ep.addr, deduped.len());
                deduped.push(ep);
            }
        }

        if let Some(previous) = self.services.remove(&key) {
            self.unregister_routes(&previous.endpoints);
        }
        self.register_routes(&deduped);
        self.bump_revision();
        self.services.insert(
            key,
            ServiceRecord {
                endpoints: deduped,
                ttl,
                revision: self.revision,
            },
        );
        Ok(self.revision)
    }

    pub(super) fn remove_service(&mut self, host: &str) -> Option<ServiceSnapshot> {
        let key = normalize_host(host)?;
        let previous = self.services.remove(key.as_ref())?;
        self.unregister_routes(&previous.endpoints);
        self.bump_revision();
        Some(ServiceSnapshot {
            host: key.into_owned(),
            endpoints: previous.endpoints,
            ttl: previous.ttl.or(self.default_ttl),
            revision: previous.revision,
        })
    }

    /// Decide whether a new connection or datagram to `dest` should use DPDK or the OS kernel.
    ///
    /// Precedence order:
    /// 1. Global DPDK kill-switch (`!dpdk_enabled` -> `Kernel`).
    /// 2. Pure IPv6 (non-IPv4-mapped) destinations -> `Kernel`.
    /// 3. Exact `ip:port` endpoint rule from any managed service (`Kernel` wins on conflict).
    /// 4. Port-agnostic `ip:0` endpoint rule from any managed service (`Kernel` wins on conflict).
    /// 5. Directory default `dpdk_cidrs` fallback.
    /// 6. Otherwise `Kernel`.
    pub(super) fn transport_for(&self, dest: SocketAddr) -> EndpointTransport {
        if !self.dpdk_enabled {
            return EndpointTransport::Kernel;
        }
        let Some(v4) = to_ipv4_socket_addr(dest) else {
            return EndpointTransport::Kernel;
        };
        if let Some(counts) = self.routes.get(&v4) {
            return counts.effective_transport();
        }
        if v4.port() != 0 {
            let wildcard = SocketAddrV4::new(*v4.ip(), 0);
            if let Some(counts) = self.routes.get(&wildcard) {
                return counts.effective_transport();
            }
        }
        if self
            .default_cidrs
            .iter()
            .any(|cidr| cidr.contains(*v4.ip()))
        {
            EndpointTransport::Dpdk
        } else {
            EndpointTransport::Kernel
        }
    }

    pub(super) fn should_use_dpdk(&self, dest: SocketAddr) -> bool {
        self.transport_for(dest) == EndpointTransport::Dpdk
    }

    /// Resolve a standard [`ResolveRequest`] against managed services.
    ///
    /// Returns `None` when `request.host` is not managed by this directory so the caller can
    /// delegate to an optional fallback resolver.
    pub(super) fn resolve_host(
        &self,
        request: &ResolveRequest,
    ) -> Option<Result<Vec<SocketAddr>, AioductError>> {
        let key = normalize_host(&request.host)?;
        let record = self.services.get(key.as_ref())?;
        let addresses = materialize_unique_addrs(&record.endpoints, request.port);
        Some(Ok(apply_address_family(request.address_family, addresses)))
    }

    /// Resolve an [`EndpointQuery`] against managed services following `aioduct`'s
    /// [`aioduct::Resolve::resolve_endpoints`] scope, selection, and family contracts.
    ///
    /// - When `query.host` is unmanaged and `query.selection` is pinned to this directory's own
    ///   view, returns `AddrNotAvailable` (the directory no longer manages the host, and
    ///   `aioduct`'s `Membership` rejects foreign views while pinned).
    /// - When `query.host` is unmanaged and `query.selection` refreshes this directory's own view,
    ///   returns [`EndpointLookupDisposition::DelegateToFallbackFresh`] carrying the directory
    ///   scope's families so the fallback starts fresh with full coverage.
    /// - When `query.host` is managed and `query.selection` is pinned to a foreign
    ///   [`EndpointView`] while a fallback resolver is present, returns
    ///   [`EndpointLookupDisposition::DelegateToFallback`] so the fallback can recheck its own view.
    /// - When offering a replacement view for a foreign `Refresh` scope, preserves dual-stack
    ///   coverage (`EndpointFamilies::Both`) whenever `current.families == Both` so staggered-TTL
    ///   partial refreshes on a dual-stack fallback (for example `DnsResolver` where `A` expires
    ///   before `AAAA`) do not permanently drop IPv6 or stall IPv6-only cutovers.
    pub(super) fn resolve_endpoints(
        &self,
        query: &EndpointQuery,
        fallback: FallbackPresence,
    ) -> EndpointLookupDisposition {
        let Some(key) = normalize_host(&query.host) else {
            return EndpointLookupDisposition::DelegateToFallback;
        };
        let Some(record) = self.services.get(key.as_ref()) else {
            return match &query.selection {
                EndpointSelection::Pinned(current)
                    if current.view == self.view && current.fqdn.is_none() =>
                {
                    EndpointLookupDisposition::Answered(Err(AioductError::Io(IoError::new(
                        io::ErrorKind::AddrNotAvailable,
                        "unavailable pinned scope",
                    ))))
                }
                EndpointSelection::Refresh(current)
                    if current.view == self.view && current.fqdn.is_none() =>
                {
                    EndpointLookupDisposition::DelegateToFallbackFresh(current.families)
                }
                EndpointSelection::Initial
                | EndpointSelection::Refresh(_)
                | EndpointSelection::Pinned(_)
                | _ => EndpointLookupDisposition::DelegateToFallback,
            };
        };

        let requested = families_from_policy(query.address_family);
        let mut scope = EndpointScope {
            fqdn: None,
            view: self.view.clone(),
            families: requested,
        };
        let mut replacing_dual_stack_foreign = false;

        match &query.selection {
            EndpointSelection::Initial => {}
            EndpointSelection::Refresh(current) => {
                if current.view == self.view && current.fqdn.is_none() {
                    scope.families = current.families;
                } else if current.families == EndpointFamilies::Both {
                    scope.families = EndpointFamilies::Both;
                    replacing_dual_stack_foreign = true;
                }
            }
            EndpointSelection::Pinned(current) => {
                if current.view == self.view && current.fqdn.is_none() {
                    scope.families = current.families;
                } else if fallback == FallbackPresence::Present {
                    return EndpointLookupDisposition::DelegateToFallback;
                } else {
                    return EndpointLookupDisposition::Answered(Err(AioductError::Io(
                        IoError::new(io::ErrorKind::AddrNotAvailable, "unavailable pinned scope"),
                    )));
                }
            }
            _ => {}
        }

        let families = if replacing_dual_stack_foreign || requested == EndpointFamilies::Both {
            scope.families
        } else {
            requested
        };
        if !families_contains(scope.families, families) {
            return EndpointLookupDisposition::Answered(Err(AioductError::Io(IoError::new(
                io::ErrorKind::AddrNotAvailable,
                "incompatible address families",
            ))));
        }

        let mut addresses = materialize_unique_addrs(&record.endpoints, query.port);

        match families {
            EndpointFamilies::Both => {}
            EndpointFamilies::Ipv4 => addresses.retain(SocketAddr::is_ipv4),
            EndpointFamilies::Ipv6 => addresses.retain(SocketAddr::is_ipv6),
        }

        EndpointLookupDisposition::Answered(Ok(EndpointAnswer {
            scope,
            families,
            outcome: EndpointOutcome::Addresses(addresses),
            ttl: record.ttl.or(self.default_ttl),
        }))
    }

    fn bump_revision(&mut self) {
        self.revision = self.revision.saturating_add(1);
    }

    fn register_routes(&mut self, endpoints: &[DpdkEndpoint]) {
        for ep in endpoints {
            if let Some(v4) = to_ipv4_socket_addr(ep.addr) {
                self.routes.entry(v4).or_default().add(ep.transport);
            }
        }
    }

    fn unregister_routes(&mut self, endpoints: &[DpdkEndpoint]) {
        for ep in endpoints {
            if let Some(v4) = to_ipv4_socket_addr(ep.addr)
                && let Some(counts) = self.routes.get_mut(&v4)
            {
                counts.remove(ep.transport);
                if counts.is_empty() {
                    self.routes.remove(&v4);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::time::Duration;

    use aioduct::{
        AddressFamily, AioductError, EndpointAnswer, EndpointFamilies, EndpointOutcome,
        EndpointQuery, EndpointScope, EndpointSelection, EndpointView, ResolveRequest,
        ServiceBindingQuery,
    };

    use super::{
        DirectoryState, DpdkEndpoint, EndpointLookupDisposition, EndpointTransport,
        FallbackPresence, validate_service_binding_scheme,
    };
    use crate::config::Ipv4Cidr;
    use crate::error::AioductDpdkError;

    fn unwrap_answered(res: EndpointLookupDisposition) -> Result<EndpointAnswer, AioductError> {
        match res {
            EndpointLookupDisposition::Answered(ans) => ans,
            EndpointLookupDisposition::DelegateToFallback
            | EndpointLookupDisposition::DelegateToFallbackFresh(_) => {
                panic!("expected EndpointLookupDisposition::Answered")
            }
        }
    }

    fn v4(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port))
    }

    #[test]
    fn host_normalization_deduplication_and_invalid_host_rejection() {
        let mut state = DirectoryState::new(Vec::new());
        assert!(matches!(
            state.replace_service("", [], None),
            Err(AioductDpdkError::InvalidConfig(_))
        ));
        assert!(matches!(
            state.replace_service(".", [], None),
            Err(AioductDpdkError::InvalidConfig(_))
        ));
        assert!(matches!(
            state.replace_service("bad host", [], None),
            Err(AioductDpdkError::InvalidConfig(_))
        ));

        let mapped_v6 = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(10, 77, 0, 2).to_ipv6_mapped(),
            8443,
            0,
            0,
        ));
        let rev = state
            .replace_service(
                "Storage.Default.SVC.",
                [
                    DpdkEndpoint::dpdk(v4([10, 77, 0, 2], 8443)),
                    DpdkEndpoint::kernel(mapped_v6),
                    DpdkEndpoint::dpdk(v4([10, 77, 0, 3], 8443)),
                ],
                Some(Duration::from_secs(2)),
            )
            .unwrap();
        assert_eq!(rev, 1);

        let snap = state.snapshot("storage.default.svc").unwrap();
        assert_eq!(snap.host, "storage.default.svc");
        assert_eq!(snap.ttl, Some(Duration::from_secs(2)));
        assert_eq!(
            snap.endpoints,
            vec![
                DpdkEndpoint::kernel(v4([10, 77, 0, 2], 8443)),
                DpdkEndpoint::dpdk(v4([10, 77, 0, 3], 8443)),
            ]
        );
        assert_eq!(
            state.transport_for(v4([10, 77, 0, 2], 8443)),
            EndpointTransport::Kernel
        );
        assert_eq!(
            state.transport_for(mapped_v6),
            EndpointTransport::Kernel,
            "IPv4-mapped IPv6 lookup must match canonical IPv4 route"
        );
        assert_eq!(
            state.transport_for(v4([10, 77, 0, 3], 8443)),
            EndpointTransport::Dpdk
        );
    }

    #[test]
    fn routing_precedence_kill_switch_exact_wildcard_cidr_and_ipv6() {
        let cidr: Ipv4Cidr = "10.77.0.0/24".parse().unwrap();
        let mut state = DirectoryState::new(vec![cidr]);

        // Unregistered address inside CIDR -> DPDK; outside -> Kernel; pure IPv6 -> Kernel.
        assert!(state.should_use_dpdk(v4([10, 77, 0, 99], 80)));
        assert!(!state.should_use_dpdk(v4([192, 168, 1, 10], 80)));
        assert!(!state.should_use_dpdk(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            80,
            0,
            0,
        ))));

        // Exact kernel override beats CIDR default; port-0 wildcard DPDK beats non-CIDR;
        // exact kernel port beats port-0 wildcard DPDK on the same IP.
        state
            .replace_service(
                "mixed.svc",
                [
                    DpdkEndpoint::kernel(v4([10, 77, 0, 2], 8080)),
                    DpdkEndpoint::dpdk_ip(Ipv4Addr::new(192, 168, 50, 10)),
                    DpdkEndpoint::kernel(v4([192, 168, 50, 10], 9090)),
                ],
                None,
            )
            .unwrap();

        assert_eq!(
            state.transport_for(v4([10, 77, 0, 2], 8080)),
            EndpointTransport::Kernel
        );
        assert_eq!(
            state.transport_for(v4([10, 77, 0, 2], 8443)),
            EndpointTransport::Dpdk
        );
        assert_eq!(
            state.transport_for(v4([192, 168, 50, 10], 443)),
            EndpointTransport::Dpdk
        );
        assert_eq!(
            state.transport_for(v4([192, 168, 50, 10], 9090)),
            EndpointTransport::Kernel
        );

        // Global kill-switch forces all destinations to kernel immediately without losing state.
        state.set_dpdk_enabled(false);
        assert!(!state.should_use_dpdk(v4([10, 77, 0, 99], 80)));
        assert!(!state.should_use_dpdk(v4([192, 168, 50, 10], 443)));

        state.set_dpdk_enabled(true);
        assert!(state.should_use_dpdk(v4([192, 168, 50, 10], 443)));
    }

    #[test]
    fn multi_service_refcounts_clean_up_and_fail_safe_to_kernel_on_conflict() {
        let mut state = DirectoryState::new(Vec::new());
        let shared = v4([10, 88, 0, 5], 8080);

        state
            .replace_service("svc-a", [DpdkEndpoint::dpdk(shared)], None)
            .unwrap();
        assert_eq!(state.transport_for(shared), EndpointTransport::Dpdk);

        // Second service explicitly marks the same ip:port as Kernel -> conservative Kernel.
        state
            .replace_service("svc-b", [DpdkEndpoint::kernel(shared)], None)
            .unwrap();
        assert_eq!(state.transport_for(shared), EndpointTransport::Kernel);

        // Removing svc-b restores DPDK for svc-a.
        assert!(state.remove_service("svc-b").is_some());
        assert_eq!(state.transport_for(shared), EndpointTransport::Dpdk);

        // Removing svc-a removes the route completely (falls back to Kernel without CIDRs).
        assert!(state.remove_service("svc-a").is_some());
        assert_eq!(state.transport_for(shared), EndpointTransport::Kernel);
    }

    #[test]
    fn resolve_endpoints_honors_scope_pinned_families_wildcards_and_authoritative_empty() {
        let mut state = DirectoryState::new(Vec::new());
        state.set_default_ttl(Some(Duration::from_secs(3)));
        let v6_addr = SocketAddr::V6(SocketAddrV6::new(
            "2001:db8::1".parse().unwrap(),
            8443,
            0,
            0,
        ));
        state
            .replace_service(
                "dual.svc",
                [
                    DpdkEndpoint::dpdk_ip(Ipv4Addr::new(10, 77, 0, 2)),
                    DpdkEndpoint::kernel(v6_addr),
                ],
                None,
            )
            .unwrap();

        // Standard ResolveRequest substitutes port for port-0 entries and filters family.
        let req = ResolveRequest::new("dual.svc", 443).with_address_family(AddressFamily::Ipv4Only);
        assert_eq!(
            state.resolve_host(&req).unwrap().unwrap(),
            vec![v4([10, 77, 0, 2], 443)]
        );

        // Initial EndpointQuery captures stable view and default TTL.
        let initial = unwrap_answered(state.resolve_endpoints(
            &EndpointQuery {
                host: "dual.svc".to_owned(),
                port: 8443,
                address_family: AddressFamily::Any,
                selection: EndpointSelection::Initial,
                timeout: None,
            },
            FallbackPresence::Absent,
        ))
        .unwrap();
        assert_eq!(initial.families, EndpointFamilies::Both);
        assert_eq!(initial.ttl, Some(Duration::from_secs(3)));
        assert_eq!(
            initial.outcome,
            EndpointOutcome::Addresses(vec![v4([10, 77, 0, 2], 8443), v6_addr])
        );

        // Partial IPv4 refresh preserves dual-stack scope coverage.
        let refresh_v4 = unwrap_answered(state.resolve_endpoints(
            &EndpointQuery {
                host: "dual.svc".to_owned(),
                port: 8443,
                address_family: AddressFamily::Ipv4Only,
                selection: EndpointSelection::Refresh(initial.scope.clone()),
                timeout: None,
            },
            FallbackPresence::Absent,
        ))
        .unwrap();
        assert_eq!(refresh_v4.scope, initial.scope);
        assert_eq!(refresh_v4.families, EndpointFamilies::Ipv4);
        assert_eq!(
            refresh_v4.outcome,
            EndpointOutcome::Addresses(vec![v4([10, 77, 0, 2], 8443)])
        );

        // Replacement refresh from a dual-stack foreign view on a partial IPv4-only query
        // preserves `Both` so staggered-TTL DNS fallbacks (where A expires before AAAA) do not
        // permanently drop IPv6 on view switch.
        let alien_scope = EndpointScope {
            fqdn: None,
            view: EndpointView::new(),
            families: EndpointFamilies::Both,
        };
        let replacement_both = unwrap_answered(state.resolve_endpoints(
            &EndpointQuery {
                host: "dual.svc".to_owned(),
                port: 8443,
                address_family: AddressFamily::Ipv4Only,
                selection: EndpointSelection::Refresh(alien_scope.clone()),
                timeout: None,
            },
            FallbackPresence::Present,
        ))
        .unwrap();
        assert_eq!(replacement_both.scope.families, EndpointFamilies::Both);
        assert_eq!(replacement_both.families, EndpointFamilies::Both);
        assert_eq!(
            replacement_both.outcome,
            EndpointOutcome::Addresses(vec![v4([10, 77, 0, 2], 8443), v6_addr])
        );

        // Replacement refresh from an IPv4-only foreign scope preserves single-family IPv4 coverage.
        let alien_v4_scope = EndpointScope {
            fqdn: None,
            view: EndpointView::new(),
            families: EndpointFamilies::Ipv4,
        };
        let replacement_v4 = unwrap_answered(state.resolve_endpoints(
            &EndpointQuery {
                host: "dual.svc".to_owned(),
                port: 8443,
                address_family: AddressFamily::Ipv4Only,
                selection: EndpointSelection::Refresh(alien_v4_scope),
                timeout: None,
            },
            FallbackPresence::Present,
        ))
        .unwrap();
        assert_eq!(replacement_v4.scope.families, EndpointFamilies::Ipv4);
        assert_eq!(replacement_v4.families, EndpointFamilies::Ipv4);
        assert_eq!(
            replacement_v4.outcome,
            EndpointOutcome::Addresses(vec![v4([10, 77, 0, 2], 8443)])
        );

        // Pinned query for a foreign view delegates when fallback exists, and fails when absent.
        assert!(matches!(
            state.resolve_endpoints(
                &EndpointQuery {
                    host: "dual.svc".to_owned(),
                    port: 8443,
                    address_family: AddressFamily::Any,
                    selection: EndpointSelection::Pinned(alien_scope.clone()),
                    timeout: None,
                },
                FallbackPresence::Present,
            ),
            EndpointLookupDisposition::DelegateToFallback
        ));

        let pinned_err = unwrap_answered(state.resolve_endpoints(
            &EndpointQuery {
                host: "dual.svc".to_owned(),
                port: 8443,
                address_family: AddressFamily::Any,
                selection: EndpointSelection::Pinned(alien_scope.clone()),
                timeout: None,
            },
            FallbackPresence::Absent,
        ))
        .unwrap_err();
        assert!(
            matches!(pinned_err, AioductError::Io(ref io_err) if io_err.kind() == ErrorKind::AddrNotAvailable)
        );

        // Incompatible family refresh against an IPv4-only pinned scope fails cleanly.
        let v4_scope = EndpointScope {
            fqdn: None,
            view: initial.scope.view.clone(),
            families: EndpointFamilies::Ipv4,
        };
        let incompat_err = unwrap_answered(state.resolve_endpoints(
            &EndpointQuery {
                host: "dual.svc".to_owned(),
                port: 8443,
                address_family: AddressFamily::Ipv6Only,
                selection: EndpointSelection::Pinned(v4_scope.clone()),
                timeout: None,
            },
            FallbackPresence::Absent,
        ))
        .unwrap_err();
        assert!(
            matches!(incompat_err, AioductError::Io(ref io_err) if io_err.kind() == ErrorKind::AddrNotAvailable)
        );

        // Authoritative empty snapshot stays managed and yields empty Addresses.
        state.replace_service("dual.svc", [], None).unwrap();
        let empty = unwrap_answered(state.resolve_endpoints(
            &EndpointQuery {
                host: "dual.svc".to_owned(),
                port: 8443,
                address_family: AddressFamily::Any,
                selection: EndpointSelection::Pinned(initial.scope.clone()),
                timeout: None,
            },
            FallbackPresence::Absent,
        ))
        .unwrap();
        assert_eq!(empty.outcome, EndpointOutcome::Addresses(Vec::new()));

        // After removing the service, refreshing this directory's own scope switches to a fresh
        // fallback lookup carrying the directory scope's families, while a query pinned to this
        // directory's own scope fails immediately instead of forwarding a foreign view.
        assert!(state.remove_service("dual.svc").is_some());
        assert!(matches!(
            state.resolve_endpoints(
                &EndpointQuery {
                    host: "dual.svc".to_owned(),
                    port: 8443,
                    address_family: AddressFamily::Ipv4Only,
                    selection: EndpointSelection::Refresh(initial.scope.clone()),
                    timeout: None,
                },
                FallbackPresence::Present,
            ),
            EndpointLookupDisposition::DelegateToFallbackFresh(EndpointFamilies::Both)
        ));
        assert!(matches!(
            state.resolve_endpoints(
                &EndpointQuery {
                    host: "dual.svc".to_owned(),
                    port: 8443,
                    address_family: AddressFamily::Ipv4Only,
                    selection: EndpointSelection::Refresh(v4_scope),
                    timeout: None,
                },
                FallbackPresence::Present,
            ),
            EndpointLookupDisposition::DelegateToFallbackFresh(EndpointFamilies::Ipv4)
        ));
        assert!(matches!(
            state.resolve_endpoints(
                &EndpointQuery {
                    host: "dual.svc".to_owned(),
                    port: 8443,
                    address_family: AddressFamily::Any,
                    selection: EndpointSelection::Refresh(alien_scope),
                    timeout: None,
                },
                FallbackPresence::Present,
            ),
            EndpointLookupDisposition::DelegateToFallback
        ));
        let removed_pinned = unwrap_answered(state.resolve_endpoints(
            &EndpointQuery {
                host: "dual.svc".to_owned(),
                port: 8443,
                address_family: AddressFamily::Any,
                selection: EndpointSelection::Pinned(initial.scope),
                timeout: None,
            },
            FallbackPresence::Present,
        ))
        .unwrap_err();
        assert!(
            matches!(removed_pinned, AioductError::Io(ref io_err) if io_err.kind() == ErrorKind::AddrNotAvailable)
        );

        // Unknown host returns None for fallback delegation.
        assert!(
            state
                .resolve_host(&ResolveRequest::new("other.svc", 80))
                .is_none()
        );
    }

    #[test]
    fn materialized_addresses_deduplicate_wildcard_and_explicit_port_and_revisions_advance() {
        let mut state = DirectoryState::new(Vec::new());
        assert_eq!(state.revision(), 0);

        let rev1 = state.set_default_ttl(Some(Duration::from_secs(5)));
        assert_eq!(rev1, 1);
        assert_eq!(state.set_default_ttl(Some(Duration::from_secs(5))), 1);

        let cidr: Ipv4Cidr = "10.90.0.0/24".parse().unwrap();
        let rev2 = state.set_dpdk_cidrs(vec![cidr]);
        assert_eq!(rev2, 2);
        assert_eq!(state.set_dpdk_cidrs(vec![cidr]), 2);

        state
            .replace_service(
                "dedup.svc",
                [
                    DpdkEndpoint::dpdk_ip(Ipv4Addr::new(10, 90, 0, 2)),
                    DpdkEndpoint::dpdk(v4([10, 90, 0, 2], 8080)),
                ],
                None,
            )
            .unwrap();
        assert_eq!(
            state
                .resolve_host(&ResolveRequest::new("dedup.svc", 8080))
                .unwrap()
                .unwrap(),
            vec![v4([10, 90, 0, 2], 8080)]
        );
        // On a different port, both entries materialize distinctly.
        assert_eq!(
            state
                .resolve_host(&ResolveRequest::new("dedup.svc", 9090))
                .unwrap()
                .unwrap(),
            vec![v4([10, 90, 0, 2], 9090), v4([10, 90, 0, 2], 8080)]
        );
    }

    #[test]
    fn service_binding_scheme_validation_matches_rfc9460_section_9() {
        assert!(
            validate_service_binding_scheme(&ServiceBindingQuery::https("svc", 443).scheme).is_ok()
        );
        assert!(
            validate_service_binding_scheme(&ServiceBindingQuery::svcb("dns", "svc").scheme)
                .is_ok()
        );
        for bad in ["", "http", "HTTPS", "1bad", "bad_char", &"a".repeat(63)] {
            let err =
                validate_service_binding_scheme(&ServiceBindingQuery::svcb(bad, "svc").scheme)
                    .unwrap_err();
            assert!(
                matches!(
                    err,
                    AioductError::InvalidConfig {
                        field: "service_binding.scheme",
                        ..
                    }
                ),
                "expected InvalidConfig for scheme `{bad}`, got {err:?}"
            );
        }
    }
}
