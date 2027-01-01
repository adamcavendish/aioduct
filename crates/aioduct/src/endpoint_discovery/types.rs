//! Portable data types for hostname resolution and endpoint discovery.
//!
//! Kept free of native runtime dependencies so Sans-IO DNS state machines can
//! operate directly on these types across all targets including `wasm32`.

#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::{AddressFamily, AioductError};

static NEXT_ENDPOINT_VIEW_ID: AtomicU64 = AtomicU64::new(1);

fn next_endpoint_view_id() -> NonZeroU64 {
    let id = NEXT_ENDPOINT_VIEW_ID.fetch_add(1, Ordering::Relaxed);
    debug_assert!(id != 0, "endpoint view id counter overflowed u64");
    NonZeroU64::new(id).unwrap_or(NonZeroU64::MIN)
}

/// Parameters for a hostname resolution lookup.
///
/// Construct a request with [`ResolveRequest::new`] and optionally refine its
/// [`address_family`](Self::with_address_family) or
/// [`timeout`](Self::with_timeout).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResolveRequest {
    /// Target hostname (not an IP literal when called from the HTTP client).
    pub host: String,
    /// Target port to attach to resolved addresses.
    pub port: u16,
    /// Requested address-family policy.
    pub address_family: AddressFamily,
    /// Optional relative timeout for the lookup, anchored when driven on a runtime.
    ///
    /// `None` leaves the lookup unbounded; `Some(Duration::ZERO)` expires
    /// immediately on first poll.
    pub timeout: Option<Duration>,
}

impl ResolveRequest {
    /// Create a resolution request with [`AddressFamily::Any`] and no timeout.
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            address_family: AddressFamily::Any,
            timeout: None,
        }
    }

    /// Set the address-family preference for this request.
    #[must_use = "returns the modified ResolveRequest without mutating in place"]
    pub fn with_address_family(mut self, address_family: AddressFamily) -> Self {
        self.address_family = address_family;
        self
    }

    /// Set a relative timeout for this request.
    #[must_use = "returns the modified ResolveRequest without mutating in place"]
    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }
}

/// The origin and known DNS scope for one endpoint discovery query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointQuery {
    /// The original service hostname, which may use a resolver search list.
    pub host: String,
    /// The port to use for resolved addresses.
    pub port: u16,
    /// The requested address families and preference. A refresh may ask for
    /// just one family without changing the scope of an existing view.
    pub address_family: AddressFamily,
    /// How the resolver may use the current scope.
    pub selection: EndpointSelection,
    /// Relative timeout shared by every branch of this lookup, anchored once
    /// when driven on a runtime. `None` leaves the lookup unbounded;
    /// `Some(Duration::ZERO)` expires immediately on first poll. Switching
    /// views or starting a fallback branch never restarts the timeout.
    ///
    /// If the timeout elapses before any answer is delivered, the stream yields
    /// [`AioductError::Timeout`] and terminates. If at least one answer has
    /// already been delivered, expiry terminates the stream without an error so
    /// already-delivered answers remain valid and omitted families stay unknown.
    pub timeout: Option<Duration>,
}

impl EndpointQuery {
    /// Set a relative timeout for this query.
    #[must_use = "returns the modified EndpointQuery without mutating in place"]
    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }
}

/// Which DNS views may supply answers when a lookup starts.
///
/// Before publishing a replacement, the consumer must still check the
/// current scope. For example, a confirmed empty set can pin the current
/// view while a query to another source is in flight.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndpointSelection {
    /// Select an initial view. The first family can be used as it arrives.
    Initial,
    /// Refresh this scope. Another view can replace it as a whole only
    /// with complete coverage and at least one eligible address.
    Refresh(EndpointScope),
    /// Only query this scope, including after a confirmed empty set.
    Pinned(EndpointScope),
}

impl EndpointSelection {
    pub(crate) fn scope(&self) -> Option<&EndpointScope> {
        match self {
            Self::Initial => None,
            Self::Refresh(scope) | Self::Pinned(scope) => Some(scope),
        }
    }

    pub(crate) fn is_pinned(&self) -> bool {
        matches!(self, Self::Pinned(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) enum ResolutionBranch {
    Primary,
    Fallback,
}

/// An opaque identity for a DNS view within a configured resolver.
#[derive(Clone, Debug, Default)]
pub struct EndpointView {
    identity: Option<NonZeroU64>,
    branches: Vec<ResolutionBranch>,
    // Routing context, not part of view identity. Every nested fallback
    // sees the same service policy even during a one-family refresh.
    service_families: Option<EndpointFamilies>,
}

impl EndpointView {
    /// Allocate an identity for a distinct view. Clone it across lookups made
    /// with the same configuration. A single-view resolver can use the
    /// implicit, stable `default()` identity.
    pub fn new() -> Self {
        Self {
            identity: Some(next_endpoint_view_id()),
            branches: Vec::new(),
            service_families: None,
        }
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn prepend_branch(&mut self, branch: ResolutionBranch, policy: EndpointFamilies) {
        self.branches.insert(0, branch);
        self.service_families = Some(policy);
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn service_families(&self) -> Option<EndpointFamilies> {
        self.service_families
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn starts_with_fallback(&self) -> bool {
        self.branches.first() == Some(&ResolutionBranch::Fallback)
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn remove_branch(&mut self, branch: ResolutionBranch) -> bool {
        if self.branches.first() == Some(&branch) {
            self.branches.remove(0);
            if self.branches.is_empty() {
                self.service_families = None;
            }
            true
        } else {
            false
        }
    }
}

impl PartialEq for EndpointView {
    fn eq(&self, other: &Self) -> bool {
        self.branches == other.branches && self.identity == other.identity
    }
}

impl Eq for EndpointView {}

/// The DNS name and view to which an answer applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointScope {
    /// The actual queried absolute name when available. System and static
    /// resolvers can leave this unset. Use a canonical spelling with a final dot.
    pub fqdn: Option<String>,
    /// An identity supplied by the resolver, independent of the DNS payload.
    pub view: EndpointView,
    /// Full coverage of this source for the configured service. Keep this
    /// stable when refreshing just one family of a dual-stack scope.
    pub families: EndpointFamilies,
}

/// Address families covered by a discovery scope or one of its answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointFamilies {
    /// IPv4 addresses or queries for A records.
    Ipv4,
    /// IPv6 addresses or queries for AAAA records.
    Ipv6,
    /// The result covers both families.
    Both,
}

impl EndpointFamilies {
    pub(crate) fn contains(self, other: Self) -> bool {
        self == Self::Both || self == other
    }

    pub(crate) fn intersection(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::Both, family) | (family, Self::Both) => Some(family),
            _ if self == other => Some(self),
            _ => None,
        }
    }

    pub(crate) fn from_policy(policy: AddressFamily) -> Self {
        match policy {
            AddressFamily::Ipv4Only => Self::Ipv4,
            AddressFamily::Ipv6Only => Self::Ipv6,
            AddressFamily::Any | AddressFamily::PreferIpv4 | AddressFamily::PreferIpv6 => {
                Self::Both
            }
        }
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn for_client(
        family: AddressFamily,
        local: Option<IpAddr>,
    ) -> Result<Self, AioductError> {
        let allowed = Self::from_policy(family);
        let Some(local) = local else {
            return Ok(allowed);
        };
        let bound = if local.is_ipv4() {
            Self::Ipv4
        } else {
            Self::Ipv6
        };
        allowed
            .intersection(bound)
            .ok_or(AioductError::IncompatibleAddressFamily)
    }

    // A mapped AAAA record is evidence from IPv6 DNS but dials IPv4.
    // Preserve its provenance on a partial refresh of a dual-stack service.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn filter_addresses(
        self,
        addresses: &mut Vec<SocketAddr>,
        policy: Self,
        reported: Self,
    ) {
        match self {
            Self::Both => {}
            Self::Ipv4 if policy == Self::Both && reported == Self::Both => {
                addresses.retain(SocketAddr::is_ipv4);
            }
            Self::Ipv4 => addresses.retain_mut(|addr| {
                if addr.is_ipv6() {
                    addr.set_ip(addr.ip().to_canonical());
                }
                addr.is_ipv4()
            }),
            Self::Ipv6 => addresses.retain(|addr| {
                addr.is_ipv6() && (policy != Self::Ipv6 || addr.ip().to_canonical().is_ipv6())
            }),
        }
    }
}

/// One scoped observation about the requested endpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointAnswer {
    /// The name and view to which the outcome applies.
    pub scope: EndpointScope,
    /// The families covered by this answer, a subset of the scope's families.
    pub families: EndpointFamilies,
    /// The observed result for this scope and coverage.
    pub outcome: EndpointOutcome,
    /// Remaining lifetime if known. A zero TTL expires on receipt.
    pub ttl: Option<Duration>,
}

/// Endpoint discovery evidence. Errors and omitted results leave the last
/// confirmed address set eligible for the caller's stale-data policy.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndpointOutcome {
    /// A complete address set for the indicated families. A resolver may
    /// explicitly supply an empty set, for example from a static override.
    Addresses(Vec<SocketAddr>),
    /// The final name after any verified CNAME chain exists but has no
    /// records of the indicated type.
    NoData,
    /// The final name after any verified CNAME chain does not exist. The
    /// alias can still exist. The indicated families describe the queries
    /// that observed the error. The caller reconciles this evidence
    /// with other answers for the same name and view before removing addresses.
    NxDomain,
    /// A failed query for the indicated families, with no membership evidence.
    Failed(AioductError),
}
