use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use futures_core::Stream;

use crate::{AddressFamily, AioductError};

/// Results from a single endpoint discovery query.
///
/// A resolver may report complete address sets by family as they arrive.
/// Use the outer error for a lookup that failed without a scope. A failure
/// with known family and scope is reported as [`EndpointOutcome::Failed`].
/// Finishing the stream or dropping it conveys no evidence about missing
/// answers. Dropping the stream can leave an OS lookup running. Its caller
/// must track the actual completion separately when limiting outstanding work.
pub type EndpointAnswers =
    Pin<Box<dyn Stream<Item = Result<EndpointAnswer, AioductError>> + Send + 'static>>;

/// The origin and known DNS scope for one endpoint discovery query.
#[derive(Clone, Debug)]
pub struct EndpointQuery {
    /// The original service hostname, which may use a resolver search list.
    pub host: String,
    /// The port to use for resolved addresses.
    pub port: u16,
    /// The client's address-family policy.
    pub address_family: AddressFamily,
    /// The scope of the view already in use, if one is known.
    pub previous: Option<EndpointScope>,
    /// Whether discovery can select a different view. Set this to `false`
    /// after confirming an empty scope, so recovery must come from that view.
    /// A cold query with no previous scope always selects an initial view.
    pub allow_view_change: bool,
}

/// An opaque identity for a DNS view within a configured resolver.
#[derive(Clone, Debug, Default)]
pub struct EndpointView {
    identity: Option<Arc<()>>,
    branches: Vec<bool>,
}

impl EndpointView {
    /// Allocate an identity for a distinct view. Clone it across lookups made
    /// with the same configuration. A single-view resolver can use the
    /// implicit, stable `default()` identity.
    pub fn new() -> Self {
        Self {
            identity: Some(Arc::new(())),
            branches: Vec::new(),
        }
    }

    pub(super) fn prepend_branch(&mut self, fallback: bool) {
        self.branches.insert(0, fallback);
    }

    pub(super) fn starts_with_fallback(&self) -> bool {
        self.branches.first() == Some(&true)
    }

    pub(super) fn remove_branch(&mut self, fallback: bool) -> bool {
        if self.branches.first() == Some(&fallback) {
            self.branches.remove(0);
            true
        } else {
            false
        }
    }
}

impl PartialEq for EndpointView {
    fn eq(&self, other: &Self) -> bool {
        self.branches == other.branches
            && match (&self.identity, &other.identity) {
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                (None, None) => true,
                _ => false,
            }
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
}

/// Address families covered by an endpoint answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointFamilies {
    /// IPv4 addresses or queries for A records.
    Ipv4,
    /// IPv6 addresses or queries for AAAA records.
    Ipv6,
    /// The result covers both families.
    Both,
}

/// One scoped observation about the requested endpoints.
#[derive(Debug)]
pub struct EndpointAnswer {
    /// The name and view to which the outcome applies.
    pub scope: EndpointScope,
    /// The families covered by this answer.
    pub families: EndpointFamilies,
    /// The observed result for this scope and coverage.
    pub outcome: EndpointOutcome,
    /// Absolute monotonic expiry if known. A zero TTL expires on receipt.
    pub valid_until: Option<Instant>,
}

/// Endpoint discovery evidence. Errors and omitted results leave the last
/// confirmed address set eligible for the caller's stale-data policy.
#[derive(Debug)]
#[non_exhaustive]
pub enum EndpointOutcome {
    /// A complete address set for the indicated families. A resolver may
    /// explicitly supply an empty set, for example from a static override.
    Addresses(Vec<SocketAddr>),
    /// The queried name exists but has no records of the indicated type.
    NoData,
    /// The queried name does not exist. The indicated families describe the
    /// queries that observed the error. The caller reconciles this evidence
    /// with other answers for the same name and view before removing addresses.
    NxDomain,
    /// A failed query for the indicated families, with no membership evidence.
    Failed(AioductError),
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
pub(super) fn system_endpoint_answers(
    lookup: impl std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'static,
) -> EndpointAnswers {
    Box::pin(futures_util::stream::once(async move {
        // The OS supplies the available list in one result. Its opaque errors
        // do not provide a DNS TTL, name, or a reliable negative answer.
        lookup
            .await
            .map(complete_endpoints)
            .map_err(AioductError::from)
    }))
}

pub(super) fn complete_endpoints(addresses: Vec<SocketAddr>) -> EndpointAnswer {
    EndpointAnswer {
        scope: EndpointScope {
            fqdn: None,
            view: EndpointView::default(),
        },
        families: EndpointFamilies::Both,
        outcome: EndpointOutcome::Addresses(addresses),
        valid_until: None,
    }
}

#[cfg(test)]
mod tests;
