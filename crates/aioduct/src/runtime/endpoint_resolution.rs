use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Instant;

use async_io::Timer;
use futures_core::Stream;
use futures_util::{StreamExt, stream};

use crate::{AddressFamily, AioductError};

/// Results from a single endpoint discovery query.
///
/// A resolver may report complete address sets by family as they arrive.
/// Each family has at most one outcome per scope in a round. A replacement
/// must cover its entire scope before the caller adopts any of its addresses.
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
    /// The requested address families and preference. A refresh may ask for
    /// just one family without changing the scope of an existing view.
    pub address_family: AddressFamily,
    /// How the resolver may use the current scope.
    pub selection: EndpointSelection,
    /// Absolute monotonic deadline shared by every branch of this lookup.
    /// `None` leaves the lookup unbounded. Switching views never restarts it.
    pub deadline: Option<Instant>,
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

    pub(crate) fn from_policy(policy: AddressFamily) -> Self {
        match policy {
            AddressFamily::Ipv4Only => Self::Ipv4,
            AddressFamily::Ipv6Only => Self::Ipv6,
            _ => Self::Both,
        }
    }

    pub(super) fn accepts(self, addr: &SocketAddr) -> bool {
        match self {
            Self::Ipv4 => addr.is_ipv4(),
            Self::Ipv6 => addr.is_ipv6(),
            Self::Both => true,
        }
    }
}

/// One scoped observation about the requested endpoints.
#[derive(Debug)]
pub struct EndpointAnswer {
    /// The name and view to which the outcome applies.
    pub scope: EndpointScope,
    /// The families covered by this answer, a subset of the scope's families.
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

// The deadline and the primary's head start use the same monotonic clock.
// Only the timer is executor-independent. The source can require its own runtime.
pub(super) trait Clock: Copy + Send + 'static {
    fn now(self) -> Instant;
    fn until(self, end: Instant) -> impl Future + Send + Unpin;

    fn limit(self, deadline: Option<Instant>, answers: EndpointAnswers) -> EndpointAnswers {
        let Some(end) = deadline else { return answers };
        let mut active = Some((answers, self.until(end)));
        let mut delivered = false;
        Box::pin(stream::poll_fn(move |cx| {
            let Some((answers, timer)) = &mut active else {
                return Poll::Ready(None);
            };
            // Also check after polling: a ready result can cross the deadline
            // without the timer ever having registered a waker.
            if self.now() < end {
                match answers.poll_next_unpin(cx) {
                    Poll::Ready(Some(item)) if self.now() < end => {
                        delivered = true;
                        return Poll::Ready(Some(item));
                    }
                    Poll::Ready(None) => {
                        active = None;
                        return Poll::Ready(None);
                    }
                    Poll::Pending if Pin::new(timer).poll(cx).is_pending() => return Poll::Pending,
                    _ => {}
                }
            }
            active = None;
            // An optional replacement timing out cannot invalidate an answer
            // already delivered. Omitted families remain unknown.
            Poll::Ready((!delivered).then_some(Err(AioductError::Timeout)))
        }))
    }
}

#[derive(Clone, Copy)]
pub(super) struct MonotonicClock;

impl Clock for MonotonicClock {
    fn now(self) -> Instant {
        Instant::now()
    }

    fn until(self, end: Instant) -> impl Future + Send + Unpin {
        Timer::at(end)
    }
}

pub(crate) fn with_deadline(
    deadline: Option<Instant>,
    answers: EndpointAnswers,
) -> EndpointAnswers {
    MonotonicClock.limit(deadline, answers)
}

// System resolve_all rejects empty OS lookups. Static overrides may
// deliberately supply an empty list.
pub(super) fn list_answers(
    lookup: impl Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
    query: EndpointQuery,
) -> EndpointAnswers {
    let deadline = query.deadline;
    let answer = async move {
        let requested = EndpointFamilies::from_policy(query.address_family);
        let mut scope = EndpointScope {
            fqdn: None,
            view: EndpointView::default(),
            families: requested,
        };
        if let Some(current) = query.selection.scope() {
            if current.view == scope.view && current.fqdn.is_none() {
                scope.families = current.families;
            } else if matches!(query.selection, EndpointSelection::Pinned(_)) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "unavailable pinned scope",
                )
                .into());
            }
        }
        let families = if requested == EndpointFamilies::Both {
            scope.families
        } else {
            requested
        };
        if !scope.families.contains(families) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "incompatible address families",
            )
            .into());
        }
        let mut addresses = lookup.await?;
        addresses.retain(|addr| families.accepts(addr));
        Ok(EndpointAnswer {
            scope,
            families,
            outcome: EndpointOutcome::Addresses(addresses),
            valid_until: None,
        })
    };
    with_deadline(deadline, Box::pin(stream::once(answer)))
}

#[cfg(test)]
mod tests;
