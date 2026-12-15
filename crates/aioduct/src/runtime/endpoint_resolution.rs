pub(crate) mod evidence;

use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use futures_core::Stream;
use futures_util::stream;
use pin_project_lite::pin_project;

use super::{EndpointPlan, RuntimeCompletion};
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
    ///
    /// If the deadline elapses before any answer is delivered, the stream yields
    /// [`AioductError::Timeout`] and terminates. If at least one answer has
    /// already been delivered, expiry terminates the stream without an error so
    /// already-delivered answers remain valid and omitted families stay unknown.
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

    pub(crate) fn is_pinned(&self) -> bool {
        matches!(self, Self::Pinned(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ResolutionBranch {
    Primary,
    Fallback,
}

/// An opaque identity for a DNS view within a configured resolver.
#[derive(Clone, Debug, Default)]
pub struct EndpointView {
    identity: Option<Arc<()>>,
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
            identity: Some(Arc::new(())),
            branches: Vec::new(),
            service_families: None,
        }
    }

    pub(super) fn prepend_branch(&mut self, branch: ResolutionBranch, policy: EndpointFamilies) {
        self.branches.insert(0, branch);
        self.service_families = Some(policy);
    }

    pub(super) fn service_families(&self) -> Option<EndpointFamilies> {
        self.service_families
    }

    pub(super) fn starts_with_fallback(&self) -> bool {
        self.branches.first() == Some(&ResolutionBranch::Fallback)
    }

    pub(super) fn remove_branch(&mut self, branch: ResolutionBranch) -> bool {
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
    fn filter_addresses(self, addresses: &mut Vec<SocketAddr>, policy: Self, reported: Self) {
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

pin_project! {
    pub(super) struct LimitedStream<Cl: Clock, S> {
        clock: Cl,
        end: Instant,
        delivered: bool,
        #[pin]
        answers: Option<S>,
        #[pin]
        timer: Option<Cl::Sleep>,
    }
}

impl<Cl: Clock, S> LimitedStream<Cl, S> {
    pub(super) fn new(clock: Cl, end: Instant, answers: S) -> Self {
        Self {
            clock,
            end,
            delivered: false,
            answers: Some(answers),
            timer: None,
        }
    }
}

impl<Cl, S> Stream for LimitedStream<Cl, S>
where
    Cl: Clock,
    S: Stream<Item = Result<EndpointAnswer, AioductError>>,
{
    type Item = Result<EndpointAnswer, AioductError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();
        let Some(answers) = this.answers.as_mut().as_pin_mut() else {
            return Poll::Ready(None);
        };
        // Also check after polling: a ready result can cross the deadline
        // without the timer ever having registered a waker.
        let mut expired = true;
        if this.clock.now() < *this.end {
            match answers.poll_next(cx) {
                Poll::Ready(Some(item)) if this.clock.now() < *this.end => {
                    *this.delivered = true;
                    return Poll::Ready(Some(item));
                }
                Poll::Ready(None) => expired = false,
                Poll::Pending
                    if poll_until(*this.clock, *this.end, this.timer.as_mut(), cx).is_pending() =>
                {
                    return Poll::Pending;
                }
                _ => {}
            }
        }
        this.answers.set(None);
        this.timer.set(None);
        // An optional replacement timing out cannot invalidate an answer
        // already delivered. Omitted families remain unknown.
        Poll::Ready((expired && !*this.delivered).then_some(Err(AioductError::Timeout)))
    }
}

// The deadline and the primary's head start use the same monotonic clock.
pub(super) trait Clock: Copy + Unpin + 'static {
    type Sleep: Future + 'static;

    fn now(self) -> Instant;

    #[must_use = "the deadline cannot wake the caller unless the timer is polled"]
    fn until(self, end: Instant) -> Self::Sleep;
}

pub(super) fn poll_until<Cl: Clock>(
    clock: Cl,
    end: Instant,
    mut timer: Pin<&mut Option<Cl::Sleep>>,
    cx: &mut Context<'_>,
) -> Poll<()> {
    let mut rearmed = false;
    loop {
        if clock.now() >= end {
            timer.set(None);
            return Poll::Ready(());
        }
        if timer.is_none() {
            timer.set(Some(clock.until(end)));
        }
        if let Some(sleep) = timer.as_mut().as_pin_mut() {
            if sleep.poll(cx).is_pending() {
                return Poll::Pending;
            }
            timer.set(None);
            if clock.now() >= end {
                return Poll::Ready(());
            }
            if rearmed {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            rearmed = true;
        }
    }
}

pin_project! {
    /// Sleep until an absolute monotonic instant on runtime `R`, re-arming if
    /// `R::sleep` wakes early before `end`.
    pub(super) struct SleepUntil<R: RuntimeCompletion> {
        end: Instant,
        #[pin]
        sleep: Option<R::Sleep>,
    }
}

impl<R: RuntimeCompletion> SleepUntil<R> {
    pub(super) fn new(end: Instant) -> Self {
        Self { end, sleep: None }
    }
}

impl<R: RuntimeCompletion> Future for SleepUntil<R> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        poll_until(RuntimeClock::<R>::new(), *this.end, this.sleep, cx)
    }
}

pub(super) struct RuntimeClock<R>(PhantomData<fn() -> R>);

impl<R> Copy for RuntimeClock<R> {}

impl<R> Clone for RuntimeClock<R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R: RuntimeCompletion> RuntimeClock<R> {
    pub(super) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<R: RuntimeCompletion> Clock for RuntimeClock<R> {
    type Sleep = R::Sleep;

    fn now(self) -> Instant {
        Instant::now()
    }

    fn until(self, end: Instant) -> Self::Sleep {
        R::sleep(end.saturating_duration_since(Instant::now()))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EmptyListPolicy {
    /// Static overrides may deliberately declare an empty address set.
    AuthoritativeEmpty,
    /// OS lookups cannot prove a negative answer; an empty post-filter address
    /// list is an opaque failure.
    OpaqueError,
}

pub(super) fn static_list_answers(
    lookup: impl Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
    query: EndpointQuery,
) -> EndpointPlan {
    list_answers(lookup, query, EmptyListPolicy::AuthoritativeEmpty)
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
pub(super) fn system_list_answers(
    lookup: impl Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
    query: EndpointQuery,
) -> EndpointPlan {
    list_answers(lookup, query, EmptyListPolicy::OpaqueError)
}

fn list_answers(
    lookup: impl Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
    query: EndpointQuery,
    empty_policy: EmptyListPolicy,
) -> EndpointPlan {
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
            } else if query.selection.is_pinned() {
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
        families.filter_addresses(&mut addresses, scope.families, EndpointFamilies::Both);
        if addresses.is_empty() && empty_policy == EmptyListPolicy::OpaqueError {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no addresses matched the requested address family",
            )
            .into());
        }
        Ok(EndpointAnswer {
            scope,
            families,
            outcome: EndpointOutcome::Addresses(addresses),
            valid_until: None,
        })
    };
    EndpointPlan::from_stream(stream::once(answer)).with_deadline(deadline)
}

#[cfg(test)]
mod tests;
