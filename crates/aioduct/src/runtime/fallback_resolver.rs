use std::future::Future;
use std::io;
use std::mem;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::vec::IntoIter;

use futures_core::Stream;
use futures_util::{StreamExt, stream};
use pin_project_lite::pin_project;

use super::{
    EndpointAnswer, EndpointAnswers, EndpointFamilies, EndpointOutcome, EndpointQuery,
    EndpointScope, EndpointSelection, Resolve,
    endpoint_resolution::{Clock, MonotonicClock, ResolutionBranch},
};
use crate::{AddressFamily, AioductError};

/// Chains two resolvers: tries the primary first, falls back to the
/// secondary when the primary returns an error or an empty address list.
///
/// For endpoint discovery the primary has first choice. With a finite
/// deadline the fallback can start after half the remaining time. An initial
/// negative answer still allows the fallback to supply addresses. If neither
/// source does, a complete negative from the primary takes precedence over
/// one from the fallback, regardless of arrival order. A complete negative
/// refresh of the current primary does not trigger a switch to the fallback.
///
/// When refreshing an adopted fallback, both sources start together. The stream
/// can return fallback answers followed by a complete primary view. A
/// pinned query only visits the selected branch.
///
/// With the `hickory-dns` feature, try Hickory before the OS resolver.
/// Both use the same absolute deadline for endpoint discovery.
///
/// ```no_run
/// # #[cfg(feature = "hickory-dns")]
/// # fn discover() -> Result<(), aioduct::AioductError> {
/// use std::time::{Duration, Instant};
/// use aioduct::{
///     AddressFamily, EndpointQuery, EndpointSelection, FallbackResolver,
///     HickoryResolver, Resolve, SystemResolver,
/// };
///
/// let resolver = FallbackResolver::new(HickoryResolver::new()?, SystemResolver);
/// let answers = resolver.resolve_endpoints(EndpointQuery {
///     host: "service.example".into(),
///     port: 443,
///     address_family: AddressFamily::Any,
///     selection: EndpointSelection::Initial,
///     deadline: Some(Instant::now() + Duration::from_secs(2)),
/// });
/// # Ok(())
/// # }
/// ```
pub struct FallbackResolver {
    primary: Arc<dyn Resolve>,
    fallback: Arc<dyn Resolve>,
}

impl FallbackResolver {
    /// Create a new fallback resolver that tries `primary` first, then `fallback`.
    pub fn new(primary: impl Resolve, fallback: impl Resolve) -> Self {
        Self {
            primary: Arc::new(primary),
            fallback: Arc::new(fallback),
        }
    }
}

impl Resolve for FallbackResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>> {
        let host = host.to_owned();
        let primary = self.primary.clone();
        let fallback = self.fallback.clone();
        Box::pin(async move {
            match primary.resolve_all(&host, port).await {
                Ok(addrs) if !addrs.is_empty() => Ok(addrs[0]),
                _ => match fallback.resolve_all(&host, port).await {
                    Ok(addrs) => addrs.into_iter().next().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            format!("no addresses resolved for {host}:{port}"),
                        )
                    }),
                    Err(e) => Err(e),
                },
            }
        })
    }

    fn resolve_all(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        let host = host.to_owned();
        let primary = self.primary.clone();
        let fallback = self.fallback.clone();
        Box::pin(async move {
            match primary.resolve_all(&host, port).await {
                Ok(addrs) if !addrs.is_empty() => Ok(addrs),
                _ => fallback.resolve_all(&host, port).await,
            }
        })
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointAnswers {
        self.resolve_with_clock(query, MonotonicClock)
    }
}

impl FallbackResolver {
    pub(super) fn resolve_with_clock(
        &self,
        query: EndpointQuery,
        clock: impl Clock,
    ) -> EndpointAnswers {
        let primary = self.primary.clone();
        let fallback = self.fallback.clone();
        let deadline = query.deadline;
        let lazy = stream::once(async move {
            let source = if query
                .selection
                .scope()
                .is_some_and(|scope| scope.view.starts_with_fallback())
            {
                CurrentSource::AdoptedFallback
            } else {
                CurrentSource::Primary
            };
            let pinned = query.selection.is_pinned();
            let requested = EndpointFamilies::from_policy(query.address_family);
            // A source's coverage may be wider or narrower than the service
            // policy. A partial refresh changes neither of them.
            let policy = query
                .selection
                .scope()
                .and_then(|scope| scope.view.service_families())
                .unwrap_or(requested);
            let expected_primary_refresh = match &query.selection {
                EndpointSelection::Refresh(scope) if source == CurrentSource::Primary => {
                    let expected = if requested == EndpointFamilies::Both {
                        scope.families
                    } else {
                        requested
                    };
                    Some((scope.clone(), expected))
                }
                _ => None,
            };
            let (current_branch, other_branch, current, other) = match source {
                CurrentSource::AdoptedFallback => (
                    ResolutionBranch::Fallback,
                    ResolutionBranch::Primary,
                    fallback,
                    primary,
                ),
                CurrentSource::Primary => (
                    ResolutionBranch::Primary,
                    ResolutionBranch::Fallback,
                    primary,
                    fallback,
                ),
            };
            let candidate_probe =
                (!pinned).then(|| branch_answers(other, query.clone(), other_branch, policy));
            let current_probe = branch_answers(current, query, current_branch, policy);
            // Only delay starting the backup. Both branches keep the same deadline.
            let delay = if source == CurrentSource::AdoptedFallback || pinned {
                None
            } else {
                deadline.map(|end| {
                    let now = clock.now();
                    clock.until(now + end.saturating_duration_since(now) / 2)
                })
            };
            SelectAnswers {
                current_probe: Some(current_probe),
                current_stream: None,
                candidate_probe,
                replacement: None,
                delay,
                source,
                expected_primary_refresh,
                primary_covered: FamilyCoverage::default(),
                primary_conclusive: false,
                initial_negative: None,
                error: None,
                delivered: false,
                racing: source == CurrentSource::AdoptedFallback,
            }
        });
        clock.limit(deadline, lazy.flatten())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CurrentSource {
    Primary,
    AdoptedFallback,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BranchRole {
    Initial,
    Refresh,
    Pinned,
    ReplacementOnly,
}

#[derive(Clone, Copy, Default)]
struct FamilyCoverage {
    ipv4: bool,
    ipv6: bool,
}

impl FamilyCoverage {
    fn overlaps(self, families: EndpointFamilies) -> bool {
        (self.ipv4 && families.contains(EndpointFamilies::Ipv4))
            || (self.ipv6 && families.contains(EndpointFamilies::Ipv6))
    }

    fn record(&mut self, families: EndpointFamilies) {
        match families {
            EndpointFamilies::Ipv4 => self.ipv4 = true,
            EndpointFamilies::Ipv6 => self.ipv6 = true,
            EndpointFamilies::Both => {
                self.ipv4 = true;
                self.ipv6 = true;
            }
        }
    }

    fn covers(self, target: EndpointFamilies) -> bool {
        match target {
            EndpointFamilies::Ipv4 => self.ipv4,
            EndpointFamilies::Ipv6 => self.ipv6,
            EndpointFamilies::Both => self.ipv4 && self.ipv6,
        }
    }
}

enum BranchOutcome {
    Selected(EndpointAnswers),
    CompleteNegative(Vec<EndpointAnswer>),
    Failed(Option<AioductError>),
}

pin_project! {
    // The current source can report scoped failures or partial negatives while
    // the other family or a replacement is still pending. Only a conclusive
    // primary answer cancels the backup. A refresh of an adopted fallback keeps
    // driving the primary.
    struct SelectAnswers<C, B, D> {
        #[pin]
        current_probe: Option<C>,
        current_stream: Option<EndpointAnswers>,
        #[pin]
        candidate_probe: Option<B>,
        replacement: Option<EndpointAnswers>,
        #[pin]
        delay: Option<D>,
        source: CurrentSource,
        expected_primary_refresh: Option<(EndpointScope, EndpointFamilies)>,
        primary_covered: FamilyCoverage,
        primary_conclusive: bool,
        initial_negative: Option<Vec<EndpointAnswer>>,
        error: Option<AioductError>,
        delivered: bool,
        racing: bool,
    }
}

impl<C, B, D> Stream for SelectAnswers<C, B, D>
where
    C: Future<Output = BranchOutcome>,
    B: Future<Output = BranchOutcome>,
    D: Future,
{
    type Item = Result<EndpointAnswer, AioductError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();
        if let Some(probe) = this.current_probe.as_mut().as_pin_mut()
            && let Poll::Ready(outcome) = probe.poll(cx)
        {
            this.current_probe.set(None);
            match outcome {
                BranchOutcome::Selected(stream) => {
                    // On an initial lookup, branch_answers only selects the
                    // primary once a positive eligible address has arrived.
                    *this.primary_conclusive = *this.source == CurrentSource::Primary
                        && this.expected_primary_refresh.is_none();
                    *this.current_stream = Some(stream);
                }
                BranchOutcome::CompleteNegative(answers) => {
                    // Only Initial buffers negatives. Its current branch is always
                    // the primary, even if the fallback finished first.
                    *this.initial_negative = Some(answers);
                }
                BranchOutcome::Failed(failure) => {
                    if let Some(failure) = failure {
                        *this.error = Some(failure);
                    }
                }
            }
        }

        let item = match this.current_stream.as_mut().map(|s| s.poll_next_unpin(cx)) {
            Some(Poll::Ready(Some(Err(failure)))) if !*this.delivered => {
                *this.error = Some(failure);
                *this.current_stream = None;
                None
            }
            Some(Poll::Ready(Some(item))) => {
                if !*this.primary_conclusive
                    && let Ok(answer) = &item
                    && let Some((expected_scope, expected_families)) =
                        this.expected_primary_refresh.as_ref()
                {
                    // A different scope passed the complete replacement check,
                    // even if its first item is the family without addresses.
                    if answer.scope != *expected_scope || has_address(answer) {
                        *this.primary_conclusive = true;
                    } else if !matches!(answer.outcome, EndpointOutcome::Failed(_)) {
                        this.primary_covered.record(answer.families);
                        *this.primary_conclusive = this.primary_covered.covers(*expected_families);
                    }
                }
                Some(item)
            }
            Some(Poll::Ready(None)) => {
                *this.current_stream = None;
                None
            }
            _ => None,
        };

        if *this.primary_conclusive
            && (this.candidate_probe.is_some() || this.replacement.is_some())
        {
            this.candidate_probe.set(None);
            *this.replacement = None;
            this.delay.set(None);
        }

        let current_done = this.current_probe.is_none() && this.current_stream.is_none();
        if !*this.racing
            && (current_done
                || this
                    .delay
                    .as_mut()
                    .as_pin_mut()
                    .is_some_and(|delay| delay.poll(cx).is_ready()))
        {
            *this.racing = true;
            this.delay.set(None);
        }

        if *this.racing
            && let Some(probe) = this.candidate_probe.as_mut().as_pin_mut()
            && let Poll::Ready(outcome) = probe.poll(cx)
        {
            this.candidate_probe.set(None);
            match outcome {
                BranchOutcome::Selected(answers) => *this.replacement = Some(answers),
                BranchOutcome::CompleteNegative(answers) => {
                    this.initial_negative.get_or_insert(answers);
                }
                BranchOutcome::Failed(Some(failure)) => *this.error = Some(failure),
                BranchOutcome::Failed(None) => {}
            }
        }

        if let Some(item) = item {
            *this.delivered = true;
            return Poll::Ready(Some(item));
        }

        if let Some(mut answers) = this.replacement.take() {
            // A selected branch always starts with a buffered answer.
            this.current_probe.set(None);
            let item = answers.poll_next_unpin(cx);
            *this.current_stream = Some(answers);
            *this.delivered = true;
            return item;
        }

        if this.current_probe.is_some()
            || this.current_stream.is_some()
            || this.candidate_probe.is_some()
        {
            return Poll::Pending;
        }

        if !*this.delivered
            && let Some(answers) = this.initial_negative.take()
        {
            let mut stream: EndpointAnswers = Box::pin(stream::iter(answers.into_iter().map(Ok)));
            let item = stream.poll_next_unpin(cx);
            *this.current_stream = Some(stream);
            *this.delivered = true;
            return item;
        }

        if *this.delivered {
            return Poll::Ready(None);
        }

        *this.delivered = true;
        let error = this.error.take().unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "neither resolver supplied an applicable endpoint answer",
            )
            .into()
        });
        Poll::Ready(Some(Err(error)))
    }
}

async fn branch_answers(
    resolver: Arc<dyn Resolve>,
    mut query: EndpointQuery,
    branch: ResolutionBranch,
    policy: EndpointFamilies,
) -> BranchOutcome {
    let role = match &mut query.selection {
        EndpointSelection::Initial => BranchRole::Initial,
        EndpointSelection::Refresh(scope) => {
            if scope.view.remove_branch(branch) {
                BranchRole::Refresh
            } else {
                BranchRole::ReplacementOnly
            }
        }
        EndpointSelection::Pinned(scope) => {
            if !scope.view.remove_branch(branch) {
                return BranchOutcome::Failed(None);
            }
            BranchRole::Pinned
        }
    };
    // A partial refresh narrows the lookup of the current source only.
    // Every layer of a nested resolver checks a replacement against the
    // service's full coverage, even when that layer is on the current path.
    let requested = EndpointFamilies::from_policy(query.address_family);
    if role == BranchRole::ReplacementOnly {
        if policy != requested {
            query.address_family = match policy {
                EndpointFamilies::Both => AddressFamily::Any,
                EndpointFamilies::Ipv4 => AddressFamily::Ipv4Only,
                EndpointFamilies::Ipv6 => AddressFamily::Ipv6Only,
            };
        }
        query.selection = EndpointSelection::Initial;
    }
    let mut scopes = Vec::new();
    let current = query.selection.scope().map(|scope| {
        scopes.push(ScopeEvidence::new(scope.clone()));
        0
    });
    let mut answers = BranchAnswers {
        role,
        requested,
        policy,
        current,
        scopes,
        ready: IntoIter::default(),
        source: Some(resolver.resolve_endpoints(query)),
    };
    let mut error = None;
    if let Some(result) = answers.next().await {
        match result {
            Ok(answer) => {
                let selected = stream::iter([Ok(answer)]).chain(answers);
                return BranchOutcome::Selected(with_branch(selected, branch, policy));
            }
            Err(failure) => error = Some(failure),
        }
    }
    if role == BranchRole::Initial
        && let Some(negative) = answers
            .scopes
            .iter_mut()
            .find(|scope| scope.complete_negative())
    {
        for answer in &mut negative.pending {
            answer.scope.view.prepend_branch(branch, policy);
        }
        return BranchOutcome::CompleteNegative(mem::take(&mut negative.pending));
    }
    let scoped_error = answers
        .scopes
        .into_iter()
        .flat_map(|scope| scope.pending)
        .rev()
        .find_map(|answer| match answer.outcome {
            EndpointOutcome::Failed(error) => Some(error),
            _ => None,
        });
    BranchOutcome::Failed(scoped_error.or(error))
}

// One entry per name, view and coverage in this round. The retained coverage
// also rejects overlaps after the buffered answers have been delivered.
struct ScopeEvidence {
    scope: EndpointScope,
    seen: FamilyCoverage,
    pending: Vec<EndpointAnswer>,
    closed: bool,
}

impl ScopeEvidence {
    fn new(scope: EndpointScope) -> Self {
        Self {
            scope,
            seen: FamilyCoverage::default(),
            pending: Vec::new(),
            closed: false,
        }
    }

    fn complete_negative(&self) -> bool {
        !self.closed
            && self.seen.covers(self.scope.families)
            && self.pending.iter().all(|answer| match &answer.outcome {
                EndpointOutcome::NoData | EndpointOutcome::NxDomain => true,
                EndpointOutcome::Addresses(addresses) => addresses.is_empty(),
                EndpointOutcome::Failed(_) => false,
            })
    }

    fn record(&mut self, families: EndpointFamilies) -> bool {
        if self.closed || self.seen.overlaps(families) {
            self.closed = true;
            return false;
        }
        self.seen.record(families);
        true
    }

    fn has_usable_address(&self) -> bool {
        self.pending.iter().any(has_address)
            && !self
                .pending
                .iter()
                .any(|answer| matches!(answer.outcome, EndpointOutcome::NxDomain))
    }

    fn complete_for_switch(&self) -> bool {
        self.seen.covers(self.scope.families)
            && !self
                .pending
                .iter()
                .any(|answer| matches!(answer.outcome, EndpointOutcome::Failed(_)))
    }
}

// Keep one selection state across the first delivery and all subsequent
// polls. In particular, nested resolvers can offer a later replacement.
struct BranchAnswers {
    role: BranchRole,
    requested: EndpointFamilies,
    policy: EndpointFamilies,
    current: Option<usize>,
    scopes: Vec<ScopeEvidence>,
    ready: IntoIter<EndpointAnswer>,
    source: Option<EndpointAnswers>,
}

impl BranchAnswers {
    fn observe(&mut self, answer: EndpointAnswer) -> Option<EndpointAnswer> {
        let current = self
            .current
            .is_some_and(|id| self.scopes[id].scope == answer.scope);
        if self.role == BranchRole::Pinned && !current {
            return None;
        }
        let allowed = if current { self.requested } else { self.policy };
        let answer = project_answer(answer, allowed)?;
        let index = self
            .scopes
            .iter()
            .position(|s| s.scope == answer.scope)
            .unwrap_or_else(|| {
                self.scopes.push(ScopeEvidence::new(answer.scope.clone()));
                self.scopes.len() - 1
            });
        let scope = &mut self.scopes[index];
        if !scope.record(answer.families) {
            return None;
        }
        if current {
            return Some(answer);
        }

        scope.pending.push(answer);
        // Only the first initial view can start with one usable family.
        // Keep its other family's scoped failures for the caller, but do
        // not let a positive contradict an earlier name-wide negative.
        let first_view = self.role == BranchRole::Initial && self.current.is_none() && index == 0;
        if !scope.has_usable_address() || (!first_view && !scope.complete_for_switch()) {
            return None;
        }
        self.ready = mem::take(&mut scope.pending).into_iter();
        if let Some(previous) = self.current.replace(index) {
            self.scopes[previous].closed = true;
        }
        if self.role == BranchRole::ReplacementOnly {
            self.source = None;
        }
        self.ready.next()
    }
}

impl Stream for BranchAnswers {
    type Item = Result<EndpointAnswer, AioductError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(answer) = self.ready.next() {
            return Poll::Ready(Some(Ok(answer)));
        }
        loop {
            let Some(answers) = &mut self.source else {
                return Poll::Ready(None);
            };
            let answer = match ready!(answers.poll_next_unpin(cx)) {
                Some(Ok(answer)) => answer,
                other => return Poll::Ready(other),
            };
            if let Some(answer) = self.observe(answer) {
                return Poll::Ready(Some(Ok(answer)));
            }
        }
    }
}

fn project_answer(mut answer: EndpointAnswer, allowed: EndpointFamilies) -> Option<EndpointAnswer> {
    if !answer.scope.families.contains(answer.families) {
        return None;
    }
    // Narrow the observation, never the scope a replacement must cover.
    if answer.families == EndpointFamilies::Both {
        answer.families = allowed;
    } else if !allowed.contains(answer.families) {
        return None;
    }
    if let EndpointOutcome::Addresses(addresses) = &mut answer.outcome
        && !addresses.is_empty()
    {
        addresses.retain(|addr| answer.families.accepts(addr));
        if addresses.is_empty() {
            // An unusable address list is not an explicit empty override.
            return None;
        }
    }
    Some(answer)
}

fn has_address(answer: &EndpointAnswer) -> bool {
    matches!(&answer.outcome, EndpointOutcome::Addresses(addrs) if !addrs.is_empty())
}

fn with_branch(
    answers: impl Stream<Item = Result<EndpointAnswer, AioductError>> + Send + 'static,
    branch: ResolutionBranch,
    policy: EndpointFamilies,
) -> EndpointAnswers {
    Box::pin(answers.map(move |result| {
        result.map(|mut answer| {
            answer.scope.view.prepend_branch(branch, policy);
            answer
        })
    }))
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use std::future::Future;
    use std::io;
    use std::net::SocketAddr;
    use std::pin::Pin;

    use super::FallbackResolver;
    use crate::runtime::Resolve;

    fn mock_resolver(addrs: Vec<SocketAddr>, should_err: bool) -> impl Resolve {
        move |_host: &str,
              _port: u16|
              -> Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>> {
            let addrs = addrs.clone();
            Box::pin(async move {
                if should_err {
                    Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "mock error",
                    ))
                } else {
                    addrs
                        .first()
                        .copied()
                        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "empty"))
                }
            })
        }
    }

    #[tokio::test]
    async fn fallback_resolver_primary_ok_skips_fallback() {
        let addr: SocketAddr = "10.0.0.1:8080".parse().unwrap();
        let primary = mock_resolver(vec![addr], false);
        let fallback = mock_resolver(vec![], true);

        let resolver = FallbackResolver::new(primary, fallback);
        let result = resolver.resolve("example.com", 8080).await.unwrap();
        assert_eq!(result, addr);
    }

    #[tokio::test]
    async fn fallback_resolver_primary_err_calls_fallback() {
        let addr: SocketAddr = "10.0.0.2:9090".parse().unwrap();
        let primary = mock_resolver(vec![], true);
        let fallback = mock_resolver(vec![addr], false);

        let resolver = FallbackResolver::new(primary, fallback);
        let result = resolver.resolve("example.com", 9090).await.unwrap();
        assert_eq!(result, addr);
    }

    #[tokio::test]
    async fn fallback_resolver_primary_empty_calls_fallback() {
        let addr: SocketAddr = "10.0.0.2:9090".parse().unwrap();
        let primary = mock_resolver(vec![], false);
        let fallback = mock_resolver(vec![addr], false);

        let resolver = FallbackResolver::new(primary, fallback);
        let result = resolver.resolve("empty.com", 9090).await.unwrap();
        assert_eq!(result, addr);
    }

    #[tokio::test]
    async fn fallback_resolver_both_fail_propagates_error() {
        let primary = mock_resolver(vec![], true);
        let fallback = mock_resolver(vec![], true);

        let resolver = FallbackResolver::new(primary, fallback);
        let err = resolver.resolve("fail.com", 80).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        assert!(err.to_string().contains("mock error"));
    }

    #[tokio::test]
    async fn fallback_resolver_chaining() {
        let addr: SocketAddr = "10.0.0.3:7070".parse().unwrap();
        let inner = FallbackResolver::new(
            mock_resolver(vec![], true),
            mock_resolver(vec![addr], false),
        );
        let outer = FallbackResolver::new(mock_resolver(vec![], true), inner);
        let result = outer.resolve("chained.com", 7070).await.unwrap();
        assert_eq!(result, addr);
    }

    #[tokio::test]
    async fn fallback_resolver_resolve_returns_first_from_primary() {
        // A primary that returns multiple addresses via resolve_all
        struct MultiAddrResolver(Vec<SocketAddr>);
        impl Resolve for MultiAddrResolver {
            fn resolve(
                &self,
                _host: &str,
                _port: u16,
            ) -> Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>> {
                Box::pin(async { Err(io::Error::other("resolve not used")) })
            }

            fn resolve_all(
                &self,
                _host: &str,
                _port: u16,
            ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
                let addrs = self.0.clone();
                Box::pin(async move { Ok(addrs) })
            }
        }

        let addr1: SocketAddr = "10.0.1.1:80".parse().unwrap();
        let addr2: SocketAddr = "10.0.1.2:80".parse().unwrap();
        let addr3: SocketAddr = "10.0.1.3:80".parse().unwrap();
        let primary = MultiAddrResolver(vec![addr1, addr2, addr3]);
        let fallback = mock_resolver(vec![], true);

        let resolver = FallbackResolver::new(primary, fallback);
        let result = resolver.resolve("multi.com", 80).await.unwrap();
        assert_eq!(result, addr1);
    }
}
