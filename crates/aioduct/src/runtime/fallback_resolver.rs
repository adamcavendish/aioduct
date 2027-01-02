use std::future::Future;
use std::io;
use std::mem;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::vec::IntoIter;

use futures_core::Stream;
use futures_util::StreamExt;
use pin_project_lite::pin_project;

use super::{
    EndpointAnswer, EndpointFamilies, EndpointOutcome, EndpointPlan, EndpointQuery, EndpointScope,
    EndpointSelection, Resolve, ResolvePlan, ResolveRequest, RuntimeCompletion, ServiceBindingPlan,
    ServiceBindingQuery,
    endpoint_resolution::ResolutionBranch,
    resolve_plan::{EndpointStream, remaining_timeout},
    time::SleepUntilMono,
};
use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::endpoint_discovery::evidence::{
    BufferedAnswer, FamilyCoverage, ScopeEvidence, has_address, project_answer,
};
use crate::{AddressFamily, AioductError};

/// Chains two resolvers: tries the primary first, falls back to the
/// secondary when the primary returns an error or an empty address list.
///
/// For service-binding lookups ([`Resolve::resolve_service_binding`]), an
/// empty [`ServiceBindingAnswer`](super::ServiceBindingAnswer) is a valid DNS
/// answer for domains without SVCB/HTTPS records, so `FallbackResolver` only
/// falls back on `Err(...)` and preserves a non-[`AioductError::Unsupported`]
/// error from the primary if the fallback returns `Unsupported`. When the
/// `rustls` feature is enabled and the primary fails on a cryptographically
/// protected DNS route (DoT, DoH, or DNSSEC `trust_ad`), that protected error
/// is also preserved over a fallback's empty `Ok(...)` answer or unprotected
/// failure for both [`Resolve::resolve`] and
/// [`Resolve::resolve_service_binding`] (RFC 9460 §3.1).
///
/// For endpoint discovery the primary has first choice. With a finite
/// timeout the fallback can start after half the remaining time. An initial
/// negative answer still allows the fallback to supply addresses. If neither
/// source does, a complete negative from the primary takes precedence over
/// one from the fallback, regardless of arrival order. A complete negative
/// refresh of the current primary does not trigger a switch to the fallback.
///
/// When refreshing an adopted fallback, both sources start together. The stream
/// can return fallback answers followed by a complete primary view. A
/// pinned query only visits the selected branch.
///
/// With the `dns` feature, try `DnsResolver` before the OS resolver.
/// Both share the same anchored timeout budget for endpoint discovery and work
/// on any native runtime (`TokioRuntime`, `SmolRuntime`, or `CompioRuntime`).
///
/// ```no_run
/// # #[cfg(all(feature = "dns", feature = "tokio"))]
/// # fn discover() -> Result<(), aioduct::AioductError> {
/// use std::time::Duration;
/// use aioduct::runtime::TokioRuntime;
/// use aioduct::{
///     AddressFamily, DnsResolver, EndpointQuery, EndpointSelection,
///     FallbackResolver, Resolve, SystemResolver,
/// };
///
/// let resolver = FallbackResolver::new(DnsResolver::from_system()?, SystemResolver);
/// let answers = resolver
///     .resolve_endpoints(EndpointQuery {
///         host: "service.example".into(),
///         port: 443,
///         address_family: AddressFamily::Any,
///         selection: EndpointSelection::Initial,
///         timeout: Some(Duration::from_secs(2)),
///     })
///     .drive::<TokioRuntime>();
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
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        ResolvePlan::fallback(self.primary.clone(), self.fallback.clone(), request)
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        EndpointPlan::fallback(self.primary.clone(), self.fallback.clone(), query)
    }

    fn resolve_service_binding(&self, query: ServiceBindingQuery) -> ServiceBindingPlan {
        ServiceBindingPlan::fallback(self.primary.clone(), self.fallback.clone(), query)
    }

    #[cfg(feature = "rustls")]
    fn __supports_service_binding(&self, token: super::ResolveInternalToken) -> bool {
        self.primary.__supports_service_binding(token)
            || self.fallback.__supports_service_binding(token)
    }

    #[cfg(feature = "rustls")]
    fn __is_resolve_pre_query_protected(
        &self,
        request: &ResolveRequest,
        token: super::ResolveInternalToken,
    ) -> Option<bool> {
        self.primary
            .__is_resolve_pre_query_protected(request, token)
            .or_else(|| {
                self.fallback
                    .__is_resolve_pre_query_protected(request, token)
            })
    }

    #[cfg(feature = "rustls")]
    fn __is_service_binding_pre_query_protected(
        &self,
        query: &ServiceBindingQuery,
        token: super::ResolveInternalToken,
    ) -> Option<bool> {
        self.primary
            .__is_service_binding_pre_query_protected(query, token)
            .or_else(|| {
                self.fallback
                    .__is_service_binding_pre_query_protected(query, token)
            })
    }

    #[cfg(feature = "rustls")]
    fn __origin_resolves_directly(
        &self,
        origin_host: &str,
        dns_target: &str,
        token: super::ResolveInternalToken,
    ) -> bool {
        self.primary
            .__origin_resolves_directly(origin_host, dns_target, token)
            && self
                .fallback
                .__origin_resolves_directly(origin_host, dns_target, token)
    }
}

impl<R: RuntimeCompletion> SelectAnswers<R> {
    pub(super) fn new(
        primary: Arc<dyn Resolve>,
        fallback: Arc<dyn Resolve>,
        query: EndpointQuery,
        outer_deadline: Option<(MonoClock, MonoTime)>,
    ) -> Self {
        let clock = outer_deadline
            .map(|(clock, _)| clock)
            .unwrap_or_else(MonoClock::for_runtime::<R>);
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
        let candidate_probe = (!pinned).then(|| {
            BranchProbe::new(
                other,
                query.clone(),
                other_branch,
                policy,
                clock,
                outer_deadline,
            )
        });
        let current_probe = BranchProbe::new(
            current,
            query,
            current_branch,
            policy,
            clock,
            outer_deadline,
        );
        // Only delay starting the backup. Both branches share the same deadline.
        let delay_end = if source == CurrentSource::AdoptedFallback || pinned {
            None
        } else {
            outer_deadline.map(|(_, end)| {
                let now = clock.now();
                now.saturating_add(end.saturating_duration_since(now) / 2)
            })
        };
        Self {
            clock,
            current_probe: Some(current_probe),
            current_stream: None,
            candidate_probe,
            replacement: None,
            delay_end,
            delay: None,
            source,
            expected_primary_refresh,
            primary_covered: FamilyCoverage::default(),
            primary_conclusive: false,
            initial_negative: None,
            error: None,
            delivered: false,
            racing: source == CurrentSource::AdoptedFallback,
        }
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

struct SelectedBranch<R: RuntimeCompletion> {
    clock: MonoClock,
    first: Option<BufferedAnswer>,
    rest: BranchAnswers<EndpointStream<R>>,
    branch: ResolutionBranch,
    policy: EndpointFamilies,
}

enum SelectedStream<R: RuntimeCompletion> {
    Iter(IntoIter<BufferedAnswer>, MonoClock),
    Branch(Box<SelectedBranch<R>>),
}

impl<R: RuntimeCompletion> Stream for SelectedStream<R> {
    type Item = Result<EndpointAnswer, AioductError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match &mut *self {
            Self::Iter(iter, clock) => {
                Poll::Ready(iter.next().map(|item| Ok(item.into_answer(clock.now()))))
            }
            Self::Branch(selected) => {
                let item = if let Some(buffered) = selected.first.take() {
                    Poll::Ready(Some(Ok(buffered)))
                } else {
                    Pin::new(&mut selected.rest).poll_next(cx)
                };
                item.map(|opt| {
                    opt.map(|res| {
                        res.map(|buffered| {
                            let mut answer = buffered.into_answer(selected.clock.now());
                            answer
                                .scope
                                .view
                                .prepend_branch(selected.branch, selected.policy);
                            answer
                        })
                    })
                })
            }
        }
    }
}

enum BranchOutcome<R: RuntimeCompletion> {
    Selected(SelectedStream<R>),
    CompleteNegative(Vec<BufferedAnswer>),
    Failed(Option<AioductError>),
}

enum BranchProbe<R: RuntimeCompletion> {
    Pending {
        resolver: Arc<dyn Resolve>,
        query: EndpointQuery,
        branch: ResolutionBranch,
        policy: EndpointFamilies,
        clock: MonoClock,
        outer_deadline: Option<(MonoClock, MonoTime)>,
    },
    Polling {
        answers: BranchAnswers<EndpointStream<R>>,
        branch: ResolutionBranch,
        policy: EndpointFamilies,
        clock: MonoClock,
    },
    Done,
}

impl<R: RuntimeCompletion> BranchProbe<R> {
    fn new(
        resolver: Arc<dyn Resolve>,
        query: EndpointQuery,
        branch: ResolutionBranch,
        policy: EndpointFamilies,
        clock: MonoClock,
        outer_deadline: Option<(MonoClock, MonoTime)>,
    ) -> Self {
        Self::Pending {
            resolver,
            query,
            branch,
            policy,
            clock,
            outer_deadline,
        }
    }
}

impl<R: RuntimeCompletion> Future for BranchProbe<R> {
    type Output = BranchOutcome<R>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if matches!(*self, Self::Pending { .. }) {
            let Self::Pending {
                resolver,
                mut query,
                branch,
                policy,
                clock,
                outer_deadline,
            } = mem::replace(&mut *self, Self::Done)
            else {
                return Poll::Ready(BranchOutcome::Failed(None));
            };
            if let Some((deadline_clock, end)) = outer_deadline
                && deadline_clock.now() >= end
            {
                return Poll::Ready(BranchOutcome::Failed(Some(AioductError::Timeout)));
            }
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
                        return Poll::Ready(BranchOutcome::Failed(None));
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
            // Recompute remaining timeout when this branch actually launches so
            // delayed fallback branches never restart the original timeout.
            query.timeout = remaining_timeout(query.timeout, outer_deadline);
            let mut scopes = Vec::new();
            let current = query.selection.scope().map(|scope| {
                scopes.push(ScopeEvidence::new(scope.clone()));
                0
            });
            let answers = BranchAnswers {
                clock,
                role,
                requested,
                policy,
                current,
                scopes,
                ready: IntoIter::default(),
                source: Some(EndpointStream::new_with_deadline(
                    resolver.resolve_endpoints(query).kind,
                    outer_deadline,
                )),
            };
            *self = Self::Polling {
                answers,
                branch,
                policy,
                clock,
            };
        }

        let Self::Polling { answers, .. } = &mut *self else {
            return Poll::Ready(BranchOutcome::Failed(None));
        };

        let next = ready!(Pin::new(answers).poll_next(cx));
        let Self::Polling {
            mut answers,
            branch,
            policy,
            clock,
        } = mem::replace(&mut *self, Self::Done)
        else {
            return Poll::Ready(BranchOutcome::Failed(None));
        };

        let mut error = None;
        if let Some(result) = next {
            match result {
                Ok(buffered) => {
                    return Poll::Ready(BranchOutcome::Selected(SelectedStream::Branch(Box::new(
                        SelectedBranch {
                            clock,
                            first: Some(buffered),
                            rest: answers,
                            branch,
                            policy,
                        },
                    ))));
                }
                Err(failure) => error = Some(failure),
            }
        }
        if answers.role == BranchRole::Initial
            && let Some(negative) = answers
                .scopes
                .iter_mut()
                .find(|scope| scope.confirms_empty(policy))
        {
            for item in &mut negative.pending {
                item.answer.scope.view.prepend_branch(branch, policy);
            }
            return Poll::Ready(BranchOutcome::CompleteNegative(mem::take(
                &mut negative.pending,
            )));
        }
        let scoped_error = answers
            .scopes
            .into_iter()
            .flat_map(|scope| scope.pending)
            .rev()
            .find_map(|item| match item.answer.outcome {
                EndpointOutcome::Failed(error) => Some(error),
                _ => None,
            });
        Poll::Ready(BranchOutcome::Failed(scoped_error.or(error)))
    }
}

pin_project! {
    // The current source can report scoped failures or partial negatives while
    // the other family or a replacement is still pending. Only a conclusive
    // primary answer cancels the backup. A refresh of an adopted fallback keeps
    // driving the primary.
    pub(super) struct SelectAnswers<R: RuntimeCompletion> {
        clock: MonoClock,
        #[pin]
        current_probe: Option<BranchProbe<R>>,
        current_stream: Option<SelectedStream<R>>,
        #[pin]
        candidate_probe: Option<BranchProbe<R>>,
        replacement: Option<SelectedStream<R>>,
        delay_end: Option<MonoTime>,
        #[pin]
        delay: Option<SleepUntilMono<R>>,
        source: CurrentSource,
        expected_primary_refresh: Option<(EndpointScope, EndpointFamilies)>,
        primary_covered: FamilyCoverage,
        primary_conclusive: bool,
        initial_negative: Option<Vec<BufferedAnswer>>,
        error: Option<AioductError>,
        delivered: bool,
        racing: bool,
    }
}

impl<R: RuntimeCompletion> Stream for SelectAnswers<R> {
    type Item = Result<EndpointAnswer, AioductError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();
        if let Some(probe) = this.current_probe.as_mut().as_pin_mut()
            && let Poll::Ready(outcome) = probe.poll(cx)
        {
            this.current_probe.set(None);
            match outcome {
                BranchOutcome::Selected(stream) => {
                    // On an initial lookup, BranchProbe only selects the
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
            *this.delay_end = None;
            this.delay.set(None);
        }

        let current_done = this.current_probe.is_none() && this.current_stream.is_none();
        if !*this.racing {
            if current_done {
                *this.racing = true;
                *this.delay_end = None;
                this.delay.set(None);
            } else if let Some(delay_end) = *this.delay_end {
                if this.clock.now() >= delay_end {
                    *this.racing = true;
                    *this.delay_end = None;
                    this.delay.set(None);
                } else {
                    if this.delay.is_none() {
                        this.delay.set(Some(this.clock.sleep_until::<R>(delay_end)));
                    }
                    if let Some(delay) = this.delay.as_mut().as_pin_mut()
                        && delay.poll(cx).is_ready()
                    {
                        *this.racing = true;
                        *this.delay_end = None;
                        this.delay.set(None);
                    }
                }
            }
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
            let mut stream = SelectedStream::Iter(answers.into_iter(), *this.clock);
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

// Keep one selection state across the first delivery and all subsequent
// polls. In particular, nested resolvers can offer a later replacement.
struct BranchAnswers<S> {
    clock: MonoClock,
    role: BranchRole,
    requested: EndpointFamilies,
    policy: EndpointFamilies,
    current: Option<usize>,
    scopes: Vec<ScopeEvidence>,
    ready: IntoIter<BufferedAnswer>,
    source: Option<S>,
}

impl<S> BranchAnswers<S> {
    fn observe(&mut self, answer: EndpointAnswer) -> Option<BufferedAnswer> {
        let current = self
            .current
            .is_some_and(|id| self.scopes[id].scope == answer.scope);
        if self.role == BranchRole::Pinned && !current {
            return None;
        }
        let allowed = if current { self.requested } else { self.policy };
        let answer = project_answer(answer, allowed, self.policy)?;
        let index = self
            .scopes
            .iter()
            .position(|s| s.same_source(&answer.scope))
            .unwrap_or_else(|| {
                self.scopes.push(ScopeEvidence::new(answer.scope.clone()));
                self.scopes.len() - 1
            });
        let scope = &mut self.scopes[index];
        if !scope.record(&answer) {
            return None;
        }
        let buffered = BufferedAnswer::new(answer, self.clock.now());
        if current {
            return Some(buffered);
        }

        scope.pending.push(buffered);
        // Only the first initial view can start with one usable family.
        // Keep its other family's scoped failures for the caller, but do
        // not let a positive contradict an earlier name-wide negative.
        let first_view = self.role == BranchRole::Initial && self.current.is_none() && index == 0;
        if !(first_view && scope.has_usable_address() || scope.can_replace()) {
            return None;
        }
        self.ready = mem::take(&mut scope.pending).into_iter();
        if let Some(previous) = self.current.replace(index) {
            self.scopes[previous].retire();
        }
        if self.role == BranchRole::ReplacementOnly {
            self.source = None;
        }
        self.ready.next()
    }
}

impl<S> Stream for BranchAnswers<S>
where
    S: Stream<Item = Result<EndpointAnswer, AioductError>> + Unpin,
{
    type Item = Result<BufferedAnswer, AioductError>;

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
                Some(Err(err)) => return Poll::Ready(Some(Err(err))),
                None => return Poll::Ready(None),
            };
            if let Some(answer) = self.observe(answer) {
                return Poll::Ready(Some(Ok(answer)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::FallbackResolver;
    use crate::runtime::test_runtime::DevPollRuntime;
    use crate::runtime::{Resolve, ResolvePlan, ResolveRequest};
    use crate::{AddressFamily, AioductError};

    fn mock_resolver(addrs: Vec<SocketAddr>, should_err: bool) -> impl Resolve {
        move |_req: ResolveRequest| {
            let addrs = addrs.clone();
            async move {
                if should_err {
                    Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "mock error").into())
                } else {
                    Ok(addrs)
                }
            }
        }
    }

    #[tokio::test]
    async fn fallback_resolver_primary_ok_skips_fallback() {
        let addr: SocketAddr = "10.0.0.1:8080".parse().unwrap();
        let primary = mock_resolver(vec![addr], false);
        let fallback = mock_resolver(vec![], true);

        let resolver = FallbackResolver::new(primary, fallback);
        let result = resolver
            .resolve(ResolveRequest::new("example.com", 8080))
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![addr]);
    }

    #[tokio::test]
    async fn fallback_resolver_primary_err_calls_fallback() {
        let addr: SocketAddr = "10.0.0.2:9090".parse().unwrap();
        let primary = mock_resolver(vec![], true);
        let fallback = mock_resolver(vec![addr], false);

        let resolver = FallbackResolver::new(primary, fallback);
        let result = resolver
            .resolve(ResolveRequest::new("example.com", 9090))
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![addr]);
    }

    #[tokio::test]
    async fn fallback_resolver_primary_empty_calls_fallback() {
        let addr: SocketAddr = "10.0.0.2:9090".parse().unwrap();
        let primary = mock_resolver(vec![], false);
        let fallback = mock_resolver(vec![addr], false);

        let resolver = FallbackResolver::new(primary, fallback);
        let result = resolver
            .resolve(ResolveRequest::new("empty.com", 9090))
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![addr]);
    }

    #[tokio::test]
    async fn fallback_resolver_family_mismatch_calls_fallback() {
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let resolver = FallbackResolver::new(
            mock_resolver(vec![v6], false),
            mock_resolver(vec![v4], false),
        );
        let result = resolver
            .resolve(
                ResolveRequest::new("family.example", 443)
                    .with_address_family(AddressFamily::Ipv4Only),
            )
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![v4]);
    }

    #[tokio::test]
    async fn fallback_resolver_both_fail_propagates_error() {
        let primary = mock_resolver(vec![], true);
        let fallback = mock_resolver(vec![], true);

        let resolver = FallbackResolver::new(primary, fallback);
        let err = resolver
            .resolve(ResolveRequest::new("fail.com", 80))
            .drive::<DevPollRuntime>()
            .await
            .unwrap_err();
        assert!(
            matches!(err, AioductError::Io(ref io) if io.kind() == io::ErrorKind::AddrNotAvailable)
        );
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
        let result = outer
            .resolve(ResolveRequest::new("chained.com", 7070))
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![addr]);
    }

    #[tokio::test]
    async fn fallback_resolver_returns_all_addresses_from_primary() {
        struct MultiAddrResolver(Vec<SocketAddr>);
        impl Resolve for MultiAddrResolver {
            fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                ResolvePlan::ready(Ok(self.0.clone()))
            }
        }

        let addr1: SocketAddr = "10.0.1.1:80".parse().unwrap();
        let addr2: SocketAddr = "10.0.1.2:80".parse().unwrap();
        let addr3: SocketAddr = "10.0.1.3:80".parse().unwrap();
        let primary = MultiAddrResolver(vec![addr1, addr2, addr3]);
        let fallback = mock_resolver(vec![], true);

        let resolver = FallbackResolver::new(primary, fallback);
        let result = resolver
            .resolve(ResolveRequest::new("multi.com", 80))
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![addr1, addr2, addr3]);
    }

    #[test]
    fn fallback_resolver_expired_deadline_skips_fallback() {
        use crate::runtime::RuntimeCompletion;
        use crate::runtime::fake::FakeRuntime;

        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            let fallback_calls = Arc::new(AtomicUsize::new(0));
            let calls = fallback_calls.clone();
            let primary = |_req: ResolveRequest| async move {
                FakeRuntime::sleep(Duration::from_millis(40)).await;
                Err(io::Error::other("late failure").into())
            };
            let fallback = move |_req: ResolveRequest| {
                calls.fetch_add(1, Ordering::Relaxed);
                async move { Ok(vec!["10.0.0.9:80".parse().unwrap()]) }
            };

            let resolver = FallbackResolver::new(primary, fallback);
            let err = rt
                .block_on(
                    resolver
                        .resolve(
                            ResolveRequest::new("timeout.example", 80)
                                .with_timeout(Some(Duration::from_millis(10))),
                        )
                        .drive::<FakeRuntime>(),
                )
                .unwrap_err();
            assert!(matches!(err, AioductError::Timeout));
            assert_eq!(FakeRuntime::now(), start.plus(Duration::from_millis(10)));
            assert_eq!(fallback_calls.load(Ordering::Relaxed), 0);
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[tokio::test]
    async fn fallback_resolver_applies_address_family_to_fallback_and_nested_branches() {
        let v4: SocketAddr = "192.0.2.10:443".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:192.0.2.20]:443".parse().unwrap();
        let canonical_mapped: SocketAddr = "192.0.2.20:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::20]:443".parse().unwrap();

        let resolver = FallbackResolver::new(
            mock_resolver(vec![], true),
            mock_resolver(vec![v6, mapped], false),
        );
        let addrs = resolver
            .resolve(
                ResolveRequest::new("fallback-family.example", 443)
                    .with_address_family(AddressFamily::Ipv4Only),
            )
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(addrs, vec![canonical_mapped]);

        // Nested FallbackResolver: inner fallback returns IPv4-only under Ipv6Only,
        // so execution continues to the outer fallback.
        let nested = FallbackResolver::new(
            FallbackResolver::new(mock_resolver(vec![], true), mock_resolver(vec![v4], false)),
            mock_resolver(vec![v4, v6], false),
        );
        let addrs = nested
            .resolve(
                ResolveRequest::new("nested-family.example", 443)
                    .with_address_family(AddressFamily::Ipv6Only),
            )
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(addrs, vec![v6]);
    }
}
