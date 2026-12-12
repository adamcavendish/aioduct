use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Poll, ready};

use futures_core::Stream;
use futures_util::{FutureExt, StreamExt, stream};

use super::{
    EndpointAnswer, EndpointAnswers, EndpointFamilies, EndpointOutcome, EndpointQuery,
    EndpointSelection, Resolve,
    endpoint_resolution::{Clock, MonotonicClock},
};
use crate::{AddressFamily, AioductError};

/// Chains two resolvers: tries the primary first, falls back to the
/// secondary when the primary returns an error or an empty address list.
///
/// For endpoint discovery the primary has first choice. With a finite
/// deadline the fallback can start after half the remaining time. When
/// refreshing an adopted fallback, both sources start together. The stream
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
        let lookup = async move {
            let adopted = query
                .selection
                .scope()
                .is_some_and(|s| s.view.starts_with_fallback());
            let pinned = matches!(query.selection, EndpointSelection::Pinned(_));
            let (current, other) = if adopted {
                (fallback, primary)
            } else {
                (primary, fallback)
            };
            let candidate =
                (!pinned).then(|| Box::pin(branch_answers(other, query.clone(), !adopted)));
            let current = branch_answers(current, query, adopted);
            // Only delay starting the backup. Both branches keep the same deadline.
            let delay = if adopted || pinned {
                None
            } else {
                deadline.map(|end| {
                    let now = clock.now();
                    clock.until(now + end.saturating_duration_since(now) / 2)
                })
            };
            select_answers(current, candidate, adopted, delay)
        };
        clock.limit(deadline, Box::pin(stream::once(lookup).flatten()))
    }
}

type BranchResult = Result<EndpointAnswers, Option<AioductError>>;

// The current source can report scoped failures while the other family or
// a replacement is still pending. Only a conclusive primary answer cancels
// the backup. A refresh of an adopted fallback keeps driving the primary.
fn select_answers(
    current: impl Future<Output = BranchResult> + Send + 'static,
    mut candidate: Option<impl Future<Output = BranchResult> + Unpin + Send + 'static>,
    adopted: bool,
    mut delay: Option<impl Future + Unpin + Send + 'static>,
) -> EndpointAnswers {
    let first =
        current.map(|result| result.unwrap_or_else(|error| Box::pin(stream::iter(error.map(Err)))));
    let current: EndpointAnswers = Box::pin(stream::once(first).flatten());
    let mut current = Some(current);
    let mut replacement = None;
    let mut error = None;
    let mut delivered = false;
    let mut racing = adopted;
    Box::pin(stream::poll_fn(move |cx| {
        let item = match current.as_mut().map(|s| s.poll_next_unpin(cx)) {
            Some(Poll::Ready(Some(Err(failure)))) if !delivered => {
                error = Some(failure);
                current = None;
                None
            }
            Some(Poll::Ready(Some(item))) => {
                if !adopted
                    && matches!(&item, Ok(a) if !matches!(a.outcome, EndpointOutcome::Failed(_)))
                {
                    candidate = None;
                    replacement = None;
                    delay = None;
                }
                Some(item)
            }
            Some(Poll::Ready(None)) => {
                current = None;
                None
            }
            _ => None,
        };
        if !racing
            && (current.is_none() || delay.as_mut().is_some_and(|d| d.poll_unpin(cx).is_ready()))
        {
            racing = true;
            delay = None;
        }
        if racing
            && let Some(probe) = &mut candidate
            && let Poll::Ready(result) = probe.poll_unpin(cx)
        {
            candidate = None;
            match result {
                Ok(answers) => replacement = Some(answers),
                Err(Some(failure)) => error = Some(failure),
                Err(None) => {}
            }
        }
        if let Some(item) = item {
            delivered = true;
            return Poll::Ready(Some(item));
        }
        if let Some(mut answers) = replacement.take() {
            // A selected branch always starts with a buffered answer.
            let item = answers.poll_next_unpin(cx);
            current = Some(answers);
            delivered = true;
            return item;
        }
        if current.is_some() || candidate.is_some() {
            return Poll::Pending;
        }
        if delivered {
            return Poll::Ready(None);
        }
        delivered = true;
        let error = error.take().unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "neither resolver supplied an applicable endpoint answer",
            )
            .into()
        });
        Poll::Ready(Some(Err(error)))
    }))
}

async fn branch_answers(
    resolver: Arc<dyn Resolve>,
    mut query: EndpointQuery,
    fallback: bool,
) -> BranchResult {
    let foreign = match &mut query.selection {
        EndpointSelection::Initial => false,
        EndpointSelection::Refresh(scope) => !scope.view.remove_branch(fallback),
        EndpointSelection::Pinned(scope) => {
            if !scope.view.remove_branch(fallback) {
                return Err(None);
            }
            false
        }
    };
    // A partial refresh narrows the lookup of the current source only.
    // Every layer of a nested resolver checks a replacement against the
    // service's full coverage, even when that layer is on the current path.
    let requested = EndpointFamilies::from_policy(query.address_family);
    let policy = if query
        .selection
        .scope()
        .is_some_and(|scope| scope.families == EndpointFamilies::Both)
    {
        EndpointFamilies::Both
    } else {
        requested
    };
    if foreign {
        if policy != requested {
            query.address_family = AddressFamily::Any;
        }
        query.selection = EndpointSelection::Initial;
    }
    let selected = query.selection.scope().is_some();
    let mut answers = applicable_answers(resolver.as_ref(), query, foreign, policy);
    let mut error = None;
    let mut collected = Vec::new();
    while let Some(result) = answers.next().await {
        let answer = match result {
            Ok(answer) => answer,
            Err(failure) => {
                error = Some(failure);
                continue;
            }
        };
        let is_failure = matches!(answer.outcome, EndpointOutcome::Failed(_));
        collected.push(answer);
        if selected || !is_failure {
            let selected = stream::iter(collected.into_iter().map(Ok)).chain(answers);
            return Ok(with_branch(selected, fallback));
        }
    }
    let scoped_error = collected
        .into_iter()
        .rev()
        .find_map(|answer| match answer.outcome {
            EndpointOutcome::Failed(error) => Some(error),
            _ => None,
        });
    Err(scoped_error.or(error))
}

// Check the whole stream. A nested resolver can return the current view
// first and then offer a replacement of its own on the same branch.
fn applicable_answers(
    resolver: &dyn Resolve,
    query: EndpointQuery,
    foreign: bool,
    policy: EndpointFamilies,
) -> impl Stream<Item = Result<EndpointAnswer, AioductError>> + Unpin + Send + 'static {
    let mut current = query.selection.scope().cloned();
    let pinned = matches!(query.selection, EndpointSelection::Pinned(_));
    let mut source = Some(resolver.resolve_endpoints(query));
    let mut candidate: Option<EndpointAnswer> = None;
    let mut second = None;
    stream::poll_fn(move |cx| {
        loop {
            if let Some(answer) = second.take() {
                return Poll::Ready(Some(Ok(answer)));
            }
            let Some(answers) = &mut source else {
                return Poll::Ready(None);
            };
            let answer = match ready!(answers.poll_next_unpin(cx)) {
                Some(Ok(answer)) => answer,
                other => return Poll::Ready(other),
            };
            if !answer.scope.families.contains(answer.families) {
                continue;
            }
            if !foreign && *current.get_or_insert_with(|| answer.scope.clone()) == answer.scope {
                return Poll::Ready(Some(Ok(answer)));
            }
            if pinned {
                continue;
            }

            // A complete replacement is either a joint answer or two disjoint
            // family answers for the same name and view. Stop waiting once the
            // foreign branch has supplied all of its evidence.
            if answer.families != answer.scope.families
                && candidate.is_none()
                && matches!(
                    answer.outcome,
                    EndpointOutcome::Addresses(_) | EndpointOutcome::NoData
                )
            {
                candidate = Some(answer);
                continue;
            }
            if foreign {
                source = None;
            }
            let first = candidate.take();
            match answer.outcome {
                EndpointOutcome::Failed(error) if foreign => return Poll::Ready(Some(Err(error))),
                EndpointOutcome::Failed(_) | EndpointOutcome::NxDomain => continue,
                EndpointOutcome::Addresses(_) | EndpointOutcome::NoData => {}
            }
            if first.as_ref().is_some_and(|a| {
                a.scope != answer.scope
                    || a.families == answer.families
                    || answer.families == EndpointFamilies::Both
            }) {
                continue;
            }
            if !has_address(&answer, policy)
                && !first.as_ref().is_some_and(|a| has_address(a, policy))
            {
                continue;
            }
            if let Some(first) = first {
                second = Some(answer);
                return Poll::Ready(Some(Ok(first)));
            }
            return Poll::Ready(Some(Ok(answer)));
        }
    })
}

fn has_address(answer: &EndpointAnswer, policy: EndpointFamilies) -> bool {
    matches!(&answer.outcome, EndpointOutcome::Addresses(addrs)
        if addrs.iter().any(|addr| policy.accepts(addr) && answer.families.accepts(addr)))
}

fn with_branch(
    answers: impl Stream<Item = Result<EndpointAnswer, AioductError>> + Send + 'static,
    fallback: bool,
) -> EndpointAnswers {
    Box::pin(answers.map(move |result| {
        result.map(|mut answer| {
            answer.scope.view.prepend_branch(fallback);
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
