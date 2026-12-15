use std::future::Future;
use std::mem;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use futures_core::Stream;
use futures_util::stream;
use pin_project_lite::pin_project;

use super::endpoint_resolution::{Clock, LimitedStream, RuntimeClock, SleepUntil};
use super::fallback_resolver::FallbackStream;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
use super::system_resolver::{Client, ClientScopedStream};
use super::{EndpointAnswer, EndpointAnswers, EndpointQuery, Resolve, RuntimeCompletion};
use crate::{AddressFamily, AioductError};

type ResolveFuture =
    Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, AioductError>> + Send + 'static>>;

/// Boxed `!Send` stream used internally by `HttpEngineLocal` for endpoint discovery.
pub(crate) type LocalEndpointAnswers =
    Pin<Box<dyn Stream<Item = Result<EndpointAnswer, AioductError>> + 'static>>;

/// Parameters for a hostname resolution lookup.
///
/// Construct a request with [`ResolveRequest::new`] and optionally refine its
/// [`address_family`](Self::with_address_family) or
/// [`deadline`](Self::with_deadline).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResolveRequest {
    /// Target hostname (not an IP literal when called from the HTTP client).
    pub host: String,
    /// Target port to attach to resolved addresses.
    pub port: u16,
    /// Requested address-family policy.
    pub address_family: AddressFamily,
    /// Optional absolute monotonic deadline for the lookup.
    pub deadline: Option<Instant>,
}

impl ResolveRequest {
    /// Create a resolution request with [`AddressFamily::Any`] and no deadline.
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            address_family: AddressFamily::Any,
            deadline: None,
        }
    }

    /// Set the address-family preference for this request.
    #[must_use = "returns the modified ResolveRequest without mutating in place"]
    pub fn with_address_family(mut self, address_family: AddressFamily) -> Self {
        self.address_family = address_family;
        self
    }

    /// Set an absolute monotonic deadline for this request.
    #[must_use = "returns the modified ResolveRequest without mutating in place"]
    pub fn with_deadline(mut self, deadline: Option<Instant>) -> Self {
        self.deadline = deadline;
        self
    }
}

/// Execution plan produced by [`Resolve::resolve`].
///
/// Custom resolvers return [`ResolvePlan::ready`] or
/// [`ResolvePlan::from_future`]. Built-in combinators and runtime-agnostic DNS
/// backends preserve plan structure so any [`RuntimeCompletion`] runtime
/// (`tokio`, `smol`, `compio`, or a custom runtime) can drive the plan via
/// [`ResolvePlan::drive`] without splitting [`Resolve`] into separate `Send`
/// and `Local` traits.
#[must_use = "a ResolvePlan does nothing until driven with `.drive::<R>()`"]
pub struct ResolvePlan {
    kind: ResolvePlanKind,
}

enum ResolvePlanKind {
    Ready(Result<Vec<SocketAddr>, AioductError>),
    Async(ResolveFuture),
    Delegate {
        resolver: Arc<dyn Resolve>,
        request: ResolveRequest,
    },
    WithDeadline {
        deadline: Instant,
        inner: Box<ResolvePlanKind>,
    },
    Fallback {
        primary: Arc<dyn Resolve>,
        fallback: Arc<dyn Resolve>,
        request: ResolveRequest,
    },
}

impl ResolvePlan {
    /// Create an already-completed resolution plan.
    pub fn ready(result: Result<Vec<SocketAddr>, AioductError>) -> Self {
        Self {
            kind: ResolvePlanKind::Ready(result),
        }
    }

    /// Create a resolution plan backed by a `Send` future.
    pub fn from_future<F>(future: F) -> Self
    where
        F: Future<Output = Result<Vec<SocketAddr>, AioductError>> + Send + 'static,
    {
        Self {
            kind: ResolvePlanKind::Async(Box::pin(future)),
        }
    }

    /// Bound execution of this plan by an absolute monotonic deadline.
    pub fn with_deadline(self, deadline: Option<Instant>) -> Self {
        match deadline {
            Some(deadline) => Self {
                kind: ResolvePlanKind::WithDeadline {
                    deadline,
                    inner: Box::new(self.kind),
                },
            },
            None => self,
        }
    }

    pub(super) fn delegate(resolver: Arc<dyn Resolve>, request: ResolveRequest) -> Self {
        let deadline = request.deadline;
        Self {
            kind: ResolvePlanKind::Delegate { resolver, request },
        }
        .with_deadline(deadline)
    }

    pub(super) fn fallback(
        primary: Arc<dyn Resolve>,
        fallback: Arc<dyn Resolve>,
        request: ResolveRequest,
    ) -> Self {
        let deadline = request.deadline;
        Self {
            kind: ResolvePlanKind::Fallback {
                primary,
                fallback,
                request,
            },
        }
        .with_deadline(deadline)
    }

    /// Drive this plan to completion on runtime `R`.
    ///
    /// The returned [`ResolvePlanFuture`] automatically implements `Send`
    /// whenever `R::Sleep` is `Send` (such as `TokioRuntime` and `SmolRuntime`),
    /// while supporting `!Send` runtimes through the exact same API.
    pub fn drive<R: RuntimeCompletion>(self) -> ResolvePlanFuture<R> {
        ResolvePlanFuture {
            deadline: None,
            timer: None,
            fallbacks: Vec::new(),
            filter_family: None,
            state: ResolveState::Plan(self.kind),
        }
    }
}

struct PendingFallback {
    resolver: Arc<dyn Resolve>,
    request: ResolveRequest,
    restore_deadline: Option<Instant>,
}

enum ResolveState {
    Plan(ResolvePlanKind),
    Future(ResolveFuture),
    Done,
}

pin_project! {
    /// Future produced by [`ResolvePlan::drive`].
    ///
    /// Automatically implements `Send` whenever `R::Sleep` is `Send`.
    #[project = ResolvePlanFutureProj]
    #[must_use = "futures do nothing unless you `.await` or poll them"]
    pub struct ResolvePlanFuture<R: RuntimeCompletion> {
        deadline: Option<Instant>,
        #[pin]
        timer: Option<SleepUntil<R>>,
        fallbacks: Vec<PendingFallback>,
        filter_family: Option<AddressFamily>,
        state: ResolveState,
    }
}

impl<R: RuntimeCompletion> ResolvePlanFutureProj<'_, R> {
    fn expire_or_fallback(&mut self) -> Option<Result<Vec<SocketAddr>, AioductError>> {
        let now = Instant::now();
        while let Some(pending) = self.fallbacks.pop() {
            if pending.restore_deadline.is_none_or(|outer| now < outer) {
                *self.deadline = pending.restore_deadline;
                self.timer.set(None);
                *self.filter_family = Some(pending.request.address_family);
                *self.state = ResolveState::Plan(ResolvePlanKind::Delegate {
                    resolver: pending.resolver,
                    request: pending.request,
                });
                return None;
            }
        }
        *self.deadline = None;
        self.timer.set(None);
        *self.filter_family = None;
        *self.state = ResolveState::Done;
        Some(Err(AioductError::Timeout))
    }

    fn finish_branch(
        &mut self,
        mut result: Result<Vec<SocketAddr>, AioductError>,
    ) -> Option<Result<Vec<SocketAddr>, AioductError>> {
        if let Some(family) = *self.filter_family {
            if let Ok(addrs) = result {
                let filtered = family.apply(addrs);
                if !filtered.is_empty() {
                    self.fallbacks.clear();
                    *self.deadline = None;
                    self.timer.set(None);
                    *self.filter_family = None;
                    *self.state = ResolveState::Done;
                    return Some(Ok(filtered));
                }
                result = Ok(filtered);
            }
            if let Some(pending) = self.fallbacks.pop() {
                let now = Instant::now();
                if pending.restore_deadline.is_some_and(|outer| now >= outer) {
                    return self.expire_or_fallback();
                }
                *self.deadline = pending.restore_deadline;
                self.timer.set(None);
                *self.filter_family = Some(pending.request.address_family);
                *self.state = ResolveState::Plan(ResolvePlanKind::Delegate {
                    resolver: pending.resolver,
                    request: pending.request,
                });
                return None;
            }
        }
        self.fallbacks.clear();
        *self.deadline = None;
        self.timer.set(None);
        *self.filter_family = None;
        *self.state = ResolveState::Done;
        Some(result)
    }
}

impl<R: RuntimeCompletion> Future for ResolvePlanFuture<R> {
    type Output = Result<Vec<SocketAddr>, AioductError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        loop {
            if let Some(end) = *this.deadline
                && Instant::now() >= end
            {
                if let Some(outcome) = this.expire_or_fallback() {
                    return Poll::Ready(outcome);
                }
                continue;
            }

            match this.state {
                ResolveState::Plan(_) => {
                    let ResolveState::Plan(kind) = mem::replace(this.state, ResolveState::Done)
                    else {
                        return Poll::Ready(Err(AioductError::Timeout));
                    };
                    match kind {
                        ResolvePlanKind::Ready(result) => {
                            if let Some(outcome) = this.finish_branch(result) {
                                return Poll::Ready(outcome);
                            }
                        }
                        ResolvePlanKind::Async(future) => {
                            *this.state = ResolveState::Future(future);
                        }
                        ResolvePlanKind::Delegate { resolver, request } => {
                            let next = resolver.resolve(request).kind;
                            *this.state = ResolveState::Plan(next);
                        }
                        ResolvePlanKind::WithDeadline { deadline, inner } => {
                            let narrowed = match *this.deadline {
                                Some(current) if current <= deadline => current,
                                _ => {
                                    this.timer.set(None);
                                    deadline
                                }
                            };
                            *this.deadline = Some(narrowed);
                            *this.state = ResolveState::Plan(*inner);
                        }
                        ResolvePlanKind::Fallback {
                            primary,
                            fallback,
                            request,
                        } => {
                            let family = request.address_family;
                            this.fallbacks.push(PendingFallback {
                                resolver: fallback,
                                request: request.clone(),
                                restore_deadline: *this.deadline,
                            });
                            *this.filter_family = Some(family);
                            *this.state = ResolveState::Plan(ResolvePlanKind::Delegate {
                                resolver: primary,
                                request,
                            });
                        }
                    }
                }
                ResolveState::Future(future) => match future.as_mut().poll(cx) {
                    Poll::Ready(result) => {
                        if let Some(end) = *this.deadline
                            && Instant::now() >= end
                        {
                            if let Some(outcome) = this.expire_or_fallback() {
                                return Poll::Ready(outcome);
                            }
                            continue;
                        }
                        if let Some(outcome) = this.finish_branch(result) {
                            return Poll::Ready(outcome);
                        }
                    }
                    Poll::Pending => {
                        if let Some(end) = *this.deadline {
                            if this.timer.is_none() {
                                this.timer.set(Some(SleepUntil::new(end)));
                            }
                            if let Some(timer) = this.timer.as_mut().as_pin_mut()
                                && timer.poll(cx).is_ready()
                            {
                                if let Some(outcome) = this.expire_or_fallback() {
                                    return Poll::Ready(outcome);
                                }
                                continue;
                            }
                        }
                        return Poll::Pending;
                    }
                },
                ResolveState::Done => {
                    return Poll::Ready(Err(AioductError::Timeout));
                }
            }
        }
    }
}

/// Execution plan produced by [`Resolve::resolve_endpoints`].
///
/// Custom resolvers that provide complete endpoint sets opt in with
/// [`EndpointPlan::from_answers`] or [`EndpointPlan::from_stream`]. Built-in
/// combinators and runtime-agnostic DNS backends preserve plan structure so any
/// [`RuntimeCompletion`] runtime (`tokio`, `smol`, `compio`, or a custom
/// runtime) drives endpoint discovery natively via [`EndpointPlan::drive`].
#[must_use = "an EndpointPlan does nothing until driven with `.drive::<R>()`"]
pub struct EndpointPlan {
    pub(super) kind: EndpointPlanKind,
}

pub(super) enum EndpointPlanKind {
    Stream(EndpointAnswers),
    Delegate {
        resolver: Arc<dyn Resolve>,
        query: EndpointQuery,
    },
    WithDeadline {
        deadline: Instant,
        inner: Box<EndpointPlanKind>,
    },
    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
    ClientScoped {
        client: Arc<Client>,
        inner: Arc<dyn Resolve>,
        query: EndpointQuery,
    },
    Fallback {
        primary: Arc<dyn Resolve>,
        fallback: Arc<dyn Resolve>,
        query: EndpointQuery,
    },
}

impl EndpointPlan {
    /// Create a plan from a boxed `Send` endpoint answer stream.
    pub fn from_answers(answers: EndpointAnswers) -> Self {
        Self {
            kind: EndpointPlanKind::Stream(answers),
        }
    }

    /// Create a plan from any `Send` stream of endpoint answers.
    pub fn from_stream<S>(stream: S) -> Self
    where
        S: Stream<Item = Result<EndpointAnswer, AioductError>> + Send + 'static,
    {
        Self::from_answers(Box::pin(stream))
    }

    /// Create a plan that yields [`AioductError::Unsupported`] and terminates.
    pub fn unsupported() -> Self {
        Self::from_stream(stream::once(async {
            Err(AioductError::Unsupported(
                "resolver does not provide complete endpoint sets".to_owned(),
            ))
        }))
    }

    /// Bound execution of this plan by an absolute monotonic deadline.
    pub fn with_deadline(self, deadline: Option<Instant>) -> Self {
        match deadline {
            Some(deadline) => Self {
                kind: EndpointPlanKind::WithDeadline {
                    deadline,
                    inner: Box::new(self.kind),
                },
            },
            None => self,
        }
    }

    pub(super) fn delegate(resolver: Arc<dyn Resolve>, query: EndpointQuery) -> Self {
        let deadline = query.deadline;
        Self {
            kind: EndpointPlanKind::Delegate { resolver, query },
        }
        .with_deadline(deadline)
    }

    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
    pub(super) fn client_scoped(
        client: Arc<Client>,
        inner: Arc<dyn Resolve>,
        query: EndpointQuery,
    ) -> Self {
        Self {
            kind: EndpointPlanKind::ClientScoped {
                client,
                inner,
                query,
            },
        }
    }

    pub(super) fn fallback(
        primary: Arc<dyn Resolve>,
        fallback: Arc<dyn Resolve>,
        query: EndpointQuery,
    ) -> Self {
        let deadline = query.deadline;
        Self {
            kind: EndpointPlanKind::Fallback {
                primary,
                fallback,
                query,
            },
        }
        .with_deadline(deadline)
    }

    /// Drive this endpoint discovery plan on runtime `R`.
    ///
    /// The returned [`EndpointPlanStream`] is `Unpin` and automatically
    /// implements `Send` whenever `R::Sleep` is `Send` (such as `TokioRuntime`
    /// and `SmolRuntime`), while supporting `!Send` runtimes through the exact
    /// same API.
    pub fn drive<R: RuntimeCompletion>(self) -> EndpointPlanStream<R> {
        EndpointPlanStream {
            inner: EndpointStream::new(self.kind, RuntimeClock::new()),
        }
    }
}

/// Stream of endpoint discovery answers produced by [`EndpointPlan::drive`].
///
/// Always `Unpin`, and automatically implements `Send` whenever `R::Sleep` is
/// `Send`.
#[must_use = "streams do nothing unless polled"]
pub struct EndpointPlanStream<R: RuntimeCompletion> {
    inner: EndpointStream<RuntimeClock<R>>,
}

impl<R: RuntimeCompletion> Stream for EndpointPlanStream<R> {
    type Item = Result<EndpointAnswer, AioductError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

pub(super) struct EndpointStream<Cl: Clock> {
    inner: EndpointStreamInner<Cl>,
}

// Keep the feature-gated `ClientScoped` branch outside `pin_project!` because
// `pin-project-lite` does not support `#[cfg]` on individual enum variants.
enum EndpointStreamInner<Cl: Clock> {
    Node(Pin<Box<EndpointStreamNode<Cl>>>),
    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
    ClientScoped(Pin<Box<ClientScopedStream<Cl>>>),
}

pin_project! {
    #[project = EndpointStreamNodeProj]
    enum EndpointStreamNode<Cl: Clock> {
        Stream {
            answers: EndpointAnswers,
        },
        Delegate {
            resolver: Option<Arc<dyn Resolve>>,
            query: Option<EndpointQuery>,
            clock: Cl,
            inner: Option<EndpointStream<Cl>>,
        },
        WithDeadline {
            #[pin]
            limited: LimitedStream<Cl, EndpointStream<Cl>>,
        },
        Fallback {
            #[pin]
            fallback: FallbackStream<Cl>,
        },
    }
}

impl<Cl: Clock> EndpointStream<Cl> {
    pub(super) fn new(kind: EndpointPlanKind, clock: Cl) -> Self {
        let inner = match kind {
            EndpointPlanKind::Stream(answers) => {
                EndpointStreamInner::Node(Box::pin(EndpointStreamNode::Stream { answers }))
            }
            EndpointPlanKind::Delegate { resolver, query } => {
                EndpointStreamInner::Node(Box::pin(EndpointStreamNode::Delegate {
                    resolver: Some(resolver),
                    query: Some(query),
                    clock,
                    inner: None,
                }))
            }
            EndpointPlanKind::WithDeadline { deadline, inner } => {
                EndpointStreamInner::Node(Box::pin(EndpointStreamNode::WithDeadline {
                    limited: LimitedStream::new(clock, deadline, Self::new(*inner, clock)),
                }))
            }
            #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
            EndpointPlanKind::ClientScoped {
                client,
                inner,
                query,
            } => EndpointStreamInner::ClientScoped(Box::pin(ClientScopedStream::new(
                client, inner, query, clock,
            ))),
            EndpointPlanKind::Fallback {
                primary,
                fallback,
                query,
            } => EndpointStreamInner::Node(Box::pin(EndpointStreamNode::Fallback {
                fallback: FallbackStream::new(primary, fallback, query, clock),
            })),
        };
        Self { inner }
    }
}

impl<Cl: Clock> Stream for EndpointStream<Cl> {
    type Item = Result<EndpointAnswer, AioductError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match &mut self.inner {
            EndpointStreamInner::Node(node) => match node.as_mut().project() {
                EndpointStreamNodeProj::Stream { answers } => answers.as_mut().poll_next(cx),
                EndpointStreamNodeProj::Delegate {
                    resolver,
                    query,
                    clock,
                    inner,
                } => {
                    if inner.is_none()
                        && let (Some(resolver), Some(query)) = (resolver.take(), query.take())
                    {
                        *inner = Some(Self::new(resolver.resolve_endpoints(query).kind, *clock));
                    }
                    match inner.as_mut() {
                        Some(stream) => Pin::new(stream).poll_next(cx),
                        None => Poll::Ready(None),
                    }
                }
                EndpointStreamNodeProj::WithDeadline { limited } => limited.poll_next(cx),
                EndpointStreamNodeProj::Fallback { fallback } => fallback.poll_next(cx),
            },
            #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
            EndpointStreamInner::ClientScoped(scoped) => scoped.as_mut().poll_next(cx),
        }
    }
}

#[cfg(test)]
pub(crate) struct TestSleep(async_io::Timer);

#[cfg(test)]
impl Future for TestSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.0).poll(cx) {
            Poll::Ready(_) => Poll::Ready(()),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
pub(crate) struct TestRuntime;

#[cfg(test)]
impl RuntimeCompletion for TestRuntime {
    type Sleep = TestSleep;

    fn sleep(duration: std::time::Duration) -> Self::Sleep {
        TestSleep(async_io::Timer::after(duration))
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        Ok(smol::block_on(future))
    }
}
