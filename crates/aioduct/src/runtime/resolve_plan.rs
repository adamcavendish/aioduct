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

use super::endpoint_resolution::LimitedStream;
use super::fallback_resolver::FallbackStream;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
use super::system_resolver::{Client, ClientScopedStream};
use super::time::SleepUntil;
use super::{EndpointAnswer, EndpointAnswers, EndpointQuery, Resolve, RuntimeCompletion};
use crate::mode::{ExecutionMode, sealed::Sealed};
use crate::{AddressFamily, AioductError};

/// Boxed `Send` future used for ordinary hostname resolution in [`SendMode`](crate::mode::SendMode).
pub(crate) type SendResolveFuture =
    Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, AioductError>> + Send + 'static>>;

/// Boxed `!Send` future used for ordinary hostname resolution in [`LocalMode`](crate::mode::LocalMode).
pub(crate) type LocalResolveFuture =
    Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, AioductError>> + 'static>>;

/// Boxed `!Send` stream used for endpoint discovery in [`LocalMode`](crate::mode::LocalMode).
pub(crate) type LocalEndpointAnswers =
    Pin<Box<dyn Stream<Item = Result<EndpointAnswer, AioductError>> + 'static>>;

/// Boxed `Send` future used for service-binding resolution in
/// [`SendMode`](crate::mode::SendMode).
pub(crate) type SendServiceBindingFuture =
    Pin<Box<dyn Future<Output = Result<ServiceBindingAnswer, AioductError>> + Send + 'static>>;

/// Boxed `!Send` future used for service-binding resolution in
/// [`LocalMode`](crate::mode::LocalMode).
pub(crate) type LocalServiceBindingFuture =
    Pin<Box<dyn Future<Output = Result<ServiceBindingAnswer, AioductError>> + 'static>>;

pub use crate::endpoint_discovery::service_binding::{
    ServiceBindingAnswer, ServiceBindingQuery, ServiceBindingScheme, ServiceEndpoint,
};
pub use crate::endpoint_discovery::types::ResolveRequest;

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
    Async(SendResolveFuture),
    #[cfg(feature = "dns")]
    SansIo {
        state: Arc<crate::dns::resolver::DnsResolverState>,
        request: ResolveRequest,
    },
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

    #[cfg(feature = "dns")]
    pub(crate) fn sans_io(
        state: Arc<crate::dns::resolver::DnsResolverState>,
        request: ResolveRequest,
    ) -> Self {
        let deadline = request.deadline;
        Self {
            kind: ResolvePlanKind::SansIo { state, request },
        }
        .with_deadline(deadline)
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
    /// The returned [`ResolvePlanFuture`] implements `Send` whenever `R::Mode`
    /// is [`SendMode`](crate::mode::SendMode) and `R::Sleep` is `Send` (such
    /// as `TokioRuntime` and `SmolRuntime`), and is `!Send` when `R::Mode` is
    /// [`LocalMode`](crate::mode::LocalMode) (such as `CompioRuntime`).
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

enum ResolveState<M: ExecutionMode> {
    Plan(ResolvePlanKind),
    Future(M::ResolveFuture),
    Done,
}

pin_project! {
    /// Future produced by [`ResolvePlan::drive`].
    ///
    /// Implements `Send` whenever `R::Mode` is [`SendMode`](crate::mode::SendMode)
    /// and `R::Sleep` is `Send`, and is `!Send` when `R::Mode` is
    /// [`LocalMode`](crate::mode::LocalMode).
    #[project = ResolvePlanFutureProj]
    #[must_use = "futures do nothing unless you `.await` or poll them"]
    pub struct ResolvePlanFuture<R: RuntimeCompletion> {
        deadline: Option<Instant>,
        #[pin]
        timer: Option<SleepUntil<R>>,
        fallbacks: Vec<PendingFallback>,
        filter_family: Option<AddressFamily>,
        state: ResolveState<R::Mode>,
    }
}

impl<R: RuntimeCompletion> ResolvePlanFutureProj<'_, R> {
    fn expire_or_fallback(&mut self) -> Option<Result<Vec<SocketAddr>, AioductError>> {
        let now = R::now();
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
                let now = R::now();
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
                && R::now() >= end
            {
                if let Some(outcome) = this.expire_or_fallback() {
                    return Poll::Ready(outcome);
                }
                continue;
            }

            match this.state {
                ResolveState::Plan(_) => {
                    if let ResolveState::Plan(kind) = mem::replace(this.state, ResolveState::Done) {
                        match kind {
                            ResolvePlanKind::Ready(result) => {
                                if let Some(outcome) = this.finish_branch(result) {
                                    return Poll::Ready(outcome);
                                }
                            }
                            ResolvePlanKind::Async(future) => {
                                *this.state =
                                    ResolveState::Future(R::Mode::lift_send_resolve(future));
                            }
                            #[cfg(feature = "dns")]
                            ResolvePlanKind::SansIo { state, mut request } => {
                                request.deadline =
                                    narrow_deadline(request.deadline, *this.deadline);
                                *this.state = ResolveState::Future(
                                    crate::dns::driver::drive_resolve::<R>(state, request),
                                );
                            }
                            ResolvePlanKind::Delegate {
                                resolver,
                                mut request,
                            } => {
                                request.deadline =
                                    narrow_deadline(request.deadline, *this.deadline);
                                let next = resolver.resolve(request).kind;
                                *this.state = ResolveState::Plan(next);
                            }
                            ResolvePlanKind::WithDeadline { deadline, inner } => {
                                narrow_outer_deadline(this.deadline, this.timer.as_mut(), deadline);
                                *this.state = ResolveState::Plan(*inner);
                            }
                            ResolvePlanKind::Fallback {
                                primary,
                                fallback,
                                mut request,
                            } => {
                                request.deadline =
                                    narrow_deadline(request.deadline, *this.deadline);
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
                }
                ResolveState::Future(future) => match Pin::new(future).poll(cx) {
                    Poll::Ready(result) => {
                        if let Some(end) = *this.deadline
                            && R::now() >= end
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
                        if poll_active_timer(*this.deadline, this.timer.as_mut(), cx) {
                            if let Some(outcome) = this.expire_or_fallback() {
                                return Poll::Ready(outcome);
                            }
                            continue;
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

/// Execution plan produced by [`Resolve::resolve_service_binding`].
///
/// Custom resolvers return [`ServiceBindingPlan::ready`],
/// [`ServiceBindingPlan::from_future`], or [`ServiceBindingPlan::unsupported`].
/// Built-in combinators and runtime-agnostic DNS backends preserve plan
/// structure so any [`RuntimeCompletion`] runtime (`tokio`, `smol`, `compio`,
/// or a custom runtime) can drive the plan via [`ServiceBindingPlan::drive`]
/// without splitting [`Resolve`] into separate `Send` and `Local` traits.
#[must_use = "a ServiceBindingPlan does nothing until driven with `.drive::<R>()`"]
pub struct ServiceBindingPlan {
    kind: ServiceBindingPlanKind,
}

enum ServiceBindingPlanKind {
    Ready(Result<ServiceBindingAnswer, AioductError>),
    Async(SendServiceBindingFuture),
    #[cfg(feature = "dns")]
    SansIo {
        state: Arc<crate::dns::resolver::DnsResolverState>,
        query: ServiceBindingQuery,
    },
    Delegate {
        resolver: Arc<dyn Resolve>,
        query: ServiceBindingQuery,
    },
    WithDeadline {
        deadline: Instant,
        inner: Box<ServiceBindingPlanKind>,
    },
    Fallback {
        primary: Arc<dyn Resolve>,
        fallback: Arc<dyn Resolve>,
        query: ServiceBindingQuery,
    },
}

impl ServiceBindingPlan {
    /// Create an already-completed service-binding plan.
    pub fn ready(result: Result<ServiceBindingAnswer, AioductError>) -> Self {
        Self {
            kind: ServiceBindingPlanKind::Ready(result),
        }
    }

    /// Create a service-binding plan backed by a `Send` future.
    pub fn from_future<F>(future: F) -> Self
    where
        F: Future<Output = Result<ServiceBindingAnswer, AioductError>> + Send + 'static,
    {
        Self {
            kind: ServiceBindingPlanKind::Async(Box::pin(future)),
        }
    }

    /// Create a plan that yields [`AioductError::Unsupported`].
    pub fn unsupported() -> Self {
        Self::ready(Err(AioductError::Unsupported(
            "resolver does not support SVCB/HTTPS service-binding queries".to_owned(),
        )))
    }

    /// Bound execution of this plan by an absolute monotonic deadline.
    pub fn with_deadline(self, deadline: Option<Instant>) -> Self {
        match deadline {
            Some(deadline) => Self {
                kind: ServiceBindingPlanKind::WithDeadline {
                    deadline,
                    inner: Box::new(self.kind),
                },
            },
            None => self,
        }
    }

    #[cfg(feature = "dns")]
    pub(crate) fn sans_io(
        state: Arc<crate::dns::resolver::DnsResolverState>,
        query: ServiceBindingQuery,
    ) -> Self {
        let deadline = query.deadline;
        Self {
            kind: ServiceBindingPlanKind::SansIo { state, query },
        }
        .with_deadline(deadline)
    }

    pub(super) fn delegate(resolver: Arc<dyn Resolve>, query: ServiceBindingQuery) -> Self {
        let deadline = query.deadline;
        Self {
            kind: ServiceBindingPlanKind::Delegate { resolver, query },
        }
        .with_deadline(deadline)
    }

    pub(super) fn fallback(
        primary: Arc<dyn Resolve>,
        fallback: Arc<dyn Resolve>,
        query: ServiceBindingQuery,
    ) -> Self {
        let deadline = query.deadline;
        Self {
            kind: ServiceBindingPlanKind::Fallback {
                primary,
                fallback,
                query,
            },
        }
        .with_deadline(deadline)
    }

    /// Drive this plan to completion on runtime `R`.
    ///
    /// The returned [`ServiceBindingPlanFuture`] implements `Send` whenever
    /// `R::Mode` is [`SendMode`](crate::mode::SendMode) and `R::Sleep` is
    /// `Send` (such as `TokioRuntime` and `SmolRuntime`), and is `!Send` when
    /// `R::Mode` is [`LocalMode`](crate::mode::LocalMode) (such as
    /// `CompioRuntime`).
    pub fn drive<R: RuntimeCompletion>(self) -> ServiceBindingPlanFuture<R> {
        ServiceBindingPlanFuture {
            deadline: None,
            timer: None,
            fallbacks: Vec::new(),
            preserved_error: None,
            state: ServiceBindingState::Plan(self.kind),
        }
    }
}

struct PendingServiceBindingFallback {
    resolver: Arc<dyn Resolve>,
    query: ServiceBindingQuery,
    restore_deadline: Option<Instant>,
}

enum ServiceBindingState<M: ExecutionMode> {
    Plan(ServiceBindingPlanKind),
    Future(M::ServiceBindingFuture),
    Done,
}

pin_project! {
    /// Future produced by [`ServiceBindingPlan::drive`].
    ///
    /// Implements `Send` whenever `R::Mode` is [`SendMode`](crate::mode::SendMode)
    /// and `R::Sleep` is `Send`, and is `!Send` when `R::Mode` is
    /// [`LocalMode`](crate::mode::LocalMode).
    #[project = ServiceBindingPlanFutureProj]
    #[must_use = "futures do nothing unless you `.await` or poll them"]
    pub struct ServiceBindingPlanFuture<R: RuntimeCompletion> {
        deadline: Option<Instant>,
        #[pin]
        timer: Option<SleepUntil<R>>,
        fallbacks: Vec<PendingServiceBindingFallback>,
        preserved_error: Option<AioductError>,
        state: ServiceBindingState<R::Mode>,
    }
}

impl<R: RuntimeCompletion> ServiceBindingPlanFutureProj<'_, R> {
    fn expire_or_fallback(&mut self) -> Option<Result<ServiceBindingAnswer, AioductError>> {
        let now = R::now();
        while let Some(pending) = self.fallbacks.pop() {
            if pending.restore_deadline.is_none_or(|outer| now < outer) {
                *self.preserved_error = Some(AioductError::Timeout);
                *self.deadline = pending.restore_deadline;
                self.timer.set(None);
                *self.state = ServiceBindingState::Plan(ServiceBindingPlanKind::Delegate {
                    resolver: pending.resolver,
                    query: pending.query,
                });
                return None;
            }
        }
        *self.deadline = None;
        self.timer.set(None);
        *self.preserved_error = None;
        *self.state = ServiceBindingState::Done;
        Some(Err(AioductError::Timeout))
    }

    fn finish_branch(
        &mut self,
        result: Result<ServiceBindingAnswer, AioductError>,
    ) -> Option<Result<ServiceBindingAnswer, AioductError>> {
        match result {
            Ok(answer) => {
                self.fallbacks.clear();
                *self.deadline = None;
                self.timer.set(None);
                *self.preserved_error = None;
                *self.state = ServiceBindingState::Done;
                Some(Ok(answer))
            }
            Err(err) => {
                if let Some(pending) = self.fallbacks.pop() {
                    let now = R::now();
                    if pending.restore_deadline.is_some_and(|outer| now >= outer) {
                        return self.expire_or_fallback();
                    }
                    if !matches!(err, AioductError::Unsupported(_)) {
                        *self.preserved_error = Some(err);
                    }
                    *self.deadline = pending.restore_deadline;
                    self.timer.set(None);
                    *self.state = ServiceBindingState::Plan(ServiceBindingPlanKind::Delegate {
                        resolver: pending.resolver,
                        query: pending.query,
                    });
                    return None;
                }
                *self.deadline = None;
                self.timer.set(None);
                *self.state = ServiceBindingState::Done;
                let final_err = match (err, self.preserved_error.take()) {
                    (AioductError::Unsupported(_), Some(prior)) => prior,
                    (err, _) => err,
                };
                Some(Err(final_err))
            }
        }
    }
}

impl<R: RuntimeCompletion> Future for ServiceBindingPlanFuture<R> {
    type Output = Result<ServiceBindingAnswer, AioductError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        loop {
            if let Some(end) = *this.deadline
                && R::now() >= end
            {
                if let Some(outcome) = this.expire_or_fallback() {
                    return Poll::Ready(outcome);
                }
                continue;
            }

            match this.state {
                ServiceBindingState::Plan(_) => {
                    if let ServiceBindingState::Plan(kind) =
                        mem::replace(this.state, ServiceBindingState::Done)
                    {
                        match kind {
                            ServiceBindingPlanKind::Ready(result) => {
                                if let Some(outcome) = this.finish_branch(result) {
                                    return Poll::Ready(outcome);
                                }
                            }
                            ServiceBindingPlanKind::Async(future) => {
                                *this.state = ServiceBindingState::Future(
                                    R::Mode::lift_send_service_binding(future),
                                );
                            }
                            #[cfg(feature = "dns")]
                            ServiceBindingPlanKind::SansIo { state, mut query } => {
                                query.deadline = narrow_deadline(query.deadline, *this.deadline);
                                *this.state = ServiceBindingState::Future(
                                    crate::dns::driver::drive_service_binding::<R>(state, query),
                                );
                            }
                            ServiceBindingPlanKind::Delegate {
                                resolver,
                                mut query,
                            } => {
                                query.deadline = narrow_deadline(query.deadline, *this.deadline);
                                let next = resolver.resolve_service_binding(query).kind;
                                *this.state = ServiceBindingState::Plan(next);
                            }
                            ServiceBindingPlanKind::WithDeadline { deadline, inner } => {
                                narrow_outer_deadline(this.deadline, this.timer.as_mut(), deadline);
                                *this.state = ServiceBindingState::Plan(*inner);
                            }
                            ServiceBindingPlanKind::Fallback {
                                primary,
                                fallback,
                                mut query,
                            } => {
                                query.deadline = narrow_deadline(query.deadline, *this.deadline);
                                this.fallbacks.push(PendingServiceBindingFallback {
                                    resolver: fallback,
                                    query: query.clone(),
                                    restore_deadline: *this.deadline,
                                });
                                *this.state =
                                    ServiceBindingState::Plan(ServiceBindingPlanKind::Delegate {
                                        resolver: primary,
                                        query,
                                    });
                            }
                        }
                    }
                }
                ServiceBindingState::Future(future) => match Pin::new(future).poll(cx) {
                    Poll::Ready(result) => {
                        if let Some(end) = *this.deadline
                            && R::now() >= end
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
                        if poll_active_timer(*this.deadline, this.timer.as_mut(), cx) {
                            if let Some(outcome) = this.expire_or_fallback() {
                                return Poll::Ready(outcome);
                            }
                            continue;
                        }
                        return Poll::Pending;
                    }
                },
                ServiceBindingState::Done => {
                    return Poll::Ready(Err(AioductError::Timeout));
                }
            }
        }
    }
}

fn narrow_outer_deadline<R: RuntimeCompletion>(
    deadline: &mut Option<Instant>,
    mut timer: Pin<&mut Option<SleepUntil<R>>>,
    inner_deadline: Instant,
) {
    let narrowed = match *deadline {
        Some(current) if current <= inner_deadline => current,
        _ => {
            timer.set(None);
            inner_deadline
        }
    };
    *deadline = Some(narrowed);
}

fn poll_active_timer<R: RuntimeCompletion>(
    deadline: Option<Instant>,
    mut timer: Pin<&mut Option<SleepUntil<R>>>,
    cx: &mut Context<'_>,
) -> bool {
    let Some(end) = deadline else {
        return false;
    };
    if timer.is_none() {
        timer.set(Some(SleepUntil::new(end)));
    }
    timer
        .as_mut()
        .as_pin_mut()
        .is_some_and(|sleep| sleep.poll(cx).is_ready())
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
    #[cfg(feature = "dns")]
    SansIo {
        state: Arc<crate::dns::resolver::DnsResolverState>,
        query: EndpointQuery,
    },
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

    #[cfg(feature = "dns")]
    pub(crate) fn sans_io(
        state: Arc<crate::dns::resolver::DnsResolverState>,
        query: EndpointQuery,
    ) -> Self {
        // `drive_endpoints` enforces `query.deadline` natively via the driver's
        // single monotonic timer; any outer `.with_deadline(...)` narrows
        // `query.deadline` inside `EndpointStream::new_with_deadline`.
        Self {
            kind: EndpointPlanKind::SansIo { state, query },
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
    /// The returned [`EndpointPlanStream`] is always `Unpin`, implements `Send`
    /// whenever `R::Mode` is [`SendMode`](crate::mode::SendMode) and `R::Sleep`
    /// is `Send` (such as `TokioRuntime` and `SmolRuntime`), and is `!Send`
    /// when `R::Mode` is [`LocalMode`](crate::mode::LocalMode) (such as
    /// `CompioRuntime`).
    pub fn drive<R: RuntimeCompletion>(self) -> EndpointPlanStream<R> {
        EndpointPlanStream {
            inner: EndpointStream::new(self.kind),
        }
    }
}

/// Stream of endpoint discovery answers produced by [`EndpointPlan::drive`].
///
/// Always `Unpin`; implements `Send` whenever `R::Mode` is
/// [`SendMode`](crate::mode::SendMode) and `R::Sleep` is `Send`, and is `!Send`
/// when `R::Mode` is [`LocalMode`](crate::mode::LocalMode).
#[must_use = "streams do nothing unless polled"]
pub struct EndpointPlanStream<R: RuntimeCompletion> {
    inner: EndpointStream<R>,
}

impl<R: RuntimeCompletion> Stream for EndpointPlanStream<R> {
    type Item = Result<EndpointAnswer, AioductError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

pub(super) struct EndpointStream<R: RuntimeCompletion> {
    inner: EndpointStreamInner<R>,
}

// Keep the feature-gated `ClientScoped` branch outside `pin_project!` because
// `pin-project-lite` does not support `#[cfg]` on individual enum variants.
enum EndpointStreamInner<R: RuntimeCompletion> {
    Node(Pin<Box<EndpointStreamNode<R>>>),
    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
    ClientScoped(Pin<Box<ClientScopedStream<R>>>),
}

pin_project! {
    #[project = EndpointStreamNodeProj]
    enum EndpointStreamNode<R: RuntimeCompletion> {
        Stream {
            answers: <R::Mode as Sealed>::DiscoveryAnswers,
        },
        Delegate {
            resolver: Option<Arc<dyn Resolve>>,
            query: Option<EndpointQuery>,
            outer_deadline: Option<Instant>,
            inner: Option<EndpointStream<R>>,
        },
        WithDeadline {
            #[pin]
            limited: LimitedStream<R, EndpointStream<R>>,
        },
        Fallback {
            #[pin]
            fallback: FallbackStream<R>,
        },
    }
}

fn narrow_deadline(existing: Option<Instant>, outer: Option<Instant>) -> Option<Instant> {
    match (existing, outer) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

impl<R: RuntimeCompletion> EndpointStream<R> {
    pub(super) fn new(kind: EndpointPlanKind) -> Self {
        Self::new_with_deadline(kind, None)
    }

    /// Builds an endpoint stream while propagating `outer_deadline`, which is
    /// `Some(d)` if and only if an enclosing `LimitedStream` is already
    /// actively enforcing deadline `d` on this stream.
    pub(super) fn new_with_deadline(
        kind: EndpointPlanKind,
        outer_deadline: Option<Instant>,
    ) -> Self {
        let inner = match kind {
            EndpointPlanKind::Stream(answers) => {
                EndpointStreamInner::Node(Box::pin(EndpointStreamNode::Stream {
                    answers: R::Mode::lift_send_answers(answers),
                }))
            }
            #[cfg(feature = "dns")]
            EndpointPlanKind::SansIo { state, mut query } => {
                query.deadline = narrow_deadline(query.deadline, outer_deadline);
                EndpointStreamInner::Node(Box::pin(EndpointStreamNode::Stream {
                    answers: crate::dns::driver::drive_endpoints::<R>(state, query),
                }))
            }
            EndpointPlanKind::Delegate {
                resolver,
                mut query,
            } => {
                query.deadline = narrow_deadline(query.deadline, outer_deadline);
                EndpointStreamInner::Node(Box::pin(EndpointStreamNode::Delegate {
                    resolver: Some(resolver),
                    query: Some(query),
                    outer_deadline,
                    inner: None,
                }))
            }
            EndpointPlanKind::WithDeadline { deadline, inner } => {
                if outer_deadline.is_some_and(|outer| outer <= deadline) {
                    return Self::new_with_deadline(*inner, outer_deadline);
                }
                EndpointStreamInner::Node(Box::pin(EndpointStreamNode::WithDeadline {
                    limited: LimitedStream::new(
                        deadline,
                        Self::new_with_deadline(*inner, Some(deadline)),
                    ),
                }))
            }
            #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
            EndpointPlanKind::ClientScoped {
                client,
                inner,
                mut query,
            } => {
                query.deadline = narrow_deadline(query.deadline, outer_deadline);
                EndpointStreamInner::ClientScoped(Box::pin(ClientScopedStream::new(
                    client,
                    inner,
                    query,
                    outer_deadline,
                )))
            }
            EndpointPlanKind::Fallback {
                primary,
                fallback,
                mut query,
            } => {
                query.deadline = narrow_deadline(query.deadline, outer_deadline);
                EndpointStreamInner::Node(Box::pin(EndpointStreamNode::Fallback {
                    fallback: FallbackStream::new(primary, fallback, query, outer_deadline),
                }))
            }
        };
        Self { inner }
    }
}

impl<R: RuntimeCompletion> Stream for EndpointStream<R> {
    type Item = Result<EndpointAnswer, AioductError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match &mut self.inner {
            EndpointStreamInner::Node(node) => match node.as_mut().project() {
                EndpointStreamNodeProj::Stream { answers } => Pin::new(answers).poll_next(cx),
                EndpointStreamNodeProj::Delegate {
                    resolver,
                    query,
                    outer_deadline,
                    inner,
                } => {
                    if inner.is_none()
                        && let (Some(resolver), Some(query)) = (resolver.take(), query.take())
                    {
                        *inner = Some(Self::new_with_deadline(
                            resolver.resolve_endpoints(query).kind,
                            *outer_deadline,
                        ));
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
    type Mode = crate::mode::SendMode;
    type Sleep = TestSleep;

    fn now() -> Instant {
        Instant::now()
    }

    fn system_time() -> std::time::SystemTime {
        std::time::SystemTime::now()
    }

    fn sleep(duration: std::time::Duration) -> Self::Sleep {
        TestSleep(async_io::Timer::after(duration))
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        TestSleep(async_io::Timer::at(deadline))
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        Ok(smol::block_on(future))
    }
}
