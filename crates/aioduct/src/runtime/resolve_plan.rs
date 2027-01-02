use std::future::Future;
use std::mem;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
#[cfg(any(feature = "dns", feature = "rustls"))]
use std::sync::atomic::AtomicBool;
#[cfg(feature = "rustls")]
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_core::Stream;
use futures_util::stream;
use pin_project_lite::pin_project;

use super::endpoint_resolution::LimitedStream;
use super::fallback_resolver::SelectAnswers;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
use super::system_resolver::{Client, ClientScopedStream};
use super::time::SleepUntilMono;
use super::{EndpointAnswer, EndpointAnswers, EndpointQuery, Resolve, RuntimeCompletion};
use crate::clock::MonoClock;
use crate::core::time::MonoTime;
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
    WithTimeout {
        timeout: Duration,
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

    /// Bound execution of this plan by a relative timeout anchored on first poll.
    ///
    /// Passing `None` leaves the plan unchanged (preserving any inner timeout).
    /// Passing `Some(Duration::ZERO)` expires immediately on first poll, even
    /// for already-ready plans. Nested `with_timeout` calls narrow execution to
    /// whichever deadline elapses first.
    pub fn with_timeout(self, timeout: Option<Duration>) -> Self {
        match timeout {
            Some(timeout) => Self {
                kind: ResolvePlanKind::WithTimeout {
                    timeout,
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
        // `drive_resolve` enforces `request.timeout` natively via the driver's
        // single monotonic timer; any outer `.with_timeout(...)` narrows
        // `request.timeout` in `ResolvePlanFuture::poll`.
        Self {
            kind: ResolvePlanKind::SansIo { state, request },
        }
    }

    pub(super) fn delegate(resolver: Arc<dyn Resolve>, request: ResolveRequest) -> Self {
        let timeout = request.timeout;
        Self {
            kind: ResolvePlanKind::Delegate { resolver, request },
        }
        .with_timeout(timeout)
    }

    pub(super) fn fallback(
        primary: Arc<dyn Resolve>,
        fallback: Arc<dyn Resolve>,
        request: ResolveRequest,
    ) -> Self {
        let timeout = request.timeout;
        Self {
            kind: ResolvePlanKind::Fallback {
                primary,
                fallback,
                request,
            },
        }
        .with_timeout(timeout)
    }

    /// Drive this plan to completion on runtime `R`.
    ///
    /// The returned [`ResolvePlanFuture`] implements `Send` whenever `R::Mode`
    /// is [`SendMode`](crate::mode::SendMode) and `R::Sleep` is `Send` (such
    /// as `TokioRuntime` and `SmolRuntime`), and is `!Send` when `R::Mode` is
    /// [`LocalMode`](crate::mode::LocalMode) (such as `CompioRuntime`).
    pub fn drive<R: RuntimeCompletion>(self) -> ResolvePlanFuture<R> {
        ResolvePlanFuture {
            clock: None,
            deadline: None,
            timer: None,
            fallbacks: Vec::new(),
            filter_family: None,
            protected: ProtectedDnsTracker::default(),
            state: ResolveState::Plan(self.kind),
        }
    }
}

#[cfg(feature = "rustls")]
fn resolve_plan_is_pre_query_protected(kind: &ResolvePlanKind) -> bool {
    match kind {
        #[cfg(feature = "dns")]
        ResolvePlanKind::SansIo { state, request } => state.is_resolve_pre_query_protected(request),
        ResolvePlanKind::WithTimeout { inner, .. } => resolve_plan_is_pre_query_protected(inner),
        ResolvePlanKind::Fallback {
            primary,
            fallback,
            request,
        } => {
            let token = super::RESOLVE_INTERNAL_TOKEN;
            primary
                .__is_resolve_pre_query_protected(request, token)
                .or_else(|| fallback.__is_resolve_pre_query_protected(request, token))
                .unwrap_or(false)
        }
        ResolvePlanKind::Delegate { resolver, request } => resolver
            .__is_resolve_pre_query_protected(request, super::RESOLVE_INTERNAL_TOKEN)
            .unwrap_or(false),
        ResolvePlanKind::Ready(_) | ResolvePlanKind::Async(_) => false,
    }
}

#[cfg(feature = "rustls")]
fn resolve_state_is_pre_query_protected<M: ExecutionMode>(state: &ResolveState<M>) -> bool {
    match state {
        ResolveState::Plan(kind) => resolve_plan_is_pre_query_protected(kind),
        ResolveState::Future(_) | ResolveState::Done => false,
    }
}

#[cfg(feature = "rustls")]
fn service_binding_plan_is_pre_query_protected(kind: &ServiceBindingPlanKind) -> bool {
    match kind {
        #[cfg(feature = "dns")]
        ServiceBindingPlanKind::SansIo { state, query } => {
            state.is_service_binding_pre_query_protected(query)
        }
        ServiceBindingPlanKind::WithTimeout { inner, .. } => {
            service_binding_plan_is_pre_query_protected(inner)
        }
        ServiceBindingPlanKind::Fallback {
            primary,
            fallback,
            query,
        } => {
            let token = super::RESOLVE_INTERNAL_TOKEN;
            primary
                .__is_service_binding_pre_query_protected(query, token)
                .or_else(|| fallback.__is_service_binding_pre_query_protected(query, token))
                .unwrap_or(false)
        }
        ServiceBindingPlanKind::Delegate { resolver, query } => resolver
            .__is_service_binding_pre_query_protected(query, super::RESOLVE_INTERNAL_TOKEN)
            .unwrap_or(false),
        ServiceBindingPlanKind::Unsupported
        | ServiceBindingPlanKind::Ready(_)
        | ServiceBindingPlanKind::Async(_) => false,
    }
}

#[cfg(feature = "rustls")]
fn service_binding_state_is_pre_query_protected<M: ExecutionMode>(
    state: &ServiceBindingState<M>,
) -> bool {
    match state {
        ServiceBindingState::Plan(kind) => service_binding_plan_is_pre_query_protected(kind),
        ServiceBindingState::Future(_) | ServiceBindingState::Done => false,
    }
}

#[cfg(feature = "rustls")]
fn is_protected_fail_closed_error(error: &AioductError) -> bool {
    let inner = error.unwrap_context();
    #[cfg(any(
        all(feature = "dns", not(target_arch = "wasm32")),
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    let dns_fatal = inner
        .dns()
        .is_some_and(|dns| dns.is_fatal_service_binding_error(true));
    #[cfg(not(any(
        all(feature = "dns", not(target_arch = "wasm32")),
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    )))]
    let dns_fatal = false;
    inner.is_timeout() || dns_fatal
}

#[derive(Default)]
struct ProtectedDnsTracker {
    #[cfg(feature = "rustls")]
    current: Option<Arc<AtomicBool>>,
    #[cfg(feature = "rustls")]
    any_protected_failure: bool,
    #[cfg(feature = "rustls")]
    preserved_protected_error: Option<AioductError>,
}

impl ProtectedDnsTracker {
    #[cfg(feature = "dns")]
    fn begin_sans_io(&mut self, initial_protected: bool) -> Option<Arc<AtomicBool>> {
        #[cfg(feature = "rustls")]
        {
            let flag = Arc::new(AtomicBool::new(initial_protected));
            self.current = Some(Arc::clone(&flag));
            Some(flag)
        }
        #[cfg(not(feature = "rustls"))]
        {
            let _ = initial_protected;
            None
        }
    }

    #[cfg(feature = "rustls")]
    fn current_protected(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    #[cfg(feature = "rustls")]
    fn record_pre_query_timeout(&mut self, protected: bool) {
        if protected {
            self.any_protected_failure = true;
            if self.preserved_protected_error.is_none() {
                self.preserved_protected_error = Some(AioductError::Timeout);
            }
        }
    }

    fn record_timeout_and_reset(&mut self) {
        #[cfg(feature = "rustls")]
        {
            if self.current_protected() {
                self.any_protected_failure = true;
                if self.preserved_protected_error.is_none() {
                    self.preserved_protected_error = Some(AioductError::Timeout);
                }
            }
            self.current = None;
        }
    }

    fn record_error_and_reset(&mut self, error: &AioductError) {
        #[cfg(feature = "rustls")]
        {
            if !matches!(error.unwrap_context(), AioductError::Unsupported(_))
                && self.current_protected()
                && is_protected_fail_closed_error(error)
            {
                self.any_protected_failure = true;
                if self.preserved_protected_error.is_none() {
                    self.preserved_protected_error = Some(error.clone());
                }
            }
            self.current = None;
        }
        #[cfg(not(feature = "rustls"))]
        let _ = error;
    }

    fn reset_current(&mut self) {
        #[cfg(feature = "rustls")]
        {
            self.current = None;
        }
    }

    fn clear_failures(&mut self) {
        #[cfg(feature = "rustls")]
        {
            self.any_protected_failure = false;
            self.preserved_protected_error = None;
        }
    }

    fn prefer_protected_error(&mut self, final_err: AioductError) -> AioductError {
        #[cfg(feature = "rustls")]
        {
            if self.current_protected() && is_protected_fail_closed_error(&final_err) {
                return final_err;
            }
            if let Some(prior) = self.preserved_protected_error.take() {
                return prior;
            }
        }
        final_err
    }

    fn take_preserved_protected_error(&mut self) -> Option<AioductError> {
        #[cfg(feature = "rustls")]
        {
            self.preserved_protected_error.take()
        }
        #[cfg(not(feature = "rustls"))]
        {
            None
        }
    }

    #[cfg(feature = "rustls")]
    fn was_protected(&self) -> bool {
        self.any_protected_failure || self.current_protected()
    }
}

struct PendingFallback {
    resolver: Arc<dyn Resolve>,
    request: ResolveRequest,
    restore_deadline: Option<MonoTime>,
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
        clock: Option<MonoClock>,
        deadline: Option<MonoTime>,
        #[pin]
        timer: Option<SleepUntilMono<R>>,
        fallbacks: Vec<PendingFallback>,
        filter_family: Option<AddressFamily>,
        protected: ProtectedDnsTracker,
        state: ResolveState<R::Mode>,
    }
}

#[cfg(feature = "rustls")]
impl<R: RuntimeCompletion> ResolvePlanFuture<R> {
    /// Return `true` when the active, pre-query, or previously failed DNS
    /// exchange for this lookup used cryptographically protected DNS
    /// (`trust_ad`, DoT, DoH, or DoQ) per RFC 9460 §3.1.
    pub(crate) fn was_cryptographically_protected(self: Pin<&Self>) -> bool {
        let this = self.get_ref();
        this.protected.was_protected() || resolve_state_is_pre_query_protected(&this.state)
    }
}

impl<R: RuntimeCompletion> ResolvePlanFutureProj<'_, R> {
    fn expire_or_fallback(&mut self) -> Option<Result<Vec<SocketAddr>, AioductError>> {
        #[cfg(feature = "rustls")]
        self.protected
            .record_pre_query_timeout(resolve_state_is_pre_query_protected(self.state));
        let now = self.clock.map(MonoClock::now);
        while let Some(pending) = self.fallbacks.pop() {
            if pending
                .restore_deadline
                .is_none_or(|outer| now.is_none_or(|now| now < outer))
            {
                self.protected.record_timeout_and_reset();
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
        self.protected.record_timeout_and_reset();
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
                    self.protected.clear_failures();
                    *self.state = ResolveState::Done;
                    return Some(Ok(filtered));
                }
                result = Ok(filtered);
            }
            if let Some(pending) = self.fallbacks.pop() {
                match &result {
                    Err(err) => self.protected.record_error_and_reset(err),
                    Ok(_) => self.protected.reset_current(),
                }
                if let (Some(clock), Some(outer)) = (*self.clock, pending.restore_deadline)
                    && clock.now() >= outer
                {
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
        let result = match result {
            Ok(addrs) if addrs.is_empty() => {
                if let Some(prior) = self.protected.take_preserved_protected_error() {
                    Err(prior)
                } else {
                    self.protected.clear_failures();
                    Ok(addrs)
                }
            }
            Ok(addrs) => {
                self.protected.clear_failures();
                Ok(addrs)
            }
            Err(err) => Err(self.protected.prefer_protected_error(err)),
        };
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
            if let (Some(clock), Some(end)) = (*this.clock, *this.deadline)
                && clock.now() >= end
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
                                #[cfg(feature = "rustls")]
                                let initial_protected =
                                    state.is_resolve_pre_query_protected(&request);
                                #[cfg(not(feature = "rustls"))]
                                let initial_protected = false;
                                let flag = this.protected.begin_sans_io(initial_protected);
                                request.timeout = remaining_timeout(
                                    request.timeout,
                                    this.clock.zip(*this.deadline),
                                );
                                *this.state = ResolveState::Future(
                                    crate::dns::driver::drive_resolve::<R>(state, request, flag),
                                );
                            }
                            ResolvePlanKind::Delegate {
                                resolver,
                                mut request,
                            } => {
                                request.timeout = remaining_timeout(
                                    request.timeout,
                                    this.clock.zip(*this.deadline),
                                );
                                let next = resolver.resolve(request).kind;
                                *this.state = ResolveState::Plan(next);
                            }
                            ResolvePlanKind::WithTimeout { timeout, inner } => {
                                if timeout.is_zero() {
                                    *this.state = ResolveState::Plan(*inner);
                                    if let Some(outcome) = this.expire_or_fallback() {
                                        return Poll::Ready(outcome);
                                    }
                                    continue;
                                }
                                let clock =
                                    *this.clock.get_or_insert_with(MonoClock::for_runtime::<R>);
                                if let Some(inner_end) = clock.now().checked_add(timeout) {
                                    narrow_outer_deadline(
                                        this.deadline,
                                        this.timer.as_mut(),
                                        inner_end,
                                    );
                                }
                                *this.state = ResolveState::Plan(*inner);
                            }
                            ResolvePlanKind::Fallback {
                                primary,
                                fallback,
                                mut request,
                            } => {
                                request.timeout = remaining_timeout(
                                    request.timeout,
                                    this.clock.zip(*this.deadline),
                                );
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
                        if let (Some(clock), Some(end)) = (*this.clock, *this.deadline)
                            && clock.now() >= end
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
                        if poll_active_timer(
                            this.clock.zip(*this.deadline),
                            this.timer.as_mut(),
                            cx,
                        ) {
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
    Unsupported,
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
    WithTimeout {
        timeout: Duration,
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
        Self {
            kind: ServiceBindingPlanKind::Unsupported,
        }
    }

    /// Resolve any lazy `Delegate` wrapper layers and return `None` when this
    /// plan is known synchronously to produce no service-binding data
    /// (`Unsupported`, already-ready empty answer, or a delegate that does not
    /// support service binding), allowing `HttpEngine` to bypass timer/observer
    /// setup and allocations without calling any delegate twice.
    ///
    /// Delegates advertising `__supports_service_binding() == true` are peeled
    /// synchronously even when `min_timeout == Some(Duration::ZERO)` so custom
    /// `Resolve` implementations inheriting default
    /// `ServiceBindingPlan::unsupported()` and nested `StaticResolver`
    /// overrides still take the zero-observer no-op fast path. Queries with an
    /// invalid RFC 9460 §9 scheme are not short-circuited on
    /// `!__supports_service_binding` so `InvalidConfig` is preserved.
    #[cfg(feature = "rustls")]
    pub(crate) fn into_client_plan(self) -> Option<Self> {
        const MAX_DELEGATE_DEPTH: usize = 32;

        let mut min_timeout: Option<Duration> = None;
        let mut kind = self.kind;
        let mut delegates_peeled = 0;

        loop {
            match kind {
                ServiceBindingPlanKind::Unsupported => return None,
                ServiceBindingPlanKind::Ready(Ok(ref answer)) if answer.is_empty() => return None,
                ServiceBindingPlanKind::Ready(Err(ref err))
                    if matches!(err.unwrap_context(), AioductError::Unsupported(_)) =>
                {
                    return None;
                }
                ServiceBindingPlanKind::WithTimeout { timeout, inner } => {
                    min_timeout = Some(min_timeout.map_or(timeout, |cur| cur.min(timeout)));
                    kind = *inner;
                }
                ServiceBindingPlanKind::Delegate { resolver, query } => {
                    if query.scheme.validate().is_ok()
                        && !resolver.__supports_service_binding(super::RESOLVE_INTERNAL_TOKEN)
                    {
                        return None;
                    }
                    if delegates_peeled >= MAX_DELEGATE_DEPTH {
                        kind = ServiceBindingPlanKind::Delegate { resolver, query };
                        break;
                    }
                    delegates_peeled += 1;
                    let mut delegated = query;
                    if let Some(outer) = min_timeout {
                        delegated.timeout =
                            Some(delegated.timeout.map_or(outer, |inner| inner.min(outer)));
                    }
                    kind = resolver.resolve_service_binding(delegated).kind;
                }
                other => {
                    kind = other;
                    break;
                }
            }
        }

        // Fold positive outer timeouts into `SansIo` so `drive_service_binding`
        // enforces the narrowed budget directly without a redundant outer timer.
        // Keep `WithTimeout(Duration::ZERO)` so zero-timeout queries fail
        // immediately without allocating or reading `R::now()`.
        #[cfg(feature = "dns")]
        if let ServiceBindingPlanKind::SansIo { query, .. } = &mut kind
            && let Some(outer) = min_timeout
            && !outer.is_zero()
        {
            query.timeout = Some(query.timeout.map_or(outer, |inner| inner.min(outer)));
            return Some(Self { kind });
        }

        Some(Self { kind }.with_timeout(min_timeout))
    }

    /// Bound execution of this plan by a relative timeout anchored on first poll.
    ///
    /// Passing `None` leaves the plan unchanged (preserving any inner timeout).
    /// Passing `Some(Duration::ZERO)` expires immediately on first poll, even
    /// for already-ready plans. Nested `with_timeout` calls narrow execution to
    /// whichever deadline elapses first.
    pub fn with_timeout(self, timeout: Option<Duration>) -> Self {
        match timeout {
            Some(timeout) => Self {
                kind: ServiceBindingPlanKind::WithTimeout {
                    timeout,
                    inner: Box::new(self.kind),
                },
            },
            None => self,
        }
    }

    pub(super) fn delegate(resolver: Arc<dyn Resolve>, query: ServiceBindingQuery) -> Self {
        let timeout = query.timeout;
        Self {
            kind: ServiceBindingPlanKind::Delegate { resolver, query },
        }
        .with_timeout(timeout)
    }

    #[cfg(feature = "dns")]
    pub(crate) fn sans_io(
        state: Arc<crate::dns::resolver::DnsResolverState>,
        query: ServiceBindingQuery,
    ) -> Self {
        // `drive_service_binding` enforces `query.timeout` natively via the
        // driver's single monotonic timer; any outer `.with_timeout(...)`
        // narrows `query.timeout` in `ServiceBindingPlanFuture::poll`.
        Self {
            kind: ServiceBindingPlanKind::SansIo { state, query },
        }
    }

    pub(super) fn fallback(
        primary: Arc<dyn Resolve>,
        fallback: Arc<dyn Resolve>,
        query: ServiceBindingQuery,
    ) -> Self {
        let timeout = query.timeout;
        Self {
            kind: ServiceBindingPlanKind::Fallback {
                primary,
                fallback,
                query,
            },
        }
        .with_timeout(timeout)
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
            clock: None,
            deadline: None,
            timer: None,
            fallbacks: Vec::new(),
            preserved_error: None,
            protected: ProtectedDnsTracker::default(),
            state: ServiceBindingState::Plan(self.kind),
        }
    }
}

struct PendingServiceBindingFallback {
    resolver: Arc<dyn Resolve>,
    query: ServiceBindingQuery,
    restore_deadline: Option<MonoTime>,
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
        clock: Option<MonoClock>,
        deadline: Option<MonoTime>,
        #[pin]
        timer: Option<SleepUntilMono<R>>,
        fallbacks: Vec<PendingServiceBindingFallback>,
        preserved_error: Option<AioductError>,
        protected: ProtectedDnsTracker,
        state: ServiceBindingState<R::Mode>,
    }
}

#[cfg(feature = "rustls")]
impl<R: RuntimeCompletion> ServiceBindingPlanFuture<R> {
    /// Return `true` when the active, pre-query, or previously failed DNS
    /// exchange for this plan used cryptographically protected DNS
    /// (`trust_ad`, DoT, DoH, or DoQ) per RFC 9460 §3.1.
    pub(crate) fn was_cryptographically_protected(self: Pin<&Self>) -> bool {
        let this = self.get_ref();
        this.protected.was_protected() || service_binding_state_is_pre_query_protected(&this.state)
    }
}

impl<R: RuntimeCompletion> ServiceBindingPlanFutureProj<'_, R> {
    fn expire_or_fallback(&mut self) -> Option<Result<ServiceBindingAnswer, AioductError>> {
        #[cfg(feature = "rustls")]
        self.protected
            .record_pre_query_timeout(service_binding_state_is_pre_query_protected(self.state));
        let now = self.clock.map(MonoClock::now);
        while let Some(pending) = self.fallbacks.pop() {
            if pending
                .restore_deadline
                .is_none_or(|outer| now.is_none_or(|now| now < outer))
            {
                self.protected.record_timeout_and_reset();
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
        self.protected.record_timeout_and_reset();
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
            Ok(answer) if answer.is_empty() => {
                self.fallbacks.clear();
                *self.deadline = None;
                self.timer.set(None);
                *self.preserved_error = None;
                *self.state = ServiceBindingState::Done;
                if let Some(prior) = self.protected.take_preserved_protected_error() {
                    Some(Err(prior))
                } else {
                    self.protected.clear_failures();
                    Some(Ok(answer))
                }
            }
            Ok(answer) => {
                self.fallbacks.clear();
                *self.deadline = None;
                self.timer.set(None);
                *self.preserved_error = None;
                self.protected.clear_failures();
                *self.state = ServiceBindingState::Done;
                Some(Ok(answer))
            }
            Err(err) => {
                if let Some(pending) = self.fallbacks.pop() {
                    self.protected.record_error_and_reset(&err);
                    if let (Some(clock), Some(outer)) = (*self.clock, pending.restore_deadline)
                        && clock.now() >= outer
                    {
                        return self.expire_or_fallback();
                    }
                    if !matches!(err.unwrap_context(), AioductError::Unsupported(_)) {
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
                    (err, Some(prior))
                        if matches!(err.unwrap_context(), AioductError::Unsupported(_)) =>
                    {
                        prior
                    }
                    (err, _) => err,
                };
                let final_err = self.protected.prefer_protected_error(final_err);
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
            if let (Some(clock), Some(end)) = (*this.clock, *this.deadline)
                && clock.now() >= end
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
                            ServiceBindingPlanKind::Unsupported => {
                                let err = AioductError::Unsupported(
                                    "resolver does not support SVCB/HTTPS service-binding queries"
                                        .to_owned(),
                                );
                                if let Some(outcome) = this.finish_branch(Err(err)) {
                                    return Poll::Ready(outcome);
                                }
                            }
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
                                #[cfg(feature = "rustls")]
                                let initial_protected =
                                    state.is_service_binding_pre_query_protected(&query);
                                #[cfg(not(feature = "rustls"))]
                                let initial_protected = false;
                                let flag = this.protected.begin_sans_io(initial_protected);
                                query.timeout = remaining_timeout(
                                    query.timeout,
                                    this.clock.zip(*this.deadline),
                                );
                                *this.state = ServiceBindingState::Future(
                                    crate::dns::driver::drive_service_binding::<R>(
                                        state, query, flag,
                                    ),
                                );
                            }
                            ServiceBindingPlanKind::Delegate {
                                resolver,
                                mut query,
                            } => {
                                query.timeout = remaining_timeout(
                                    query.timeout,
                                    this.clock.zip(*this.deadline),
                                );
                                let next = resolver.resolve_service_binding(query).kind;
                                *this.state = ServiceBindingState::Plan(next);
                            }
                            ServiceBindingPlanKind::WithTimeout { timeout, inner } => {
                                if timeout.is_zero() {
                                    *this.state = ServiceBindingState::Plan(*inner);
                                    if let Some(outcome) = this.expire_or_fallback() {
                                        return Poll::Ready(outcome);
                                    }
                                    continue;
                                }
                                let clock =
                                    *this.clock.get_or_insert_with(MonoClock::for_runtime::<R>);
                                if let Some(inner_end) = clock.now().checked_add(timeout) {
                                    narrow_outer_deadline(
                                        this.deadline,
                                        this.timer.as_mut(),
                                        inner_end,
                                    );
                                }
                                *this.state = ServiceBindingState::Plan(*inner);
                            }
                            ServiceBindingPlanKind::Fallback {
                                primary,
                                fallback,
                                mut query,
                            } => {
                                query.timeout = remaining_timeout(
                                    query.timeout,
                                    this.clock.zip(*this.deadline),
                                );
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
                        if let (Some(clock), Some(end)) = (*this.clock, *this.deadline)
                            && clock.now() >= end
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
                        if poll_active_timer(
                            this.clock.zip(*this.deadline),
                            this.timer.as_mut(),
                            cx,
                        ) {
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
    deadline: &mut Option<MonoTime>,
    mut timer: Pin<&mut Option<SleepUntilMono<R>>>,
    inner_deadline: MonoTime,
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
    deadline: Option<(MonoClock, MonoTime)>,
    mut timer: Pin<&mut Option<SleepUntilMono<R>>>,
    cx: &mut Context<'_>,
) -> bool {
    let Some((clock, end)) = deadline else {
        return false;
    };
    if timer.is_none() {
        timer.set(Some(clock.sleep_until::<R>(end)));
    }
    timer
        .as_mut()
        .as_pin_mut()
        .is_some_and(|sleep| sleep.poll(cx).is_ready())
}

pub(super) fn remaining_timeout(
    existing: Option<Duration>,
    outer: Option<(MonoClock, MonoTime)>,
) -> Option<Duration> {
    let outer_remaining = outer.map(|(clock, end)| end.saturating_duration_since(clock.now()));
    match (existing, outer_remaining) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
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
    #[cfg(feature = "dns")]
    SansIo {
        state: Arc<crate::dns::resolver::DnsResolverState>,
        query: EndpointQuery,
    },
    Delegate {
        resolver: Arc<dyn Resolve>,
        query: EndpointQuery,
    },
    WithTimeout {
        timeout: Duration,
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

    /// Bound execution of this plan by a relative timeout anchored on first poll.
    ///
    /// Passing `None` leaves the plan unchanged (preserving any inner timeout).
    /// Passing `Some(Duration::ZERO)` expires immediately on first poll, even
    /// for already-ready streams. Nested `with_timeout` calls narrow execution
    /// to whichever deadline elapses first. If the timeout elapses after at
    /// least one answer has already been delivered, the stream terminates
    /// cleanly (`None`) without yielding [`AioductError::Timeout`].
    pub fn with_timeout(self, timeout: Option<Duration>) -> Self {
        match timeout {
            Some(timeout) => Self {
                kind: EndpointPlanKind::WithTimeout {
                    timeout,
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
        // `drive_endpoints` enforces `query.timeout` natively via the driver's
        // single monotonic timer; any outer `.with_timeout(...)` narrows
        // `query.timeout` inside `EndpointStream::materialize`.
        Self {
            kind: EndpointPlanKind::SansIo { state, query },
        }
    }

    pub(super) fn delegate(resolver: Arc<dyn Resolve>, query: EndpointQuery) -> Self {
        let timeout = query.timeout;
        Self {
            kind: EndpointPlanKind::Delegate { resolver, query },
        }
        .with_timeout(timeout)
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
        let timeout = query.timeout;
        Self {
            kind: EndpointPlanKind::Fallback {
                primary,
                fallback,
                query,
            },
        }
        .with_timeout(timeout)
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

struct LazyEndpointPlan {
    kind: EndpointPlanKind,
    outer_deadline: Option<(MonoClock, MonoTime)>,
}

// Keep the feature-gated `ClientScoped` branch outside `pin_project!` because
// `pin-project-lite` does not support `#[cfg]` on individual enum variants.
enum EndpointStreamInner<R: RuntimeCompletion> {
    Lazy(Option<Box<LazyEndpointPlan>>),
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
        WithDeadline {
            #[pin]
            limited: LimitedStream<R, EndpointStream<R>>,
        },
        Fallback {
            #[pin]
            fallback: SelectAnswers<R>,
        },
    }
}

impl<R: RuntimeCompletion> EndpointStream<R> {
    pub(super) fn new(kind: EndpointPlanKind) -> Self {
        Self::new_with_deadline(kind, None)
    }

    /// Creates a lazy endpoint stream carrying `outer_deadline`, which is
    /// `Some((clock, end))` if and only if an enclosing `LimitedStream` is
    /// already actively enforcing deadline `end` on `clock`.
    pub(super) fn new_with_deadline(
        kind: EndpointPlanKind,
        outer_deadline: Option<(MonoClock, MonoTime)>,
    ) -> Self {
        Self {
            inner: EndpointStreamInner::Lazy(Some(Box::new(LazyEndpointPlan {
                kind,
                outer_deadline,
            }))),
        }
    }

    fn materialize(
        mut kind: EndpointPlanKind,
        outer_deadline: Option<(MonoClock, MonoTime)>,
    ) -> EndpointStreamInner<R> {
        loop {
            match kind {
                EndpointPlanKind::Stream(answers) => {
                    return EndpointStreamInner::Node(Box::pin(EndpointStreamNode::Stream {
                        answers: R::Mode::lift_send_answers(answers),
                    }));
                }
                #[cfg(feature = "dns")]
                EndpointPlanKind::SansIo { state, mut query } => {
                    query.timeout = remaining_timeout(query.timeout, outer_deadline);
                    return EndpointStreamInner::Node(Box::pin(EndpointStreamNode::Stream {
                        answers: crate::dns::driver::drive_endpoints::<R>(state, query),
                    }));
                }
                EndpointPlanKind::Delegate {
                    resolver,
                    mut query,
                } => {
                    query.timeout = remaining_timeout(query.timeout, outer_deadline);
                    kind = resolver.resolve_endpoints(query).kind;
                }
                EndpointPlanKind::WithTimeout { timeout, inner } => {
                    if timeout.is_zero() {
                        return EndpointStreamInner::Node(Box::pin(EndpointStreamNode::Stream {
                            answers: R::Mode::lift_send_answers(Box::pin(stream::once(async {
                                Err(AioductError::Timeout)
                            }))),
                        }));
                    }
                    let clock = outer_deadline
                        .map(|(clock, _)| clock)
                        .unwrap_or_else(MonoClock::for_runtime::<R>);
                    let Some(end) = clock.now().checked_add(timeout) else {
                        kind = *inner;
                        continue;
                    };
                    if outer_deadline.is_some_and(|(_, outer_end)| outer_end <= end) {
                        kind = *inner;
                        continue;
                    }
                    return EndpointStreamInner::Node(Box::pin(EndpointStreamNode::WithDeadline {
                        limited: LimitedStream::new(
                            clock,
                            end,
                            Self::new_with_deadline(*inner, Some((clock, end))),
                        ),
                    }));
                }
                #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
                EndpointPlanKind::ClientScoped {
                    client,
                    inner,
                    query,
                } => {
                    return EndpointStreamInner::ClientScoped(Box::pin(ClientScopedStream::new(
                        client,
                        inner,
                        query,
                        outer_deadline,
                    )));
                }
                EndpointPlanKind::Fallback {
                    primary,
                    fallback,
                    query,
                } => {
                    // `EndpointPlan::fallback` wraps any `query.timeout` in an
                    // outer `WithTimeout` so `LimitedStream` enforces reachable
                    // deadlines before materializing `Fallback`.
                    if let Some(timeout) = query.timeout {
                        debug_assert!(
                            outer_deadline.is_some()
                                || MonoClock::for_runtime::<R>()
                                    .now()
                                    .checked_add(timeout)
                                    .is_none()
                        );
                    }
                    return EndpointStreamInner::Node(Box::pin(EndpointStreamNode::Fallback {
                        fallback: SelectAnswers::new(primary, fallback, query, outer_deadline),
                    }));
                }
            }
        }
    }
}

impl<R: RuntimeCompletion> Stream for EndpointStream<R> {
    type Item = Result<EndpointAnswer, AioductError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let EndpointStreamInner::Lazy(lazy) = &mut self.inner {
            let Some(lazy) = lazy.take() else {
                return Poll::Ready(None);
            };
            self.inner = Self::materialize(lazy.kind, lazy.outer_deadline);
        }
        match &mut self.inner {
            EndpointStreamInner::Lazy(_) => Poll::Ready(None),
            EndpointStreamInner::Node(node) => match node.as_mut().project() {
                EndpointStreamNodeProj::Stream { answers } => Pin::new(answers).poll_next(cx),
                EndpointStreamNodeProj::WithDeadline { limited } => limited.poll_next(cx),
                EndpointStreamNodeProj::Fallback { fallback } => fallback.poll_next(cx),
            },
            #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
            EndpointStreamInner::ClientScoped(scoped) => scoped.as_mut().poll_next(cx),
        }
    }
}

#[cfg(test)]
pub(crate) struct TestSleep(super::time::SegmentedAsyncIoSleep);

#[cfg(test)]
impl Future for TestSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

#[cfg(test)]
pub(crate) struct TestRuntime;

#[cfg(test)]
impl RuntimeCompletion for TestRuntime {
    type Mode = crate::mode::SendMode;
    type Sleep = TestSleep;

    fn now() -> MonoTime {
        MonoClock::system().now()
    }

    fn system_time() -> std::time::SystemTime {
        std::time::SystemTime::now()
    }

    fn sleep(duration: std::time::Duration) -> Self::Sleep {
        TestSleep(super::time::SegmentedAsyncIoSleep::after(duration))
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        TestSleep(super::time::SegmentedAsyncIoSleep::until_mono(deadline))
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        Ok(smol::block_on(future))
    }
}
