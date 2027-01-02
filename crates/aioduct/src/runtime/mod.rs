pub(crate) mod endpoint_resolution;
pub(crate) mod executor;
#[cfg(test)]
pub(crate) mod fake;
mod fallback_resolver;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod fuzz_shim;
pub(crate) mod hyper_io;
pub(crate) mod resolve_plan;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
pub(crate) mod system_resolver;
pub(crate) mod task_group;
#[cfg(any(test, feature = "tokio", feature = "smol"))]
pub(crate) mod tcp_transport;
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod test_runtime;
pub(crate) mod time;
mod traits;
pub(crate) mod transport;
pub use transport::TransportLifetime;

pub use crate::core::time::MonoTime;
pub use endpoint_resolution::{
    EndpointAnswer, EndpointAnswers, EndpointFamilies, EndpointOutcome, EndpointQuery,
    EndpointScope, EndpointSelection, EndpointView,
};
pub use fallback_resolver::FallbackResolver;
pub use resolve_plan::{
    EndpointPlan, EndpointPlanStream, ResolvePlan, ResolvePlanFuture, ResolveRequest,
    ServiceBindingAnswer, ServiceBindingPlan, ServiceBindingPlanFuture, ServiceBindingQuery,
    ServiceBindingScheme, ServiceEndpoint,
};
pub(crate) use resolve_plan::{
    LocalEndpointAnswers, LocalResolveFuture, LocalServiceBindingFuture, SendResolveFuture,
    SendServiceBindingFuture,
};
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
pub use system_resolver::SystemResolver;
pub use traits::{
    BlockingRuntime, ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll,
    SocketConfig,
};

use std::collections::HashMap;
use std::future::{Future, ready};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use futures_util::stream;

use self::endpoint_resolution::static_list_answers;
use crate::AioductError;

/// Crate-internal token passed to `#[doc(hidden)]` [`Resolve`] capability
/// hooks.
///
/// The private field prevents external callers from constructing the token; the
/// associated `#[doc(hidden)]` trait methods are crate-internal implementation
/// details excluded from SemVer guarantees.
#[cfg(feature = "rustls")]
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct ResolveInternalToken(());

#[cfg(feature = "rustls")]
pub(crate) const RESOLVE_INTERNAL_TOKEN: ResolveInternalToken = ResolveInternalToken(());

/// DNS resolver trait shared across all native runtimes (`tokio`, `smol`, `compio`).
///
/// Implement [`Resolve::resolve`] to override a runtime's default hostname
/// resolution. Return [`ResolvePlan::ready`] or [`ResolvePlan::from_future`]
/// for custom resolvers.
///
/// Built-in combinators ([`StaticResolver`], [`FallbackResolver`]) and the
/// built-in DNS resolver (`DnsResolver`) preserve plan structure inside
/// [`ResolvePlan`], [`EndpointPlan`], and [`ServiceBindingPlan`], allowing both
/// `Send` (`tokio`, `smol`) and completion-based (`compio`) engines to drive
/// resolution natively without a separate local resolver trait.
pub trait Resolve: Send + Sync + 'static {
    /// Plan an ordinary hostname lookup for `request`.
    ///
    /// Resolvers should honor [`ResolveRequest::address_family`] and
    /// [`ResolveRequest::timeout`] when possible; the HTTP client also
    /// enforces its configured address-family preference and request/connect
    /// deadlines.
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan;

    /// Plan an endpoint discovery lookup for `query`.
    ///
    /// Implementations that only provide addresses through [`Resolve::resolve`]
    /// yield [`AioductError::Unsupported`] here by default. Opt in by supplying
    /// a complete address set for each reported scope and family. Keep the
    /// coverage in [`EndpointScope`] stable across partial refreshes. Honor
    /// [`EndpointSelection::Pinned`] and carry [`EndpointQuery::timeout`]
    /// through nested queries.
    ///
    /// # Errors
    ///
    /// - Yields `Err(AioductError::Timeout)` and terminates if
    ///   [`EndpointQuery::timeout`] elapses before any answer is delivered.
    ///   Once at least one answer has been delivered, expiry terminates the
    ///   stream without an error.
    /// - Yields an outer `Err` for unscoped lookup failures (such as I/O
    ///   errors, unavailable pinned scopes, or OS lookups that leave no
    ///   matching addresses after family filtering).
    /// - Reports failures attributable to a known scope and family as
    ///   `Ok(EndpointAnswer { outcome: EndpointOutcome::Failed(_), .. })`.
    fn resolve_endpoints(&self, _query: EndpointQuery) -> EndpointPlan {
        EndpointPlan::unsupported()
    }

    /// Plan an RFC 9460 SVCB or HTTPS service-binding lookup for `query`.
    ///
    /// `HttpEngine` consults this automatically on direct `https://` requests
    /// when `https_service_binding` is enabled (the default) and the `rustls`
    /// feature is active. Resolvers should honor
    /// [`ServiceBindingQuery::timeout`] when possible; built-in `DnsResolver`
    /// and combinators ([`StaticResolver`], [`FallbackResolver`]) preserve
    /// plan structure across all [`RuntimeCompletion`] runtimes via
    /// [`ServiceBindingPlan::drive`].
    ///
    /// # Errors
    ///
    /// - Implementations that do not support SVCB / HTTPS queries (such as OS
    ///   `getaddrinfo`-backed resolvers) yield [`AioductError::Unsupported`]
    ///   here by default.
    /// - Yields [`AioductError::Timeout`] if [`ServiceBindingQuery::timeout`]
    ///   (or an enclosing [`ServiceBindingPlan::with_timeout`]) elapses before
    ///   resolution completes.
    fn resolve_service_binding(&self, _query: ServiceBindingQuery) -> ServiceBindingPlan {
        ServiceBindingPlan::unsupported()
    }

    /// Return `true` when this resolver may produce non-`Unsupported`
    /// service-binding answers; `false` allows `HttpEngine` to short-circuit
    /// `HTTPS` queries with zero allocation or observer noise.
    #[cfg(feature = "rustls")]
    #[doc(hidden)]
    fn __supports_service_binding(&self, _token: ResolveInternalToken) -> bool {
        true
    }

    /// Return `Some(true)` if this resolver handles `request` on a
    /// cryptographically protected pre-query route, `Some(false)` if it
    /// handles `request` locally/unprotected, or `None` if it delegates to a
    /// fallback resolver.
    #[cfg(feature = "rustls")]
    #[doc(hidden)]
    fn __is_resolve_pre_query_protected(
        &self,
        _request: &ResolveRequest,
        _token: ResolveInternalToken,
    ) -> Option<bool> {
        Some(false)
    }

    /// Return `Some(true)` if this resolver handles `query` on a
    /// cryptographically protected pre-query route, `Some(false)` if it
    /// handles `query` locally/unprotected, or `None` if it does not handle
    /// service-binding queries (e.g. falls back to a secondary resolver).
    #[cfg(feature = "rustls")]
    #[doc(hidden)]
    fn __is_service_binding_pre_query_protected(
        &self,
        _query: &ServiceBindingQuery,
        _token: ResolveInternalToken,
    ) -> Option<bool> {
        None
    }

    /// Return `true` when non-SVCB resolution of `origin_host` tries
    /// `dns_target` as its first lookup candidate (i.e. search-list expansion
    /// does not prepend a different candidate ahead of `dns_target`).
    #[cfg(feature = "rustls")]
    #[doc(hidden)]
    fn __origin_resolves_directly(
        &self,
        _origin_host: &str,
        _dns_target: &str,
        _token: ResolveInternalToken,
    ) -> bool {
        true
    }
}

impl<F, Fut> Resolve for F
where
    F: Fn(ResolveRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Vec<SocketAddr>, AioductError>> + Send + 'static,
{
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        let timeout = request.timeout;
        ResolvePlan::from_future((self)(request)).with_timeout(timeout)
    }

    #[cfg(feature = "rustls")]
    fn __supports_service_binding(&self, _token: ResolveInternalToken) -> bool {
        false
    }
}

/// A resolver that maps specific hostnames to fixed socket addresses,
/// falling back to an inner resolver for unmatched hosts.
///
/// Hostname matching is ASCII case-insensitive and ignores a single trailing
/// DNS root dot (`.`). For [`Resolve::resolve_service_binding`], matched
/// hostnames return an empty [`ServiceBindingAnswer`] without consulting the
/// fallback so pinned hosts stay on their static addresses.
pub struct StaticResolver {
    overrides: HashMap<String, Vec<SocketAddr>>,
    fallback: Option<Arc<dyn Resolve>>,
}

impl StaticResolver {
    /// Create a new resolver that delegates to the given fallback for
    /// hostnames without a static override.
    pub fn new(fallback: Option<Arc<dyn Resolve>>) -> Self {
        Self {
            overrides: HashMap::new(),
            fallback,
        }
    }

    /// Create a new resolver with the given fallback resolver.
    pub fn with_fallback(fallback: impl Resolve) -> Self {
        Self {
            overrides: HashMap::new(),
            fallback: Some(Arc::new(fallback)),
        }
    }

    fn normalize_override_key(host: &str) -> Option<String> {
        let stripped = host.strip_suffix('.').unwrap_or(host);
        if stripped.is_empty() {
            return None;
        }
        Some(stripped.to_ascii_lowercase())
    }

    /// Add a static override for the given hostname.
    ///
    /// Keys are normalized to ASCII lowercase with a single trailing root dot
    /// stripped; empty and bare `"."` hostnames are ignored.
    pub fn add(&mut self, host: String, addrs: Vec<SocketAddr>) {
        if let Some(key) = Self::normalize_override_key(&host) {
            self.overrides.insert(key, addrs);
        }
    }

    fn lookup_override(&self, host: &str) -> Option<&[SocketAddr]> {
        let key = Self::normalize_override_key(host)?;
        self.overrides.get(&key).map(Vec::as_slice)
    }

    fn has_override_for_dns_host(&self, host: &str) -> bool {
        self.lookup_override(host).is_some()
    }
}

impl Resolve for StaticResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        let timeout = request.timeout;
        if let Some(addrs) = self.lookup_override(&request.host) {
            let filtered = request.address_family.apply(addrs.to_vec());
            return ResolvePlan::ready(Ok(filtered)).with_timeout(timeout);
        }
        if let Some(ref fallback) = self.fallback {
            return ResolvePlan::delegate(fallback.clone(), request);
        }
        let msg = format!(
            "no DNS resolver configured for {}:{}",
            request.host, request.port
        );
        ResolvePlan::ready(Err(
            io::Error::new(io::ErrorKind::AddrNotAvailable, msg).into()
        ))
        .with_timeout(timeout)
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        if let Some(addresses) = self.lookup_override(&query.host) {
            return static_list_answers(ready(Ok(addresses.to_vec())), query);
        }
        if let Some(ref fallback) = self.fallback {
            return EndpointPlan::delegate(fallback.clone(), query);
        }
        let timeout = query.timeout;
        let error = AioductError::InvalidUrl(format!(
            "no DNS resolver configured for {}:{}",
            query.host, query.port
        ));
        EndpointPlan::from_stream(stream::iter([Err(error)])).with_timeout(timeout)
    }

    fn resolve_service_binding(&self, query: ServiceBindingQuery) -> ServiceBindingPlan {
        let timeout = query.timeout;
        if let Err(err) = query.scheme.validate() {
            return ServiceBindingPlan::ready(Err(err)).with_timeout(timeout);
        }
        if self.has_override_for_dns_host(&query.host) {
            return ServiceBindingPlan::ready(Ok(ServiceBindingAnswer::empty()))
                .with_timeout(timeout);
        }
        if let Some(ref fallback) = self.fallback {
            return ServiceBindingPlan::delegate(fallback.clone(), query);
        }
        ServiceBindingPlan::unsupported().with_timeout(timeout)
    }

    #[cfg(feature = "rustls")]
    fn __supports_service_binding(&self, token: ResolveInternalToken) -> bool {
        self.fallback
            .as_ref()
            .is_some_and(|fallback| fallback.__supports_service_binding(token))
    }

    #[cfg(feature = "rustls")]
    fn __is_resolve_pre_query_protected(
        &self,
        request: &ResolveRequest,
        token: ResolveInternalToken,
    ) -> Option<bool> {
        if self.has_override_for_dns_host(&request.host) {
            return Some(false);
        }
        self.fallback
            .as_ref()
            .and_then(|fallback| fallback.__is_resolve_pre_query_protected(request, token))
    }

    #[cfg(feature = "rustls")]
    fn __is_service_binding_pre_query_protected(
        &self,
        query: &ServiceBindingQuery,
        token: ResolveInternalToken,
    ) -> Option<bool> {
        if self.has_override_for_dns_host(&query.host) {
            return Some(false);
        }
        self.fallback
            .as_ref()
            .and_then(|fallback| fallback.__is_service_binding_pre_query_protected(query, token))
    }

    #[cfg(feature = "rustls")]
    fn __origin_resolves_directly(
        &self,
        origin_host: &str,
        dns_target: &str,
        token: ResolveInternalToken,
    ) -> bool {
        if self.has_override_for_dns_host(origin_host) {
            return true;
        }
        self.fallback.as_ref().is_none_or(|fallback| {
            fallback.__origin_resolves_directly(origin_host, dns_target, token)
        })
    }
}

/// Tokio runtime implementation.
#[cfg(feature = "tokio")]
pub mod tokio_rt;
#[cfg(feature = "tokio")]
pub use tokio_rt::TokioRuntime;

/// Smol runtime implementation.
#[cfg(feature = "smol")]
pub mod smol_rt;
#[cfg(feature = "smol")]
pub use smol_rt::SmolRuntime;

/// Compio runtime implementation.
#[cfg(feature = "compio")]
pub mod compio_rt;
#[cfg(feature = "compio")]
pub use compio_rt::CompioRuntime;

#[cfg(test)]
mod plan_tests {
    use std::marker::PhantomData;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use futures_core::Stream;
    use futures_util::StreamExt;

    use super::resolve_plan::{TestRuntime, TestSleep};
    use super::*;

    struct LocalSleep {
        inner: TestSleep,
        _not_send: PhantomData<Rc<()>>,
    }

    impl Future for LocalSleep {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            Pin::new(&mut self.inner).poll(cx)
        }
    }

    struct LocalOnlyRuntime;

    impl RuntimeCompletion for LocalOnlyRuntime {
        type Mode = crate::mode::LocalMode;
        type Sleep = LocalSleep;

        fn now() -> MonoTime {
            TestRuntime::now()
        }

        fn system_time() -> std::time::SystemTime {
            TestRuntime::system_time()
        }

        fn sleep(duration: Duration) -> Self::Sleep {
            LocalSleep {
                inner: TestRuntime::sleep(duration),
                _not_send: PhantomData,
            }
        }

        fn sleep_until(deadline: MonoTime) -> Self::Sleep {
            LocalSleep {
                inner: TestRuntime::sleep_until(deadline),
                _not_send: PhantomData,
            }
        }

        fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
            Ok(smol::block_on(future))
        }
    }

    struct EarlyWakeRuntime;

    impl RuntimeCompletion for EarlyWakeRuntime {
        type Mode = crate::mode::SendMode;
        type Sleep = std::future::Ready<()>;

        fn now() -> MonoTime {
            TestRuntime::now()
        }

        fn system_time() -> std::time::SystemTime {
            std::time::SystemTime::UNIX_EPOCH
        }

        fn sleep(_duration: Duration) -> Self::Sleep {
            std::future::ready(())
        }

        fn sleep_until(_deadline: MonoTime) -> Self::Sleep {
            std::future::ready(())
        }

        fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
            Ok(smol::block_on(future))
        }
    }

    fn assert_drives_plans<R: RuntimeCompletion>(host: &str, addr: SocketAddr) {
        let mut static_res = StaticResolver::new(None);
        static_res.add(host.into(), vec![addr]);
        let resolver = FallbackResolver::new(StaticResolver::new(None), static_res);
        let async_resolver = move |_request: ResolveRequest| async move { Ok(vec![addr]) };

        R::block_on(async {
            let addrs = resolver
                .resolve(ResolveRequest::new(host, addr.port()))
                .drive::<R>()
                .await
                .unwrap();
            assert_eq!(addrs, vec![addr]);

            let async_addrs = async_resolver
                .resolve(ResolveRequest::new(host, addr.port()))
                .drive::<R>()
                .await
                .unwrap();
            assert_eq!(async_addrs, vec![addr]);

            let mut answers = resolver
                .resolve_endpoints(EndpointQuery {
                    host: host.into(),
                    port: addr.port(),
                    address_family: crate::AddressFamily::Any,
                    selection: EndpointSelection::Initial,
                    timeout: Some(Duration::from_secs(2)),
                })
                .drive::<R>();
            let answer = answers.next().await.unwrap().unwrap();
            match answer.outcome {
                EndpointOutcome::Addresses(found) => assert_eq!(found, vec![addr]),
                other => panic!("expected addresses, got {other:?}"),
            }
        })
        .unwrap();
    }

    #[test]
    fn resolve_plan_and_endpoint_plan_send_bounds() {
        fn assert_send<T: Send>() {}
        fn assert_send_sync<T: Send + Sync>() {}
        fn assert_unpin<T: Unpin>() {}
        #[cfg(any(feature = "tokio", feature = "smol"))]
        fn assert_poll_runtime_carriers<R: RuntimePoll>() {
            assert_send::<ResolvePlanFuture<R>>();
            assert_send::<EndpointPlanStream<R>>();
            assert_unpin::<EndpointPlanStream<R>>();
            assert_send::<ServiceBindingPlanFuture<R>>();
        }

        assert_send::<ResolvePlan>();
        assert_send::<EndpointPlan>();
        assert_send::<ServiceBindingPlan>();
        assert_send_sync::<ResolveRequest>();
        assert_send_sync::<ServiceBindingQuery>();
        assert_send_sync::<ServiceBindingAnswer>();
        assert_unpin::<ResolvePlanFuture<LocalOnlyRuntime>>();
        assert_unpin::<EndpointPlanStream<LocalOnlyRuntime>>();
        assert_unpin::<ServiceBindingPlanFuture<LocalOnlyRuntime>>();
        assert_send::<ResolvePlanFuture<TestRuntime>>();
        assert_unpin::<ResolvePlanFuture<TestRuntime>>();
        assert_send::<EndpointPlanStream<TestRuntime>>();
        assert_unpin::<EndpointPlanStream<TestRuntime>>();
        assert_send::<ServiceBindingPlanFuture<TestRuntime>>();
        assert_unpin::<ServiceBindingPlanFuture<TestRuntime>>();

        #[cfg(feature = "tokio")]
        {
            assert_poll_runtime_carriers::<TokioRuntime>();
            assert_send::<ResolvePlanFuture<TokioRuntime>>();
            assert_send::<EndpointPlanStream<TokioRuntime>>();
            assert_unpin::<EndpointPlanStream<TokioRuntime>>();
            assert_send::<ServiceBindingPlanFuture<TokioRuntime>>();
        }
        #[cfg(feature = "smol")]
        {
            assert_poll_runtime_carriers::<SmolRuntime>();
            assert_send::<ResolvePlanFuture<SmolRuntime>>();
            assert_unpin::<ResolvePlanFuture<SmolRuntime>>();
            assert_send::<EndpointPlanStream<SmolRuntime>>();
            assert_unpin::<EndpointPlanStream<SmolRuntime>>();
            assert_send::<ServiceBindingPlanFuture<SmolRuntime>>();
            assert_unpin::<ServiceBindingPlanFuture<SmolRuntime>>();
        }
        #[cfg(feature = "compio")]
        {
            assert_unpin::<ResolvePlanFuture<CompioRuntime>>();
            assert_unpin::<EndpointPlanStream<CompioRuntime>>();
            assert_unpin::<ServiceBindingPlanFuture<CompioRuntime>>();
        }
    }

    #[test]
    fn non_send_runtime_drives_resolve_plan_and_endpoint_plan() {
        assert_drives_plans::<LocalOnlyRuntime>(
            "local-only.example",
            "10.0.0.7:8080".parse().unwrap(),
        );
        LocalOnlyRuntime::block_on(async {
            let past = LocalOnlyRuntime::now()
                .checked_sub(Duration::from_secs(1))
                .unwrap_or_else(LocalOnlyRuntime::now);
            LocalOnlyRuntime::sleep_until(past).await;
        })
        .unwrap();
    }

    #[test]
    fn test_runtime_drives_resolve_plan_and_endpoint_plan() {
        assert_drives_plans::<TestRuntime>("test-rt.example", "10.0.0.8:8080".parse().unwrap());
    }

    #[test]
    fn early_timer_wake_does_not_spuriously_time_out_resolve_or_endpoint_plan() {
        let mut resolve_fut = std::pin::pin!(
            ResolvePlan::from_future(std::future::pending())
                .with_timeout(Some(Duration::from_secs(5)))
                .drive::<EarlyWakeRuntime>()
        );
        let mut cx = Context::from_waker(Waker::noop());
        assert!(resolve_fut.as_mut().poll(&mut cx).is_pending());

        let mut endpoint_stream = EndpointPlan::from_stream(stream::pending())
            .with_timeout(Some(Duration::from_secs(5)))
            .drive::<EarlyWakeRuntime>();
        assert!(
            Pin::new(&mut endpoint_stream)
                .poll_next(&mut cx)
                .is_pending()
        );

        let mut binding_fut = std::pin::pin!(
            ServiceBindingPlan::from_future(std::future::pending())
                .with_timeout(Some(Duration::from_secs(5)))
                .drive::<EarlyWakeRuntime>()
        );
        assert!(binding_fut.as_mut().poll(&mut cx).is_pending());
    }

    #[test]
    fn timeout_anchors_on_first_poll_zero_fails_immediately_and_drive_is_lazy() {
        use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

        // Calling `.drive::<R>()` outside `FakeRuntime::enter` must NOT call
        // `R::now()` eagerly for any of the three plan types.
        let addr: SocketAddr = "10.0.0.9:80".parse().unwrap();
        let driven_resolve = ResolvePlan::ready(Ok(vec![addr]))
            .with_timeout(Some(Duration::from_millis(10)))
            .drive::<FakeRuntime>();
        let driven_ep = EndpointPlan::from_stream(stream::pending())
            .with_timeout(Some(Duration::from_millis(10)))
            .drive::<FakeRuntime>();
        let driven_sb = ServiceBindingPlan::ready(Ok(ServiceBindingAnswer::empty()))
            .with_timeout(Some(Duration::from_millis(10)))
            .drive::<FakeRuntime>();
        drop((driven_resolve, driven_ep, driven_sb));

        FakeLocalRuntime::enter(|rt| {
            // 1. Advancing time AFTER `.drive::<R>()` but BEFORE first poll
            //    must NOT expire a non-zero timeout (anchored on first poll),
            //    and pending plans across all three types expire at exact
            //    `t_first_poll + 10ms`.
            let fut = ResolvePlan::ready(Ok(vec![addr]))
                .with_timeout(Some(Duration::from_millis(10)))
                .drive::<FakeLocalRuntime>();
            let mut pending_resolve = std::pin::pin!(
                ResolvePlan::from_future(std::future::pending())
                    .with_timeout(Some(Duration::from_millis(10)))
                    .drive::<FakeLocalRuntime>()
            );
            let mut pending_ep = EndpointPlan::from_stream(stream::pending())
                .with_timeout(Some(Duration::from_millis(10)))
                .drive::<FakeLocalRuntime>();
            let mut pending_sb = std::pin::pin!(
                ServiceBindingPlan::from_future(std::future::pending())
                    .with_timeout(Some(Duration::from_millis(10)))
                    .drive::<FakeLocalRuntime>()
            );

            rt.advance(Duration::from_millis(20));
            assert_eq!(rt.block_on(fut).unwrap(), vec![addr]);

            let t_first_poll = FakeLocalRuntime::now();
            assert!(rt.poll_until_stalled(pending_resolve.as_mut()).is_pending());
            assert!(
                rt.poll_until_stalled(Pin::new(&mut pending_ep.next()))
                    .is_pending()
            );
            assert!(rt.poll_until_stalled(pending_sb.as_mut()).is_pending());

            rt.advance(Duration::from_millis(9));
            assert!(rt.poll_until_stalled(pending_resolve.as_mut()).is_pending());
            assert!(
                rt.poll_until_stalled(Pin::new(&mut pending_ep.next()))
                    .is_pending()
            );
            assert!(rt.poll_until_stalled(pending_sb.as_mut()).is_pending());

            rt.advance(Duration::from_millis(1));
            assert_eq!(
                FakeLocalRuntime::now(),
                t_first_poll.plus(Duration::from_millis(10))
            );
            assert!(matches!(
                rt.poll_until_stalled(pending_resolve.as_mut()),
                Poll::Ready(Err(AioductError::Timeout))
            ));
            assert!(matches!(
                rt.poll_until_stalled(Pin::new(&mut pending_ep.next())),
                Poll::Ready(Some(Err(AioductError::Timeout)))
            ));
            assert!(matches!(
                rt.poll_until_stalled(Pin::new(&mut pending_ep.next())),
                Poll::Ready(None)
            ));
            assert!(matches!(
                rt.poll_until_stalled(pending_sb.as_mut()),
                Poll::Ready(Err(AioductError::Timeout))
            ));

            // 2. `Some(Duration::ZERO)` fails immediately on first poll even
            //    for already-ready plans across all three plan types without
            //    reading `R::now()`.
            let reads_before_zero = rt.mono_reads();
            let zero_resolve = ResolvePlan::ready(Ok(vec![addr]))
                .with_timeout(Some(Duration::ZERO))
                .drive::<FakeLocalRuntime>();
            assert!(matches!(
                rt.block_on(zero_resolve),
                Err(AioductError::Timeout)
            ));

            let mut zero_ep = EndpointPlan::from_stream(stream::iter([Ok(EndpointAnswer {
                scope: EndpointScope {
                    fqdn: None,
                    view: EndpointView::default(),
                    families: EndpointFamilies::Both,
                },
                families: EndpointFamilies::Both,
                outcome: EndpointOutcome::Addresses(vec![addr]),
                ttl: None,
            })]))
            .with_timeout(Some(Duration::ZERO))
            .drive::<FakeLocalRuntime>();
            assert!(matches!(
                rt.block_on(zero_ep.next()),
                Some(Err(AioductError::Timeout))
            ));
            assert!(rt.block_on(zero_ep.next()).is_none());

            let zero_sb = ServiceBindingPlan::ready(Ok(ServiceBindingAnswer::empty()))
                .with_timeout(Some(Duration::ZERO))
                .drive::<FakeLocalRuntime>();
            assert!(matches!(rt.block_on(zero_sb), Err(AioductError::Timeout)));
            assert_eq!(
                rt.mono_reads(),
                reads_before_zero,
                "WithTimeout(Duration::ZERO) must perform zero R::now() reads"
            );

            // 3. `Some(Duration::MAX)` saturates cleanly without panicking or
            //    firing spuriously across all three plan types when virtual
            //    time advances.
            let mut max_resolve = std::pin::pin!(
                ResolvePlan::from_future(std::future::pending())
                    .with_timeout(Some(Duration::MAX))
                    .drive::<FakeLocalRuntime>()
            );
            let mut max_ep = EndpointPlan::from_stream(stream::pending())
                .with_timeout(Some(Duration::MAX))
                .drive::<FakeLocalRuntime>();
            let mut max_sb = std::pin::pin!(
                ServiceBindingPlan::from_future(std::future::pending())
                    .with_timeout(Some(Duration::MAX))
                    .drive::<FakeLocalRuntime>()
            );
            assert!(rt.poll_until_stalled(max_resolve.as_mut()).is_pending());
            assert!(
                rt.poll_until_stalled(Pin::new(&mut max_ep.next()))
                    .is_pending()
            );
            assert!(rt.poll_until_stalled(max_sb.as_mut()).is_pending());
            rt.advance(Duration::from_secs(86_400 * 365));
            assert!(rt.poll_until_stalled(max_resolve.as_mut()).is_pending());
            assert!(
                rt.poll_until_stalled(Pin::new(&mut max_ep.next()))
                    .is_pending()
            );
            assert!(rt.poll_until_stalled(max_sb.as_mut()).is_pending());

            // 4. Nested `.with_timeout(...)` narrows in both directions and
            //    `.with_timeout(None)` preserves an inner timeout.
            for (inner_to, outer_to) in [
                (Duration::from_millis(10), Duration::from_secs(60)),
                (Duration::from_secs(60), Duration::from_millis(10)),
            ] {
                let t0 = FakeLocalRuntime::now();
                let res_err = rt.block_on(
                    ResolvePlan::from_future(std::future::pending())
                        .with_timeout(Some(inner_to))
                        .with_timeout(Some(outer_to))
                        .with_timeout(None)
                        .drive::<FakeLocalRuntime>(),
                );
                assert!(matches!(res_err, Err(AioductError::Timeout)));
                assert_eq!(FakeLocalRuntime::now(), t0.plus(Duration::from_millis(10)));

                let t1 = FakeLocalRuntime::now();
                let mut ep_stream = EndpointPlan::from_stream(stream::pending())
                    .with_timeout(Some(inner_to))
                    .with_timeout(Some(outer_to))
                    .with_timeout(None)
                    .drive::<FakeLocalRuntime>();
                assert!(matches!(
                    rt.block_on(ep_stream.next()),
                    Some(Err(AioductError::Timeout))
                ));
                assert_eq!(FakeLocalRuntime::now(), t1.plus(Duration::from_millis(10)));

                let t2 = FakeLocalRuntime::now();
                let sb_err = rt.block_on(
                    ServiceBindingPlan::from_future(std::future::pending())
                        .with_timeout(Some(inner_to))
                        .with_timeout(Some(outer_to))
                        .with_timeout(None)
                        .drive::<FakeLocalRuntime>(),
                );
                assert!(matches!(sb_err, Err(AioductError::Timeout)));
                assert_eq!(FakeLocalRuntime::now(), t2.plus(Duration::from_millis(10)));
            }
        });
    }

    #[test]
    fn static_resolver_service_binding_miss_is_lazy_and_propagates_timeout() {
        use crate::runtime::fake::FakeRuntime;

        struct RecordingSbResolver {
            calls: Arc<AtomicUsize>,
            observed: Arc<std::sync::Mutex<Option<Duration>>>,
        }

        impl Resolve for RecordingSbResolver {
            fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                ResolvePlan::ready(Ok(Vec::new()))
            }

            fn resolve_service_binding(&self, query: ServiceBindingQuery) -> ServiceBindingPlan {
                self.calls.fetch_add(1, Ordering::SeqCst);
                *self.observed.lock().unwrap() = query.timeout;
                ServiceBindingPlan::ready(Ok(ServiceBindingAnswer::empty()))
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::new(std::sync::Mutex::new(None));
        let resolver = StaticResolver::with_fallback(RecordingSbResolver {
            calls: Arc::clone(&calls),
            observed: Arc::clone(&observed),
        });

        FakeRuntime::enter(|rt| {
            // Building the plan on a miss must be lazy (no eager fallback call).
            let plan = resolver.resolve_service_binding(
                ServiceBindingQuery::https("miss.example", 443).with_timeout(Some(Duration::ZERO)),
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0);

            // Zero timeout expires before consulting the fallback resolver.
            let err = rt.block_on(plan.drive::<FakeRuntime>()).unwrap_err();
            assert!(matches!(err, AioductError::Timeout));
            assert_eq!(calls.load(Ordering::SeqCst), 0);

            // Outer `.with_timeout(...)` propagates exact remaining budget to the delegate.
            let ans = rt
                .block_on(
                    resolver
                        .resolve_service_binding(ServiceBindingQuery::https("miss.example", 443))
                        .with_timeout(Some(Duration::from_secs(7)))
                        .drive::<FakeRuntime>(),
                )
                .unwrap();
            assert!(ans.is_empty());
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(*observed.lock().unwrap(), Some(Duration::from_secs(7)));

            // Override hits and endpoint misses also honor `Some(Duration::ZERO)`.
            let hit_addr: SocketAddr = "10.0.0.42:443".parse().unwrap();
            let ep_calls = Arc::new(AtomicUsize::new(0));
            struct CountingEpFallback(Arc<AtomicUsize>);
            impl Resolve for CountingEpFallback {
                fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                    ResolvePlan::ready(Ok(Vec::new()))
                }
                fn resolve_endpoints(&self, _query: EndpointQuery) -> EndpointPlan {
                    self.0.fetch_add(1, Ordering::SeqCst);
                    EndpointPlan::from_stream(stream::pending())
                }
            }
            let mut sr_zero =
                StaticResolver::with_fallback(CountingEpFallback(Arc::clone(&ep_calls)));
            sr_zero.add("hit.example".into(), vec![hit_addr]);

            assert!(matches!(
                rt.block_on(
                    sr_zero
                        .resolve(
                            ResolveRequest::new("hit.example", 443)
                                .with_timeout(Some(Duration::ZERO)),
                        )
                        .drive::<FakeRuntime>(),
                ),
                Err(AioductError::Timeout)
            ));
            assert!(matches!(
                rt.block_on(
                    sr_zero
                        .resolve_service_binding(
                            ServiceBindingQuery::https("hit.example", 443)
                                .with_timeout(Some(Duration::ZERO)),
                        )
                        .drive::<FakeRuntime>(),
                ),
                Err(AioductError::Timeout)
            ));
            let mut hit_ep = sr_zero
                .resolve_endpoints(
                    EndpointQuery {
                        host: "hit.example".into(),
                        port: 443,
                        address_family: crate::AddressFamily::Any,
                        selection: EndpointSelection::Initial,
                        timeout: None,
                    }
                    .with_timeout(Some(Duration::ZERO)),
                )
                .drive::<FakeRuntime>();
            assert!(matches!(
                rt.block_on(hit_ep.next()),
                Some(Err(AioductError::Timeout))
            ));
            let mut miss_ep = sr_zero
                .resolve_endpoints(
                    EndpointQuery {
                        host: "miss.example".into(),
                        port: 443,
                        address_family: crate::AddressFamily::Any,
                        selection: EndpointSelection::Initial,
                        timeout: None,
                    }
                    .with_timeout(Some(Duration::ZERO)),
                )
                .drive::<FakeRuntime>();
            assert!(matches!(
                rt.block_on(miss_ep.next()),
                Some(Err(AioductError::Timeout))
            ));
            assert_eq!(ep_calls.load(Ordering::SeqCst), 0);

            let mut no_fb_ep = StaticResolver::new(None)
                .resolve_endpoints(
                    EndpointQuery {
                        host: "miss.example".into(),
                        port: 443,
                        address_family: crate::AddressFamily::Any,
                        selection: EndpointSelection::Initial,
                        timeout: None,
                    }
                    .with_timeout(Some(Duration::ZERO)),
                )
                .drive::<FakeRuntime>();
            assert!(matches!(
                rt.block_on(no_fb_ep.next()),
                Some(Err(AioductError::Timeout))
            ));
        });

        // Verify public `PartialEq`/`Eq`/`Clone` derives on boundary types.
        let q1 = EndpointQuery {
            host: "eq.example".into(),
            port: 443,
            address_family: crate::AddressFamily::Any,
            selection: EndpointSelection::Initial,
            timeout: Some(Duration::from_secs(5)),
        };
        let q2 = q1.clone().with_timeout(Some(Duration::from_secs(6)));
        assert_eq!(q1, q1.clone());
        assert_ne!(q1, q2);

        let a1 = EndpointAnswer {
            scope: EndpointScope {
                fqdn: None,
                view: EndpointView::default(),
                families: EndpointFamilies::Both,
            },
            families: EndpointFamilies::Both,
            outcome: EndpointOutcome::Failed(AioductError::Timeout),
            ttl: Some(Duration::from_secs(10)),
        };
        let mut a2 = a1.clone();
        a2.ttl = Some(Duration::from_secs(11));
        assert_eq!(a1, a1.clone());
        assert_ne!(a1, a2);

        let mut sb1 = ServiceBindingAnswer::empty();
        sb1.ttl = Some(Duration::from_secs(30));
        let mut sb2 = sb1.clone();
        sb2.ttl = Some(Duration::from_secs(31));
        assert_eq!(sb1, sb1.clone());
        assert_ne!(sb1, sb2);

        #[cfg(feature = "rustls")]
        {
            // `into_client_plan` peels lazy `Delegate` wrappers without calling
            // non-noop delegates twice, and recognizes `Unsupported` from custom
            // `Resolve` structs and inner `StaticResolver` overrides as no-ops
            // even under `Some(Duration::ZERO)`.
            struct CustomAOnly;
            impl Resolve for CustomAOnly {
                fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                    ResolvePlan::ready(Ok(Vec::new()))
                }
            }
            let custom_static = StaticResolver::with_fallback(CustomAOnly);
            assert!(
                custom_static
                    .resolve_service_binding(
                        ServiceBindingQuery::https("miss.example", 443)
                            .with_timeout(Some(Duration::ZERO)),
                    )
                    .into_client_plan()
                    .is_none()
            );

            let sb_calls = Arc::new(AtomicUsize::new(0));
            struct NonEmptySb(Arc<AtomicUsize>);
            impl Resolve for NonEmptySb {
                fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                    ResolvePlan::ready(Ok(Vec::new()))
                }
                fn resolve_service_binding(
                    &self,
                    _query: ServiceBindingQuery,
                ) -> ServiceBindingPlan {
                    self.0.fetch_add(1, Ordering::SeqCst);
                    let mut ans = ServiceBindingAnswer::empty();
                    ans.endpoints.push(ServiceEndpoint::new(1, "svc.example."));
                    ServiceBindingPlan::from_future(async move { Ok(ans) })
                }
            }
            let mut inner_static = StaticResolver::with_fallback(NonEmptySb(Arc::clone(&sb_calls)));
            inner_static.add(
                "pinned.example".into(),
                vec!["127.0.0.1:443".parse().unwrap()],
            );
            let nested_static = StaticResolver::with_fallback(inner_static);
            assert!(
                nested_static
                    .resolve_service_binding(ServiceBindingQuery::https("pinned.example", 443))
                    .into_client_plan()
                    .is_none()
            );
            assert_eq!(sb_calls.load(Ordering::SeqCst), 0);

            FakeRuntime::enter(|rt| {
                let active_plan = nested_static
                    .resolve_service_binding(ServiceBindingQuery::https("live.example", 443))
                    .into_client_plan()
                    .expect("non-empty delegate must remain active");
                let ans = rt.block_on(active_plan.drive::<FakeRuntime>()).unwrap();
                assert_eq!(ans.endpoints.len(), 1);
                assert_eq!(
                    sb_calls.load(Ordering::SeqCst),
                    1,
                    "into_client_plan + drive must invoke the delegate exactly once"
                );
            });

            #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
            {
                let sys_static = StaticResolver::with_fallback(SystemResolver);
                assert!(
                    sys_static
                        .resolve_service_binding(ServiceBindingQuery::https("miss.example", 443))
                        .into_client_plan()
                        .is_none()
                );

                // `into_client_plan` never swallows RFC 9460 §9 scheme
                // `InvalidConfig` behind a `!__supports_service_binding` delegate.
                let client_bare = crate::runtime::system_resolver::for_client(Arc::new(
                    StaticResolver::new(None),
                ));
                let invalid_plan = client_bare
                    .resolve_service_binding(ServiceBindingQuery::svcb("https", "example.com"))
                    .into_client_plan()
                    .expect("invalid scheme must preserve InvalidConfig");
                FakeRuntime::enter(|rt| {
                    assert!(matches!(
                        rt.block_on(invalid_plan.drive::<FakeRuntime>()),
                        Err(AioductError::InvalidConfig {
                            field: "service_binding.scheme",
                            ..
                        })
                    ));
                });
            }

            // `Context`-wrapped `Unsupported` is recognized via `unwrap_context()`
            // in both `into_client_plan` and `FallbackResolver::resolve_service_binding`.
            let wrapped_unsupported = AioductError::Unsupported("nested unsupported".to_owned())
                .with_url("https://ctx.example/".parse().unwrap());
            assert!(
                ServiceBindingPlan::ready(Err(wrapped_unsupported.clone()))
                    .into_client_plan()
                    .is_none()
            );

            struct WrappedUnsupportedSb(AioductError);
            impl Resolve for WrappedUnsupportedSb {
                fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                    ResolvePlan::ready(Ok(Vec::new()))
                }
                fn resolve_service_binding(
                    &self,
                    _query: ServiceBindingQuery,
                ) -> ServiceBindingPlan {
                    ServiceBindingPlan::ready(Err(self.0.clone()))
                }
            }
            struct PrimaryIoFailSb;
            impl Resolve for PrimaryIoFailSb {
                fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                    ResolvePlan::ready(Ok(Vec::new()))
                }
                fn resolve_service_binding(
                    &self,
                    _query: ServiceBindingQuery,
                ) -> ServiceBindingPlan {
                    ServiceBindingPlan::ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "primary refused",
                    )
                    .into()))
                }
            }
            FakeRuntime::enter(|rt| {
                let fb = FallbackResolver::new(
                    PrimaryIoFailSb,
                    WrappedUnsupportedSb(wrapped_unsupported),
                );
                let err = rt
                    .block_on(
                        fb.resolve_service_binding(ServiceBindingQuery::https("ctx.example", 443))
                            .drive::<FakeRuntime>(),
                    )
                    .unwrap_err();
                assert!(
                    matches!(err, AioductError::Io(ref io) if io.kind() == io::ErrorKind::ConnectionRefused),
                    "primary error must be preserved over Context-wrapped Unsupported secondary, got {err:?}"
                );
            });
        }

        #[cfg(feature = "dns")]
        {
            use crate::dns::{DnsConfig, DnsResolver, LookupSource, NameServer};

            let udp = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();
            let dns = DnsResolver::from_config(
                DnsConfig::from_name_servers([udp]).with_lookup_order([LookupSource::Dns]),
            );
            FakeRuntime::enter(|rt| {
                let mut stream = dns
                    .resolve_endpoints(EndpointQuery {
                        host: "zero-dns.example".into(),
                        port: 443,
                        address_family: crate::AddressFamily::Any,
                        selection: EndpointSelection::Initial,
                        timeout: None,
                    })
                    .with_timeout(Some(Duration::ZERO))
                    .drive::<FakeRuntime>();
                assert!(matches!(
                    rt.block_on(stream.next()),
                    Some(Err(AioductError::Timeout))
                ));
                assert!(rt.block_on(stream.next()).is_none());
            });
        }
    }

    #[test]
    fn fallback_resolver_propagates_remaining_timeout_and_skips_branches_on_zero_timeout() {
        use crate::runtime::fake::FakeRuntime;

        struct DelayedFailResolver {
            calls: Arc<AtomicUsize>,
            delay: Duration,
        }

        impl Resolve for DelayedFailResolver {
            fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let delay = self.delay;
                ResolvePlan::from_future(async move {
                    FakeRuntime::sleep(delay).await;
                    Err(io::Error::new(io::ErrorKind::ConnectionRefused, "primary failed").into())
                })
            }

            fn resolve_service_binding(&self, _query: ServiceBindingQuery) -> ServiceBindingPlan {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let delay = self.delay;
                ServiceBindingPlan::from_future(async move {
                    FakeRuntime::sleep(delay).await;
                    Err(io::Error::new(io::ErrorKind::ConnectionRefused, "primary failed").into())
                })
            }
        }

        struct HangingCaptureResolver {
            calls: Arc<AtomicUsize>,
            seen_resolve: Arc<std::sync::Mutex<Option<Duration>>>,
            seen_sb: Arc<std::sync::Mutex<Option<Duration>>>,
        }

        impl Resolve for HangingCaptureResolver {
            fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
                self.calls.fetch_add(1, Ordering::SeqCst);
                *self.seen_resolve.lock().unwrap() = request.timeout;
                ResolvePlan::from_future(std::future::pending())
            }

            fn resolve_service_binding(&self, query: ServiceBindingQuery) -> ServiceBindingPlan {
                self.calls.fetch_add(1, Ordering::SeqCst);
                *self.seen_sb.lock().unwrap() = query.timeout;
                ServiceBindingPlan::from_future(std::future::pending())
            }
        }

        // Verify symmetric `EndpointQuery::with_timeout(...)` builder helper.
        let ep_q = EndpointQuery {
            host: "ep.example".into(),
            port: 443,
            address_family: crate::AddressFamily::Any,
            selection: EndpointSelection::Initial,
            timeout: None,
        }
        .with_timeout(Some(Duration::from_secs(9)));
        assert_eq!(ep_q.timeout, Some(Duration::from_secs(9)));

        FakeRuntime::enter(|rt| {
            let p_calls = Arc::new(AtomicUsize::new(0));
            let f_calls = Arc::new(AtomicUsize::new(0));
            let seen_resolve = Arc::new(std::sync::Mutex::new(None));
            let seen_sb = Arc::new(std::sync::Mutex::new(None));
            let fb = FallbackResolver::new(
                DelayedFailResolver {
                    calls: Arc::clone(&p_calls),
                    delay: Duration::from_secs(4),
                },
                HangingCaptureResolver {
                    calls: Arc::clone(&f_calls),
                    seen_resolve: Arc::clone(&seen_resolve),
                    seen_sb: Arc::clone(&seen_sb),
                },
            );

            // Zero timeout skips both primary and fallback for resolve and service_binding.
            assert!(matches!(
                rt.block_on(
                    fb.resolve(
                        ResolveRequest::new("zero.example", 443).with_timeout(Some(Duration::ZERO)),
                    )
                    .drive::<FakeRuntime>()
                ),
                Err(AioductError::Timeout)
            ));
            assert!(matches!(
                rt.block_on(
                    fb.resolve_service_binding(
                        ServiceBindingQuery::https("zero.example", 443)
                            .with_timeout(Some(Duration::ZERO)),
                    )
                    .drive::<FakeRuntime>()
                ),
                Err(AioductError::Timeout)
            ));
            assert_eq!(p_calls.load(Ordering::SeqCst), 0);
            assert_eq!(f_calls.load(Ordering::SeqCst), 0);

            // Primary sleeps 4s then fails under 10s budget -> fallback sees exact 6s
            // and expires at exact `t0 + 10s`.
            let t0 = FakeRuntime::now();
            let err = rt
                .block_on(
                    fb.resolve(
                        ResolveRequest::new("budget.example", 443)
                            .with_timeout(Some(Duration::from_secs(10))),
                    )
                    .drive::<FakeRuntime>(),
                )
                .unwrap_err();
            assert!(matches!(err, AioductError::Timeout));
            assert_eq!(*seen_resolve.lock().unwrap(), Some(Duration::from_secs(6)));
            assert_eq!(FakeRuntime::now(), t0.plus(Duration::from_secs(10)));

            let t1 = FakeRuntime::now();
            let err = rt
                .block_on(
                    fb.resolve_service_binding(
                        ServiceBindingQuery::https("budget.example", 443)
                            .with_timeout(Some(Duration::from_secs(10))),
                    )
                    .drive::<FakeRuntime>(),
                )
                .unwrap_err();
            assert!(matches!(err, AioductError::Timeout));
            assert_eq!(*seen_sb.lock().unwrap(), Some(Duration::from_secs(6)));
            assert_eq!(FakeRuntime::now(), t1.plus(Duration::from_secs(10)));
        });
    }

    #[test]
    fn static_resolver_miss_is_lazy_and_respects_zero_timeout() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_fallback = calls.clone();
        let resolver = StaticResolver::with_fallback(move |_req: ResolveRequest| {
            calls_for_fallback.fetch_add(1, Ordering::SeqCst);
            async { Ok(vec!["127.0.0.1:80".parse().unwrap()]) }
        });

        let expired =
            ResolveRequest::new("unmatched.example", 80).with_timeout(Some(Duration::ZERO));
        let plan = resolver.resolve(expired);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let err = LocalOnlyRuntime::block_on(plan.drive::<LocalOnlyRuntime>())
            .unwrap()
            .unwrap_err();
        assert!(matches!(err, AioductError::Timeout));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn static_resolver_filters_addresses_by_request_family() {
        let v4: SocketAddr = "10.0.0.1:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let mut sr = StaticResolver::new(None);
        sr.add("dual.example".into(), vec![v4, v6]);

        let only_v6 = LocalOnlyRuntime::block_on(
            sr.resolve(
                ResolveRequest::new("dual.example", 443)
                    .with_address_family(crate::AddressFamily::Ipv6Only),
            )
            .drive::<LocalOnlyRuntime>(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(only_v6, vec![v6]);
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn resolve_plan_and_endpoint_plan_drive_on_tokio() {
        assert_drives_plans::<TokioRuntime>("tokio.example", "10.0.0.4:8080".parse().unwrap());
    }

    #[cfg(feature = "smol")]
    #[test]
    fn resolve_plan_and_endpoint_plan_drive_on_smol() {
        assert_drives_plans::<SmolRuntime>("smol.example", "10.0.0.5:8080".parse().unwrap());
    }

    #[cfg(feature = "compio")]
    #[test]
    fn resolve_plan_and_endpoint_plan_drive_on_compio() {
        assert_drives_plans::<CompioRuntime>("local.example", "10.0.0.6:8080".parse().unwrap());
    }

    #[test]
    fn service_binding_plan_and_combinators_work_across_send_and_local_modes() {
        struct BindingResolver {
            answer: Result<ServiceBindingAnswer, AioductError>,
            calls: Arc<AtomicUsize>,
        }

        impl Resolve for BindingResolver {
            fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                ResolvePlan::ready(Ok(Vec::new()))
            }

            fn resolve_service_binding(&self, query: ServiceBindingQuery) -> ServiceBindingPlan {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let res = self.answer.clone();
                ServiceBindingPlan::from_future(async move { res }).with_timeout(query.timeout)
            }
        }

        struct DefaultOnlyResolver;
        impl Resolve for DefaultOnlyResolver {
            fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                ResolvePlan::ready(Ok(Vec::new()))
            }
        }

        let mut ep = ServiceEndpoint::new(1, "cdn.example.test.");
        ep.alpn = vec![b"h3".to_vec()];
        ep.mandatory = vec![ServiceEndpoint::KEY_ALPN];
        assert!(ep.is_compatible(&[ServiceEndpoint::KEY_ALPN], &[]));

        fn drive_suite<R: RuntimeCompletion>() {
            let mut ep = ServiceEndpoint::new(1, "cdn.example.test.");
            ep.alpn = vec![b"h3".to_vec()];
            let mut ok_ans = ServiceBindingAnswer::empty();
            ok_ans.endpoints.push(ep);

            R::block_on(async {
                // Smoke-check dummy `Resolve::resolve` stubs on helper resolvers.
                assert!(
                    DefaultOnlyResolver
                        .resolve(ResolveRequest::new("stub.test", 443))
                        .drive::<R>()
                        .await
                        .unwrap()
                        .is_empty()
                );
                assert!(
                    BindingResolver {
                        answer: Ok(ok_ans.clone()),
                        calls: Arc::new(AtomicUsize::new(0)),
                    }
                    .resolve(ResolveRequest::new("stub.test", 443))
                    .drive::<R>()
                    .await
                    .unwrap()
                    .is_empty()
                );
                // 1. Default Resolve impl yields Unsupported.
                let err = DefaultOnlyResolver
                    .resolve_service_binding(ServiceBindingQuery::https("example.test", 443))
                    .drive::<R>()
                    .await
                    .unwrap_err();
                assert!(matches!(err, AioductError::Unsupported(_)));

                // 2. FallbackResolver: Unsupported primary falls back to supporting secondary.
                let secondary_calls = Arc::new(AtomicUsize::new(0));
                let fb1 = FallbackResolver::new(
                    DefaultOnlyResolver,
                    BindingResolver {
                        answer: Ok(ok_ans.clone()),
                        calls: Arc::clone(&secondary_calls),
                    },
                );
                let got = fb1
                    .resolve_service_binding(ServiceBindingQuery::https("example.test", 443))
                    .drive::<R>()
                    .await
                    .unwrap();
                assert_eq!(got, ok_ans);
                assert_eq!(secondary_calls.load(Ordering::SeqCst), 1);

                // 3. FallbackResolver: Ok(empty) from primary does NOT invoke fallback.
                let unused_calls = Arc::new(AtomicUsize::new(0));
                let fb2 = FallbackResolver::new(
                    BindingResolver {
                        answer: Ok(ServiceBindingAnswer::empty()),
                        calls: Arc::new(AtomicUsize::new(0)),
                    },
                    BindingResolver {
                        answer: Ok(ok_ans.clone()),
                        calls: Arc::clone(&unused_calls),
                    },
                );
                let empty_got = fb2
                    .resolve_service_binding(ServiceBindingQuery::https("plain.example.test", 443))
                    .drive::<R>()
                    .await
                    .unwrap();
                assert!(empty_got.is_empty());
                assert_eq!(unused_calls.load(Ordering::SeqCst), 0);

                // 4. FallbackResolver: real error from primary is preserved if fallback is Unsupported.
                let fb3 = FallbackResolver::new(
                    BindingResolver {
                        answer: Err(io::Error::new(io::ErrorKind::TimedOut, "upstream timeout").into()),
                        calls: Arc::new(AtomicUsize::new(0)),
                    },
                    DefaultOnlyResolver,
                );
                let preserved = fb3
                    .resolve_service_binding(ServiceBindingQuery::https("fail.example.test", 443))
                    .drive::<R>()
                    .await
                    .unwrap_err();
                assert!(
                    matches!(preserved, AioductError::Io(ref io) if io.kind() == io::ErrorKind::TimedOut),
                    "expected primary timeout error to be preserved over Unsupported fallback, got {preserved:?}"
                );

                // 5. StaticResolver: override returns Ok(empty) without calling fallback
                //    (matching ASCII case-insensitively with optional trailing dot);
                //    unmatched host delegates to fallback; no fallback yields Unsupported.
                let fb_calls = Arc::new(AtomicUsize::new(0));
                let mut sr = StaticResolver::with_fallback(BindingResolver {
                    answer: Ok(ok_ans.clone()),
                    calls: Arc::clone(&fb_calls),
                });
                sr.add(
                    "pinned.example.test".into(),
                    vec!["127.0.0.1:443".parse().unwrap()],
                );
                for variant in [
                    "pinned.example.test",
                    "pinned.example.test.",
                    "PINNED.EXAMPLE.TEST.",
                ] {
                    let pinned = sr
                        .resolve_service_binding(ServiceBindingQuery::https(variant, 443))
                        .drive::<R>()
                        .await
                        .unwrap();
                    assert!(pinned.is_empty());
                }
                assert_eq!(fb_calls.load(Ordering::SeqCst), 0);

                let delegated = sr
                    .resolve_service_binding(ServiceBindingQuery::https("other.example.test", 443))
                    .drive::<R>()
                    .await
                    .unwrap();
                assert_eq!(delegated, ok_ans);
                assert_eq!(fb_calls.load(Ordering::SeqCst), 1);

                let bare_static = StaticResolver::new(None);
                assert!(matches!(
                    bare_static
                        .resolve_service_binding(ServiceBindingQuery::https("miss.example.test", 443))
                        .drive::<R>()
                        .await,
                    Err(AioductError::Unsupported(_))
                ));

                // 5b. StaticResolver never conflates "" with "." and validates
                //     RFC 9460 §9 scheme rules even when a static override matches.
                let static_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
                let mut dot_static = StaticResolver::new(None);
                dot_static.add(".".to_owned(), vec![static_addr]);
                dot_static.add("pinned.example.test".to_owned(), vec![static_addr]);
                assert!(matches!(
                    dot_static
                        .resolve_service_binding(ServiceBindingQuery::https("", 443))
                        .drive::<R>()
                        .await,
                    Err(AioductError::Unsupported(_))
                ));
                assert!(matches!(
                    dot_static
                        .resolve_service_binding(ServiceBindingQuery::https(".", 443))
                        .drive::<R>()
                        .await,
                    Err(AioductError::Unsupported(_))
                ));
                assert!(matches!(
                    dot_static
                        .resolve_service_binding(ServiceBindingQuery::svcb(
                            "https",
                            "pinned.example.test",
                        ))
                        .drive::<R>()
                        .await,
                    Err(AioductError::InvalidConfig {
                        field: "service_binding.scheme",
                        ..
                    })
                ));
                assert!(matches!(
                    dot_static
                        .resolve_service_binding(ServiceBindingQuery::svcb(
                            "",
                            "pinned.example.test",
                        ))
                        .drive::<R>()
                        .await,
                    Err(AioductError::InvalidConfig {
                        field: "service_binding.scheme",
                        ..
                    })
                ));

                // 6. Zero timeout yields Timeout, nested WithTimeout narrows
                //    in both directions, ClientResolver returns Unsupported, and
                //    Fallback with zero outer timeout times out cleanly.
                let expired = ServiceBindingPlan::from_future(std::future::pending())
                    .with_timeout(Some(Duration::ZERO))
                    .drive::<R>()
                    .await;
                assert!(matches!(expired, Err(AioductError::Timeout)));

                let far = Duration::from_secs(60);
                let near = Duration::from_millis(20);
                let narrowed_inner = ServiceBindingPlan::from_future(std::future::pending())
                    .with_timeout(Some(near))
                    .with_timeout(Some(far))
                    .drive::<R>()
                    .await;
                assert!(matches!(narrowed_inner, Err(AioductError::Timeout)));

                let narrowed_outer = ServiceBindingPlan::from_future(std::future::pending())
                    .with_timeout(Some(far))
                    .with_timeout(Some(Duration::ZERO))
                    .drive::<R>()
                    .await;
                assert!(matches!(narrowed_outer, Err(AioductError::Timeout)));

                #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
                {
                    let client_res = crate::runtime::system_resolver::for_client(Arc::new(
                        crate::runtime::system_resolver::SystemResolver,
                    ));
                    assert!(matches!(
                        client_res
                            .resolve_service_binding(ServiceBindingQuery::https(
                                "sys.example.test",
                                443
                            ))
                            .drive::<R>()
                            .await,
                        Err(AioductError::Unsupported(_))
                    ));
                }

                // Fallback where outer timeout is zero skips both branches and returns Timeout.
                let zero_p_calls = Arc::new(AtomicUsize::new(0));
                let zero_s_calls = Arc::new(AtomicUsize::new(0));
                let expired_fb = FallbackResolver::new(
                    BindingResolver {
                        answer: Err(AioductError::Unsupported("not supported".to_owned())),
                        calls: Arc::clone(&zero_p_calls),
                    },
                    BindingResolver {
                        answer: Ok(ServiceBindingAnswer::empty()),
                        calls: Arc::clone(&zero_s_calls),
                    },
                )
                .resolve_service_binding(
                    ServiceBindingQuery::https("late.example.test", 443)
                        .with_timeout(Some(Duration::ZERO)),
                )
                .drive::<R>()
                .await;
                assert!(matches!(expired_fb, Err(AioductError::Timeout)));
                assert_eq!(zero_p_calls.load(Ordering::SeqCst), 0);
                assert_eq!(zero_s_calls.load(Ordering::SeqCst), 0);

                // 7. Nested FallbackResolver preserves inner-timeout Timeout on branch B
                //    even after branch A failed and a trailing branch returns Unsupported.
                struct InnerTimeoutResolver {
                    timeout: Duration,
                }
                impl Resolve for InnerTimeoutResolver {
                    fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                        ResolvePlan::ready(Ok(Vec::new()))
                    }

                    fn resolve_service_binding(&self, _query: ServiceBindingQuery) -> ServiceBindingPlan {
                        ServiceBindingPlan::from_future(std::future::pending())
                            .with_timeout(Some(self.timeout))
                    }
                }

                let inner_to = InnerTimeoutResolver {
                    timeout: Duration::ZERO,
                };
                assert!(
                    inner_to
                        .resolve(ResolveRequest::new("stub.test", 443))
                        .drive::<R>()
                        .await
                        .unwrap()
                        .is_empty()
                );
                let nested = FallbackResolver::new(
                    FallbackResolver::new(
                        BindingResolver {
                            answer: Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "branch a refused",
                            )
                            .into()),
                            calls: Arc::new(AtomicUsize::new(0)),
                        },
                        inner_to,
                    ),
                    DefaultOnlyResolver,
                );
                let nested_err = nested
                    .resolve_service_binding(ServiceBindingQuery::https("nested.example.test", 443))
                    .drive::<R>()
                    .await
                    .unwrap_err();
                assert!(
                    matches!(nested_err, AioductError::Timeout),
                    "inner-timeout Timeout on branch B must not be masked by earlier branch A error: {nested_err:?}"
                );

                // 8. Outer `.with_timeout(...)` propagates remaining budget across Delegate & Fallback.
                struct TimeoutCaptureResolver {
                    observed: Arc<std::sync::Mutex<Option<Duration>>>,
                }
                impl Resolve for TimeoutCaptureResolver {
                    fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                        ResolvePlan::ready(Ok(Vec::new()))
                    }

                    fn resolve_service_binding(
                        &self,
                        query: ServiceBindingQuery,
                    ) -> ServiceBindingPlan {
                        *self.observed.lock().unwrap() = query.timeout;
                        ServiceBindingPlan::ready(Ok(ServiceBindingAnswer::empty()))
                    }
                }
                let observed = Arc::new(std::sync::Mutex::new(None));
                let outer_to = Duration::from_secs(30);
                let capture_res = TimeoutCaptureResolver {
                    observed: Arc::clone(&observed),
                };
                assert!(
                    capture_res
                        .resolve(ResolveRequest::new("stub.test", 443))
                        .drive::<R>()
                        .await
                        .unwrap()
                        .is_empty()
                );
                let chained = FallbackResolver::new(
                    DefaultOnlyResolver,
                    StaticResolver::with_fallback(capture_res),
                );
                let _ = chained
                    .resolve_service_binding(ServiceBindingQuery::https("narrow.example.test", 443))
                    .with_timeout(Some(outer_to))
                    .drive::<R>()
                    .await
                    .unwrap();
                let seen_to = observed
                    .lock()
                    .unwrap()
                    .expect("outer timeout must propagate into Delegate & Fallback");
                assert!(
                    seen_to <= outer_to && seen_to > Duration::from_secs(1),
                    "expected remaining budget near {outer_to:?}, got {seen_to:?}"
                );

                // 9. FallbackResolver recovers when branch A's inner timeout fires
                //    during Poll::Pending while the outer timeout is still open.
                let fallback_after_inner_timeout = FallbackResolver::new(
                    InnerTimeoutResolver {
                        timeout: Duration::from_millis(10),
                    },
                    BindingResolver {
                        answer: Ok(ok_ans.clone()),
                        calls: Arc::new(AtomicUsize::new(0)),
                    },
                )
                .resolve_service_binding(ServiceBindingQuery::https("fb-timer.example.test", 443))
                .with_timeout(Some(Duration::from_secs(5)))
                .drive::<R>()
                .await
                .unwrap();
                assert_eq!(fallback_after_inner_timeout, ok_ans);
            })
            .unwrap();
        }

        drive_suite::<TestRuntime>();
        drive_suite::<LocalOnlyRuntime>();
    }

    #[cfg(all(feature = "dns", feature = "dot", feature = "rustls"))]
    #[test]
    fn pre_query_protection_respects_split_dns_routes_and_pre_poll_expiry() {
        use std::net::Ipv4Addr;
        use std::pin::pin;

        use crate::dns::{DnsConfig, DnsResolver, DomainRoute, LookupSource, NameServer};

        let udp = NameServer::udp(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53))).unwrap();
        let dot = NameServer::dot(
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 853)),
            "dot.corp.internal",
        )
        .unwrap();
        let route = DomainRoute::new("corp.internal", [dot.clone()]).unwrap();
        let split_cfg = DnsConfig::from_name_servers([udp])
            .with_domain_route(route)
            .with_search(["corp.internal"])
            .with_ndots(1)
            .with_lookup_order([LookupSource::Dns]);
        let split_dns = DnsResolver::from_config(split_cfg);

        // 1. Public host (>= ndots) routes to global plaintext UDP, NOT the
        //    unrelated split-DNS DoT route.
        let pub_resolve = pin!(
            split_dns
                .resolve(ResolveRequest::new("public.example", 443))
                .drive::<TestRuntime>()
        );
        assert!(!pub_resolve.as_ref().was_cryptographically_protected());
        let pub_sb = pin!(
            split_dns
                .resolve_service_binding(ServiceBindingQuery::https("public.example", 443))
                .drive::<TestRuntime>()
        );
        assert!(!pub_sb.as_ref().was_cryptographically_protected());

        // 2. Host under `corp.internal` and relative single-label host expanded
        //    via `search = ["corp.internal"]` route to DoT.
        let corp_resolve = pin!(
            split_dns
                .resolve(ResolveRequest::new("svc.corp.internal", 443))
                .drive::<TestRuntime>()
        );
        assert!(corp_resolve.as_ref().was_cryptographically_protected());
        let corp_sb = pin!(
            split_dns
                .resolve_service_binding(ServiceBindingQuery::https("svc.corp.internal", 8443))
                .drive::<TestRuntime>()
        );
        assert!(corp_sb.as_ref().was_cryptographically_protected());

        let short_sb = pin!(
            split_dns
                .resolve_service_binding(ServiceBindingQuery::https("intranet", 443))
                .drive::<TestRuntime>()
        );
        assert!(short_sb.as_ref().was_cryptographically_protected());

        // 3. Zero timeout preserves protection both before and
        //    after polling across DnsResolver, StaticResolver, and FallbackResolver.
        let dot_only = DnsResolver::from_config(
            DnsConfig::from_name_servers([dot]).with_lookup_order([LookupSource::Dns]),
        );

        let mut static_wrapped = StaticResolver::with_fallback(dot_only.clone());
        static_wrapped.add(
            "pinned.example".to_owned(),
            vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 443))],
        );
        let pinned_fut = pin!(
            static_wrapped
                .resolve(ResolveRequest::new("pinned.example", 443))
                .drive::<TestRuntime>()
        );
        assert!(!pinned_fut.as_ref().was_cryptographically_protected());

        TestRuntime::block_on(async {
            let mut expired_sb = pin!(
                dot_only
                    .resolve_service_binding(
                        ServiceBindingQuery::https("expired.example", 443)
                            .with_timeout(Some(Duration::ZERO))
                    )
                    .drive::<TestRuntime>()
            );
            assert!(expired_sb.as_ref().was_cryptographically_protected());
            assert!(matches!(
                expired_sb.as_mut().await,
                Err(AioductError::Timeout)
            ));
            assert!(expired_sb.as_ref().was_cryptographically_protected());

            let fb = FallbackResolver::new(dot_only.clone(), StaticResolver::new(None));
            let mut expired_fb_res = pin!(
                fb.resolve(
                    ResolveRequest::new("expired.example", 443).with_timeout(Some(Duration::ZERO))
                )
                .drive::<TestRuntime>()
            );
            assert!(expired_fb_res.as_ref().was_cryptographically_protected());
            assert!(matches!(
                expired_fb_res.as_mut().await,
                Err(AioductError::Timeout)
            ));
            assert!(expired_fb_res.as_ref().was_cryptographically_protected());

            let fb_static = FallbackResolver::new(static_wrapped, StaticResolver::new(None));
            let mut expired_fb_static = pin!(
                fb_static
                    .resolve_service_binding(
                        ServiceBindingQuery::https("unpinned.example", 443)
                            .with_timeout(Some(Duration::ZERO))
                    )
                    .drive::<TestRuntime>()
            );
            assert!(expired_fb_static.as_ref().was_cryptographically_protected());
            assert!(matches!(
                expired_fb_static.as_mut().await,
                Err(AioductError::Timeout)
            ));
            assert!(expired_fb_static.as_ref().was_cryptographically_protected());

            // 4. `StaticResolver::new(Some(Arc::new(dot)))` and
            //    `FallbackResolver(StaticResolver::new(None) | SystemResolver, dot)`
            //    propagate pre-query protection through `Resolve` internal hooks.
            let static_arc_dot = StaticResolver::new(Some(Arc::new(dot_only.clone())));
            assert!(static_arc_dot.__supports_service_binding(RESOLVE_INTERNAL_TOKEN));
            let mut expired_static_arc = pin!(
                static_arc_dot
                    .resolve_service_binding(
                        ServiceBindingQuery::https("arc.example", 443)
                            .with_timeout(Some(Duration::ZERO))
                    )
                    .drive::<TestRuntime>()
            );
            assert!(
                expired_static_arc
                    .as_ref()
                    .was_cryptographically_protected()
            );
            assert!(matches!(
                expired_static_arc.as_mut().await,
                Err(AioductError::Timeout)
            ));
            assert!(
                expired_static_arc
                    .as_ref()
                    .was_cryptographically_protected()
            );

            let fb_none_dot = FallbackResolver::new(StaticResolver::new(None), dot_only.clone());
            assert!(fb_none_dot.__supports_service_binding(RESOLVE_INTERNAL_TOKEN));
            let mut expired_fb_none_resolve = pin!(
                fb_none_dot
                    .resolve(
                        ResolveRequest::new("sec-dot.example", 443)
                            .with_timeout(Some(Duration::ZERO))
                    )
                    .drive::<TestRuntime>()
            );
            assert!(
                expired_fb_none_resolve
                    .as_ref()
                    .was_cryptographically_protected()
            );
            assert!(matches!(
                expired_fb_none_resolve.as_mut().await,
                Err(AioductError::Timeout)
            ));
            assert!(
                expired_fb_none_resolve
                    .as_ref()
                    .was_cryptographically_protected()
            );

            let mut expired_fb_none_dot = pin!(
                fb_none_dot
                    .resolve_service_binding(
                        ServiceBindingQuery::https("sec-dot.example", 443)
                            .with_timeout(Some(Duration::ZERO))
                    )
                    .drive::<TestRuntime>()
            );
            assert!(
                expired_fb_none_dot
                    .as_ref()
                    .was_cryptographically_protected()
            );
            assert!(matches!(
                expired_fb_none_dot.as_mut().await,
                Err(AioductError::Timeout)
            ));
            assert!(
                expired_fb_none_dot
                    .as_ref()
                    .was_cryptographically_protected()
            );

            // Local StaticResolver override inside FallbackResolver must NOT
            // falsely report protected DNS for the overridden host.
            let mut static_local = StaticResolver::new(None);
            static_local.add(
                "local-override.example".to_owned(),
                vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 443))],
            );
            let fb_local_dot = FallbackResolver::new(static_local, dot_only.clone());
            let pinned_sb = pin!(
                fb_local_dot
                    .resolve_service_binding(ServiceBindingQuery::https(
                        "local-override.example",
                        443
                    ))
                    .drive::<TestRuntime>()
            );
            assert!(!pinned_sb.as_ref().was_cryptographically_protected());

            // Custom A-only resolver inheriting default `resolve_service_binding`
            // (Unsupported) inside `FallbackResolver(custom, dot)` must still
            // inherit `dot`'s pre-query protection.
            struct CustomAOnlyResolver;
            impl Resolve for CustomAOnlyResolver {
                fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                    ResolvePlan::ready(Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 443))]))
                }
            }
            let fb_custom_dot = FallbackResolver::new(CustomAOnlyResolver, dot_only.clone());
            let mut expired_fb_custom = pin!(
                fb_custom_dot
                    .resolve_service_binding(
                        ServiceBindingQuery::https("custom-sec.example", 443)
                            .with_timeout(Some(Duration::ZERO))
                    )
                    .drive::<TestRuntime>()
            );
            assert!(expired_fb_custom.as_ref().was_cryptographically_protected());
            assert!(matches!(
                expired_fb_custom.as_mut().await,
                Err(AioductError::Timeout)
            ));
            assert!(expired_fb_custom.as_ref().was_cryptographically_protected());

            #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
            {
                let fb_sys_dot = FallbackResolver::new(SystemResolver, dot_only.clone());
                assert!(fb_sys_dot.__supports_service_binding(RESOLVE_INTERNAL_TOKEN));
                let mut expired_fb_sys_dot = pin!(
                    fb_sys_dot
                        .resolve_service_binding(
                            ServiceBindingQuery::https("sys-sec.example", 443)
                                .with_timeout(Some(Duration::ZERO))
                        )
                        .drive::<TestRuntime>()
                );
                assert!(
                    expired_fb_sys_dot
                        .as_ref()
                        .was_cryptographically_protected()
                );
                assert!(matches!(
                    expired_fb_sys_dot.as_mut().await,
                    Err(AioductError::Timeout)
                ));
                assert!(
                    expired_fb_sys_dot
                        .as_ref()
                        .was_cryptographically_protected()
                );
            }

            // 5. Protected primary hitting zero timeout preserves Timeout even
            //    when secondary returns `Ok(ServiceBindingAnswer::empty())`.
            struct EmptyServiceBindingResolver;
            impl Resolve for EmptyServiceBindingResolver {
                fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                    ResolvePlan::ready(Ok(Vec::new()))
                }
                fn resolve_service_binding(
                    &self,
                    _query: ServiceBindingQuery,
                ) -> ServiceBindingPlan {
                    ServiceBindingPlan::ready(Ok(ServiceBindingAnswer::empty()))
                }
            }

            let fb_empty_sec = FallbackResolver::new(dot_only.clone(), EmptyServiceBindingResolver);
            let mut expired_over_empty = pin!(
                fb_empty_sec
                    .resolve_service_binding(
                        ServiceBindingQuery::https("empty-sec.example", 443)
                            .with_timeout(Some(Duration::ZERO))
                    )
                    .drive::<TestRuntime>()
            );
            assert!(
                expired_over_empty
                    .as_ref()
                    .was_cryptographically_protected()
            );
            assert!(matches!(
                expired_over_empty.as_mut().await,
                Err(AioductError::Timeout)
            ));
            assert!(
                expired_over_empty
                    .as_ref()
                    .was_cryptographically_protected()
            );

            // 6. SystemResolver, runtime DefaultResolvers, and closure resolvers
            //    advertise no service-binding support for the zero-alloc fast path.
            #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
            assert!(!SystemResolver.__supports_service_binding(RESOLVE_INTERNAL_TOKEN));
            let closure_resolver = |_req: ResolveRequest| async { Ok(Vec::new()) };
            assert!(!closure_resolver.__supports_service_binding(RESOLVE_INTERNAL_TOKEN));
            assert!(!StaticResolver::new(None).__supports_service_binding(RESOLVE_INTERNAL_TOKEN));
            #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
            assert!(
                !StaticResolver::new(Some(Arc::new(SystemResolver)))
                    .__supports_service_binding(RESOLVE_INTERNAL_TOKEN)
            );
            #[cfg(feature = "tokio")]
            assert!(
                !crate::runtime::tokio_rt::DefaultResolver
                    .__supports_service_binding(RESOLVE_INTERNAL_TOKEN)
            );
            #[cfg(feature = "smol")]
            assert!(
                !crate::runtime::smol_rt::DefaultResolver
                    .__supports_service_binding(RESOLVE_INTERNAL_TOKEN)
            );
            #[cfg(feature = "compio")]
            assert!(
                !crate::runtime::compio_rt::DefaultResolver
                    .__supports_service_binding(RESOLVE_INTERNAL_TOKEN)
            );
        })
        .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use super::test_runtime::DevPollRuntime;
    use super::*;

    #[tokio::test]
    async fn resolve_plan_ready_returns_addresses() {
        struct SingleResolver(SocketAddr);
        impl Resolve for SingleResolver {
            fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                ResolvePlan::ready(Ok(vec![self.0]))
            }
        }
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let resolver = SingleResolver(addr);
        let result = resolver
            .resolve(ResolveRequest::new("example.com", 80))
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![addr]);
    }

    #[tokio::test]
    async fn resolve_closure_blanket_impl() {
        let resolver = |request: ResolveRequest| async move {
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], request.port))])
        };
        let result = resolver
            .resolve(ResolveRequest::new("example.com", 443))
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec!["127.0.0.1:443".parse::<SocketAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn resolve_plan_timeout_times_out_pending_lookup() {
        let resolver = |_request: ResolveRequest| {
            std::future::pending::<Result<Vec<SocketAddr>, AioductError>>()
        };
        let err = resolver
            .resolve(
                ResolveRequest::new("slow.example", 443)
                    .with_timeout(Some(Duration::from_millis(15))),
            )
            .drive::<DevPollRuntime>()
            .await
            .unwrap_err();
        assert!(matches!(err, AioductError::Timeout));
    }

    #[tokio::test]
    async fn resolve_plan_zero_timeout_skips_ready_result() {
        let addr: SocketAddr = "10.0.0.1:80".parse().unwrap();
        let err = ResolvePlan::ready(Ok(vec![addr]))
            .with_timeout(Some(Duration::ZERO))
            .drive::<DevPollRuntime>()
            .await
            .unwrap_err();
        assert!(matches!(err, AioductError::Timeout));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn resolve_plan_drive_works_on_tokio() {
        let addr: SocketAddr = "10.0.0.5:8080".parse().unwrap();
        let resolver = FallbackResolver::new(
            StaticResolver::new(None),
            move |_req: ResolveRequest| async move { Ok(vec![addr]) },
        );
        let result = resolver
            .resolve(ResolveRequest::new("fallback.example", 8080))
            .drive::<TokioRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![addr]);
    }

    #[tokio::test]
    async fn poll_executor_execute_runs_future() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let flag = Arc::new(AtomicBool::new(false));
        let flag2 = flag.clone();
        let exec = executor::poll_executor::<DevPollRuntime>();
        hyper::rt::Executor::execute(&exec, async move {
            flag2.store(true, Ordering::SeqCst);
        });
        tokio::task::yield_now().await;
        assert!(flag.load(Ordering::SeqCst));
    }

    // ── Shared helpers for default-method tests ───────────────────────────

    struct MinimalSocketConfig;

    impl SocketConfig for MinimalSocketConfig {
        fn set_keepalive(
            &self,
            _time: std::time::Duration,
            _interval: Option<std::time::Duration>,
            _retries: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Debug)]
    struct DummyStream;

    impl crate::io::PollRead for DummyStream {
        fn poll_read(
            &mut self,
            _cx: &mut std::task::Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<crate::io::ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(crate::io::empty_read_buf_error()));
            }
            Poll::Ready(Ok(crate::io::ReadStatus::Eof))
        }
    }

    impl crate::io::PollWrite for DummyStream {
        fn poll_write(
            &mut self,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "dummy stream does not accept writes",
            )))
        }

        fn poll_flush(&mut self, _cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Unpin for DummyStream {}

    impl SocketConfig for DummyStream {
        fn set_keepalive(
            &self,
            _time: std::time::Duration,
            _interval: Option<std::time::Duration>,
            _retries: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone)]
    struct DummyConnectorSend;

    #[allow(clippy::manual_async_fn)]
    impl ConnectorSend for DummyConnectorSend {
        type Stream = DummyStream;

        fn connect(
            &self,
            _addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            async move {
                lifetime.finish(Ok(()));
                Err(io::Error::other("dummy"))
            }
        }
    }

    struct DummyLocalConnector;

    impl ConnectorLocal for DummyLocalConnector {
        type Stream = DummyStream;

        async fn connect(
            &self,
            _addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            lifetime.finish(Ok(()));
            Err(io::Error::other("dummy"))
        }
    }

    // ── Tests ─────────────────────────────────────────────────────────────

    #[test]
    fn socket_config_default_set_fast_open_is_ok() {
        let cfg = MinimalSocketConfig;
        assert!(cfg.set_fast_open().is_ok());
    }

    #[tokio::test]
    async fn connector_send_default_connect_bound_returns_unsupported() {
        let connector = DummyConnectorSend;
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let err = connector
            .connect_bound(addr, ip, crate::runtime::transport::test_lifetime())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    #[tokio::test]
    async fn connector_default_connect_bound_returns_unsupported() {
        let connector = DummyLocalConnector;
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let err = connector
            .connect_bound(addr, ip, crate::runtime::transport::test_lifetime())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    // ── StaticResolver tests ─────────────────────────────────────────────

    #[tokio::test]
    async fn static_resolver_override_hit() {
        let addr: SocketAddr = "10.0.0.1:443".parse().unwrap();
        let mut sr = StaticResolver::new(None);
        sr.add("example.com".into(), vec![addr]);
        let result = sr
            .resolve(ResolveRequest::new("example.com", 443))
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![addr]);
    }

    #[tokio::test]
    async fn static_resolver_override_miss_no_fallback() {
        let sr = StaticResolver::new(None);
        let err = sr
            .resolve(ResolveRequest::new("unknown.com", 80))
            .drive::<DevPollRuntime>()
            .await
            .unwrap_err();
        assert!(
            matches!(err, AioductError::Io(ref io) if io.kind() == io::ErrorKind::AddrNotAvailable)
        );
    }

    #[tokio::test]
    async fn static_resolver_fallback() {
        let addr: SocketAddr = "192.168.1.1:80".parse().unwrap();
        let fallback: Arc<dyn Resolve> =
            Arc::new(move |_req: ResolveRequest| async move { Ok(vec![addr]) });
        let sr = StaticResolver::new(Some(fallback));
        let result = sr
            .resolve(ResolveRequest::new("fallback.com", 80))
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![addr]);
    }

    #[tokio::test]
    async fn static_resolver_multiple_override_hit() {
        let addr1: SocketAddr = "10.0.0.1:443".parse().unwrap();
        let addr2: SocketAddr = "10.0.0.2:443".parse().unwrap();
        let mut sr = StaticResolver::new(None);
        sr.add("example.com".into(), vec![addr1, addr2]);
        let result = sr
            .resolve(ResolveRequest::new("example.com", 443))
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![addr1, addr2]);
    }

    // ── DummyConnectorSend connect error ────────────────────────────────

    #[tokio::test]
    async fn dummy_connector_send_connect_returns_error() {
        let connector = DummyConnectorSend;
        let addr: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let err =
            ConnectorSend::connect(&connector, addr, crate::runtime::transport::test_lifetime())
                .await
                .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(err.to_string().contains("dummy"));
    }

    // ── DummyLocalConnector connect error ───────────────────────────────

    #[tokio::test]
    async fn dummy_local_connector_connect_returns_error() {
        let connector = DummyLocalConnector;
        let addr: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let err =
            ConnectorLocal::connect(&connector, addr, crate::runtime::transport::test_lifetime())
                .await
                .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(err.to_string().contains("dummy"));
    }

    // ── StaticResolver::new with fallback and no overrides ──────────────

    #[tokio::test]
    async fn static_resolver_new_empty_overrides() {
        let sr = StaticResolver::new(None);
        // No overrides, no fallback — everything should error
        let err = sr
            .resolve(ResolveRequest::new("any.host", 1))
            .drive::<DevPollRuntime>()
            .await
            .unwrap_err();
        assert!(
            matches!(err, AioductError::Io(ref io) if io.kind() == io::ErrorKind::AddrNotAvailable)
        );
    }

    // ── Resolve trait: error propagation ─────────────────────────────────

    #[tokio::test]
    async fn resolve_trait_propagates_error() {
        struct FailingResolver;
        impl Resolve for FailingResolver {
            fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                ResolvePlan::ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "test error",
                )
                .into()))
            }
        }
        let resolver = FailingResolver;
        let err = resolver
            .resolve(ResolveRequest::new("fail.host", 80))
            .drive::<DevPollRuntime>()
            .await
            .unwrap_err();
        assert!(
            matches!(err, AioductError::Io(ref io) if io.kind() == io::ErrorKind::ConnectionRefused)
        );
        assert!(err.to_string().contains("test error"));
    }

    // ── Resolve blanket impl for closures: error propagation ────────────

    #[tokio::test]
    async fn resolve_closure_error_propagation() {
        let resolver = |_request: ResolveRequest| async {
            Err(io::Error::new(io::ErrorKind::TimedOut, "dns timeout").into())
        };
        let err = resolver
            .resolve(ResolveRequest::new("timeout.host", 80))
            .drive::<DevPollRuntime>()
            .await
            .unwrap_err();
        assert!(matches!(err, AioductError::Io(ref io) if io.kind() == io::ErrorKind::TimedOut));
    }

    // ── StaticResolver: override replaces previous value ────────────────

    #[tokio::test]
    async fn static_resolver_add_overwrites_previous() {
        let addr1: SocketAddr = "10.0.0.1:80".parse().unwrap();
        let addr2: SocketAddr = "10.0.0.2:80".parse().unwrap();
        let mut sr = StaticResolver::new(None);
        sr.add("example.com".into(), vec![addr1]);
        sr.add("example.com".into(), vec![addr2]);
        // Should return the second value
        let result = sr
            .resolve(ResolveRequest::new("example.com", 80))
            .drive::<DevPollRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![addr2]);
    }

    // ── DummyStream: PollRead/PollWrite trait behavior ──────────────────

    #[test]
    fn dummy_stream_read_returns_eof_and_rejects_empty_buf() {
        use crate::io::{PollRead, ReadStatus};
        let mut cx = Context::from_waker(Waker::noop());
        let mut stream = DummyStream;
        let err = match stream.poll_read(&mut cx, &mut []) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected InvalidInput for empty buf, got {other:?}"),
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let mut buf = [0u8; 64];
        let result = stream.poll_read(&mut cx, &mut buf);
        assert!(matches!(result, Poll::Ready(Ok(ReadStatus::Eof))));
    }

    #[test]
    fn dummy_stream_write_returns_write_zero_for_non_empty_and_zero_for_empty() {
        use crate::io::PollWrite;
        let mut cx = Context::from_waker(Waker::noop());
        let mut stream = DummyStream;
        assert!(matches!(
            stream.poll_write(&mut cx, &[]),
            Poll::Ready(Ok(0))
        ));
        let err = match stream.poll_write(&mut cx, b"hello") {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected WriteZero for non-empty write, got {other:?}"),
        };
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
    }

    #[test]
    fn dummy_stream_flush_returns_ready_ok() {
        use crate::io::PollWrite;
        let mut cx = Context::from_waker(Waker::noop());
        let mut stream = DummyStream;
        let result = stream.poll_flush(&mut cx);
        assert!(matches!(result, Poll::Ready(Ok(()))));
    }

    #[test]
    fn dummy_stream_shutdown_returns_ready_ok() {
        use crate::io::PollWrite;
        let mut cx = Context::from_waker(Waker::noop());
        let mut stream = DummyStream;
        let result = stream.poll_shutdown(&mut cx);
        assert!(matches!(result, Poll::Ready(Ok(()))));
    }

    // ── DummyStream: SocketConfig ───────────────────────────────────────

    #[test]
    fn dummy_stream_set_keepalive_returns_ok() {
        let stream = DummyStream;
        assert!(
            stream
                .set_keepalive(
                    std::time::Duration::from_secs(10),
                    Some(std::time::Duration::from_secs(5)),
                    Some(3),
                )
                .is_ok()
        );
    }

    #[test]
    fn dummy_stream_set_fast_open_uses_default() {
        let stream = DummyStream;
        // DummyStream doesn't override set_fast_open, so default returns Ok
        assert!(stream.set_fast_open().is_ok());
    }
}
