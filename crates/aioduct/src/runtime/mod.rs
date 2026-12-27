pub(crate) mod endpoint_resolution;
pub(crate) mod executor;
#[cfg(test)]
pub(crate) mod fake;
mod fallback_resolver;
#[cfg(any(test, feature = "smol", feature = "compio", feature = "dns"))]
pub(crate) mod read_buf;
pub(crate) mod resolve_plan;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
pub(crate) mod system_resolver;
pub(crate) mod task_group;
#[cfg(any(test, feature = "tokio", feature = "smol"))]
pub(crate) mod tcp_transport;
pub(crate) mod time;
mod traits;
pub(crate) mod transport;
pub use transport::TransportLifetime;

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

/// DNS resolver trait shared across all native runtimes (`tokio`, `smol`, `compio`).
///
/// Implement [`Resolve::resolve`] to override a runtime's default hostname
/// resolution. Return [`ResolvePlan::ready`] or [`ResolvePlan::from_future`]
/// for custom resolvers.
///
/// Built-in combinators ([`StaticResolver`], [`FallbackResolver`]) and the
/// built-in Sans-IO DNS resolver (`DnsResolver`) preserve plan structure inside
/// [`ResolvePlan`], [`EndpointPlan`], and [`ServiceBindingPlan`], allowing both
/// `Send` (`tokio`, `smol`) and completion-based (`compio`) engines to drive
/// resolution natively without a separate local resolver trait.
pub trait Resolve: Send + Sync + 'static {
    /// Plan an ordinary hostname lookup for `request`.
    ///
    /// Resolvers should honor [`ResolveRequest::address_family`] and
    /// [`ResolveRequest::deadline`] when possible; the HTTP client also
    /// enforces its configured address-family preference and request/connect
    /// deadlines.
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan;

    /// Plan an endpoint discovery lookup for `query`.
    ///
    /// Implementations that only provide addresses through [`Resolve::resolve`]
    /// yield [`AioductError::Unsupported`] here by default. Opt in by supplying
    /// a complete address set for each reported scope and family. Keep the
    /// coverage in [`EndpointScope`] stable across partial refreshes. Honor
    /// [`EndpointSelection::Pinned`] and carry [`EndpointQuery::deadline`]
    /// through nested queries.
    ///
    /// # Errors
    ///
    /// - Yields `Err(AioductError::Timeout)` and terminates if
    ///   [`EndpointQuery::deadline`] elapses before any answer is delivered.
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
    /// Implementations that do not support SVCB / HTTPS queries (such as OS
    /// `getaddrinfo`-backed resolvers) yield [`AioductError::Unsupported`]
    /// here by default. Built-in `DnsResolver` and combinators
    /// ([`StaticResolver`], [`FallbackResolver`]) preserve plan structure
    /// across all [`RuntimeCompletion`] runtimes via
    /// [`ServiceBindingPlan::drive`].
    fn resolve_service_binding(&self, _query: ServiceBindingQuery) -> ServiceBindingPlan {
        ServiceBindingPlan::unsupported()
    }
}

impl<F, Fut> Resolve for F
where
    F: Fn(ResolveRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Vec<SocketAddr>, AioductError>> + Send + 'static,
{
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        let deadline = request.deadline;
        ResolvePlan::from_future((self)(request)).with_deadline(deadline)
    }
}

/// A resolver that maps specific hostnames to fixed socket addresses,
/// falling back to an inner resolver for unmatched hosts.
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

    /// Add a static override for the given hostname.
    pub fn add(&mut self, host: String, addrs: Vec<SocketAddr>) {
        self.overrides.insert(host, addrs);
    }

    fn has_override_for_dns_host(&self, host: &str) -> bool {
        let target = host.strip_suffix('.').unwrap_or(host);
        if target.is_empty() {
            return false;
        }
        if self.overrides.contains_key(host) {
            return true;
        }
        self.overrides.keys().any(|key| {
            let key_norm = key.strip_suffix('.').unwrap_or(key);
            !key_norm.is_empty() && key_norm.eq_ignore_ascii_case(target)
        })
    }
}

impl Resolve for StaticResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        let deadline = request.deadline;
        if let Some(addrs) = self.overrides.get(&request.host) {
            let filtered = request.address_family.apply(addrs.clone());
            return ResolvePlan::ready(Ok(filtered)).with_deadline(deadline);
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
        .with_deadline(deadline)
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        if let Some(addresses) = self.overrides.get(&query.host) {
            return static_list_answers(ready(Ok(addresses.clone())), query);
        }
        if let Some(ref fallback) = self.fallback {
            return EndpointPlan::delegate(fallback.clone(), query);
        }
        let deadline = query.deadline;
        let error = AioductError::InvalidUrl(format!(
            "no DNS resolver configured for {}:{}",
            query.host, query.port
        ));
        EndpointPlan::from_stream(stream::iter([Err(error)])).with_deadline(deadline)
    }

    fn resolve_service_binding(&self, query: ServiceBindingQuery) -> ServiceBindingPlan {
        let deadline = query.deadline;
        if let Err(err) = query.scheme.validate() {
            return ServiceBindingPlan::ready(Err(err)).with_deadline(deadline);
        }
        if self.has_override_for_dns_host(&query.host) {
            return ServiceBindingPlan::ready(Ok(ServiceBindingAnswer::empty()))
                .with_deadline(deadline);
        }
        if let Some(ref fallback) = self.fallback {
            return ServiceBindingPlan::delegate(fallback.clone(), query);
        }
        ServiceBindingPlan::unsupported().with_deadline(deadline)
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
    use std::time::{Duration, Instant};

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

        fn now() -> Instant {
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

        fn sleep_until(deadline: Instant) -> Self::Sleep {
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

        fn now() -> Instant {
            Instant::now()
        }

        fn system_time() -> std::time::SystemTime {
            std::time::SystemTime::UNIX_EPOCH
        }

        fn sleep(_duration: Duration) -> Self::Sleep {
            std::future::ready(())
        }

        fn sleep_until(_deadline: Instant) -> Self::Sleep {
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
                    deadline: Some(Instant::now() + Duration::from_secs(2)),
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
                .with_deadline(Some(Instant::now() + Duration::from_secs(5)))
                .drive::<EarlyWakeRuntime>()
        );
        let mut cx = Context::from_waker(Waker::noop());
        assert!(resolve_fut.as_mut().poll(&mut cx).is_pending());

        let mut endpoint_stream = EndpointPlan::from_stream(stream::pending())
            .with_deadline(Some(Instant::now() + Duration::from_secs(5)))
            .drive::<EarlyWakeRuntime>();
        assert!(
            Pin::new(&mut endpoint_stream)
                .poll_next(&mut cx)
                .is_pending()
        );

        let mut binding_fut = std::pin::pin!(
            ServiceBindingPlan::from_future(std::future::pending())
                .with_deadline(Some(Instant::now() + Duration::from_secs(5)))
                .drive::<EarlyWakeRuntime>()
        );
        assert!(binding_fut.as_mut().poll(&mut cx).is_pending());
    }

    #[test]
    fn ready_plan_polled_after_deadline_returns_timeout() {
        use crate::runtime::fake::FakeLocalRuntime;

        FakeLocalRuntime::enter(|rt| {
            let addr: SocketAddr = "10.0.0.9:80".parse().unwrap();
            let fut = ResolvePlan::ready(Ok(vec![addr]))
                .with_deadline(Some(FakeLocalRuntime::now() + Duration::from_millis(10)))
                .drive::<FakeLocalRuntime>();
            rt.advance(Duration::from_millis(20));
            let err = rt.block_on(fut).unwrap_err();
            assert!(matches!(err, AioductError::Timeout));
        });
    }

    #[test]
    fn static_resolver_miss_is_lazy_and_respects_expired_deadline() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_fallback = calls.clone();
        let resolver = StaticResolver::with_fallback(move |_req: ResolveRequest| {
            calls_for_fallback.fetch_add(1, Ordering::SeqCst);
            async { Ok(vec!["127.0.0.1:80".parse().unwrap()]) }
        });

        let expired = ResolveRequest::new("unmatched.example", 80)
            .with_deadline(Some(Instant::now() - Duration::from_millis(1)));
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
                ServiceBindingPlan::from_future(async move { res }).with_deadline(query.deadline)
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

                // 6. Expired deadline yields Timeout, nested WithDeadline narrows
                //    in both directions, ClientResolver returns Unsupported, and
                //    Fallback with expired outer deadline times out cleanly.
                let expired = ServiceBindingPlan::from_future(std::future::pending())
                    .with_deadline(Some(R::now()))
                    .drive::<R>()
                    .await;
                assert!(matches!(expired, Err(AioductError::Timeout)));

                let far = R::now() + Duration::from_secs(60);
                let near = R::now() + Duration::from_millis(20);
                let narrowed_inner = ServiceBindingPlan::from_future(std::future::pending())
                    .with_deadline(Some(near))
                    .with_deadline(Some(far))
                    .drive::<R>()
                    .await;
                assert!(matches!(narrowed_inner, Err(AioductError::Timeout)));

                let narrowed_outer = ServiceBindingPlan::from_future(std::future::pending())
                    .with_deadline(Some(far))
                    .with_deadline(Some(R::now()))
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

                // Fallback where outer deadline has already elapsed when branch A fails.
                let expired_fb = FallbackResolver::new(
                    BindingResolver {
                        answer: Err(AioductError::Unsupported("not supported".to_owned())),
                        calls: Arc::new(AtomicUsize::new(0)),
                    },
                    BindingResolver {
                        answer: Ok(ServiceBindingAnswer::empty()),
                        calls: Arc::new(AtomicUsize::new(0)),
                    },
                )
                .resolve_service_binding(
                    ServiceBindingQuery::https("late.example.test", 443)
                        .with_deadline(Some(R::now())),
                )
                .drive::<R>()
                .await;
                assert!(matches!(expired_fb, Err(AioductError::Timeout)));

                // 7. Nested FallbackResolver preserves inner-deadline Timeout on branch B
                //    even after branch A failed and a trailing branch returns Unsupported.
                struct InnerTimeoutResolver {
                    deadline: Instant,
                }
                impl Resolve for InnerTimeoutResolver {
                    fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                        ResolvePlan::ready(Ok(Vec::new()))
                    }

                    fn resolve_service_binding(&self, _query: ServiceBindingQuery) -> ServiceBindingPlan {
                        ServiceBindingPlan::from_future(std::future::pending())
                            .with_deadline(Some(self.deadline))
                    }
                }

                let inner_to = InnerTimeoutResolver { deadline: R::now() };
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
                    "inner-deadline Timeout on branch B must not be masked by earlier branch A error: {nested_err:?}"
                );

                // 8. Outer `.with_deadline(...)` narrows `query.deadline` across Delegate & Fallback.
                struct DeadlineCaptureResolver {
                    observed: Arc<std::sync::Mutex<Option<Instant>>>,
                }
                impl Resolve for DeadlineCaptureResolver {
                    fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                        ResolvePlan::ready(Ok(Vec::new()))
                    }

                    fn resolve_service_binding(
                        &self,
                        query: ServiceBindingQuery,
                    ) -> ServiceBindingPlan {
                        *self.observed.lock().unwrap() = query.deadline;
                        ServiceBindingPlan::ready(Ok(ServiceBindingAnswer::empty()))
                    }
                }
                let observed = Arc::new(std::sync::Mutex::new(None));
                let outer_dl = R::now() + Duration::from_secs(3);
                let capture_res = DeadlineCaptureResolver {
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
                    .with_deadline(Some(outer_dl))
                    .drive::<R>()
                    .await
                    .unwrap();
                assert_eq!(*observed.lock().unwrap(), Some(outer_dl));

                // 9. FallbackResolver recovers when branch A's inner deadline fires
                //    during Poll::Pending while the outer deadline is still open.
                let fallback_after_inner_timeout = FallbackResolver::new(
                    InnerTimeoutResolver {
                        deadline: R::now() + Duration::from_millis(10),
                    },
                    BindingResolver {
                        answer: Ok(ok_ans.clone()),
                        calls: Arc::new(AtomicUsize::new(0)),
                    },
                )
                .resolve_service_binding(ServiceBindingQuery::https("fb-timer.example.test", 443))
                .with_deadline(Some(R::now() + Duration::from_secs(5)))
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
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant};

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
            .drive::<TokioRuntime>()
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
            .drive::<TokioRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec!["127.0.0.1:443".parse::<SocketAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn resolve_plan_deadline_times_out_pending_lookup() {
        let resolver = |_request: ResolveRequest| {
            std::future::pending::<Result<Vec<SocketAddr>, AioductError>>()
        };
        let err = resolver
            .resolve(
                ResolveRequest::new("slow.example", 443)
                    .with_deadline(Some(Instant::now() + Duration::from_millis(15))),
            )
            .drive::<TokioRuntime>()
            .await
            .unwrap_err();
        assert!(matches!(err, AioductError::Timeout));
    }

    #[tokio::test]
    async fn resolve_plan_already_expired_deadline_skips_ready_result() {
        let addr: SocketAddr = "10.0.0.1:80".parse().unwrap();
        let err = ResolvePlan::ready(Ok(vec![addr]))
            .with_deadline(Some(Instant::now() - Duration::from_millis(1)))
            .drive::<TokioRuntime>()
            .await
            .unwrap_err();
        assert!(matches!(err, AioductError::Timeout));
    }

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
        let exec = executor::poll_executor::<tokio_rt::TokioRuntime>();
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

    impl hyper::rt::Read for DummyStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for DummyStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(0))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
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
            .drive::<TokioRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![addr]);
    }

    #[tokio::test]
    async fn static_resolver_override_miss_no_fallback() {
        let sr = StaticResolver::new(None);
        let err = sr
            .resolve(ResolveRequest::new("unknown.com", 80))
            .drive::<TokioRuntime>()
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
            .drive::<TokioRuntime>()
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
            .drive::<TokioRuntime>()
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
            .drive::<TokioRuntime>()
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
            .drive::<TokioRuntime>()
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
            .drive::<TokioRuntime>()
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
            .drive::<TokioRuntime>()
            .await
            .unwrap();
        assert_eq!(result, vec![addr2]);
    }

    // ── DummyStream: Read/Write trait behavior ──────────────────────────

    #[test]
    fn dummy_stream_read_returns_ready_ok() {
        use hyper::rt::Read;
        let mut cx = Context::from_waker(Waker::noop());
        let mut stream = DummyStream;
        let mut buf = [0u8; 64];
        let mut read_buf = hyper::rt::ReadBuf::new(&mut buf);
        let result = Pin::new(&mut stream).poll_read(&mut cx, read_buf.unfilled());
        assert!(matches!(result, Poll::Ready(Ok(()))));
    }

    #[test]
    fn dummy_stream_write_returns_zero() {
        use hyper::rt::Write;
        let mut cx = Context::from_waker(Waker::noop());
        let mut stream = DummyStream;
        let result = Pin::new(&mut stream).poll_write(&mut cx, b"hello");
        match result {
            Poll::Ready(Ok(n)) => assert_eq!(n, 0),
            other => panic!("expected Poll::Ready(Ok(0)), got {other:?}"),
        }
    }

    #[test]
    fn dummy_stream_flush_returns_ready_ok() {
        use hyper::rt::Write;
        let mut cx = Context::from_waker(Waker::noop());
        let mut stream = DummyStream;
        let result = Pin::new(&mut stream).poll_flush(&mut cx);
        assert!(matches!(result, Poll::Ready(Ok(()))));
    }

    #[test]
    fn dummy_stream_shutdown_returns_ready_ok() {
        use hyper::rt::Write;
        let mut cx = Context::from_waker(Waker::noop());
        let mut stream = DummyStream;
        let result = Pin::new(&mut stream).poll_shutdown(&mut cx);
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
