use std::sync::atomic::AtomicUsize;
use std::sync::mpsc;
use std::task::{Context, Wake, Waker};
use std::thread;
use std::time::Duration;

use futures_util::{FutureExt, StreamExt, stream};
use smol::{block_on, channel};

use super::*;
use crate::runtime::EndpointPlanStream;
use crate::runtime::resolve_plan::TestRuntime;
use crate::{
    AddressFamily, AioductError, EndpointOutcome, EndpointSelection, FallbackResolver,
    StaticResolver, SystemResolver,
};

// Only the OS call is gated. Admission, the worker, the client session and
// every resolver in the chain are the production implementations.
type Release = mpsc::Sender<()>;
type Gate = channel::Sender<Release>;

scoped_thread_local!(static GATE: Gate);

pub(super) fn wake_signal() -> (Waker, mpsc::Receiver<()>) {
    struct Signal(mpsc::Sender<()>);

    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            let _ = self.0.send(());
        }
    }

    let (send, recv) = mpsc::channel();
    (Waker::from(Arc::new(Signal(send))), recv)
}

pub(super) fn gate() -> Option<Gate> {
    GATE.is_set().then(|| GATE.with(Clone::clone))
}

pub(super) fn pause(gate: Gate) {
    assert_eq!(thread::current().name(), Some("aioduct-dns"));
    let (release, wait) = mpsc::channel();
    gate.send_blocking(release).unwrap();
    wait.recv_timeout(Duration::from_secs(2)).unwrap();
}

fn query() -> EndpointQuery {
    EndpointQuery {
        host: "localhost".into(),
        port: 443,
        address_family: AddressFamily::Any,
        selection: EndpointSelection::Initial,
        timeout: None,
    }
}

async fn stall(
    resolver: &dyn Resolve,
    query: EndpointQuery,
) -> (EndpointPlanStream<TestRuntime>, Release) {
    let (gate, started) = channel::unbounded();
    let answers = GATE.set(&gate, || {
        let mut answers = resolver.resolve_endpoints(query).drive::<TestRuntime>();
        assert!(answers.next().now_or_never().is_none());
        answers
    });
    drop(gate);
    (answers, started.recv().await.unwrap())
}

struct Pending {
    answers: EndpointPlanStream<TestRuntime>,
    wakes: mpsc::Receiver<()>,
}

impl Pending {
    fn poll(mut answers: EndpointPlanStream<TestRuntime>) -> Self {
        let (waker, wakes) = wake_signal();
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut answers).poll_next(&mut cx).is_pending());
        Self { answers, wakes }
    }

    fn assert_closed(&mut self) {
        self.wakes.try_recv().unwrap();
        assert!(self.answers.next().now_or_never().unwrap().is_none());
    }
}

struct Closing {
    running: Pending,
    queued: Pending,
    started: channel::Receiver<Release>,
    release: Release,
}

async fn stall_pair(resolver: &dyn Resolve) -> Closing {
    let (running, release) = stall(resolver, query()).await;
    let running = Pending::poll(running);
    let (gate, started) = channel::unbounded();
    let queued = GATE.set(&gate, || {
        Pending::poll(resolver.resolve_endpoints(query()).drive::<TestRuntime>())
    });
    drop(gate);
    assert!(!started.is_closed() && started.is_empty());
    Closing {
        running,
        queued,
        started,
        release,
    }
}

fn check_closed(mut closing: Closing) {
    // Neither query has a deadline. Shutdown itself must have woken both.
    closing.running.assert_closed();
    closing.queued.assert_closed();
    // Even a retained, exhausted stream must release its queued operation.
    assert!(closing.started.is_closed() && closing.started.is_empty());
    // If dropping the client or runtime joined the worker, its watchdog
    // would have fired and the release channel would be disconnected.
    closing.release.send(()).unwrap();
}

fn assert_address(mut answers: EndpointPlanStream<TestRuntime>) {
    let answer = block_on(answers.next()).unwrap().unwrap();
    assert!(matches!(answer.outcome, EndpointOutcome::Addresses(addrs)
        if !addrs.is_empty() && addrs.iter().all(|a| a.ip().is_loopback())));
}

fn assert_waits_for_original(mut retry: EndpointPlanStream<TestRuntime>) {
    assert!(matches!(
        block_on(retry.next()),
        Some(Err(AioductError::Timeout))
    ));
    assert!(block_on(retry.next()).is_none());
}

fn short_query() -> EndpointQuery {
    EndpointQuery {
        timeout: Some(Duration::from_millis(30)),
        ..query()
    }
}

#[test]
fn client_budget_preserves_ordinary_address_lookups() {
    let host = "service.test";
    let addresses = vec![
        "127.0.0.1:8443".parse().unwrap(),
        "[::1]:9443".parse().unwrap(),
    ];
    let mut overrides = StaticResolver::new(None);
    overrides.add(host.into(), addresses.clone());
    let resolver = for_client(Arc::new(overrides));
    assert_eq!(
        block_on(
            resolver
                .resolve(ResolveRequest::new(host, 443))
                .drive::<TestRuntime>()
        )
        .unwrap(),
        addresses
    );
    let err = block_on(
        resolver
            .resolve(ResolveRequest::new("absent.test", 443))
            .drive::<TestRuntime>(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AioductError::Io(ref io) if io.kind() == std::io::ErrorKind::AddrNotAvailable
    ));
}

#[test]
fn exhausted_streams_release_client_state_on_completion_and_shutdown() {
    // Static answers keep worker lifetimes out of the ownership check.
    let mut inner = StaticResolver::new(None);
    inner.add(query().host, vec!["127.0.0.1:443".parse().unwrap()]);
    let resolver = ClientResolver {
        inner: Arc::new(inner),
        client: Arc::default(),
    };
    let client = Arc::downgrade(&resolver.client);
    let mut completed = resolver.resolve_endpoints(query()).drive::<TestRuntime>();
    let mut closed = resolver.resolve_endpoints(query()).drive::<TestRuntime>();

    block_on(completed.next()).unwrap().unwrap();
    assert!(block_on(completed.next()).is_none());
    drop(resolver);
    assert!(block_on(closed.next()).is_none());
    assert!(client.upgrade().is_none());
    drop((completed, closed));
}

#[test]
fn dropping_client_resolver_before_driving_or_polling_skips_inner_lookup() {
    struct CountingEndpoints(Arc<AtomicUsize>);

    impl Resolve for CountingEndpoints {
        fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
            self.0.fetch_add(1, Ordering::SeqCst);
            SystemResolver.resolve(request)
        }

        fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
            self.0.fetch_add(1, Ordering::SeqCst);
            SystemResolver.resolve_endpoints(query)
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = for_client(Arc::new(CountingEndpoints(calls.clone())));
    let plan = resolver.resolve_endpoints(query());
    let driven_before_drop = resolver.resolve_endpoints(query()).drive::<TestRuntime>();
    let expired_resolve =
        resolver.resolve(ResolveRequest::new("localhost", 443).with_timeout(Some(Duration::ZERO)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    drop(resolver);

    let mut answers_before = plan.drive::<TestRuntime>();
    assert!(block_on(answers_before.next()).is_none());
    let mut answers_after = driven_before_drop;
    assert!(block_on(answers_after.next()).is_none());
    assert!(matches!(
        block_on(expired_resolve.drive::<TestRuntime>()),
        Err(AioductError::Timeout)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn the_deadline_does_not_release_the_physical_lookup() {
    let resolver = for_client(Arc::new(SystemResolver));
    let mut first = query();
    first.timeout = Some(Duration::from_millis(100));
    let (mut answers, release) = block_on(stall(resolver.as_ref(), first));
    assert!(matches!(
        block_on(answers.next()),
        Some(Err(AioductError::Timeout))
    ));
    assert!(block_on(answers.next()).is_none());
    for _ in 0..3 {
        let mut retry = short_query();
        retry.address_family = AddressFamily::Ipv4Only;
        let (gate, started) = channel::unbounded();
        let answers = GATE.set(&gate, || {
            let mut answers = resolver.resolve_endpoints(retry).drive::<TestRuntime>();
            assert!(answers.next().now_or_never().is_none());
            answers
        });
        drop(gate);
        assert_waits_for_original(answers);
        assert!(started.is_closed() && started.is_empty());
    }
    let mut fresh = resolver.resolve_endpoints(query()).drive::<TestRuntime>();
    assert!(fresh.next().now_or_never().is_none());
    release.send(()).unwrap();
    assert_address(fresh);
}

#[test]
fn nested_static_and_fallback_branches_use_the_same_client_budget() {
    let mut overrides = StaticResolver::with_fallback(SystemResolver);
    overrides.add("fixed.test".into(), vec!["127.0.0.1:443".parse().unwrap()]);
    let chain = FallbackResolver::new(StaticResolver::new(None), overrides);
    let resolver = for_client(Arc::new(chain));
    let (answers, release) = block_on(stall(resolver.as_ref(), query()));
    drop(answers);

    // Only the lazy system branch can capture this thread's gate.
    let retry = resolver.resolve_endpoints(query()).drive::<TestRuntime>();
    let (gate, started) = channel::unbounded();
    let retry = thread::spawn(move || GATE.set(&gate, || Pending::poll(retry)))
        .join()
        .unwrap();
    assert!(!started.is_closed() && started.is_empty());
    let mut fixed = query();
    fixed.host = "fixed.test".into();
    assert_address(resolver.resolve_endpoints(fixed).drive::<TestRuntime>());
    assert_address(
        SystemResolver
            .resolve_endpoints(query())
            .drive::<TestRuntime>(),
    );
    assert!(retry.wakes.try_recv().is_err());
    assert!(started.is_empty());
    release.send(()).unwrap();
    retry.wakes.recv_timeout(Duration::from_secs(2)).unwrap();
    let mut answers = retry.answers;
    assert!(answers.next().now_or_never().is_none());
    started.recv_blocking().unwrap().send(()).unwrap();
    assert_address(answers);
}

#[test]
fn closing_during_poll_discards_the_ready_answer() {
    struct CloseOnAnswer(channel::Receiver<Arc<dyn Resolve>>);

    impl Resolve for CloseOnAnswer {
        fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
            SystemResolver.resolve(request)
        }

        fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
            let mut answers = SystemResolver
                .resolve_endpoints(query)
                .drive::<TestRuntime>();
            let owner = self.0.clone();
            EndpointPlan::from_stream(stream::once(async move {
                let answer = answers.next().await.unwrap().unwrap();
                // Close after the worker replied but before poll_next returns.
                drop(owner.try_recv().unwrap());
                Ok(answer)
            }))
        }
    }

    let (send, owner) = channel::bounded(1);
    let resolver = for_client(Arc::new(CloseOnAnswer(owner)));
    let mut answers = resolver.resolve_endpoints(query()).drive::<TestRuntime>();
    send.try_send(resolver).unwrap();
    assert!(block_on(answers.next()).is_none());
}

#[test]
fn an_expired_or_unpolled_query_never_reaches_a_worker() {
    let (gate, started) = channel::unbounded();
    GATE.set(&gate, || {
        drop(
            SystemResolver
                .resolve_endpoints(query())
                .drive::<TestRuntime>(),
        );
        let mut expired = query();
        expired.timeout = Some(Duration::ZERO);
        let mut answers = SystemResolver
            .resolve_endpoints(expired)
            .drive::<TestRuntime>();
        assert!(matches!(
            block_on(answers.next()),
            Some(Err(AioductError::Timeout))
        ));
    });
    drop(gate);
    assert!(started.is_closed() && started.is_empty());
}

// Supply one known member, then stall a real system refresh on the worker.
struct WarmSystem(Gate);

impl Resolve for WarmSystem {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        SystemResolver.resolve(request)
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        if query.selection == EndpointSelection::Initial {
            let mut initial = StaticResolver::new(None);
            initial.add(query.host.clone(), vec!["127.0.0.1:443".parse().unwrap()]);
            return EndpointPlan::from_stream(
                initial
                    .resolve_endpoints(query)
                    .drive::<TestRuntime>()
                    .map(|item| {
                        item.map(|mut answer| {
                            answer.ttl = Some(Duration::ZERO);
                            answer
                        })
                    }),
            );
        }
        GATE.set(&self.0, || SystemResolver.resolve_endpoints(query))
    }
}

mod contract {
    macro_rules! runtime_tests {
        ($name:ident, $runtime:ident, $client:ident, $blocking:ident, $build:ident) => {
            mod $name {
                mod core {
                    use super::super::super::*;
                    use crate::runtime::$runtime;
                    use crate::{RuntimeCompletion, $client};

                    #[test]
                    fn warm_requests_and_shutdown_do_not_wait_for_a_blocked_refresh() {
                        let (gate, started) = channel::unbounded();
                        let release = $runtime::block_on(async {
                            let config = crate::ClientSideLoadBalancingConfig::default()
                                .min_refresh_interval(Duration::from_millis(5));
                            let client = $client::builder()
                                .resolver(WarmSystem(gate))
                                .client_side_load_balancing(config)
                                .$build()
                                .unwrap();
                            let uri = "https://localhost/".parse().unwrap();
                            let _active = client
                                .inner
                                .discover(&uri, Default::default())
                                .await
                                .unwrap()
                                .unwrap();
                            let release = started.recv().await.unwrap();
                            for _ in 0..100 {
                                let result = client
                                    .inner
                                    .discover(&uri, Default::default())
                                    .now_or_never();
                                assert!(matches!(result, Some(Ok(Some(_)))));
                            }
                            assert!(started.is_empty());
                            drop(client);
                            release
                        })
                        .unwrap();
                        release.send(()).unwrap();
                    }

                    #[test]
                    fn runtime_and_client_can_close_during_system_discovery() {
                        let stalled = $runtime::block_on(async {
                            let client = $client::builder()
                                .client_side_load_balancing(Default::default())
                                .$build()
                                .unwrap();
                            stall_pair(client.inner.core.resolver.as_deref().unwrap()).await
                        })
                        .unwrap();
                        check_closed(stalled);
                    }

                    #[test]
                    fn clones_share_capacity_while_other_clients_are_independent() {
                        let build = || {
                            $client::builder()
                                .client_side_load_balancing(Default::default())
                                .$build()
                                .unwrap()
                        };
                        let first = build();
                        let clone = first.clone();
                        let second = build();
                        let (answers, release) = block_on(stall(
                            first.inner.core.resolver.as_deref().unwrap(),
                            query(),
                        ));
                        drop(answers);
                        drop(first);
                        let shared = clone.inner.core.resolver.as_ref().unwrap();
                        let independent = second.inner.core.resolver.as_ref().unwrap();
                        assert_waits_for_original(
                            shared
                                .resolve_endpoints(short_query())
                                .drive::<TestRuntime>(),
                        );
                        assert_address(
                            independent
                                .resolve_endpoints(query())
                                .drive::<TestRuntime>(),
                        );
                        release.send(()).unwrap();
                        assert_address(shared.resolve_endpoints(query()).drive::<TestRuntime>());
                    }
                }

                #[cfg(feature = "blocking")]
                mod blocking {
                    use super::super::super::*;
                    use crate::{$blocking, $client};

                    #[test]
                    fn blocking_shutdown_does_not_join_a_warm_refresh() {
                        let (gate, started) = channel::unbounded();
                        let config = crate::ClientSideLoadBalancingConfig::default()
                            .min_refresh_interval(Duration::from_millis(5));
                        let inner = $client::builder()
                            .resolver(WarmSystem(gate))
                            .client_side_load_balancing(config)
                            .$build()
                            .unwrap();
                        let client = $blocking::new(inner).unwrap();
                        let uri = "https://localhost/".parse().unwrap();
                        let release = client.drive_for_test(async {
                            let _active = client
                                .inner()
                                .inner
                                .discover(&uri, Default::default())
                                .await
                                .unwrap()
                                .unwrap();
                            started.recv().await.unwrap()
                        });
                        drop(client);
                        release.send(()).unwrap();
                    }

                    #[test]
                    fn closing_the_last_session_does_not_join_the_dns_worker() {
                        let inner = $client::builder()
                            .client_side_load_balancing(Default::default())
                            .$build()
                            .unwrap();
                        let client = $blocking::new(inner).unwrap();
                        let resolver = client.inner().inner.core.resolver.as_deref().unwrap();
                        let stalled = client.drive_for_test(stall_pair(resolver));
                        drop(client);
                        check_closed(stalled);
                    }
                }
            }
        };
    }

    #[cfg(feature = "tokio")]
    runtime_tests!(tokio, TokioRuntime, TokioClient, BlockingTokioClient, build);
    #[cfg(feature = "smol")]
    runtime_tests!(smol, SmolRuntime, SmolClient, BlockingSmolClient, build);
    #[cfg(feature = "compio")]
    runtime_tests!(
        compio,
        CompioRuntime,
        CompioClient,
        BlockingCompioClient,
        build
    );
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn paused_tokio_system_discovery_follows_runtime_clock_not_wall_clock() {
    use crate::runtime::TokioRuntime;

    // 1. Wall clock ahead of virtual timeout: paused Tokio time stays before
    // `timeout` while real wall time sleeps past it; the lookup must still
    // submit and succeed instead of failing with a wall-clock `TimedOut`.
    let mut still_valid = query();
    still_valid.timeout = Some(Duration::from_millis(20));
    let (gate, started) = channel::unbounded();
    let mut answers = GATE.set(&gate, || {
        let mut answers = SystemResolver
            .resolve_endpoints(still_valid)
            .drive::<TokioRuntime>();
        // Poll once to anchor the timeout on Tokio's paused clock, without
        // letting Tokio auto-advance virtual time.
        assert!(answers.next().now_or_never().is_none());
        answers
    });
    drop(gate);
    std::thread::sleep(Duration::from_millis(40));
    let (waker, wakes) = wake_signal();
    let mut cx = Context::from_waker(&waker);
    assert!(Pin::new(&mut answers).poll_next(&mut cx).is_pending());
    // Release the OS DNS worker and wait for it to wake the stream, still
    // without auto-advancing Tokio's paused clock past `timeout`.
    started.recv_blocking().unwrap().send(()).unwrap();
    wakes.recv_timeout(Duration::from_secs(2)).unwrap();
    let answer = answers.next().now_or_never().unwrap().unwrap().unwrap();
    assert!(matches!(
        answer.outcome,
        EndpointOutcome::Addresses(ref addrs) if !addrs.is_empty()
    ));

    // 2. Virtual clock ahead of wall clock: a gated lookup with a 5s timeout
    // anchors at virtual `t0` on first poll, reaches the OS worker, and then
    // expires immediately when virtual time advances by 5s even though wall
    // clock barely moved.
    let (gate, started) = channel::unbounded();
    let mut virtual_timeout = query();
    virtual_timeout.timeout = Some(Duration::from_secs(5));
    let mut answers = GATE.set(&gate, || {
        let mut answers = SystemResolver
            .resolve_endpoints(virtual_timeout)
            .drive::<TokioRuntime>();
        assert!(answers.next().now_or_never().is_none());
        answers
    });
    drop(gate);
    let release = started.recv_blocking().unwrap();
    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(matches!(
        answers.next().now_or_never(),
        Some(Some(Err(AioductError::Timeout)))
    ));
    assert!(answers.next().now_or_never() == Some(None));
    release.send(()).unwrap();

    // 3. Zero timeout fails immediately without reaching a worker thread even
    // when virtual time is already far ahead of wall clock.
    tokio::time::advance(Duration::from_secs(10)).await;
    let (gate, started) = channel::unbounded();
    let mut expired = query();
    expired.timeout = Some(Duration::ZERO);
    let mut expired_answers = GATE.set(&gate, || {
        SystemResolver
            .resolve_endpoints(expired)
            .drive::<TokioRuntime>()
    });
    drop(gate);
    assert!(matches!(
        expired_answers.next().await,
        Some(Err(AioductError::Timeout))
    ));
    assert!(started.is_closed() && started.is_empty());
}

#[test]
fn client_scoped_enforces_query_and_outer_timeouts_and_closed_precedence() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::runtime::fake::FakeRuntime;

    struct RecordingPendingEndpoints {
        calls: Arc<AtomicUsize>,
        observed: Arc<Mutex<Option<Option<Duration>>>>,
    }

    impl Resolve for RecordingPendingEndpoints {
        fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
            ResolvePlan::ready(Ok(Vec::new()))
        }

        fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.observed.lock().unwrap() = Some(query.timeout);
            EndpointPlan::from_stream(stream::pending())
        }
    }

    FakeRuntime::enter(|rt| {
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::new(Mutex::new(None));
        let resolver = for_client(Arc::new(RecordingPendingEndpoints {
            calls: Arc::clone(&calls),
            observed: Arc::clone(&observed),
        }));

        // 1. Both query-level and outer `Some(Duration::ZERO)` short-circuit
        //    with `Timeout` without invoking `inner.resolve_endpoints`.
        let mut zero_query = resolver
            .resolve_endpoints(query().with_timeout(Some(Duration::ZERO)))
            .drive::<FakeRuntime>();
        assert!(matches!(
            rt.block_on(zero_query.next()),
            Some(Err(AioductError::Timeout))
        ));
        assert!(rt.block_on(zero_query.next()).is_none());

        let mut zero_outer = resolver
            .resolve_endpoints(query())
            .with_timeout(Some(Duration::ZERO))
            .drive::<FakeRuntime>();
        assert!(matches!(
            rt.block_on(zero_outer.next()),
            Some(Err(AioductError::Timeout))
        ));
        assert!(rt.block_on(zero_outer.next()).is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // 2. Outer `.with_timeout(6s)` narrows `query.timeout` (`10s` -> `6s`)
        //    delivered to `inner` and expires at exact `t0 + 6s` even when
        //    `inner` returns an unbounded pending stream.
        let t0 = FakeRuntime::now();
        let mut outer_narrow = resolver
            .resolve_endpoints(query().with_timeout(Some(Duration::from_secs(10))))
            .with_timeout(Some(Duration::from_secs(6)))
            .drive::<FakeRuntime>();
        assert!(matches!(
            rt.block_on(outer_narrow.next()),
            Some(Err(AioductError::Timeout))
        ));
        assert_eq!(FakeRuntime::now(), t0.plus(Duration::from_secs(6)));
        assert_eq!(
            *observed.lock().unwrap(),
            Some(Some(Duration::from_secs(6)))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 3. Inner `query.timeout = Some(4s)` under looser outer `.with_timeout(10s)`
        //    enforces the tighter 4s timeout even when `inner` ignores `query.timeout`.
        let t1 = FakeRuntime::now();
        let mut inner_narrow = resolver
            .resolve_endpoints(query().with_timeout(Some(Duration::from_secs(4))))
            .with_timeout(Some(Duration::from_secs(10)))
            .drive::<FakeRuntime>();
        assert!(matches!(
            rt.block_on(inner_narrow.next()),
            Some(Err(AioductError::Timeout))
        ));
        assert_eq!(FakeRuntime::now(), t1.plus(Duration::from_secs(4)));
        assert_eq!(
            *observed.lock().unwrap(),
            Some(Some(Duration::from_secs(4)))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // 4. Dropping the last `ClientResolver` takes precedence over
        //    `Some(Duration::ZERO)` and closes the stream cleanly (`None`).
        let mut closed_zero = resolver
            .resolve_endpoints(query().with_timeout(Some(Duration::ZERO)))
            .drive::<FakeRuntime>();
        drop(resolver);
        assert!(rt.block_on(closed_zero.next()).is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    });
}
