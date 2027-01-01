//! Per-client discovery. A request holds an activity guard, never the task that
//! drives its lookup. The last engine closes all drivers, including idle timers.

mod driver;
mod machine;

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use event_listener::Event;
use futures_channel::oneshot;
use futures_core::Stream;
use futures_util::{FutureExt, future::Shared};
use http::Uri;
use parking_lot::Mutex;

use self::driver::{Driver, Lookup};
use self::machine::{Admission, DiscoveryOriginMachine, Outcome};
use super::resolve::check_direct;
use super::{DispatchDeadline, HttpEngineCore, HttpEngineInner};
use crate::clock::LazyMonoClock;
use crate::core::time::MonoTime;
#[cfg(any(test, all(feature = "http3", feature = "rustls")))]
use crate::endpoint_discovery::membership::Member;
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::observer::EndpointSubscription;
use crate::pool::{ConnectionPool, MemberPublisher, PoolKey, PoolOrigin, ProtocolHint};
use crate::proxy::{ProxyChain, ProxyDispatchRoute, ProxySettings};
use crate::runtime::executor::Session;
use crate::runtime::{
    EndpointAnswer, EndpointPlan, Resolve, RuntimeCompletion, RuntimeLocal, RuntimePoll,
};
use crate::timeout::race_deadline;
use crate::{AioductError, ClientSideLoadBalancingConfig};

pub(crate) trait AnswerStream:
    Stream<Item = Result<EndpointAnswer, AioductError>> + Unpin
{
}

impl<S> AnswerStream for S where S: Stream<Item = Result<EndpointAnswer, AioductError>> + Unpin {}

pub(super) struct Discovery<B, S: AnswerStream> {
    clock: LazyMonoClock,
    jitter_seed: fn() -> u64,
    config: ClientSideLoadBalancingConfig,
    drive: fn(EndpointPlan) -> S,
    observer: Option<EndpointSubscription>,
    origins: Mutex<HashMap<PoolOrigin, Arc<Origin<B, S>>>>,
}

impl<B, S: AnswerStream> Discovery<B, S> {
    pub(super) fn new(
        clock: LazyMonoClock,
        config: ClientSideLoadBalancingConfig,
        observer: Option<EndpointSubscription>,
        drive: fn(EndpointPlan) -> S,
    ) -> Self {
        Self {
            clock,
            jitter_seed: crate::entropy::non_crypto_jitter_u64,
            config,
            drive,
            observer,
            origins: Mutex::default(),
        }
    }

    fn origin(
        &self,
        key: &PoolOrigin,
        core: &HttpEngineCore<B>,
    ) -> Result<Arc<Origin<B, S>>, AioductError> {
        if let Some(origin) = self.origins.lock().get(key) {
            return Ok(origin.clone());
        }
        // Sample the per-origin jitter seed outside the `origins` mutex so no
        // OS entropy syscall executes while holding a lock.
        let jitter_seed = (self.jitter_seed)();
        let mut origins = self.origins.lock();
        if let Some(origin) = origins.get(key) {
            return Ok(origin.clone());
        }
        let origin = Arc::new(Origin {
            clock: self.clock.clone(),
            publisher: core
                .pool
                .member_publisher(key)
                .observe(self.observer.as_ref()),
            proxy: core.proxy.clone(),
            resolver: Arc::downgrade(core.resolver.as_ref().ok_or_else(|| {
                AioductError::Unsupported("endpoint discovery requires a resolver".into())
            })?),
            drive: self.drive,
            state: Mutex::new(State {
                machine: DiscoveryOriginMachine::new(
                    self.config.clone(),
                    core.address_family,
                    core.local_address,
                    jitter_seed,
                    self.observer.is_some(),
                )?,
                lookup: None,
                waiting: None,
            }),
            idle: Event::new(),
            shutdown: Event::new(),
        });
        origins.insert(key.clone(), origin.clone());
        Ok(origin)
    }
}

impl<B, S: AnswerStream> Drop for Discovery<B, S> {
    fn drop(&mut self) {
        for origin in self.origins.get_mut().values() {
            let (waiting, lookup) = {
                let mut state = origin.state.lock();
                state.machine.close();
                (state.waiting.take(), state.lookup.take())
            };
            drop(waiting);
            if let Some(lookup) = lookup {
                lookup.shutdown();
            }
            origin.shutdown.notify(usize::MAX);
        }
    }
}

struct Origin<B, S: AnswerStream> {
    clock: LazyMonoClock,
    publisher: MemberPublisher<B>,
    proxy: Option<ProxySettings>,
    resolver: Weak<dyn Resolve>,
    drive: fn(EndpointPlan) -> S,
    state: Mutex<State<B, S>>,
    idle: Event,
    shutdown: Event,
}

struct State<B, S: AnswerStream> {
    machine: DiscoveryOriginMachine<Session>,
    lookup: Option<Lookup<B, S>>,
    waiting: Option<Batch>,
}

// Keep completed batches distinct. A late poll must see its own round even
// when another lookup has already finished.
type Receiver = Shared<oneshot::Receiver<Result<(), AioductError>>>;

struct Batch {
    send: oneshot::Sender<Result<(), AioductError>>,
    receive: Receiver,
}

enum Request {
    Ready(Outcome),
    Wait { receive: Receiver, follower: bool },
}

impl<B, S: AnswerStream> State<B, S> {
    fn admit(&mut self, uri: &Uri, now: MonoTime) -> Request {
        match self.machine.admit(uri, now) {
            Admission::Ready(outcome) => Request::Ready(outcome),
            Admission::Lead => {
                let (send, receive) = oneshot::channel();
                let receive = receive.shared();
                self.waiting = Some(Batch {
                    send,
                    receive: receive.clone(),
                });
                Request::Wait {
                    receive,
                    follower: false,
                }
            }
            Admission::Follow => {
                // Lead installs the channel under this same lock.
                let Some(batch) = &self.waiting else {
                    unreachable!("discovery follower without a batch")
                };
                Request::Wait {
                    receive: batch.receive.clone(),
                    follower: true,
                }
            }
        }
    }
}

pub(crate) struct Activity<B, S: AnswerStream>(Arc<Origin<B, S>>);

impl<B, S: AnswerStream> Activity<B, S> {
    // Admission must recheck freshness and generation under the publication
    // lock. Do not carry a snapshot across a wait for physical capacity.
    #[cfg(any(test, all(feature = "http3", feature = "rustls")))]
    pub(super) fn with_members<T>(
        &self,
        select: impl FnOnce(&mut dyn Iterator<Item = &Member>) -> T,
    ) -> T {
        let state = self.0.state.lock();
        let machine = &state.machine;
        select(
            &mut machine
                .table()
                .eligible(self.0.clock.now(), machine.config()),
        )
    }
}

impl<B, S: AnswerStream> Drop for Activity<B, S> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        if state.machine.leave() {
            let waiting = state.waiting.take();
            drop(state);
            drop(waiting);
            self.0.idle.notify(usize::MAX);
        }
    }
}

fn discovery_route(
    uri: &Uri,
    chain: Option<&ProxyChain>,
    settings: Option<&ProxySettings>,
) -> Result<ProxyDispatchRoute, AioductError> {
    ProxyDispatchRoute::resolve(uri, chain, settings, ProtocolHint::Auto, None)
}

impl<B: 'static> HttpEngineCore<B> {
    async fn discover<R: RuntimeCompletion, S: AnswerStream + 'static>(
        &self,
        discovery: Option<&Discovery<B, S>>,
        uri: &Uri,
        deadline: DispatchDeadline,
        spawn: impl FnOnce(Driver<B, S>),
    ) -> Result<Option<Activity<B, S>>, AioductError> {
        self.clock.assert_runtime::<R>();
        #[cfg(debug_assertions)]
        if let Some((clock, _)) = deadline.clock_and_end() {
            self.clock
                .clock_for_runtime::<R>()
                .assert_same_timeline(clock);
        }
        deadline.check()?;
        let Some(discovery) = discovery else {
            return Ok(None);
        };
        let route = discovery_route(uri, self.proxy_chain.as_ref(), self.proxy.as_ref())?;
        let destination = route.destination();
        if !self.load_balancing_applies(destination.authority()) {
            return Ok(None);
        }
        check_direct(&route)?;
        let key = PoolKey::new(
            destination.scheme().clone(),
            destination.authority().clone(),
        );
        let origin = discovery.origin(&key.origin, self)?;
        let clock = origin.clock.clock_for_runtime::<R>();
        let session = Session::current();
        let (start, mut admission) = {
            let mut state = origin.state.lock();
            deadline.check()?;
            let start = state.machine.enter(session);
            (start, state.admit(uri, clock.now()))
        };
        let activity = Activity(origin);
        if start {
            spawn(Driver::new(activity.0.clone(), session));
        }
        loop {
            match admission {
                Request::Ready(outcome) => {
                    outcome.into_result()?;
                    return Ok(Some(activity));
                }
                Request::Wait { receive, follower } => {
                    // Charging the FIFO can run user wakers. Only deferred publication
                    // may enter the pool while holding the membership lock.
                    let charge = follower
                        .then(|| self.pool.wait_for_discovery(key.clone(), deadline.end()))
                        .transpose()?;
                    let result = if let Some((clock, end)) = deadline.clock_and_end() {
                        race_deadline(receive, clock.sleep_until::<R>(end))
                            .await
                            .ok_or_else(|| deadline.timeout_error())?
                    } else {
                        receive.await
                    };
                    drop(charge);
                    deadline.check()?;
                    result.map_err(|_| std::io::Error::other("discovery task stopped"))??;
                    // An answer may expire before a parked caller resumes. Rejoin
                    // discovery under the original deadline and waiter budget.
                    admission = activity.0.state.lock().admit(uri, clock.now());
                }
            }
        }
    }
}

/// Mode-specific driver spawning seam for [`HttpEngineInner::discover`].
pub(crate) trait DiscoverMode<R: RuntimeCompletion>: ExecutionMode {
    fn spawn_driver(
        driver: Driver<Self::BoxBody, Self::DiscoveryAnswers>,
        pool: &ConnectionPool<Self::BoxBody>,
    );
}

impl<R: RuntimePoll> DiscoverMode<R> for SendMode {
    #[inline]
    fn spawn_driver(
        driver: Driver<Self::BoxBody, Self::DiscoveryAnswers>,
        pool: &ConnectionPool<Self::BoxBody>,
    ) {
        R::spawn_send(driver.run::<R>(pool.discovery_activity()));
    }
}

impl<R: RuntimeLocal> DiscoverMode<R> for LocalMode {
    #[inline]
    fn spawn_driver(
        driver: Driver<Self::BoxBody, Self::DiscoveryAnswers>,
        pool: &ConnectionPool<Self::BoxBody>,
    ) {
        R::spawn_local(driver.run::<R>(pool.discovery_activity()));
    }
}

impl<R, C, M: ExecutionMode> HttpEngineInner<R, C, M> {
    pub(crate) async fn discover(
        &self,
        uri: &Uri,
        deadline: DispatchDeadline,
    ) -> Result<Option<Activity<M::BoxBody, M::DiscoveryAnswers>>, AioductError>
    where
        R: RuntimeCompletion,
        M: DiscoverMode<R>,
    {
        self.core
            .discover::<R, _>(self.discovery.as_ref(), uri, deadline, |driver| {
                M::spawn_driver(driver, &self.core.pool);
            })
            .await
    }
}

#[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
mod tests;

#[cfg(test)]
mod mode_tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::rc::Rc;

    use crate::client::HttpEngineBuilder;
    use crate::client::builder::BuildEngineMode;
    use crate::observer::NoopObserver;
    use crate::runtime::fake::{FakeHandle, FakeLocalRuntime, FakeRuntime};

    use super::*;

    #[test]
    fn discover_future_is_send_for_generic_send_runtime() {
        fn assert_send<T: Send>(_: T) {}
        fn check<R: RuntimePoll, C: Sync>(engine: &HttpEngineInner<R, C, SendMode>, uri: &Uri) {
            assert_send(engine.discover(uri, DispatchDeadline::default()));
        }

        let engine = HttpEngineBuilder::<FakeRuntime, (), NoopObserver, SendMode>::new(())
            .build_inner()
            .unwrap();
        let uri = Uri::from_static("http://discover-send.test/");
        check(&engine.inner, &uri);
    }

    #[test]
    fn discover_dual_mode_parity_with_fake_runtimes() {
        fn verify<R, C, M>(rt: &FakeHandle, connector: C)
        where
            R: RuntimeCompletion,
            C: Clone,
            M: BuildEngineMode<R> + DiscoverMode<R>,
        {
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)), 80);
            let uri = Uri::from_static("http://discover-dual.test/");
            let deadline = DispatchDeadline::none();

            let disabled = HttpEngineBuilder::<R, C, NoopObserver, M>::new(connector.clone())
                .resolve("discover-dual.test", addr)
                .build_inner()
                .unwrap();
            assert!(
                rt.block_on(disabled.inner.discover(&uri, deadline))
                    .unwrap()
                    .is_none()
            );
            assert!(rt.elapsed().is_zero());
            assert_eq!(rt.spawned_count(), 0);

            let enabled = HttpEngineBuilder::<R, C, NoopObserver, M>::new(connector)
                .resolve("discover-dual.test", addr)
                .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
                .build_inner()
                .unwrap();
            let activity = rt
                .block_on(enabled.inner.discover(&uri, deadline))
                .unwrap()
                .expect("expected Some(Activity) when client-side load balancing is enabled");
            assert!(rt.elapsed().is_zero());
            assert_eq!(rt.spawned_count(), 1);
            let members: Vec<SocketAddr> =
                activity.with_members(|iter| iter.map(|m| m.address).collect());
            assert_eq!(members, vec![addr]);

            drop(activity);
            drop(enabled);
            rt.run_until_stalled();
            assert_eq!(rt.pending_tasks(), 0);
        }

        FakeRuntime::enter(|rt| verify::<FakeRuntime, (), SendMode>(rt, ()));
        FakeLocalRuntime::enter(|rt| {
            verify::<FakeLocalRuntime, Rc<()>, LocalMode>(rt, Rc::new(()))
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock instances must share one monotonic Timeline")]
    fn discover_rejects_mismatched_deadline_timeline_at_entry() {
        FakeRuntime::enter(|rt| {
            let engine = HttpEngineBuilder::<FakeRuntime, (), NoopObserver, SendMode>::new(())
                .build_inner()
                .unwrap();
            let _ = engine.inner.core.clock.clock_for_runtime::<FakeRuntime>();
            rt.advance(std::time::Duration::from_millis(1));
            let detached = crate::client::AttemptTimeouts::for_runtime::<FakeRuntime>(
                None,
                Some(std::time::Duration::from_secs(1)),
            )
            .request_deadline();
            let uri = Uri::from_static("http://mismatch.test/");
            let _ = rt.block_on(engine.inner.discover(&uri, detached));
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock must match the driving RuntimeCompletion")]
    fn discover_rejects_mismatched_runtime_at_entry() {
        FakeLocalRuntime::enter(|rt| {
            let engine = HttpEngineBuilder::<FakeRuntime, (), NoopObserver, SendMode>::new(())
                .build_inner()
                .unwrap();
            let uri = Uri::from_static("http://runtime-mismatch.test/");
            let _ = rt.block_on(engine.inner.core.discover::<FakeLocalRuntime, _>(
                engine.inner.discovery.as_ref(),
                &uri,
                DispatchDeadline::none(),
                |_| {},
            ));
        });
    }
}
