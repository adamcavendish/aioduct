use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use smol::channel;

use super::*;
use crate::body::BoxBodySend;
use crate::client::{AttemptTimeouts, HttpEngineBuilder};
use crate::endpoint_discovery::membership::NextRefresh;
use crate::observer::{EndpointEventKind, EndpointRecorder, NoopObserver};
use crate::pool::{TcpAdmission, TcpReuse};
use crate::runtime::EndpointAnswers;
use crate::runtime::fake::FakeRuntime;
use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};
use crate::{
    AddressFamily, EndpointAnswer, EndpointDiscoveryErrorKind, EndpointFamilies, EndpointOutcome,
    EndpointPlan, EndpointQuery, EndpointScope, EndpointSelection, NoEndpointsReason,
    PoolLimitKind, ProxyConfig, ProxySettings, Resolve, ResolvePlan, ResolveRequest,
};

struct Lookup {
    query: EndpointQuery,
    answers: channel::Sender<Result<EndpointAnswer, AioductError>>,
}

struct Script(channel::Sender<Lookup>);

fn script() -> (Script, channel::Receiver<Lookup>) {
    let (tx, rx) = channel::unbounded();
    (Script(tx), rx)
}

impl Resolve for Script {
    fn resolve(&self, _: ResolveRequest) -> ResolvePlan {
        panic!("ordinary resolution must not run")
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        let (answers, rx) = channel::unbounded();
        self.0.try_send(Lookup { query, answers }).unwrap();
        EndpointPlan::from_stream(rx)
    }
}

fn uri() -> Uri {
    "https://infer.test/".parse().unwrap()
}

fn address(n: u8) -> SocketAddr {
    ([192, 0, 2, n], 443).into()
}

fn positive(n: u8) -> EndpointAnswer {
    EndpointAnswer {
        scope: EndpointScope {
            fqdn: None,
            view: Default::default(),
            families: EndpointFamilies::Both,
        },
        families: EndpointFamilies::Both,
        outcome: EndpointOutcome::Addresses(vec![address(n)]),
        ttl: None,
    }
}

fn addresses<B, S: AnswerStream>(activity: &Activity<B, S>) -> Vec<SocketAddr> {
    activity.with_members(|members| members.map(|m| m.address).collect())
}

fn until<R: RuntimeCompletion, B>(
    core: &HttpEngineCore<B>,
    duration: Duration,
) -> DispatchDeadline {
    AttemptTimeouts::with_clock(core.clock.clock_for_runtime::<R>(), None, Some(duration))
        .request_deadline()
}

async fn dial<R: RuntimeCompletion, B: 'static>(
    core: &HttpEngineCore<B>,
    member: Member,
) -> Result<TcpAdmission<B>, AioductError> {
    let uri = uri();
    let key = PoolKey::new(
        uri.scheme().unwrap().clone(),
        uri.authority().unwrap().clone(),
    );
    let mut deadline = AttemptTimeouts::with_clock(
        core.clock.clock_for_runtime::<R>(),
        Some(Duration::from_secs(5)),
        None,
    )
    .start_connection();
    core.pool
        .acquire_tcp::<R>(
            &key,
            TcpReuse::Member {
                selected: &member,
                reuse: true,
            },
            &mut deadline,
            None,
        )
        .await
}

fn registered<B, S: AnswerStream>(
    core: &HttpEngineCore<B>,
    discovery: &Discovery<B, S>,
    uri: &Uri,
) -> Arc<Origin<B, S>> {
    let key = PoolOrigin::new(uri.scheme().unwrap().clone(), uri.authority().unwrap());
    discovery.origin(&key, core).unwrap()
}

fn origin<B, S: AnswerStream>(discovery: &Discovery<B, S>) -> Arc<Origin<B, S>> {
    let origins = discovery.origins.lock();
    assert_eq!(origins.len(), 1);
    origins.values().next().unwrap().clone()
}

async fn paused<R: RuntimeCompletion, B, S: AnswerStream>(origin: &Origin<B, S>) {
    while origin.state.lock().machine.has_drivers() {
        R::sleep(Duration::from_millis(1)).await;
    }
}

// Publish with explicit monotonic time between lookups. The executor may take
// arbitrarily long between returning and releasing a guard.
fn expire<B, S: AnswerStream>(origin: &Origin<B, S>, families: EndpointFamilies) {
    let mut state = origin.state.lock();
    assert!(state.lookup.is_none());
    let past = origin.clock.now().minus(Duration::from_secs(2));
    let mut a = positive(1);
    a.families = families;
    a.ttl = Some(Duration::ZERO);
    let id = state.machine.seed_round(families, past);
    state.machine.observe(id, past, Ok(a));
    state.machine.finish(id, past, None).unwrap();
}

mod contract {
    macro_rules! runtime_tests {
        ($name:ident, $runtime:ident, $client:ident, $blocking:ident, $build:ident) => {
            mod $name {
                mod core {
                    use super::super::super::*;
                    use crate::runtime::$runtime;
                    use crate::$client;

                    #[test]
                    fn background_refresh_retargets_an_unclaimed_tcp_dial_before_another_request() {
                        $runtime::block_on(async {
                            let (resolver, calls) = script();
                            let config = ClientSideLoadBalancingConfig::default()
                                .min_refresh_interval(Duration::from_millis(1));
                            let client = $client::builder().resolver(resolver)
                                .client_side_load_balancing(config).pool_max_connections_per_key(1)
                                .$build().unwrap();
                            let uri = uri();
                            let mut cold = Box::pin(client.inner.discover(&uri, Default::default()));
                            assert!(cold.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            let mut answer = positive(1);
                            answer.ttl = Some(Duration::ZERO);
                            lookup.answers.try_send(Ok(answer)).unwrap();
                            let activity = cold.await.unwrap().unwrap();
                            assert!(origin(client.inner.discovery.as_ref().unwrap()).publisher.events().is_none());
                            let a = activity.with_members(|members| *members.next().unwrap());
                            let TcpAdmission::Dial(old, _active) = dial::<$runtime, _>(&client.inner.core, a).await.unwrap() else {
                                panic!("expected a dial");
                            };
                            let mut pending = Box::pin(dial::<$runtime, _>(&client.inner.core, a));
                            assert!(pending.as_mut().now_or_never().is_none());
                            drop(lookup);
                            let refresh = calls.recv().await.unwrap();
                            refresh.answers.try_send(Ok(positive(2))).unwrap();
                            // Keep the answer stream open. Neither end of round nor
                            // another call to discover may be needed to evict A.
                            let TcpAdmission::Dial(next, _owner) = pending.await.unwrap() else {
                                panic!("expected a replacement dial");
                            };
                            assert_eq!(next.member_address(), Some(address(2)));
                            assert!(old.start::<$runtime>().await.is_err());
                            assert_eq!(client.pool_stats().waiters, 0);
                            assert_eq!(client.pool_stats().connections, 1);
                        }).unwrap();
                    }

                    #[test]
                    fn reconfirmation_renews_the_same_tcp_generation_and_empty_revokes_it() {
                        $runtime::block_on(async {
                            let (resolver, calls) = script();
                            let max_stale = Duration::from_secs(60);
                            let config = ClientSideLoadBalancingConfig::default()
                                .max_stale(max_stale)
                                .min_refresh_interval(Duration::from_millis(1));
                            let client = $client::builder().resolver(resolver)
                                .client_side_load_balancing(config).$build().unwrap();
                            let uri = uri();
                            let origin = registered(
                                &client.inner.core,
                                client.inner.discovery.as_ref().unwrap(),
                                &uri,
                            );
                            let publication = {
                                let mut state = origin.state.lock();
                                let past = origin
                                    .clock
                                    .now()
                                    .minus(max_stale + Duration::from_secs(2));
                                let mut expired = positive(1);
                                expired.ttl = Some(Duration::ZERO);
                                let id = state.machine.seed_round(EndpointFamilies::Both, past);
                                state.machine.observe(id, past, Ok(expired));
                                state.machine.finish(id, past, None).unwrap();
                                let machine = &state.machine;
                                origin.publisher.publish_view(machine.table(), machine.config())
                            };
                            publication.run();
                            let a = origin.state.lock().machine.table().members()[0];
                            assert!(matches!(dial::<$runtime, _>(&client.inner.core, a).await,
                                Err(AioductError::NoAvailableEndpoints {
                                    reason: NoEndpointsReason::MaxStaleExceeded
                                })));
                            let mut next = Box::pin(client.inner.discover(&uri, Default::default()));
                            assert!(next.as_mut().now_or_never().is_none());
                            let refresh = calls.recv().await.unwrap();
                            let mut renewed = positive(1);
                            renewed.ttl = Some(Duration::ZERO);
                            refresh.answers.try_send(Ok(renewed)).unwrap();
                            let activity = next.await.unwrap().unwrap();
                            assert_eq!(activity.with_members(|members| *members.next().unwrap()), a);
                            let TcpAdmission::Dial(reserved, _active) = dial::<$runtime, _>(&client.inner.core, a).await.unwrap() else {
                                panic!("expected a dial");
                            };
                            // TTL zero makes the next lookup due while the
                            // renewed permission still covers the reservation.
                            drop(refresh);
                            let refresh = calls.recv().await.unwrap();
                            let mut empty = positive(1);
                            empty.outcome = EndpointOutcome::NoData;
                            refresh.answers.try_send(Ok(empty)).unwrap();
                            drop(refresh);
                            while !origin.state.lock().machine.table().confirmed_empty() {
                                $runtime::sleep(Duration::from_millis(1)).await;
                            }
                            assert!(reserved.start::<$runtime>().await.is_err());
                            assert_eq!(client.pool_stats().connections, 0);
                        }).unwrap();
                    }

                    #[test]
                    fn failed_refresh_neither_revokes_nor_renews_tcp_permissions() {
                        $runtime::block_on(async {
                            let (resolver, calls) = script();
                            let max_stale = Duration::from_secs(60);
                            let config = ClientSideLoadBalancingConfig::default()
                                .max_stale(max_stale)
                                .min_refresh_interval(Duration::from_millis(1));
                            let client = $client::builder().resolver(resolver)
                                .client_side_load_balancing(config).$build().unwrap();
                            let uri = uri();
                            let origin = registered(
                                &client.inner.core,
                                client.inner.discovery.as_ref().unwrap(),
                                &uri,
                            );
                            let publication = {
                                let mut state = origin.state.lock();
                                let now = origin.clock.now();
                                let past = now.minus(max_stale + Duration::from_secs(2));
                                let id = state.machine.seed_round(EndpointFamilies::Both, past);
                                let mut a = positive(1);
                                a.families = EndpointFamilies::Ipv4;
                                a.ttl = Some(Duration::ZERO);
                                state.machine.observe(id, past, Ok(a));
                                let mut aaaa = positive(2);
                                aaaa.families = EndpointFamilies::Ipv6;
                                aaaa.outcome = EndpointOutcome::Addresses(vec![
                                    "[2001:db8::2]:443".parse().unwrap(),
                                ]);
                                aaaa.ttl = Some(Duration::ZERO);
                                state.machine.observe(id, now, Ok(aaaa));
                                state.machine.finish(id, now, None).unwrap();
                                let machine = &state.machine;
                                origin.publisher.publish_view(machine.table(), machine.config())
                            };
                            publication.run();
                            let activity = client.inner.discover(&uri, Default::default()).await.unwrap().unwrap();
                            let refresh = calls.recv().await.unwrap();
                            refresh.answers.try_send(Err(AioductError::Timeout)).unwrap();
                            drop(refresh);
                            while origin.state.lock().lookup.is_some() {
                                $runtime::sleep(Duration::from_millis(1)).await;
                            }
                            let a = origin.state.lock().machine.table().members()[0];
                            assert_eq!(a.address, address(1));
                            let b = activity.with_members(|members| *members.next().unwrap());
                            assert!(b.address.is_ipv6());
                            // A selection can age out before the pool first sees it.
                            let TcpAdmission::Dial(dials, _active) = dial::<$runtime, _>(&client.inner.core, a).await.unwrap() else {
                                panic!("expected a dial for AAAA");
                            };
                            assert_eq!(dials.member_address(), Some(b.address));
                        }).unwrap();
                    }

                    #[test]
                    fn cold_waiters_share_one_lookup_and_the_first_family_survives_leader_cancellation() {
                        $runtime::block_on(async {
                            let (resolver, calls) = script();
                            let client = $client::builder().resolver(resolver)
                                .client_side_load_balancing(Default::default()).$build().unwrap();
                            let clone = client.clone();
                            let uri = uri();
                            let alternate = "https://INFER.test:443/another".parse().unwrap();
                            let mut waits = (0..100).map(|i| {
                                let (client, uri) = if i % 2 == 0 { (&client, &uri) } else { (&clone, &alternate) };
                                let mut wait = Box::pin(client.inner.discover(uri, DispatchDeadline::default()));
                                assert!(wait.as_mut().now_or_never().is_none());
                                wait
                            }).collect::<Vec<_>>();
                            let lookup = calls.recv().await.unwrap();
                            assert_eq!(lookup.query.host, "infer.test");
                            assert_eq!(lookup.query.port, 443);
                            assert!(lookup.query.timeout.is_some());
                            assert_eq!(lookup.query.selection, EndpointSelection::Initial);
                            drop(waits.drain(..20));
                            let mut a = positive(1);
                            a.families = EndpointFamilies::Ipv4;
                            lookup.answers.try_send(Ok(a)).unwrap();
                            for wait in waits {
                                assert_eq!(addresses(&wait.await.unwrap().unwrap()), [address(1)]);
                            }
                            // Still waiting for AAAA. Warm callers never join this lookup.
                            let warm = client.inner.discover(&uri, DispatchDeadline::default()).now_or_never().unwrap().unwrap().unwrap();
                            assert_eq!(addresses(&warm), [address(1)]);
                            assert_eq!(
                                origin(client.inner.discovery.as_ref().unwrap())
                                    .state
                                    .lock()
                                    .machine.active(),
                                1
                            );
                            assert!(calls.is_empty());
                            drop(client);
                            assert!(!lookup.answers.is_closed());
                            drop(clone);
                            lookup.answers.closed().await;
                            assert!(lookup.answers.try_send(Ok(positive(2))).is_err());
                            assert_eq!(addresses(&warm), [address(1)]);
                        }).unwrap();
                    }

                    #[test]
                    fn waiter_limit_refunds_cancellation_and_independent_deadlines() {
                        $runtime::block_on(async {
                            let (resolver, calls) = script();
                            let client = $client::builder().resolver(resolver).pool_max_waiters(2)
                                .client_side_load_balancing(Default::default()).$build().unwrap();
                            let uri = uri();
                            let pending = || {
                                let mut wait = Box::pin(client.inner.discover(&uri, DispatchDeadline::default()));
                                assert!(wait.as_mut().now_or_never().is_none());
                                wait
                            };
                            let leader = pending();
                            let lookup = calls.recv().await.unwrap();
                            let follower = pending();
                            let cancelled = pending();
                            let stats = client.pool_stats();
                            assert_eq!(stats.waiters, 2);
                            assert_eq!(stats.hosts.len(), 1);
                            assert_eq!(stats.hosts[0].authority, "infer.test:443");
                            assert_eq!(stats.hosts[0].waiters, 2);
                            assert!(matches!(client.inner.discover(&uri, DispatchDeadline::default()).await,
                                Err(AioductError::PoolLimit { kind: PoolLimitKind::MaxWaiters, limit: Some(2) })));
                            drop(cancelled);
                            assert_eq!(client.pool_stats().waiters, 1);
                            assert!(matches!(client.inner.discover(&uri, until::<$runtime, _>(&client.inner.core, Duration::from_millis(10))).await, Err(AioductError::Timeout)));
                            assert_eq!(client.pool_stats().waiters, 1);
                            let replacement = pending();
                            lookup.answers.try_send(Ok(positive(1))).unwrap();
                            for wait in [leader, follower, replacement] {
                                assert_eq!(addresses(&wait.await.unwrap().unwrap()), [address(1)]);
                            }
                            assert_eq!(client.pool_stats().waiters, 0);
                            assert!(client.pool_stats().hosts.is_empty());
                            assert!(calls.is_empty());
                        }).unwrap();
                    }

                    #[test]
                    fn unsupported_resolvers_reject_every_waiter_and_disallow_stale_cache() {
                        $runtime::block_on(async {
                            let (resolver, calls) = script();
                            let client = $client::builder().resolver(resolver)
                                .client_side_load_balancing(Default::default()).$build().unwrap();
                            let uri = uri();
                            let mut first = Box::pin(client.inner.discover(&uri, Default::default()));
                            let mut second = Box::pin(client.inner.discover(&uri, Default::default()));
                            assert!(first.as_mut().now_or_never().is_none());
                            assert!(second.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            lookup.answers.try_send(Err(AioductError::Unsupported("no discovery".into()))).unwrap();
                            drop(lookup);
                            for waiter in [first, second] {
                                let error = waiter.await.err().unwrap();
                                assert!(matches!(&error, AioductError::Unsupported(msg) if msg == "no discovery"));
                                assert!(!crate::cache::allows_stale_on_error(&error));
                            }
                            assert!(calls.is_empty());
                        }).unwrap();
                    }

                    #[test]
                    fn a_direct_path_can_refresh_after_the_original_path_switches_to_a_proxy() {
                        $runtime::block_on(async {
                            let (resolver, calls) = script();
                            let proxied = Arc::new(AtomicBool::new(false));
                            let toggle = proxied.clone();
                            let settings = ProxySettings::default().custom(move |uri| {
                                (uri.path() == "/" && toggle.load(Ordering::Acquire))
                                    .then(|| ProxyConfig::http("http://proxy.test:8080").unwrap())
                            });
                            let config = ClientSideLoadBalancingConfig::default().max_stale(Duration::ZERO);
                            let client = $client::builder().resolver(resolver).proxy_settings(settings)
                                .client_side_load_balancing(config).$build().unwrap();
                            let uri = uri();
                            let mut cold = Box::pin(client.inner.discover(&uri, Default::default()));
                            assert!(cold.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            lookup.answers.try_send(Ok(positive(1))).unwrap();
                            drop(lookup);
                            let _active = cold.await.unwrap().unwrap();
                            let origin = origin(client.inner.discovery.as_ref().unwrap());
                            while origin.state.lock().lookup.is_some() {
                                $runtime::sleep(Duration::from_millis(1)).await;
                            }
                            proxied.store(true, Ordering::Release);
                            assert!(matches!(client.inner.discover(&uri, Default::default()).await, Err(AioductError::Unsupported(_))));
                            let direct = "https://infer.test/direct".parse().unwrap();
                            expire(&origin, EndpointFamilies::Both);
                            let mut next = Box::pin(client.inner.discover(&direct, Default::default()));
                            assert!(next.as_mut().now_or_never().is_none());
                            origin.idle.notify(usize::MAX);
                            let lookup = calls.recv().await.unwrap();
                            assert!(matches!(lookup.query.selection, EndpointSelection::Refresh(_)));
                            lookup.answers.try_send(Ok(positive(2))).unwrap();
                            drop(lookup);
                            assert_eq!(addresses(&next.await.unwrap().unwrap()), [address(2)]);
                            assert!(calls.is_empty());
                        }).unwrap();
                    }

                    #[test]
                    fn finishing_an_old_aaaa_query_cannot_fail_waiters_for_expired_a() {
                        $runtime::block_on(async {
                            let (resolver, calls) = script();
                            let config = ClientSideLoadBalancingConfig::default().max_stale(Duration::ZERO);
                            let client = $client::builder().resolver(resolver).pool_max_waiters(1)
                                .client_side_load_balancing(config).$build().unwrap();
                            let uri = uri();
                            let origin = registered(
                                &client.inner.core,
                                client.inner.discovery.as_ref().unwrap(),
                                &uri,
                            );
                            let clock = origin.clock.clock_for_runtime::<$runtime>();
                            let past = clock.now().minus(Duration::from_secs(2));
                            let id = {
                                let mut state = origin.state.lock();
                                let id = state.machine.seed_round(EndpointFamilies::Both, past);
                                let mut a = positive(1);
                                a.families = EndpointFamilies::Ipv4;
                                a.ttl = Some(Duration::from_secs(1));
                                state.machine.observe(id, past, Ok(a));
                                id
                            };
                            // Hold back the new driver until the old stream closes.
                            let driver = Mutex::new(None);
                            let mut first = Box::pin(client.inner.core.discover::<$runtime, _>(
                                client.inner.discovery.as_ref(),
                                &uri,
                                Default::default(),
                                |d| *driver.lock() = Some(d),
                            ));
                            let mut second = Box::pin(client.inner.discover(&uri, Default::default()));
                            assert!(first.as_mut().now_or_never().is_none());
                            assert!(second.as_mut().now_or_never().is_none());
                            let mut aaaa = positive(1);
                            aaaa.families = EndpointFamilies::Ipv6;
                            aaaa.outcome = EndpointOutcome::NoData;
                            origin.state.lock().machine.observe(id, clock.now(), Ok(aaaa));
                            origin.finish(id, clock, None);
                            assert!(first.as_mut().now_or_never().is_none());
                            assert_eq!(client.pool_stats().waiters, 1);
                            let driver = driver.lock().take().unwrap();
                            let mut task = pin!(driver.run::<$runtime>(|_, _| false));
                            assert!(task.as_mut().now_or_never().is_none());
                            let lookup = calls.try_recv().unwrap();
                            assert_eq!(lookup.query.address_family, AddressFamily::Ipv4Only);
                            let mut a = positive(2);
                            a.families = EndpointFamilies::Ipv4;
                            lookup.answers.try_send(Ok(a)).unwrap();
                            drop(lookup);
                            assert!(task.as_mut().now_or_never().is_none());
                            assert_eq!(addresses(&first.await.unwrap().unwrap()), [address(2)]);
                            assert_eq!(addresses(&second.await.unwrap().unwrap()), [address(2)]);
                            assert_eq!(client.pool_stats().waiters, 0);
                        }).unwrap();
                    }

                    #[test]
                    fn a_waiter_resuming_after_publication_expires_joins_a_new_refresh() {
                        $runtime::block_on(async {
                            let (resolver, calls) = script();
                            let config = ClientSideLoadBalancingConfig::default().max_stale(Duration::ZERO);
                            let client = $client::builder().resolver(resolver).pool_max_waiters(1)
                                .client_side_load_balancing(config).$build().unwrap();
                            let uri = uri();
                            let driver = Mutex::new(None);
                            let mut first = Box::pin(client.inner.core.discover::<$runtime, _>(
                                client.inner.discovery.as_ref(),
                                &uri,
                                Default::default(),
                                |d| *driver.lock() = Some(d),
                            ));
                            let mut parked = Box::pin(client.inner.discover(&uri, until::<$runtime, _>(&client.inner.core, Duration::from_secs(2))));
                            assert!(first.as_mut().now_or_never().is_none());
                            assert!(parked.as_mut().now_or_never().is_none());
                            let driver = driver.lock().take().unwrap();
                            let mut task = pin!(driver.run::<$runtime>(|_, _| false));
                            assert!(task.as_mut().now_or_never().is_none());
                            let lookup = calls.try_recv().unwrap();
                            lookup.answers.try_send(Ok(positive(1))).unwrap();
                            drop(lookup);
                            assert!(task.as_mut().now_or_never().is_none());
                            assert_eq!(addresses(&first.await.unwrap().unwrap()), [address(1)]);
                            expire(
                                &origin(client.inner.discovery.as_ref().unwrap()),
                                EndpointFamilies::Both,
                            );
                            // A new caller leads the refresh before the parked one resumes.
                            let mut next = Box::pin(client.inner.discover(&uri, Default::default()));
                            assert!(next.as_mut().now_or_never().is_none());
                            assert!(parked.as_mut().now_or_never().is_none());
                            assert_eq!(client.pool_stats().waiters, 1);
                            assert!(task.as_mut().now_or_never().is_none());
                            let refresh = calls.try_recv().unwrap();
                            refresh.answers.try_send(Ok(positive(2))).unwrap();
                            drop(refresh);
                            assert!(task.as_mut().now_or_never().is_none());
                            assert_eq!(addresses(&parked.await.unwrap().unwrap()), [address(2)]);
                            assert_eq!(addresses(&next.await.unwrap().unwrap()), [address(2)]);
                            assert_eq!(client.pool_stats().waiters, 0);
                            assert!(calls.is_empty());
                        }).unwrap();
                    }

                    #[test]
                    fn failed_lookup_reports_the_same_kind_with_separate_request_contexts() {
                        $runtime::block_on(async {
                            let (resolver, calls) = script();
                            let events = EndpointRecorder::default();
                            let client = $client::builder().resolver(resolver).observer(events.clone())
                                .client_side_load_balancing(Default::default()).$build().unwrap();
                            let uri = uri();
                            let second = "https://infer.test/second".parse().unwrap();
                            let mut leader = Box::pin(client.inner.discover(&uri, DispatchDeadline::default()));
                            let mut follower = Box::pin(client.inner.discover(&second, DispatchDeadline::default()));
                            assert!(leader.as_mut().now_or_never().is_none());
                            assert!(follower.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            lookup.answers.try_send(Err(io::Error::new(io::ErrorKind::ConnectionReset, "resolver reset").into())).unwrap();
                            drop(lookup);
                            for (wait, target) in [(leader, &uri), (follower, &second)] {
                                let error = wait.await.err().unwrap().with_url(target.clone());
                                assert_eq!(error.url(), Some(target));
                                assert!(error.is_dns() && crate::retry::is_retryable_error(&error));
                                assert!(matches!(error.inner(), Some(AioductError::EndpointDiscovery {
                                    kind: EndpointDiscoveryErrorKind::Io(io::ErrorKind::ConnectionReset), message
                                }) if message.contains("resolver reset")));
                            }
                            assert!(calls.is_empty());
                            assert_eq!(events.take(), [EndpointFamilies::Ipv4, EndpointFamilies::Ipv6].map(|family| {
                                EndpointEventKind::RefreshFailed {
                                    family,
                                    error: EndpointDiscoveryErrorKind::Io(io::ErrorKind::ConnectionReset),
                                }
                            }));
                        }).unwrap();
                    }

                    #[test]
                    fn family_failures_are_independent_and_recover_on_early_publication() {
                        $runtime::block_on(async {
                            let (resolver, calls) = script();
                            let events = EndpointRecorder::default();
                            let client = $client::builder().resolver(resolver).observer(events.clone())
                                .client_side_load_balancing(Default::default()).$build().unwrap();
                            let uri = uri();
                            let origin = registered(&client.inner.core, client.inner.discovery.as_ref().unwrap(), &uri);
                            let clock = origin.clock.clock_for_runtime::<$runtime>();
                            let v4 = EndpointFamilies::Ipv4;
                            let v6 = EndpointFamilies::Ipv6;
                            let failure = |family, error| EndpointEventKind::RefreshFailed { family, error };
                            for _ in 0..2 {
                                let mut state = origin.state.lock();
                                let id = state.machine.seed_round(EndpointFamilies::Both, clock.now());
                                let mut a = positive(1);
                                a.families = v4;
                                a.outcome = EndpointOutcome::Failed(io::Error::from(io::ErrorKind::ConnectionReset).into());
                                state.machine.observe(id, clock.now(), Ok(a));
                                drop(state);
                                origin.finish(id, clock, Some(AioductError::Timeout));
                            }
                            assert_eq!(events.take(), [
                                failure(v4, EndpointDiscoveryErrorKind::Io(io::ErrorKind::ConnectionReset)),
                                failure(v6, EndpointDiscoveryErrorKind::Timeout),
                            ]);
                            // Make the retry due without sleeping through jittered backoff.
                            origin.state.lock().machine.reset_schedule();
                            let mut next = Box::pin(client.inner.discover(&uri, Default::default()));
                            assert!(next.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            let mut a = positive(1);
                            a.families = v4;
                            lookup.answers.try_send(Ok(a)).unwrap();
                            let activity = next.await.unwrap().unwrap();
                            assert_eq!(addresses(&activity), [address(1)]);
                            assert!(matches!(&events.take()[..], [
                                EndpointEventKind::RefreshRecovered { family: EndpointFamilies::Ipv4 },
                                EndpointEventKind::MemberAdded(_),
                            ]));
                            let mut aaaa = positive(1);
                            aaaa.families = v6;
                            aaaa.outcome = EndpointOutcome::NoData;
                            lookup.answers.try_send(Ok(aaaa)).unwrap();
                            drop(lookup);
                            while origin.state.lock().lookup.is_some() {
                                $runtime::sleep(Duration::from_millis(1)).await;
                            }
                            assert_eq!(events.take(), [EndpointEventKind::RefreshRecovered { family: v6 }]);
                        }).unwrap();
                    }

                    #[test]
                    fn refresh_rechecks_proxy_selection_and_never_resolves_a_proxied_origin() {
                        $runtime::block_on(async {
                            let (resolver, calls) = script();
                            let proxied = Arc::new(AtomicBool::new(false));
                            let toggle = proxied.clone();
                            let (tx, checked) = channel::unbounded();
                            let settings = ProxySettings::default().custom(move |uri| {
                                assert_eq!(uri.path(), "/");
                                toggle.load(Ordering::Acquire).then(|| {
                                    tx.try_send(()).unwrap();
                                    ProxyConfig::http("http://proxy.test:8080").unwrap()
                                })
                            });
                            let config = ClientSideLoadBalancingConfig::default().min_refresh_interval(Duration::from_millis(10));
                            let client = $client::builder().resolver(resolver).proxy_settings(settings)
                                .client_side_load_balancing(config).$build().unwrap();
                            let uri = uri();
                            let mut cold = Box::pin(client.inner.discover(&uri, DispatchDeadline::default()));
                            assert!(cold.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            proxied.store(true, Ordering::Release);
                            let mut a = positive(1);
                            a.ttl = Some(Duration::ZERO);
                            lookup.answers.try_send(Ok(a)).unwrap();
                            drop(lookup);
                            let _warm = cold.await.unwrap().unwrap();
                            checked.recv().await.unwrap();
                            assert!(matches!(client.inner.discover(&uri, DispatchDeadline::default()).await, Err(AioductError::Unsupported(_))));
                            assert!(calls.is_empty());
                        }).unwrap();
                    }

                    #[test]
                    fn idle_origin_keeps_members_and_resumes_with_a_single_family_refresh() {
                        $runtime::block_on(async {
                            let (resolver, calls) = script();
                            let client = $client::builder().resolver(resolver).pool_max_waiters(0)
                                .client_side_load_balancing(Default::default()).$build().unwrap();
                            let uri = uri();
                            let mut cold = Box::pin(client.inner.discover(&uri, DispatchDeadline::default()));
                            assert!(cold.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            lookup.answers.try_send(Ok(positive(1))).unwrap();
                            drop(lookup);
                            drop(cold.await.unwrap());
                            let origin = origin(client.inner.discovery.as_ref().unwrap());
                            paused::<$runtime, _, _>(&origin).await;
                            expire(&origin, EndpointFamilies::Ipv4);
                            assert!(calls.is_empty());
                            let warm = client.inner.discover(&uri, DispatchDeadline::default()).now_or_never().unwrap().unwrap().unwrap();
                            let refresh = calls.recv().await.unwrap();
                            assert_eq!(refresh.query.address_family, AddressFamily::Ipv4Only);
                            assert!(matches!(refresh.query.selection, EndpointSelection::Refresh(_)));
                            for _ in 0..100 {
                                let current = client.inner.discover(&uri, DispatchDeadline::default()).now_or_never().unwrap().unwrap().unwrap();
                                assert_eq!(addresses(&current), [address(1)]);
                            }
                            assert!(calls.is_empty());
                            assert_eq!(addresses(&warm), [address(1)]);
                        }).unwrap();
                    }
                }

                #[cfg(feature = "blocking")]
                mod blocking {
                    use super::super::super::*;
                    use crate::runtime::$runtime;
                    use crate::{$client, $blocking};

                    #[test]
                    fn a_second_session_drives_the_same_lookup_after_the_first_parks() {
                        let (resolver, calls) = script();
                        let events = EndpointRecorder::default();
                        let client = $client::builder().resolver(resolver).pool_max_waiters(0)
                            .observer(events.clone()).client_side_load_balancing(Default::default()).$build().unwrap();
                        let first = $blocking::new(client.clone()).unwrap();
                        let second = $blocking::new(client).unwrap();
                        let uri = uri();
                        let lookup = first.drive_for_test(async {
                            let mut leader = Box::pin(first.inner().inner.discover(&uri, Default::default()));
                            assert!(leader.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            drop(leader);
                            lookup
                        });
                        // Keep the first session alive but do not re-enter it.
                        lookup.answers.try_send(Ok(positive(2))).unwrap();
                        drop(lookup);
                        let activity = second.drive_for_test(second.inner().inner.discover(
                            &uri, until::<$runtime, _>(&second.inner().inner.core, Duration::from_secs(2)),
                        )).unwrap().unwrap();
                        assert_eq!(addresses(&activity), [address(2)]);
                        assert!(calls.is_empty());
                        assert_eq!(first.inner().pool_stats().waiters, 0);
                        assert!(matches!(&events.take()[..], [EndpointEventKind::MemberAdded(endpoint)]
                            if endpoint.address == address(2)));
                    }

                    #[test]
                    fn an_idle_confirmed_empty_origin_drives_its_due_pinned_lookup() {
                        let mut resolver = crate::StaticResolver::new(None);
                        resolver.add("infer.test".into(), vec![address(2)]);
                        let client = $blocking::new($client::builder().resolver(resolver)
                            .client_side_load_balancing(Default::default()).$build().unwrap()).unwrap();
                        let uri = uri();
                        let origin = registered(
                            &client.inner().inner.core,
                            client.inner().inner.discovery.as_ref().unwrap(),
                            &uri,
                        );
                        let past = origin.clock.now().minus(Duration::from_secs(10));
                        let mut empty = positive(1);
                        empty.outcome = EndpointOutcome::NoData;
                        {
                            let mut state = origin.state.lock();
                            let id = state.machine.seed_round(EndpointFamilies::Both, past);
                            state.machine.observe(id, past, Ok(empty));
                            state.machine.finish(id, past, None).unwrap();
                            assert!(state.machine.table().confirmed_empty());
                        }
                        // Nothing else on this session can advance the executor.
                        let activity = client.drive_for_test(client.inner().inner.discover(
                            &uri, until::<$runtime, _>(&client.inner().inner.core, Duration::from_secs(2)),
                        )).unwrap().unwrap();
                        assert_eq!(addresses(&activity), [address(2)]);
                    }

                    #[test]
                    fn resuming_past_max_stale_waits_for_refresh_and_never_returns_old_addresses() {
                        let (resolver, calls) = script();
                        let config = ClientSideLoadBalancingConfig::default().max_stale(Duration::ZERO);
                        let client = $blocking::new($client::builder().resolver(resolver)
                            .client_side_load_balancing(config).$build().unwrap()).unwrap();
                        let uri = uri();
                        let discovery = client.inner().inner.discovery.as_ref().unwrap();
                        client.drive_for_test(async {
                            let mut cold = Box::pin(client.inner().inner.discover(&uri, DispatchDeadline::default()));
                            assert!(cold.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            lookup.answers.try_send(Ok(positive(1))).unwrap();
                            drop(lookup);
                            drop(cold.await.unwrap());
                            paused::<$runtime, _, _>(&origin(discovery)).await;
                        });
                        expire(&origin(discovery), EndpointFamilies::Both);
                        client.drive_for_test(async {
                            let mut first = Box::pin(client.inner().inner.discover(&uri, DispatchDeadline::default()));
                            let mut second = Box::pin(client.inner().inner.discover(&uri, DispatchDeadline::default()));
                            assert!(first.as_mut().now_or_never().is_none());
                            assert!(second.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            assert!(matches!(lookup.query.selection, EndpointSelection::Refresh(_)));
                            lookup.answers.try_send(Err(AioductError::Timeout)).unwrap();
                            drop(lookup);
                            for waiter in [first, second] {
                                assert!(matches!(waiter.await, Err(AioductError::NoAvailableEndpoints {
                                    reason: NoEndpointsReason::MaxStaleExceeded
                                })));
                            }
                            assert!(calls.is_empty());
                        });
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

#[test]
fn endpoint_callbacks_can_read_discovery_and_pool_state_during_refresh() {
    FakeRuntime::enter(|rt| {
        let (resolver, calls) = script();
        let target = Arc::new(OnceLock::<Weak<Origin<BoxBodySend, EndpointAnswers>>>::new());
        let pool = Arc::new(OnceLock::<ConnectionPool<BoxBodySend>>::new());
        let events = {
            let target = target.clone();
            let pool = pool.clone();
            EndpointRecorder::checking(move || {
                let origin = target.get().unwrap().upgrade().unwrap();
                assert!(
                    origin.state.try_lock().is_some(),
                    "origin lock held by endpoint callback"
                );
                let _ = pool.get().unwrap().snapshot();
            })
        };
        let client = HttpEngineBuilder::<FakeRuntime, (), NoopObserver>::new(())
            .resolver(resolver)
            .client_side_load_balancing(Default::default())
            .observer(events.clone())
            .build_inner()
            .unwrap();
        let uri = uri();
        let origin = registered(
            &client.inner.core,
            client.inner.discovery.as_ref().unwrap(),
            &uri,
        );
        target.get_or_init(|| Arc::downgrade(&origin));
        pool.get_or_init(|| client.inner.core.pool.clone());

        let mut cold = Box::pin(client.inner.discover(&uri, Default::default()));
        assert!(rt.poll_until_stalled(cold.as_mut()).is_pending());
        let lookup = calls.try_recv().unwrap();
        let mut answer = positive(1);
        answer.families = EndpointFamilies::Ipv4;
        answer.ttl = Some(Duration::from_secs(60));
        lookup.answers.try_send(Ok(answer)).unwrap();
        let _activity = rt.block_on(cold).unwrap().unwrap();
        assert!(matches!(
            &events.take()[..],
            [EndpointEventKind::MemberAdded(_)]
        ));
        rt.advance_and_drive(Duration::from_secs(6));
        assert!(lookup.answers.is_closed());
        assert_eq!(
            events.take(),
            [EndpointEventKind::RefreshFailed {
                family: EndpointFamilies::Ipv6,
                error: EndpointDiscoveryErrorKind::Timeout,
            }]
        );
    });
}

#[tokio::test(start_paused = true)]
async fn tokio_logical_timeout_drops_a_resolver_that_ignores_its_deadline() {
    let (resolver, calls) = script();
    let client = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
        .resolver(resolver)
        .client_side_load_balancing(Default::default())
        .build()
        .unwrap();
    let uri = uri();
    let mut first = Box::pin(client.inner.discover(&uri, DispatchDeadline::none()));
    assert!(first.as_mut().now_or_never().is_none());
    let lookup = calls.recv().await.unwrap();
    tokio::time::advance(Duration::from_secs(6)).await;
    assert!(matches!(
        first.await,
        Err(AioductError::EndpointDiscovery {
            kind: EndpointDiscoveryErrorKind::Timeout,
            ..
        })
    ));
    assert!(lookup.answers.is_closed());
    assert!(
        origin(client.inner.discovery.as_ref().unwrap())
            .state
            .lock()
            .machine
            .table()
            .members()
            .is_empty()
    );
}

#[tokio::test]
async fn tokio_refresh_rechecks_the_proxy_before_the_first_resolver_call() {
    let (resolver, calls) = script();
    let first = AtomicBool::new(true);
    let settings = ProxySettings::default().custom(move |_| {
        (!first.swap(false, Ordering::AcqRel))
            .then(|| ProxyConfig::http("http://proxy.test:8080").unwrap())
    });
    let client = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
        .resolver(resolver)
        .proxy_settings(settings)
        .client_side_load_balancing(Default::default())
        .build()
        .unwrap();
    assert!(matches!(
        client
            .inner
            .discover(&uri(), DispatchDeadline::default())
            .await,
        Err(AioductError::Unsupported(_))
    ));
    assert!(calls.is_empty());
}

#[tokio::test]
async fn tokio_pinned_empty_survives_an_idle_refresh_failure() {
    let (resolver, calls) = script();
    let client = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
        .resolver(resolver)
        .client_side_load_balancing(Default::default())
        .build()
        .unwrap();
    let uri = uri();
    let mut first = Box::pin(client.inner.discover(&uri, DispatchDeadline::none()));
    assert!(first.as_mut().now_or_never().is_none());
    let lookup = calls.recv().await.unwrap();
    let mut empty = positive(1);
    empty.outcome = EndpointOutcome::NoData;
    empty.ttl = Some(Duration::ZERO);
    lookup.answers.try_send(Ok(empty)).unwrap();
    drop(lookup);
    assert!(matches!(
        first.await,
        Err(AioductError::NoAvailableEndpoints {
            reason: NoEndpointsReason::ConfirmedEmpty
        })
    ));
    let origin = origin(client.inner.discovery.as_ref().unwrap());
    paused::<DevPollRuntime, _, _>(&origin).await;
    origin.state.lock().machine.reset_schedule();
    let mut refresh = Box::pin(client.inner.discover(&uri, DispatchDeadline::default()));
    assert!(refresh.as_mut().now_or_never().is_none());
    let lookup = calls.recv().await.unwrap();
    assert!(matches!(
        lookup.query.selection,
        EndpointSelection::Pinned(_)
    ));
    lookup.answers.try_send(Err(AioductError::Timeout)).unwrap();
    drop(lookup);
    assert!(matches!(
        refresh.await,
        Err(AioductError::NoAvailableEndpoints {
            reason: NoEndpointsReason::ConfirmedEmpty
        })
    ));
    paused::<DevPollRuntime, _, _>(&origin).await;
    assert!(origin.state.lock().machine.table().confirmed_empty());
}

#[tokio::test]
async fn tokio_immediately_due_refresh_yields_before_another_round() {
    struct Immediate(Arc<std::sync::atomic::AtomicUsize>);

    impl Resolve for Immediate {
        fn resolve(&self, _: ResolveRequest) -> ResolvePlan {
            panic!("unexpected ordinary lookup")
        }

        fn resolve_endpoints(&self, _: EndpointQuery) -> EndpointPlan {
            if self.0.fetch_add(1, Ordering::Relaxed) != 0 {
                return EndpointPlan::from_stream(futures_util::stream::pending());
            }
            let mut answer = positive(1);
            answer.ttl = Some(Duration::ZERO);
            EndpointPlan::from_stream(futures_util::stream::iter([Ok(answer)]))
        }
    }

    let count = Arc::default();
    let client = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
        .resolver(Immediate(Arc::clone(&count)))
        .client_side_load_balancing(
            ClientSideLoadBalancingConfig::default().min_refresh_interval(Duration::from_nanos(1)),
        )
        .build()
        .unwrap();
    let uri = uri();
    let driver = Mutex::new(None);
    let mut first = Box::pin(client.inner.core.discover::<DevPollRuntime, _>(
        client.inner.discovery.as_ref(),
        &uri,
        DispatchDeadline::default(),
        |task| *driver.lock() = Some(task),
    ));
    assert!(first.as_mut().now_or_never().is_none());
    let task = driver.lock().take().unwrap();
    let mut task = pin!(task.run::<DevPollRuntime>(|_, _| false));
    assert!(task.as_mut().now_or_never().is_none());
    assert_eq!(count.load(Ordering::Relaxed), 1);
    assert_eq!(addresses(&first.await.unwrap().unwrap()), [address(1)]);
}

#[test]
fn discovery_seeds_per_origin_jitter_once_schedules_deterministically_and_falls_back_on_os_error() {
    use std::task::{Context, Poll};

    use crate::client::HttpEngineBuilder;
    use crate::core::entropy::SplitMix64;
    use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
    use crate::mode::{EngineMode, LocalMode, SendMode};
    use crate::observer::NoopObserver;
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};
    use crate::runtime::{ConnectorLocal, ConnectorSend, SocketConfig, TransportLifetime};

    struct UnusedStream;

    impl SocketConfig for UnusedStream {
        fn set_keepalive(
            &self,
            _: Duration,
            _: Option<Duration>,
            _: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    impl PollRead for UnusedStream {
        fn poll_read(
            &mut self,
            _: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            Poll::Ready(Ok(ReadStatus::Eof))
        }
    }

    impl PollWrite for UnusedStream {
        fn poll_write(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Clone, Default)]
    struct UnusedConnector;

    impl ConnectorSend for UnusedConnector {
        type Stream = UnusedStream;

        async fn connect(&self, _: SocketAddr, _: TransportLifetime) -> io::Result<Self::Stream> {
            Err(io::Error::other("unused in discovery jitter unit test"))
        }
    }

    impl ConnectorLocal for UnusedConnector {
        type Stream = UnusedStream;

        async fn connect(&self, _: SocketAddr, _: TransportLifetime) -> io::Result<Self::Stream> {
            Err(io::Error::other("unused in discovery jitter unit test"))
        }
    }

    type EnterFakeContext = fn(Box<dyn FnOnce(&crate::runtime::fake::FakeHandle)>);

    fn run<R, M>(enter: EnterFakeContext)
    where
        R: RuntimeCompletion<Mode = M>,
        M: EngineMode<R, UnusedConnector, NoopObserver>
            + crate::client::builder::BuildEngineMode<R>,
    {
        enter(Box::new(|rt| {
            rt.set_entropy_seed(0xD15C_0001);
            let mut expected_outer = SplitMix64::new(0xD15C_0001);
            let expected_seed = u64::from_le_bytes(expected_outer.next_array::<8>());
            let mut expected_origin_rng = SplitMix64::new(expected_seed);
            let expected_j4 = expected_origin_rng.next_u64() % 1000;
            let expected_j6 = expected_origin_rng.next_u64() % 1000;

            let (resolver, _calls) = script();
            let config = ClientSideLoadBalancingConfig::default()
                .min_refresh_interval(Duration::from_nanos(1));
            let engine =
                HttpEngineBuilder::<R, UnusedConnector, NoopObserver, M>::new(UnusedConnector)
                    .resolver(resolver)
                    .client_side_load_balancing(config)
                    .build_inner()
                    .expect("build discovery engine");
            let discovery = engine.inner.discovery.as_ref().expect("discovery enabled");

            let primary_uri: Uri = "https://deterministic.test/".parse().unwrap();
            let primary = registered(&engine.inner.core, discovery, &primary_uri);
            // Second lookup hits the cached origin without re-sampling entropy.
            let primary_cached = registered(&engine.inner.core, discovery, &primary_uri);
            assert!(Arc::ptr_eq(&primary, &primary_cached));
            assert_eq!(rt.entropy_reads(), 1);

            // Failed dual-family round uses the origin's SplitMix64 stream
            // deterministically without calling OS entropy inside the lock.
            let clock = primary.clock.clock_for_runtime::<R>();
            let now = clock.now();
            let round_id = {
                let mut state = primary.state.lock();
                state.machine.seed_round(EndpointFamilies::Both, now)
            };
            primary.finish(round_id, clock, Some(AioductError::Timeout));
            assert_eq!(rt.entropy_reads(), 1);

            let expected_delay = Duration::from_millis(1000 + expected_j4.max(expected_j6));
            let next = {
                let state = primary.state.lock();
                state.machine.next_refresh(now)
            };
            assert_eq!(next, NextRefresh::Sleep(expected_delay));

            // OS entropy failure falls back cleanly so Discovery::origin stays
            // infallible and still schedules a bounded backoff delay.
            rt.fail_entropy(Some(AioductError::Entropy {
                os_code: Some(38),
                message: "injected discovery entropy failure".to_owned(),
            }));
            let fallback_uri: Uri = "https://fallback.test/".parse().unwrap();
            let fallback = registered(&engine.inner.core, discovery, &fallback_uri);
            assert_eq!(rt.entropy_reads(), 2);

            let fb_round = {
                let mut state = fallback.state.lock();
                state.machine.seed_round(EndpointFamilies::Both, now)
            };
            fallback.finish(fb_round, clock, Some(AioductError::Timeout));
            assert_eq!(rt.entropy_reads(), 2);
            let NextRefresh::Sleep(fb_delay) = ({
                let state = fallback.state.lock();
                state.machine.next_refresh(now)
            }) else {
                panic!("expected bounded fallback retry sleep");
            };
            assert!(
                (Duration::from_millis(1000)..Duration::from_millis(2000)).contains(&fb_delay),
                "fallback delay out of [1000ms, 2000ms): {fb_delay:?}"
            );
        }));
    }

    run::<FakeRuntime, SendMode>(|f| FakeRuntime::enter(f));
    run::<FakeLocalRuntime, LocalMode>(|f| FakeLocalRuntime::enter(f));
}

#[test]
fn discovery_driver_handles_instant_overflow_and_segments_long_refresh_sleeps() {
    use std::task::{Context, Poll};

    use crate::client::HttpEngineBuilder;
    use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
    use crate::mode::{EngineMode, LocalMode, SendMode};
    use crate::observer::NoopObserver;
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};
    use crate::runtime::time::MAX_SLEEP_SEGMENT;
    use crate::runtime::{ConnectorLocal, ConnectorSend, SocketConfig, TransportLifetime};

    struct UnusedStream;

    impl SocketConfig for UnusedStream {
        fn set_keepalive(
            &self,
            _: Duration,
            _: Option<Duration>,
            _: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    impl PollRead for UnusedStream {
        fn poll_read(
            &mut self,
            _: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            Poll::Ready(Ok(ReadStatus::Eof))
        }
    }

    impl PollWrite for UnusedStream {
        fn poll_write(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Clone, Default)]
    struct UnusedConnector;

    impl ConnectorSend for UnusedConnector {
        type Stream = UnusedStream;

        async fn connect(&self, _: SocketAddr, _: TransportLifetime) -> io::Result<Self::Stream> {
            Err(io::Error::other("unused in discovery driver timing test"))
        }
    }

    impl ConnectorLocal for UnusedConnector {
        type Stream = UnusedStream;

        async fn connect(&self, _: SocketAddr, _: TransportLifetime) -> io::Result<Self::Stream> {
            Err(io::Error::other("unused in discovery driver timing test"))
        }
    }

    type EnterFakeContext = fn(Box<dyn FnOnce(&crate::runtime::fake::FakeHandle)>);

    fn run<R, M>(enter: EnterFakeContext)
    where
        R: RuntimeCompletion<Mode = M>,
        M: EngineMode<R, UnusedConnector, NoopObserver>
            + crate::client::builder::BuildEngineMode<R>,
    {
        // 1. Long refresh sleep (> MAX_SLEEP_SEGMENT) is segmented via
        //    SleepUntilMono instead of arming a single 30-day OS timer, and
        //    fires at the full 30-day refresh point.
        enter(Box::new(|rt| {
            let (resolver, calls) = script();
            let long_sleep = Duration::from_secs(30 * 86_400);
            let config = ClientSideLoadBalancingConfig::default()
                .min_refresh_interval(Duration::from_secs(1));
            let engine =
                HttpEngineBuilder::<R, UnusedConnector, NoopObserver, M>::new(UnusedConnector)
                    .resolver(resolver)
                    .client_side_load_balancing(config)
                    .build_inner()
                    .expect("build discovery engine");
            let uri: Uri = "https://long-sleep.test/".parse().unwrap();
            let driver = Mutex::new(None);
            let mut cold = pin!(engine.inner.core.discover::<R, _>(
                engine.inner.discovery.as_ref(),
                &uri,
                DispatchDeadline::default(),
                |task| *driver.lock() = Some(task),
            ));
            assert!(rt.poll_until_stalled(cold.as_mut()).is_pending());

            let task = driver.lock().take().expect("driver task spawned");
            let mut task = pin!(task.run::<R>(|_, _| true));
            assert!(rt.poll_until_stalled(task.as_mut()).is_pending());

            let lookup = calls.try_recv().expect("initial lookup started");
            let t0 = rt.now();
            let mut answer = positive(1);
            answer.ttl = Some(long_sleep);
            lookup.answers.try_send(Ok(answer)).unwrap();
            drop(lookup);

            assert!(rt.poll_until_stalled(task.as_mut()).is_pending());
            let active = match rt.poll_until_stalled(cold.as_mut()) {
                Poll::Ready(Ok(Some(active))) => active,
                Poll::Ready(Ok(None)) => panic!("expected published endpoints, got None"),
                Poll::Ready(Err(err)) => panic!("expected published endpoints, got Err({err:?})"),
                Poll::Pending => panic!("expected published endpoints, got Pending"),
            };
            assert_eq!(addresses(&active), [address(1)]);
            assert!(calls.is_empty());

            // The driver must segment the 30-day sleep at MAX_SLEEP_SEGMENT (24 days).
            assert_eq!(rt.clock().next_deadline(), Some(t0.plus(MAX_SLEEP_SEGMENT)));

            // Advancing 24 days re-arms the remaining 6 days without starting refresh early.
            rt.advance(MAX_SLEEP_SEGMENT);
            assert!(rt.poll_until_stalled(task.as_mut()).is_pending());
            assert!(calls.is_empty());
            assert_eq!(rt.clock().next_deadline(), Some(t0.plus(long_sleep)));

            // Advancing the remaining 6 days triggers the scheduled refresh.
            rt.advance(long_sleep - MAX_SLEEP_SEGMENT);
            assert!(rt.poll_until_stalled(task.as_mut()).is_pending());
            let refresh = calls
                .try_recv()
                .expect("refresh should start at full 30-day sleep");
            drop(refresh);
            drop(active);
        }));

        // 2. Normal LOOKUP_TIMEOUT expires a hung lookup after exactly 5 seconds.
        enter(Box::new(|rt| {
            let (resolver, calls) = script();
            let engine =
                HttpEngineBuilder::<R, UnusedConnector, NoopObserver, M>::new(UnusedConnector)
                    .resolver(resolver)
                    .client_side_load_balancing(Default::default())
                    .build_inner()
                    .expect("build discovery engine");
            let uri: Uri = "https://timeout-lookup.test/".parse().unwrap();
            let driver = Mutex::new(None);
            let mut cold = pin!(engine.inner.core.discover::<R, _>(
                engine.inner.discovery.as_ref(),
                &uri,
                DispatchDeadline::default(),
                |task| *driver.lock() = Some(task),
            ));
            assert!(rt.poll_until_stalled(cold.as_mut()).is_pending());

            let task = driver.lock().take().expect("driver task spawned");
            let mut task = pin!(task.run::<R>(|_, _| false));
            assert!(rt.poll_until_stalled(task.as_mut()).is_pending());
            let _hung_lookup = calls.try_recv().expect("hung lookup started");

            rt.advance(Duration::from_secs(4));
            assert!(rt.poll_until_stalled(task.as_mut()).is_pending());
            assert!(rt.poll_until_stalled(cold.as_mut()).is_pending());

            rt.advance(Duration::from_secs(1));
            assert!(rt.poll_until_stalled(task.as_mut()).is_pending());
            let err = match rt.poll_until_stalled(cold.as_mut()) {
                Poll::Ready(Err(err)) => err,
                Poll::Ready(Ok(_)) => panic!("expected lookup timeout error, got Ok"),
                Poll::Pending => panic!("expected lookup timeout error, got Pending"),
            };
            assert!(
                matches!(
                    err,
                    AioductError::EndpointDiscovery {
                        kind: EndpointDiscoveryErrorKind::Timeout,
                        ..
                    }
                ),
                "got {err:?}"
            );
        }));

        // 3. Starting a lookup when `now + LOOKUP_TIMEOUT` overflows
        //    `MonoTime::MAX` does not panic, still passes the relative
        //    `timeout` (5s) without dropping it, parks the timer cleanly, and
        //    publishes resolver answers cleanly.
        enter(Box::new(|rt| {
            rt.advance_to(MonoTime::MAX);
            assert!(
                rt.now().checked_add(Duration::from_secs(5)).is_none(),
                "virtual clock should be saturated at MonoTime::MAX"
            );

            let (resolver, calls) = script();
            let engine =
                HttpEngineBuilder::<R, UnusedConnector, NoopObserver, M>::new(UnusedConnector)
                    .resolver(resolver)
                    .client_side_load_balancing(Default::default())
                    .build_inner()
                    .expect("build discovery engine");
            let uri: Uri = "https://overflow-lookup.test/".parse().unwrap();
            let driver = Mutex::new(None);
            let mut cold = pin!(engine.inner.core.discover::<R, _>(
                engine.inner.discovery.as_ref(),
                &uri,
                DispatchDeadline::default(),
                |task| *driver.lock() = Some(task),
            ));
            assert!(rt.poll_until_stalled(cold.as_mut()).is_pending());

            let task = driver.lock().take().expect("driver task spawned");
            let mut task = pin!(task.run::<R>(|_, _| false));
            assert!(rt.poll_until_stalled(task.as_mut()).is_pending());

            let lookup = calls.try_recv().expect("overflow lookup started");
            assert_eq!(lookup.query.timeout, Some(Duration::from_secs(5)));
            lookup.answers.try_send(Ok(positive(7))).unwrap();
            drop(lookup);

            assert!(rt.poll_until_stalled(task.as_mut()).is_pending());
            let active = match rt.poll_until_stalled(cold.as_mut()) {
                Poll::Ready(Ok(Some(active))) => active,
                Poll::Ready(Ok(None)) => {
                    panic!("expected published endpoints at MonoTime::MAX, got None")
                }
                Poll::Ready(Err(err)) => {
                    panic!("expected published endpoints at MonoTime::MAX, got Err({err:?})")
                }
                Poll::Pending => {
                    panic!("expected published endpoints at MonoTime::MAX, got Pending")
                }
            };
            assert_eq!(addresses(&active), [address(7)]);
        }));

        // 4. Cold discovery with `max_stale(Duration::ZERO)` and an answer
        //    whose `ttl` is `Some(Duration::ZERO)` immediately exceeds
        //    `max_stale` and returns `NoEndpointsReason::MaxStaleExceeded`.
        enter(Box::new(|rt| {
            let (resolver, calls) = script();
            let config = ClientSideLoadBalancingConfig::default().max_stale(Duration::ZERO);
            let engine =
                HttpEngineBuilder::<R, UnusedConnector, NoopObserver, M>::new(UnusedConnector)
                    .resolver(resolver)
                    .client_side_load_balancing(config)
                    .build_inner()
                    .expect("build discovery engine");
            let uri: Uri = "https://zero-ttl-stale.test/".parse().unwrap();
            let driver = Mutex::new(None);
            let mut cold = pin!(engine.inner.core.discover::<R, _>(
                engine.inner.discovery.as_ref(),
                &uri,
                DispatchDeadline::default(),
                |task| *driver.lock() = Some(task),
            ));
            assert!(rt.poll_until_stalled(cold.as_mut()).is_pending());

            let task = driver.lock().take().expect("driver task spawned");
            let mut task = pin!(task.run::<R>(|_, _| false));
            assert!(rt.poll_until_stalled(task.as_mut()).is_pending());

            let lookup = calls.try_recv().expect("cold lookup started");
            let mut expired = positive(3);
            expired.ttl = Some(Duration::ZERO);
            lookup.answers.try_send(Ok(expired)).unwrap();
            drop(lookup);

            assert!(rt.poll_until_stalled(task.as_mut()).is_pending());
            let err = match rt.poll_until_stalled(cold.as_mut()) {
                Poll::Ready(Err(err)) => err,
                Poll::Ready(Ok(_)) => panic!("expected MaxStaleExceeded error, got Ok"),
                Poll::Pending => panic!("expected MaxStaleExceeded error, got Pending"),
            };
            assert!(matches!(
                err,
                AioductError::NoAvailableEndpoints {
                    reason: NoEndpointsReason::MaxStaleExceeded
                }
            ));
        }));

        // 5. Once `LOOKUP_TIMEOUT` elapses, `Lookup::drive` aborts via
        //    `RaceDeadline` without polling the inner resolver stream again
        //    post-expiry (even if a ready answer would have been produced).
        enter(Box::new(|rt| {
            struct PostExpiryGuardResolver {
                clock: crate::runtime::fake::FakeClock,
                polled_after_expiry: Arc<AtomicBool>,
            }

            impl Resolve for PostExpiryGuardResolver {
                fn resolve(&self, _: ResolveRequest) -> ResolvePlan {
                    panic!("unexpected ordinary resolve")
                }

                fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
                    let clock = self.clock.clone();
                    let dl = clock
                        .now()
                        .plus(query.timeout.expect("driver sets 5s lookup timeout"));
                    let polled_after_expiry = Arc::clone(&self.polled_after_expiry);
                    EndpointPlan::from_stream(futures_util::stream::poll_fn(move |_cx| {
                        if clock.now() >= dl {
                            polled_after_expiry.store(true, Ordering::SeqCst);
                            return Poll::Ready(Some(Ok(positive(9))));
                        }
                        Poll::Pending
                    }))
                }
            }

            let polled_after_expiry = Arc::new(AtomicBool::new(false));
            let resolver = PostExpiryGuardResolver {
                clock: rt.clock(),
                polled_after_expiry: Arc::clone(&polled_after_expiry),
            };
            let engine =
                HttpEngineBuilder::<R, UnusedConnector, NoopObserver, M>::new(UnusedConnector)
                    .resolver(resolver)
                    .client_side_load_balancing(Default::default())
                    .build_inner()
                    .expect("build discovery engine");
            let uri: Uri = "https://post-expiry-guard.test/".parse().unwrap();
            let driver = Mutex::new(None);
            let mut cold = pin!(engine.inner.core.discover::<R, _>(
                engine.inner.discovery.as_ref(),
                &uri,
                DispatchDeadline::default(),
                |task| *driver.lock() = Some(task),
            ));
            assert!(rt.poll_until_stalled(cold.as_mut()).is_pending());

            let task = driver.lock().take().expect("driver task spawned");
            let mut task = pin!(task.run::<R>(|_, _| false));
            assert!(rt.poll_until_stalled(task.as_mut()).is_pending());

            // Jump past the 5s LOOKUP_TIMEOUT; RaceDeadline must cancel the
            // lookup without polling the inner resolver stream post-expiry.
            rt.advance(Duration::from_secs(6));
            assert!(rt.poll_until_stalled(task.as_mut()).is_pending());
            let err = match rt.poll_until_stalled(cold.as_mut()) {
                Poll::Ready(Err(err)) => err,
                Poll::Ready(Ok(_)) => panic!("expected lookup timeout error, got Ok"),
                Poll::Pending => panic!("expected lookup timeout error, got Pending"),
            };
            assert!(matches!(
                err,
                AioductError::EndpointDiscovery {
                    kind: EndpointDiscoveryErrorKind::Timeout,
                    ..
                }
            ));
            assert!(
                !polled_after_expiry.load(Ordering::SeqCst),
                "inner resolver stream must not be polled after LOOKUP_TIMEOUT"
            );
        }));
    }

    run::<FakeRuntime, SendMode>(|f| FakeRuntime::enter(f));
    run::<FakeLocalRuntime, LocalMode>(|f| FakeLocalRuntime::enter(f));
}
