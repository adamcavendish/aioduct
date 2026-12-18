use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use smol::channel;

use super::*;
use crate::client::AttemptTimeouts;
use crate::observer::{EndpointEventKind, EndpointRecorder};
use crate::pool::{TcpAdmission, TcpReuse};
#[cfg(feature = "tokio")]
use crate::runtime::TokioRuntime;
use crate::{
    AddressFamily, EndpointAnswer, EndpointFamilies, EndpointOutcome, EndpointPlan, EndpointQuery,
    EndpointScope, EndpointSelection, PoolLimitKind, ProxyConfig, ProxySettings, Resolve,
    ResolvePlan, ResolveRequest,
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
        valid_until: None,
    }
}

fn addresses<B, S: AnswerStream>(activity: &Activity<B, S>) -> Vec<SocketAddr> {
    activity.with_members(|members| members.map(|m| m.address).collect())
}

fn until(duration: Duration) -> DispatchDeadline {
    AttemptTimeouts::new(None, Some(duration)).request_deadline()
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
    let mut deadline = AttemptTimeouts::new(Some(Duration::from_secs(5)), None).start_connection();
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
    while !origin.state.lock().drivers.is_empty() {
        R::sleep(Duration::from_millis(1)).await;
    }
}

// Publish with explicit monotonic time between lookups. The executor may take
// arbitrarily long between returning and releasing a guard.
fn expire<B, S: AnswerStream>(origin: &Origin<B, S>, families: EndpointFamilies) {
    let mut state = origin.state.lock();
    assert!(state.lookup.is_none());
    let past = Instant::now() - Duration::from_secs(2);
    state.schedule.last_start = Some(past);
    let mut a = positive(1);
    a.families = families;
    a.valid_until = Some(past);
    let id = state.table.begin(families, None);
    state.table.observe(id, past, Ok(a));
    state.table.finish(id).unwrap();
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
                            let mut cold = Box::pin(client.discover(&uri, Default::default()));
                            assert!(cold.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            let mut answer = positive(1);
                            answer.valid_until = Some(Instant::now());
                            lookup.answers.try_send(Ok(answer)).unwrap();
                            let activity = cold.await.unwrap().unwrap();
                            assert!(origin(client.discovery.as_deref().unwrap()).publisher.events().is_none());
                            let a = activity.with_members(|members| *members.next().unwrap());
                            let TcpAdmission::Dial(old, _active) = dial::<$runtime, _>(&client.core, a).await.unwrap() else {
                                panic!("expected a dial");
                            };
                            let mut pending = Box::pin(dial::<$runtime, _>(&client.core, a));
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
                            let mut cold = Box::pin(client.discover(&uri, Default::default()));
                            assert!(cold.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            let mut expired = positive(1);
                            expired.valid_until = Some(Instant::now() - max_stale);
                            lookup.answers.try_send(Ok(expired)).unwrap();
                            drop(lookup);
                            assert!(matches!(cold.await, Err(AioductError::NoAvailableEndpoints {
                                reason: NoEndpointsReason::MaxStaleExceeded
                            })));
                            let origin = origin(client.discovery.as_deref().unwrap());
                            let a = origin.state.lock().table.members()[0];
                            assert!(matches!(dial::<$runtime, _>(&client.core, a).await,
                                Err(AioductError::NoAvailableEndpoints {
                                    reason: NoEndpointsReason::MaxStaleExceeded
                                })));
                            let mut next = Box::pin(client.discover(&uri, Default::default()));
                            assert!(next.as_mut().now_or_never().is_none());
                            let refresh = calls.recv().await.unwrap();
                            let mut renewed = positive(1);
                            renewed.valid_until = Some(Instant::now());
                            refresh.answers.try_send(Ok(renewed)).unwrap();
                            let activity = next.await.unwrap().unwrap();
                            assert_eq!(activity.with_members(|members| *members.next().unwrap()), a);
                            let TcpAdmission::Dial(reserved, _active) = dial::<$runtime, _>(&client.core, a).await.unwrap() else {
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
                            while !origin.state.lock().table.confirmed_empty() {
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
                            let mut cold = Box::pin(client.discover(&uri, Default::default()));
                            assert!(cold.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            let mut a = positive(1);
                            a.families = EndpointFamilies::Ipv4;
                            a.valid_until = Some(Instant::now() - max_stale);
                            lookup.answers.try_send(Ok(a)).unwrap();
                            let mut aaaa = positive(2);
                            aaaa.families = EndpointFamilies::Ipv6;
                            aaaa.outcome = EndpointOutcome::Addresses(vec!["[2001:db8::2]:443".parse().unwrap()]);
                            aaaa.valid_until = Some(Instant::now());
                            lookup.answers.try_send(Ok(aaaa)).unwrap();
                            drop(lookup);
                            let activity = cold.await.unwrap().unwrap();
                            let refresh = calls.recv().await.unwrap();
                            refresh.answers.try_send(Err(AioductError::Timeout)).unwrap();
                            drop(refresh);
                            let origin = origin(client.discovery.as_deref().unwrap());
                            while origin.state.lock().lookup.is_some() {
                                $runtime::sleep(Duration::from_millis(1)).await;
                            }
                            let a = origin.state.lock().table.members()[0];
                            assert_eq!(a.address, address(1));
                            let b = activity.with_members(|members| *members.next().unwrap());
                            assert!(b.address.is_ipv6());
                            // A selection can age out before the pool first sees it.
                            let TcpAdmission::Dial(dials, _active) = dial::<$runtime, _>(&client.core, a).await.unwrap() else {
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
                                let mut wait = Box::pin(client.discover(uri, DispatchDeadline::default()));
                                assert!(wait.as_mut().now_or_never().is_none());
                                wait
                            }).collect::<Vec<_>>();
                            let lookup = calls.recv().await.unwrap();
                            assert_eq!(lookup.query.host, "infer.test");
                            assert_eq!(lookup.query.port, 443);
                            assert!(lookup.query.deadline.is_some());
                            assert_eq!(lookup.query.selection, EndpointSelection::Initial);
                            drop(waits.drain(..20));
                            let mut a = positive(1);
                            a.families = EndpointFamilies::Ipv4;
                            lookup.answers.try_send(Ok(a)).unwrap();
                            for wait in waits {
                                assert_eq!(addresses(&wait.await.unwrap().unwrap()), [address(1)]);
                            }
                            // Still waiting for AAAA. Warm callers never join this lookup.
                            let warm = client.discover(&uri, DispatchDeadline::default()).now_or_never().unwrap().unwrap().unwrap();
                            assert_eq!(addresses(&warm), [address(1)]);
                            assert_eq!(
                                origin(client.discovery.as_deref().unwrap())
                                    .state
                                    .lock()
                                    .active,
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
                                let mut wait = Box::pin(client.discover(&uri, DispatchDeadline::default()));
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
                            assert!(matches!(client.discover(&uri, DispatchDeadline::default()).await,
                                Err(AioductError::PoolLimit { kind: PoolLimitKind::MaxWaiters, limit: Some(2) })));
                            drop(cancelled);
                            assert_eq!(client.pool_stats().waiters, 1);
                            assert!(matches!(client.discover(&uri, until(Duration::from_millis(10))).await, Err(AioductError::Timeout)));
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
                            let mut first = Box::pin(client.discover(&uri, Default::default()));
                            let mut second = Box::pin(client.discover(&uri, Default::default()));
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
                            let mut cold = Box::pin(client.discover(&uri, Default::default()));
                            assert!(cold.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            lookup.answers.try_send(Ok(positive(1))).unwrap();
                            drop(lookup);
                            let _active = cold.await.unwrap().unwrap();
                            let origin = origin(client.discovery.as_deref().unwrap());
                            while origin.state.lock().lookup.is_some() {
                                $runtime::sleep(Duration::from_millis(1)).await;
                            }
                            proxied.store(true, Ordering::Release);
                            assert!(matches!(client.discover(&uri, Default::default()).await, Err(AioductError::Unsupported(_))));
                            let direct = "https://infer.test/direct".parse().unwrap();
                            expire(&origin, EndpointFamilies::Both);
                            let mut next = Box::pin(client.discover(&direct, Default::default()));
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
                                &client.core,
                                client.discovery.as_deref().unwrap(),
                                &uri,
                            );
                            let past = Instant::now() - Duration::from_secs(2);
                            let id = {
                                let mut state = origin.state.lock();
                                state.schedule.last_start = Some(past);
                                let id = state.table.begin(EndpointFamilies::Both, None);
                                let mut a = positive(1);
                                a.families = EndpointFamilies::Ipv4;
                                a.valid_until = Some(past + Duration::from_secs(1));
                                state.table.observe(id, past, Ok(a));
                                id
                            };
                            // Hold back the new driver until the old stream closes.
                            let driver = Mutex::new(None);
                            let mut first = Box::pin(client.core.discover::<$runtime, _>(
                                client.discovery.as_deref(),
                                &uri,
                                Default::default(),
                                |d| *driver.lock() = Some(d),
                            ));
                            let mut second = Box::pin(client.discover(&uri, Default::default()));
                            assert!(first.as_mut().now_or_never().is_none());
                            assert!(second.as_mut().now_or_never().is_none());
                            let mut aaaa = positive(1);
                            aaaa.families = EndpointFamilies::Ipv6;
                            aaaa.outcome = EndpointOutcome::NoData;
                            origin.state.lock().table.observe(id, Instant::now(), Ok(aaaa));
                            origin.finish(id, None);
                            assert!(first.as_mut().now_or_never().is_none());
                            assert_eq!(client.pool_stats().waiters, 1);
                            let driver = driver.lock().take().unwrap();
                            let mut task = Box::pin(driver.run::<$runtime>(|_, _| false));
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
                            let mut first = Box::pin(client.core.discover::<$runtime, _>(
                                client.discovery.as_deref(),
                                &uri,
                                Default::default(),
                                |d| *driver.lock() = Some(d),
                            ));
                            let mut parked = Box::pin(client.discover(&uri, until(Duration::from_secs(2))));
                            assert!(first.as_mut().now_or_never().is_none());
                            assert!(parked.as_mut().now_or_never().is_none());
                            let driver = driver.lock().take().unwrap();
                            let mut task = Box::pin(driver.run::<$runtime>(|_, _| false));
                            assert!(task.as_mut().now_or_never().is_none());
                            let lookup = calls.try_recv().unwrap();
                            lookup.answers.try_send(Ok(positive(1))).unwrap();
                            drop(lookup);
                            assert!(task.as_mut().now_or_never().is_none());
                            assert_eq!(addresses(&first.await.unwrap().unwrap()), [address(1)]);
                            expire(
                                &origin(client.discovery.as_deref().unwrap()),
                                EndpointFamilies::Both,
                            );
                            // A new caller leads the refresh before the parked one resumes.
                            let mut next = Box::pin(client.discover(&uri, Default::default()));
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
                            let mut leader = Box::pin(client.discover(&uri, DispatchDeadline::default()));
                            let mut follower = Box::pin(client.discover(&second, DispatchDeadline::default()));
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
                            let origin = registered(&client.core, client.discovery.as_deref().unwrap(), &uri);
                            let v4 = EndpointFamilies::Ipv4;
                            let v6 = EndpointFamilies::Ipv6;
                            let failure = |family, error| EndpointEventKind::RefreshFailed { family, error };
                            for _ in 0..2 {
                                let mut state = origin.state.lock();
                                let id = state.table.begin(EndpointFamilies::Both, None);
                                let mut a = positive(1);
                                a.families = v4;
                                a.outcome = EndpointOutcome::Failed(io::Error::from(io::ErrorKind::ConnectionReset).into());
                                state.table.observe(id, $runtime::now(), Ok(a));
                                drop(state);
                                origin.finish(id, Some(AioductError::Timeout));
                            }
                            assert_eq!(events.take(), [
                                failure(v4, EndpointDiscoveryErrorKind::Io(io::ErrorKind::ConnectionReset)),
                                failure(v6, EndpointDiscoveryErrorKind::Timeout),
                            ]);
                            // Make the retry due without sleeping through jittered backoff.
                            origin.state.lock().schedule = Schedule::default();
                            let mut next = Box::pin(client.discover(&uri, Default::default()));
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
                            let mut cold = Box::pin(client.discover(&uri, DispatchDeadline::default()));
                            assert!(cold.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            proxied.store(true, Ordering::Release);
                            let mut a = positive(1);
                            a.valid_until = Some(Instant::now());
                            lookup.answers.try_send(Ok(a)).unwrap();
                            drop(lookup);
                            let _warm = cold.await.unwrap().unwrap();
                            checked.recv().await.unwrap();
                            assert!(matches!(client.discover(&uri, DispatchDeadline::default()).await, Err(AioductError::Unsupported(_))));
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
                            let mut cold = Box::pin(client.discover(&uri, DispatchDeadline::default()));
                            assert!(cold.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            lookup.answers.try_send(Ok(positive(1))).unwrap();
                            drop(lookup);
                            drop(cold.await.unwrap());
                            let origin = origin(client.discovery.as_deref().unwrap());
                            paused::<$runtime, _, _>(&origin).await;
                            expire(&origin, EndpointFamilies::Ipv4);
                            assert!(calls.is_empty());
                            let warm = client.discover(&uri, DispatchDeadline::default()).now_or_never().unwrap().unwrap().unwrap();
                            let refresh = calls.recv().await.unwrap();
                            assert_eq!(refresh.query.address_family, AddressFamily::Ipv4Only);
                            assert!(matches!(refresh.query.selection, EndpointSelection::Refresh(_)));
                            for _ in 0..100 {
                                let current = client.discover(&uri, DispatchDeadline::default()).now_or_never().unwrap().unwrap().unwrap();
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
                            let mut leader = Box::pin(first.inner().discover(&uri, Default::default()));
                            assert!(leader.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            drop(leader);
                            lookup
                        });
                        // Keep the first session alive but do not re-enter it.
                        lookup.answers.try_send(Ok(positive(2))).unwrap();
                        drop(lookup);
                        let activity = second.drive_for_test(second.inner().discover(
                            &uri, until(Duration::from_secs(2)),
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
                            &client.inner().core,
                            client.inner().discovery.as_deref().unwrap(),
                            &uri,
                        );
                        let past = Instant::now() - Duration::from_secs(10);
                        let mut empty = positive(1);
                        empty.outcome = EndpointOutcome::NoData;
                        {
                            let mut state = origin.state.lock();
                            state.schedule.last_start = Some(past);
                            let id = state.table.begin(EndpointFamilies::Both, None);
                            state.table.observe(id, past, Ok(empty));
                            state.table.finish(id).unwrap();
                            assert!(state.table.confirmed_empty());
                        }
                        // Nothing else on this session can advance the executor.
                        let activity = client.drive_for_test(client.inner().discover(
                            &uri, until(Duration::from_secs(2)),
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
                        let discovery = client.inner().discovery.as_deref().unwrap();
                        client.drive_for_test(async {
                            let mut cold = Box::pin(client.inner().discover(&uri, DispatchDeadline::default()));
                            assert!(cold.as_mut().now_or_never().is_none());
                            let lookup = calls.recv().await.unwrap();
                            lookup.answers.try_send(Ok(positive(1))).unwrap();
                            drop(lookup);
                            drop(cold.await.unwrap());
                            paused::<$runtime, _, _>(&origin(discovery)).await;
                        });
                        expire(&origin(discovery), EndpointFamilies::Both);
                        client.drive_for_test(async {
                            let mut first = Box::pin(client.inner().discover(&uri, DispatchDeadline::default()));
                            let mut second = Box::pin(client.inner().discover(&uri, DispatchDeadline::default()));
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

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn tokio_endpoint_callbacks_can_read_discovery_and_pool_state_during_refresh() {
    use crate::pool::ConnectionPool;
    use std::sync::OnceLock;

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
    let client = crate::TokioClient::builder()
        .resolver(resolver)
        .client_side_load_balancing(Default::default())
        .observer(events.clone())
        .build()
        .unwrap();
    let uri = uri();
    let origin = registered(&client.core, client.discovery.as_deref().unwrap(), &uri);
    target.get_or_init(|| Arc::downgrade(&origin));
    pool.get_or_init(|| client.core.pool.clone());

    let mut cold = Box::pin(client.discover(&uri, Default::default()));
    assert!(cold.as_mut().now_or_never().is_none());
    let lookup = calls.recv().await.unwrap();
    let mut answer = positive(1);
    answer.families = EndpointFamilies::Ipv4;
    answer.valid_until = Some(TokioRuntime::now() + Duration::from_secs(60));
    lookup.answers.try_send(Ok(answer)).unwrap();
    let _activity = cold.await.unwrap().unwrap();
    assert!(matches!(
        &events.take()[..],
        [EndpointEventKind::MemberAdded(_)]
    ));
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::time::timeout(Duration::from_millis(100), lookup.answers.closed())
        .await
        .unwrap();
    assert_eq!(
        events.take(),
        [EndpointEventKind::RefreshFailed {
            family: EndpointFamilies::Ipv6,
            error: EndpointDiscoveryErrorKind::Timeout,
        }]
    );
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn tokio_logical_timeout_drops_a_resolver_that_ignores_its_deadline() {
    let (resolver, calls) = script();
    let client = crate::TokioClient::builder()
        .resolver(resolver)
        .client_side_load_balancing(Default::default())
        .build()
        .unwrap();
    let uri = uri();
    let mut first = Box::pin(client.discover(
        &uri,
        DispatchDeadline::none_for_runtime::<crate::runtime::TokioRuntime>(),
    ));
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
        origin(client.discovery.as_deref().unwrap())
            .state
            .lock()
            .table
            .members()
            .is_empty()
    );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_refresh_rechecks_the_proxy_before_the_first_resolver_call() {
    let (resolver, calls) = script();
    let first = AtomicBool::new(true);
    let settings = ProxySettings::default().custom(move |_| {
        (!first.swap(false, Ordering::AcqRel))
            .then(|| ProxyConfig::http("http://proxy.test:8080").unwrap())
    });
    let client = crate::TokioClient::builder()
        .resolver(resolver)
        .proxy_settings(settings)
        .client_side_load_balancing(Default::default())
        .build()
        .unwrap();
    assert!(matches!(
        client.discover(&uri(), DispatchDeadline::default()).await,
        Err(AioductError::Unsupported(_))
    ));
    assert!(calls.is_empty());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_pinned_empty_survives_an_idle_refresh_failure() {
    let (resolver, calls) = script();
    let client = crate::TokioClient::builder()
        .resolver(resolver)
        .client_side_load_balancing(Default::default())
        .build()
        .unwrap();
    let uri = uri();
    let mut first = Box::pin(client.discover(
        &uri,
        DispatchDeadline::none_for_runtime::<crate::runtime::TokioRuntime>(),
    ));
    assert!(first.as_mut().now_or_never().is_none());
    let lookup = calls.recv().await.unwrap();
    let mut empty = positive(1);
    empty.outcome = EndpointOutcome::NoData;
    empty.valid_until = Some(Instant::now());
    lookup.answers.try_send(Ok(empty)).unwrap();
    drop(lookup);
    assert!(matches!(
        first.await,
        Err(AioductError::NoAvailableEndpoints {
            reason: NoEndpointsReason::ConfirmedEmpty
        })
    ));
    let origin = origin(client.discovery.as_deref().unwrap());
    paused::<TokioRuntime, _, _>(&origin).await;
    origin.state.lock().schedule.last_start = None;
    let mut refresh = Box::pin(client.discover(&uri, DispatchDeadline::default()));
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
    paused::<TokioRuntime, _, _>(&origin).await;
    assert!(origin.state.lock().table.confirmed_empty());
}

#[cfg(feature = "tokio")]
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
            answer.valid_until = Some(Instant::now());
            EndpointPlan::from_stream(futures_util::stream::iter([Ok(answer)]))
        }
    }

    let count = Arc::default();
    let client = crate::TokioClient::builder()
        .resolver(Immediate(Arc::clone(&count)))
        .client_side_load_balancing(
            ClientSideLoadBalancingConfig::default().min_refresh_interval(Duration::from_nanos(1)),
        )
        .build()
        .unwrap();
    let uri = uri();
    let driver = Mutex::new(None);
    let mut first = Box::pin(client.core.discover::<TokioRuntime, _>(
        client.discovery.as_deref(),
        &uri,
        DispatchDeadline::default(),
        |task| *driver.lock() = Some(task),
    ));
    assert!(first.as_mut().now_or_never().is_none());
    let task = driver.lock().take().unwrap();
    let mut task = Box::pin(task.run::<TokioRuntime>(|_, _| false));
    assert!(task.as_mut().now_or_never().is_none());
    assert_eq!(count.load(Ordering::Relaxed), 1);
    assert_eq!(addresses(&first.await.unwrap().unwrap()), [address(1)]);
}
