//! Exercise the native pool directly, independently of public dispatch.

use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use http::uri::Scheme;

use super::{Acquire, Acquired, Scheduler, WakeCount, poll, take};
use crate::body::{BoxBodyLocal, BoxBodySend};
use crate::client::AttemptTimeouts;
use crate::endpoint_discovery::membership::{Member, Membership};
use crate::observer::{EndpointEventKind, EndpointRecorder, EndpointSubscription, TimingPrecision};
use crate::pool::fuzz_mock::{MockDriver, make_h1_conn, make_h2_conn};
use crate::pool::scheduler::{Failure, FailureSource};
use crate::pool::{
    ConnectionPool, PoolKey, PooledConnection, ProtocolHint, RecoveryPeers, TcpAdmission, TcpReuse,
};
use crate::runtime::fake::{FakeHandle, FakeLocalRuntime, FakeRuntime};
use crate::runtime::{RuntimeCompletion, RuntimePoll};
use crate::timeout::race_deadline;
use crate::{
    AddressFamily, AioductError, ClientSideLoadBalancingConfig, EndpointAnswer, EndpointFamilies,
    EndpointIdentity, EndpointOutcome, EndpointScope, NoEndpointsReason,
};

fn key() -> PoolKey {
    PoolKey::new(Scheme::HTTPS, "service.test".parse().unwrap())
}

fn member(ip: u8, generation: u64) -> Member {
    Member {
        address: ([192, 0, 2, ip], 443).into(),
        generation,
        sources: Default::default(),
    }
}

fn ticket<T>(physical: &Scheduler<T>, key: &PoolKey, selected: &Member) -> Acquire<T> {
    let mut ticket = physical.acquire_tcp(
        key.clone(),
        /* reuse */ true,
        None,
        /* queue */ true,
    );
    ticket.member = Some(selected.into());
    ticket
}

async fn acquire<R: RuntimeCompletion, B: 'static>(
    pool: &ConnectionPool<B>,
    key: &PoolKey,
    selected: Member,
) -> Result<TcpAdmission<B>, AioductError> {
    let mut budget = AttemptTimeouts::with_clock(pool.clock(), Some(Duration::from_secs(30)), None)
        .start_connection();
    pool.acquire_tcp::<R>(
        key,
        TcpReuse::Member {
            selected: &selected,
            reuse: true,
        },
        &mut budget,
        None,
    )
    .await
}

async fn balanced<R: RuntimeCompletion, B: 'static>(
    pool: &ConnectionPool<B>,
    key: &PoolKey,
    family: AddressFamily,
    reuse: bool,
) -> Result<TcpAdmission<B>, AioductError> {
    balanced_with_peers::<R, _>(pool, key, family, reuse, RecoveryPeers::default()).await
}

async fn balanced_with_peers<R: RuntimeCompletion, B: 'static>(
    pool: &ConnectionPool<B>,
    key: &PoolKey,
    family: AddressFamily,
    reuse: bool,
    recovery_peers: RecoveryPeers,
) -> Result<TcpAdmission<B>, AioductError> {
    let mut budget = AttemptTimeouts::with_clock(pool.clock(), Some(Duration::from_secs(30)), None)
        .start_connection();
    pool.acquire_tcp::<R>(
        key,
        TcpReuse::Balanced {
            recovery_peers,
            failover: None,
            family,
            reuse,
            auto_h1: None,
        },
        &mut budget,
        None,
    )
    .await
}

fn address<B>(admission: &TcpAdmission<B>) -> SocketAddr {
    match admission {
        TcpAdmission::Dial(dials, _) => dials.member_address().unwrap(),
        TcpAdmission::Reuse(conn) => conn.remote_addr.unwrap(),
    }
}

async fn provisional<R: RuntimeCompletion, B: 'static>(pool: &ConnectionPool<B>) {
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    let next = || balanced::<R, _>(pool, &key, AddressFamily::Any, /* reuse */ false);
    let first = next().await.unwrap();
    let second = next().await.unwrap();
    let (x, y) = (address(&first), address(&second));
    assert_ne!(x, y);
    pool.publish_members(&key.origin, &[b, a]);
    // Equal load after a refresh continues the existing rotation.
    let third = next().await.unwrap();
    assert_eq!(address(&third), x);
    drop(second);
    let fourth = next().await.unwrap();
    assert_eq!(address(&fourth), y);
    // A failure returns load even before the disposal receipts arrive.
    let TcpAdmission::Dial(dials, owner) = fourth else {
        panic!()
    };
    let (candidate, _ticket, receipt) = dials.start::<R>().await.unwrap();
    drop(third);
    drop(candidate);
    drop(owner);
    assert_eq!(address(&next().await.unwrap()), y);
    receipt.run().await;
    drop(first);
    assert_eq!(pool.snapshot().connections, 0);
    let x = address(&next().await.unwrap());
    let y = address(&next().await.unwrap());
    assert_ne!(x, y);
}

async fn cold_queue<R: RuntimeCompletion, B: 'static>(pool: &ConnectionPool<B>) {
    let key = key();
    let a = member(1, 1);
    let b = Member {
        address: ([0u16, 0, 0, 0, 0, 0, 0, 1], 443).into(),
        ..member(2, 2)
    };
    pool.publish_members(&key.origin, &[a]);
    let next = || balanced::<R, _>(pool, &key, AddressFamily::PreferIpv4, /* reuse */ true);
    let first = next().await.unwrap();
    assert_eq!(address(&first), a.address);
    let mut older = Box::pin(next());
    let mut younger = Box::pin(next());
    assert!(poll(&mut older).is_pending() && poll(&mut younger).is_pending());
    // Publishing B must wake the original FIFO even though A remains valid.
    pool.publish_members(&key.origin, &[a, b]);
    assert_eq!(pool.snapshot().connections, 2);
    assert!(poll(&mut younger).is_pending());
    drop(older);
    assert_eq!(address(&younger.await.unwrap()), b.address);
    drop(first);
    for (family, expected) in [
        (AddressFamily::PreferIpv4, a),
        (AddressFamily::PreferIpv6, b),
    ] {
        assert_eq!(
            address(
                &balanced::<R, _>(pool, &key, family, /* reuse */ true)
                    .await
                    .unwrap()
            ),
            expected.address
        );
    }
    pool.member_publisher(&key.origin)
        .publish([(&a, Some(pool.now())), (&b, None)].into_iter())
        .run();
    let only_b = next().await.unwrap();
    assert_eq!(address(&only_b), b.address);
    let mut parked = Box::pin(next());
    assert!(poll(&mut parked).is_pending());
    pool.member_publisher(&key.origin)
        .publish([(&a, Some(pool.now()))].into_iter())
        .run();
    assert!(matches!(
        parked.await,
        Err(AioductError::NoAvailableEndpoints {
            reason: NoEndpointsReason::MaxStaleExceeded
        })
    ));
    assert!(matches!(
        next().await,
        Err(AioductError::NoAvailableEndpoints {
            reason: NoEndpointsReason::MaxStaleExceeded
        })
    ));
    pool.publish_members(&key.origin, &[]);
    assert!(matches!(
        next().await,
        Err(AioductError::NoAvailableEndpoints {
            reason: NoEndpointsReason::ConfirmedEmpty
        })
    ));
}

async fn negotiation<R: RuntimeCompletion, B: 'static>(pool: &ConnectionPool<B>) {
    let key = key();
    let mut explicit = key.clone();
    explicit.protocol = ProtocolHint::Http2;
    let (a, b, next) = (member(1, 1), member(2, 2), member(2, 3));
    pool.publish_members(&key.origin, &[a, b]);
    let TcpAdmission::Dial(first, _owner) = acquire::<R, _>(pool, &key, a).await.unwrap() else {
        panic!()
    };
    let mut follower = Box::pin(acquire::<R, _>(pool, &explicit, a));
    assert!(poll(&mut follower).is_pending());
    let TcpAdmission::Dial(old, old_owner) = acquire::<R, _>(pool, &key, b).await.unwrap() else {
        panic!()
    };
    assert_eq!(first.member_address(), Some(a.address));
    assert_eq!(old.member_address(), Some(b.address));
    assert_eq!(pool.snapshot().connections, 2);
    assert_eq!(pool.snapshot().waiters, 1);
    let mut displaced = Box::pin(acquire::<R, _>(pool, &explicit, b));
    assert!(poll(&mut displaced).is_pending());
    let physical = pool.inner.lock().unwrap().physical.clone();
    let tickets = physical.lock().waiter_deadlines.clone();
    assert_eq!(tickets.len(), 2);
    assert!(pool.wait_for_discovery(key.clone(), None).is_err());

    // Only B changes generation. A's negotiation and both tickets survive.
    pool.publish_members(&key.origin, &[next, a]);
    assert_eq!(physical.lock().waiter_deadlines, tickets);
    assert!(old.start::<R>().await.is_err());
    assert!(old.h1_redial().start::<R>().await.is_err());
    drop(old_owner);
    assert!(poll(&mut follower).is_pending());
    let TcpAdmission::Dial(replacement, _active) = displaced.await.unwrap() else {
        panic!()
    };
    assert_eq!(replacement.member_address(), Some(next.address));
    assert_eq!(physical.lock().negotiating.len(), 2);
    assert!(acquire::<R, _>(pool, &key, b).await.is_err());
    drop(first);
    drop(follower);
    drop(replacement);
    assert_eq!(pool.snapshot().connections, 0);
    assert!(physical.lock().negotiating.is_empty());
}

async fn disposal<R: RuntimeCompletion, B: 'static>(pool: &ConnectionPool<B>) {
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    let TcpAdmission::Dial(dials, _owner) = acquire::<R, _>(pool, &key, b).await.unwrap() else {
        panic!()
    };
    let (candidate, ticket, receipt) = dials.start::<R>().await.unwrap();
    let (mut lifetime, returned) = ticket.start().unwrap();
    let mut waiting = Box::pin(acquire::<R, _>(pool, &key, a));
    assert!(poll(&mut waiting).is_pending());
    pool.publish_members(&key.origin, &[a]);
    lifetime.close_requested().await;
    assert_eq!(pool.snapshot().draining_connections, 1);
    drop(candidate);
    assert!(poll(&mut waiting).is_pending());
    lifetime.finish(Ok(()));
    returned.send(()).unwrap();
    receipt.run().await;
    let TcpAdmission::Dial(next, _active) = waiting.await.unwrap() else {
        panic!()
    };
    assert_eq!(next.member_address(), Some(a.address));
    assert_eq!(pool.snapshot().connections, 1);
    pool.publish_members(&key.origin, &[]);
    assert!(next.start::<R>().await.is_err());
    assert_eq!(pool.snapshot().connections, 0);
}

async fn expires_while_queued<R: RuntimeCompletion, B: 'static>(pool: &ConnectionPool<B>) {
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    let _held = acquire::<R, _>(pool, &key, a).await.unwrap();
    let mut budget = AttemptTimeouts::with_clock(pool.clock(), None, None).start_connection();
    let mut waiting = Box::pin(pool.acquire_tcp::<R>(
        &key,
        TcpReuse::Member {
            selected: &a,
            reuse: true,
        },
        &mut budget,
        None,
    ));
    assert!(poll(&mut waiting).is_pending());
    let physical = pool.inner.lock().unwrap().physical.clone();
    assert!(physical.lock().waiter_deadlines.is_empty());
    let ticket = *physical.lock().waiters.first_key_value().unwrap().0;
    // Shorten the cutoff of A without withdrawing it. There will be no
    // more publications or capacity notifications to unblock this waiter.
    let until = pool.now().plus(Duration::from_millis(40));
    pool.member_publisher(&key.origin)
        .publish([(&a, Some(until)), (&b, None)].into_iter())
        .run();
    assert!(physical.lock().waiters.contains_key(&ticket));
    let TcpAdmission::Dial(next, _owner) = waiting.await.unwrap() else {
        panic!("expected a dial on the other family");
    };
    assert!(pool.now() >= until);
    assert_eq!(next.member_address(), Some(b.address));
    assert_eq!(pool.snapshot().waiters, 0);
}

async fn redial_expiry<R: RuntimeCompletion, B: 'static>(pool: &ConnectionPool<B>) {
    let key = key();
    let a = member(1, 1);
    pool.publish_members(&key.origin, &[a]);
    let TcpAdmission::Dial(held, _owner) = acquire::<R, _>(pool, &key, a).await.unwrap() else {
        panic!("expected a dial");
    };
    let redial = held.h1_redial();
    let mut waiting = Box::pin(redial.start::<R>());
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    assert!(
        waiting
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let until = pool.now().plus(Duration::from_millis(40));
    pool.member_publisher(&key.origin)
        .publish([(&a, Some(until))].into_iter())
        .run();
    assert_ne!(wakes.0.load(Ordering::SeqCst), 0, "cutoff shortened");

    // The original dial still owns the only slot. No more events can wake us.
    let result = race_deadline(waiting, R::sleep(Duration::from_secs(3))).await;
    assert!(matches!(result, Some(Err(e)) if e.kind() == io::ErrorKind::AddrNotAvailable));
    assert!(pool.now() >= until);
    assert_eq!(pool.snapshot().connections, 1);
}

fn observe_members(
    pool: &ConnectionPool<BoxBodySend>,
    key: &PoolKey,
    members: &[Member],
    ttl: Duration,
    config: &ClientSideLoadBalancingConfig,
) -> Arc<EndpointRecorder> {
    let inner = Arc::downgrade(&pool.inner);
    let observer = Arc::new(EndpointRecorder::checking(move || {
        let pool = inner.upgrade().unwrap();
        let guard = pool
            .try_lock()
            .expect("pool lock held by endpoint callback");
        assert!(
            guard.physical.0.try_lock().is_ok(),
            "scheduler lock held by endpoint callback"
        );
    }));
    let publisher = pool
        .member_publisher(&key.origin)
        .observe(EndpointSubscription::new(&observer, TimingPrecision::Coarse).as_ref());
    let mut table = Membership::new(AddressFamily::Any, None).unwrap();
    let round = table.begin(EndpointFamilies::Both, None);
    table.observe(
        round,
        pool.now(),
        Ok(EndpointAnswer {
            scope: EndpointScope {
                fqdn: None,
                view: Default::default(),
                families: EndpointFamilies::Both,
            },
            families: EndpointFamilies::Both,
            outcome: EndpointOutcome::Addresses(members.iter().map(|m| m.address).collect()),
            ttl: Some(ttl),
        }),
    );
    publisher.publish_view(&table, config).run();
    assert_eq!(observer.take().len(), members.len());
    observer
}

fn open_observed_sender(
    rt: &FakeHandle,
    pool: &ConnectionPool<BoxBodySend>,
    key: &PoolKey,
    a: Member,
) -> (PooledConnection<BoxBodySend>, MockDriver) {
    let TcpAdmission::Dial(dials, mut active) = rt
        .block_on(balanced::<FakeRuntime, _>(
            pool,
            key,
            AddressFamily::Any,
            true,
        ))
        .unwrap()
    else {
        panic!("expected a fresh connection")
    };
    let (candidate, _ticket, _receipt) = rt.block_on(dials.start::<FakeRuntime>()).unwrap();
    let (mut conn, driver) = if key.protocol == ProtocolHint::Http1 {
        make_h1_conn(pool.now())
    } else {
        make_h2_conn(pool.now())
    }
    .unwrap();
    conn.remote_addr = Some(a.address);
    conn.task_group = Some(candidate.group());
    assert!(candidate.attach(&mut conn));
    pool.attach_active_reservation(&mut conn, &mut active);
    let first = if conn.is_h1() {
        conn
    } else {
        FakeRuntime::spawn_send(pool.track_exchanges(key, &mut conn, true));
        recovery::publish(pool, key, conn)
    };
    active.established(&first);
    (first, driver)
}

#[test]
fn reuse_reports_staleness_at_the_final_eligibility_sample() {
    FakeRuntime::enter(|rt| {
        let ttl = Duration::from_secs(2);
        let config = ClientSideLoadBalancingConfig::default().max_stale(Duration::from_secs(10));
        for protocol in [ProtocolHint::Http1, ProtocolHint::Auto] {
            for queued in [false, true] {
                for (claim_ms, pool_ms, expected) in [(1999, 2000, false), (2000, 1999, true)] {
                    let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
                        .with_max_active_per_host(NonZeroUsize::new(1))
                        .with_max_active_streams_per_connection(NonZeroUsize::new(1))
                        .with_tcp_wait(Some(Duration::from_secs(30)), 1, 8, |_| {})
                        .unwrap();
                    let mut key = key();
                    key.protocol = protocol;
                    let a = member(1, 1);
                    let start = pool.now();
                    let observer = observe_members(&pool, &key, &[a], ttl, &config);
                    let (first, mut driver) = open_observed_sender(rt, &pool, &key, a);
                    let physical = pool.inner.lock().unwrap().physical.clone();
                    let mut request = ticket(&physical, &key, &a);
                    if queued {
                        assert!(poll(&mut request).is_pending());
                    }
                    if first.is_h1() {
                        pool.checkin(key.clone(), first);
                    } else {
                        drop(first);
                    }
                    rt.run_until_stalled();
                    assert!(observer.take().is_empty());

                    // Put the pool clock on the other side of the soft deadline.
                    // Only the final sample supplied to the poll may decide stale use.
                    rt.advance(Duration::from_millis(pool_ms));
                    let claim_at = start.plus(Duration::from_millis(claim_ms));
                    let mut initial = Some(start);
                    let result = request
                        .poll_with_clock(&mut Context::from_waker(Waker::noop()), || {
                            initial.take().unwrap_or(claim_at)
                        });
                    assert!(matches!(
                        result,
                        Poll::Ready(Ok(Acquired::Reuse(_) | Acquired::Stream(..)))
                    ));
                    let events = observer.take();
                    if expected {
                        assert!(matches!(&events[..], [EndpointEventKind::StaleStarted(_)]));
                    } else {
                        assert!(events.is_empty(), "{events:?}");
                    }
                    drop(result);
                    driver.close();
                }
            }
        }
    });
}

#[test]
fn stale_use_begins_on_claim_after_a_queued_offer() {
    FakeRuntime::enter(|rt| {
        for protocol in [ProtocolHint::Http1, ProtocolHint::Auto] {
            let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
                .with_max_active_per_host(NonZeroUsize::new(1))
                .with_max_active_streams_per_connection(NonZeroUsize::new(1))
                .with_tcp_wait(Some(Duration::from_secs(30)), 1, 8, |_| {})
                .unwrap();
            let mut key = key();
            key.protocol = protocol;
            let a = member(1, 1);
            let observer = observe_members(
                &pool,
                &key,
                &[a],
                Duration::from_secs(2),
                &ClientSideLoadBalancingConfig::default(),
            );
            let next = || balanced::<FakeRuntime, _>(&pool, &key, AddressFamily::Any, true);
            let (first, mut driver) = open_observed_sender(rt, &pool, &key, a);
            let physical = first.physical_id;
            let release = |conn: PooledConnection<BoxBodySend>| {
                if conn.is_h1() {
                    pool.checkin(key.clone(), conn);
                } else {
                    drop(conn);
                }
                rt.run_until_stalled();
            };
            let mut request = Box::pin(next());
            assert!(rt.poll_until_stalled(request.as_mut()).is_pending());
            rt.advance(Duration::from_secs(3));
            release(first);
            assert!(observer.take().is_empty());
            let TcpAdmission::Reuse(second) = rt.block_on(request).unwrap() else {
                panic!("expected the queued offer")
            };
            assert_eq!(second.physical_id, physical);
            assert_eq!(
                observer.take(),
                [EndpointEventKind::StaleStarted(EndpointIdentity {
                    address: a.address,
                    generation: a.generation,
                })]
            );
            release(second);
            assert!(matches!(rt.block_on(next()), Ok(TcpAdmission::Reuse(_))));
            assert!(observer.take().is_empty());
            driver.close();
        }
    });
}

#[test]
fn expiry_wakes_a_queued_ticket_without_an_additional_dns_answer() {
    FakeRuntime::enter(|rt| {
        rt.block_on(async {
            let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
                .with_max_active_per_host(NonZeroUsize::new(2))
                .with_tcp_wait(None, 1, 2, |_| {})
                .unwrap();
            expires_while_queued::<FakeRuntime, _>(&pool).await;
        });
    });
    FakeLocalRuntime::enter(|rt| {
        rt.block_on(async {
            let pool = ConnectionPool::<BoxBodyLocal>::for_runtime::<FakeLocalRuntime>()
                .with_max_active_per_host(NonZeroUsize::new(2))
                .with_tcp_wait(None, 1, 2, |_| {})
                .unwrap();
            expires_while_queued::<FakeLocalRuntime, _>(&pool).await;
        });
    });
}

#[test]
fn a_redial_waiting_for_capacity_observes_a_shortened_cutoff() {
    FakeRuntime::enter(|rt| {
        rt.block_on(async {
            let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
                .with_max_active_per_host(NonZeroUsize::new(1))
                .with_tcp_wait(None, 1, 2, |_| {})
                .unwrap();
            redial_expiry::<FakeRuntime, _>(&pool).await;
        });
    });
    FakeLocalRuntime::enter(|rt| {
        rt.block_on(async {
            let pool = ConnectionPool::<BoxBodyLocal>::for_runtime::<FakeLocalRuntime>()
                .with_max_active_per_host(NonZeroUsize::new(1))
                .with_tcp_wait(None, 1, 2, |_| {})
                .unwrap();
            redial_expiry::<FakeLocalRuntime, _>(&pool).await;
        });
    });
}

#[test]
fn renewal_keeps_the_recovery_owner_and_ignores_failure_at_the_dns_cutoff() {
    FakeRuntime::enter(|rt| {
        let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
            .with_tcp_wait(None, 1, 2, |_| {})
            .unwrap();
        // Spare capacity and H1 ensure only the recovery owner blocks a second dial.
        let mut key = key();
        key.protocol = ProtocolHint::Http1;
        let a = member(1, 1);
        let publisher = pool.member_publisher(&key.origin);
        let publish = |until| publisher.publish([(&a, until)].into_iter()).run();
        publish(Some(pool.now().plus(Duration::from_secs(1))));
        let physical = pool.inner.lock().unwrap().physical.clone();
        physical.failed(
            &key,
            FailureSource::Member((&a).into()),
            None,
            Failure::Identity,
        );
        rt.advance(Duration::from_millis(250));
        let TcpAdmission::Dial(dials, active) = rt
            .block_on(balanced::<FakeRuntime, _>(
                &pool,
                &key,
                AddressFamily::Any,
                true,
            ))
            .unwrap()
        else {
            panic!("expected a recovery dial")
        };
        let (candidate, dial_ticket, observation) =
            rt.block_on(dials.start::<FakeRuntime>()).unwrap();
        let mut follower = ticket(&physical, &key, &a);
        assert!(poll(&mut follower).is_pending());

        rt.advance(Duration::from_millis(750));
        dials.tcp_setup_failed(
            candidate.physical_id(),
            &AioductError::Io(io::ErrorKind::ConnectionReset.into()),
            pool.now(),
        );
        publish(None);
        assert!(poll(&mut follower).is_pending());
        drop((candidate, dial_ticket, dials, active));
        rt.block_on(observation.run());
        let Acquired::Dial(next) = take(&mut follower) else {
            panic!("cancellation must hand off the due recovery")
        };
        assert_eq!(next.recovery, Some(next.id));
    });
}

#[test]
fn a_live_renewal_keeps_waiters_asleep_but_shortening_wakes_them() {
    let pool = ConnectionPool::<BoxBodySend>::new()
        .with_max_active_per_host(NonZeroUsize::new(1))
        .with_tcp_wait(None, 1, 2, |_| {})
        .unwrap();
    let key = key();
    let a = member(1, 1);
    let publisher = pool.member_publisher(&key.origin);
    let publish = |until| publisher.publish([(&a, until)].into_iter()).run();
    let until = pool.now().plus(Duration::from_secs(60));
    publish(Some(until));
    let physical = pool.inner.lock().unwrap().physical.clone();
    let _held = take(&mut ticket(&physical, &key, &a));
    let mut parked = ticket(&physical, &key, &a);
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    assert!(
        Pin::new(&mut parked)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    publish(Some(until.plus(Duration::from_secs(60))));
    publish(None);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
    publish(Some(until));
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert!(poll(&mut parked).is_pending());
    assert_eq!(parked.member_until, Some(until));
}

#[test]
fn a_ticket_parked_across_an_empty_view_keeps_priority_on_readdition() {
    let pool = ConnectionPool::<BoxBodySend>::new()
        .with_max_active_per_host(NonZeroUsize::new(1))
        .with_tcp_wait(None, 1, 2, |_| {})
        .unwrap();
    let key = key();
    let (old, new) = (member(1, 1), member(1, 2));
    pool.publish_members(&key.origin, &[old]);
    let physical = pool.inner.lock().unwrap().physical.clone();
    let _held = take(&mut ticket(&physical, &key, &old));
    let mut parked = ticket(&physical, &key, &old);
    assert!(poll(&mut parked).is_pending());
    pool.publish_members(&key.origin, &[]);
    pool.publish_members(&key.origin, &[new]);
    assert!(
        physical.lock().waiters[&parked.ticket.unwrap()]
            .assignment
            .is_some()
    );
    let mut later = ticket(&physical, &key, &new);
    assert!(poll(&mut later).is_pending());
    let Acquired::Dial(claimed) = take(&mut parked) else {
        panic!("expected a dial for the new generation");
    };
    assert_eq!(claimed.member, Some((&new).into()));
}

mod recovery;

mod contract {
    macro_rules! runtime_cases {
        ($name:ident, $runtime:ident, $client:ident) => {
            mod $name {
                mod core {
                    use super::super::super::*;
                    use crate::runtime::$runtime;
                    use crate::$client;

                    #[test]
                    fn a_revoked_first_member_hands_negotiation_to_the_tcp_winner() {
                        $runtime::block_on(async {
                            let client = $client::builder()
                                .pool_max_connections_per_key(1)
                                .build()
                                .unwrap();
                            let key = key();
                            let pool = &client.inner.core.pool;
                            let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                            let (a, mut b) = (member(1, 1), member(2, 2));
                            b.address = server.local_addr().unwrap();
                            pool.publish_members(&key.origin, &[a]);
                            let TcpAdmission::Dial(mut dials, mut active) =
                                balanced::<$runtime, _>(pool, &key, AddressFamily::Any, true)
                                    .await
                                    .unwrap()
                            else {
                                panic!("expected cold admission")
                            };
                            pool.publish_members(&key.origin, &[b]);
                            let budget = AttemptTimeouts::with_clock(
                                pool.clock(),
                                Some(Duration::from_secs(5)),
                                None,
                            )
                            .start_connection();
                            let uri = "https://service.test/".parse().unwrap();
                            let result = client
                                .inner
                                .dial_balanced(&mut dials, &mut active, budget, &uri, None)
                                .await
                                .unwrap();
                            let crate::pool::BalancedDial::Connected(_stream, _candidate, addr) =
                                result
                            else {
                                panic!("the other member should connect")
                            };
                            assert_eq!(addr, b.address);
                            assert_eq!(dials.member_address(), Some(b.address));
                            assert_eq!(active.negotiation.as_ref().unwrap().2, Some((&b).into()));
                            assert_eq!(pool.snapshot().connections, 1);
                            drop(active);
                            let scheduler = pool.inner.lock().unwrap().physical.clone();
                            assert!(scheduler.lock().negotiating.is_empty());
                        })
                        .unwrap();
                    }

                    #[test]
                    fn provisional_load_returns_on_cancellation_and_failure() {
                        $runtime::block_on(async {
                            let client = $client::builder().build().unwrap();
                            provisional::<$runtime, _>(&client.inner.core.pool).await;
                        })
                        .unwrap();
                    }

                    #[test]
                    fn balanced_followers_keep_fifo_across_dns_updates() {
                        $runtime::block_on(async {
                            let client = $client::builder()
                                .pool_max_connections_per_key(2)
                                .build()
                                .unwrap();
                            cold_queue::<$runtime, _>(&client.inner.core.pool).await;
                        })
                        .unwrap();
                    }

                    #[test]
                    fn negotiation_is_scoped_to_the_selected_generation() {
                        $runtime::block_on(async {
                            let client = $client::builder()
                                .pool_max_connections_per_key(2)
                                .pool_max_waiters(2)
                                .build()
                                .unwrap();
                            negotiation::<$runtime, _>(&client.inner.core.pool).await;
                        })
                        .unwrap();
                    }

                    #[test]
                    fn withdrawal_keeps_the_route_charged_through_disposal() {
                        $runtime::block_on(async {
                            let client = $client::builder()
                                .pool_max_connections_per_key(1)
                                .build()
                                .unwrap();
                            disposal::<$runtime, _>(&client.inner.core.pool).await;
                        })
                        .unwrap();
                    }
                }
            }
        };
    }
    #[cfg(feature = "tokio")]
    runtime_cases!(tokio, TokioRuntime, TokioClient);
    #[cfg(feature = "smol")]
    runtime_cases!(smol, SmolRuntime, SmolClient);
    #[cfg(feature = "compio")]
    runtime_cases!(compio, CompioRuntime, CompioClient);
}

mod senders;
