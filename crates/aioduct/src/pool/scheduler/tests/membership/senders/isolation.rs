//! Time advances only at explicit recovery boundaries.
use std::future::{pending, ready};

use tokio::spawn;
use tokio::task::yield_now;
use tokio::time::advance;

use super::balance::{next, reused, scheduler};
use super::*;
use crate::PoolLimitKind;
use crate::pool::scheduler::{Failure, FailureSource};
use crate::pool::{BalancedDial, TcpFailover};

fn service(waiters: usize) -> Pool {
    Pool::for_runtime::<DevPollRuntime>()
        .with_tcp_wait(None, 1, waiters, |_| {})
        .unwrap()
}

fn fail(pool: &Pool, key: &PoolKey, member: Member) {
    scheduler(pool).failed(
        key,
        FailureSource::Member((&member).into()),
        None,
        Failure::Transport,
    );
}

async fn make_due(pool: &Pool, key: &PoolKey, member: Member) {
    fail(pool, key, member);
    fail(pool, key, member);
    advance(Duration::from_millis(250)).await;
}

async fn isolated(pool: &Pool, key: &PoolKey) {
    assert!(matches!(
        balanced::<DevPollRuntime, _>(pool, key, AddressFamily::Any, /* reuse */ true).await,
        Err(AioductError::NoAvailableEndpoints {
            reason: NoEndpointsReason::AllIsolated
        })
    ));
}

#[tokio::test(start_paused = true)]
async fn tokio_handshake_failover_distinguishes_exhaustion_from_a_cooling_replacement() {
    let pool = service(0);
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    fail(&pool, &key, b);
    fail(&pool, &key, b);
    for withdrawn in [false, true] {
        if withdrawn {
            pool.publish_members(&key.origin, &[b]);
        }
        let mut failover = TcpFailover::default();
        failover.tried.setup_failed((&a).into(), pool.now());
        failover.error = Some(Box::new(
            AioductError::Io(io::ErrorKind::UnexpectedEof.into()).with_remote_addr(a.address),
        ));
        let mut deadline = AttemptTimeouts::with_clock(pool.clock(), None, None).start_connection();
        let result = pool
            .acquire_tcp::<DevPollRuntime>(
                &key,
                TcpReuse::Balanced {
                    recovery_peers: Default::default(),
                    failover: Some(&mut failover),
                    family: AddressFamily::Any,
                    reuse: true,
                    auto_h1: None,
                },
                &mut deadline,
                None,
            )
            .await;
        let Err(error) = result else {
            panic!("no untried member is ready")
        };
        if withdrawn {
            assert!(matches!(
                error,
                AioductError::NoAvailableEndpoints {
                    reason: NoEndpointsReason::AllIsolated,
                }
            ));
        } else {
            assert_eq!(error.remote_addr(), Some(a.address));
            assert!(
                matches!(error.inner(), Some(AioductError::Io(source)) if source.kind() == io::ErrorKind::UnexpectedEof)
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn tokio_isolation_survives_renewal_but_not_generation_change() {
    let pool = service(0);
    let key = key();
    let a = member(1, 1);
    pool.publish_members(&key.origin, &[a]);
    fail(&pool, &key, a);
    let first = attach(&pool, &key, next(&pool, &key).await, make_h2_conn().await).await;
    fail(&pool, &key, a);
    assert_eq!(reused(&pool, &key).await.physical_id, first.physical_id);
    let end = pool.now().plus(Duration::from_secs(10));
    pool.member_publisher(&key.origin)
        .publish([(&a, Some(end))].into_iter())
        .run();
    fail(&pool, &key, a);
    isolated(&pool, &key).await;
    let group = first.task_group.clone().unwrap();
    assert_eq!(pool.snapshot().in_flight_requests, 1);
    assert_eq!(pool.snapshot().draining_connections, 1);
    assert_eq!(pool.snapshot().reusable_connections, 0);
    assert!(!group.is_closing());
    drop(first);
    assert!(group.is_closing());
    pool.publish_members(&key.origin, &[a]);
    isolated(&pool, &key).await;
    pool.publish_members(&key.origin, &[member(1, 2)]);
    fail(&pool, &key, a);
    assert!(matches!(next(&pool, &key).await, TcpAdmission::Dial(..)));
}

#[tokio::test(start_paused = true)]
async fn tokio_isolation_recovers_once_and_hands_off_cancellation_in_fifo_order() {
    let pool = service(9);
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    let events = observe_members(
        &pool,
        &key,
        &[a, b],
        Duration::ZERO,
        &ClientSideLoadBalancingConfig::default(),
    );
    for m in [b, a] {
        fail(&pool, &key, m);
        fail(&pool, &key, m);
        advance(Duration::from_millis(10)).await;
    }
    isolated(&pool, &key).await;
    advance(Duration::from_millis(250)).await;
    let leader = next(&pool, &key).await;
    assert_eq!(address(&leader), b.address);
    assert!(matches!(
        &events.take()[..],
        [
            EndpointEventKind::Isolated { .. },
            EndpointEventKind::Isolated { .. }
        ]
    ));
    let mut followers: Vec<_> = (0..9).map(|_| Box::pin(next(&pool, &key))).collect();
    for follower in &mut followers {
        assert!(poll(follower).is_pending());
    }
    assert_eq!(pool.snapshot().connections, 1);
    assert_eq!(pool.snapshot().waiters, 9);
    assert!(matches!(
        balanced::<DevPollRuntime, _>(&pool, &key, AddressFamily::Any, /* reuse */ true).await,
        Err(AioductError::PoolLimit {
            kind: PoolLimitKind::MaxWaiters,
            limit: Some(9)
        })
    ));
    drop(leader);
    assert!(poll(&mut followers[1]).is_pending());
    let second = followers.remove(0).await;
    assert_eq!(address(&second), b.address);
    assert_eq!(pool.snapshot().connections, 1);
    assert!(
        events.take().is_empty(),
        "cancellation and replacement are not recovery"
    );
    // Publish only after the first exchange. The healthy sender should
    // satisfy all joined tickets, even though A is due as well.
    let first = attach(&pool, &key, second, make_h2_conn().await).await;
    let endpoint = EndpointIdentity {
        address: b.address,
        generation: b.generation,
    };
    assert_eq!(
        events.take(),
        [
            EndpointEventKind::StaleStarted(endpoint),
            EndpointEventKind::Recovered {
                endpoint,
                transport: crate::TransportKind::Tcp
            },
        ]
    );
    for follower in followers {
        let TcpAdmission::Reuse(conn) = follower.await else {
            panic!("duplicate recovery")
        };
        assert_eq!(conn.physical_id, first.physical_id);
    }
    assert_eq!(pool.snapshot().waiters, 0);
    assert_eq!(pool.snapshot().connections, 1);
}

#[tokio::test(start_paused = true)]
async fn tokio_isolation_h1_followers_join_without_a_physical_limit_and_keep_their_deadlines() {
    let pool = service(2);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let a = member(1, 1);
    pool.publish_members(&key.origin, &[a]);
    make_due(&pool, &key, a).await;
    let leader = next(&pool, &key).await;
    let mut budget =
        AttemptTimeouts::with_clock(pool.clock(), None, Some(Duration::from_millis(20)))
            .start_connection();
    let mut short = Box::pin(pool.acquire_tcp::<DevPollRuntime>(
        &key,
        TcpReuse::Balanced {
            recovery_peers: Default::default(),
            failover: None,
            family: AddressFamily::Any,
            reuse: true,
            auto_h1: None,
        },
        &mut budget,
        None,
    ));
    assert!(poll(&mut short).is_pending());
    let mut follower = Box::pin(next(&pool, &key));
    assert!(poll(&mut follower).is_pending());
    advance(Duration::from_millis(20)).await;
    assert!(matches!(short.await, Err(AioductError::Timeout)));
    assert_eq!(pool.snapshot().waiters, 1);
    drop(leader);
    assert_eq!(address(&follower.await), a.address);
    assert_eq!(pool.snapshot().waiters, 0);
}

#[tokio::test(start_paused = true)]
async fn tokio_isolation_failed_recovery_releases_waiters_and_extends_cooldown() {
    let pool = service(2);
    let key = key();
    let a = member(1, 1);
    let events = observe_members(
        &pool,
        &key,
        &[a],
        Duration::ZERO,
        &ClientSideLoadBalancingConfig::default(),
    );
    make_due(&pool, &key, a).await;
    let TcpAdmission::Dial(dials, active) = next(&pool, &key).await else {
        panic!()
    };
    let mut follower = Box::pin(isolated(&pool, &key));
    assert!(poll(&mut follower).is_pending());
    let (candidate, _ticket, _observe) = dials.start::<DevPollRuntime>().await.unwrap();
    dials.tcp_setup_failed(
        candidate.physical_id(),
        &AioductError::Io(io::ErrorKind::UnexpectedEof.into()),
        pool.now(),
    );
    follower.await;
    drop((dials, active));
    advance(Duration::from_millis(499)).await;
    isolated(&pool, &key).await;
    advance(Duration::from_millis(1)).await;
    assert_eq!(address(&next(&pool, &key).await), a.address);
    assert!(matches!(
        &events.take()[..],
        [EndpointEventKind::Isolated { .. }]
    ));
}

#[tokio::test]
async fn tokio_isolation_drains_cached_h1_before_reusing_the_only_slot() {
    let pool = pool(1, 1, 2);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    let (group, lifetime, receipt) = cache_h1(&pool, &key, a).await;
    assert_eq!(pool.snapshot().reusable_connections, 1);
    fail(&pool, &key, a);
    fail(&pool, &key, a);
    assert_eq!(pool.snapshot().reusable_connections, 0);
    assert!(group.is_closing());
    let mut follower = Box::pin(next(&pool, &key));
    assert!(poll(&mut follower).is_pending());
    assert_eq!(pool.snapshot().connections, 1);
    lifetime.finish(Ok(()));
    receipt.await;
    assert_eq!(address(&follower.await), b.address);
}

#[tokio::test(start_paused = true)]
async fn tokio_recovery_racing_a_new_backup_releases_both_negotiations() {
    let pool = service(2);
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a]);
    make_due(&pool, &key, a).await;
    let TcpAdmission::Dial(mut dials, mut active) = next(&pool, &key).await else {
        panic!()
    };
    pool.publish_members(&key.origin, &[a, b]);
    let result = dials
        .race_send::<DevPollRuntime, _, _>(
            &mut active,
            AttemptTimeouts::with_clock(pool.clock(), None, None).start_connection(),
            None,
            |observation| {
                spawn(observation.run());
            },
            |addr, _| {
                ready(if addr == a.address {
                    Err(io::ErrorKind::ConnectionRefused.into())
                } else {
                    Ok(())
                })
            },
            |addr, _, _| assert_eq!(addr, a.address),
        )
        .await
        .unwrap();
    assert!(matches!(result, BalancedDial::Connected(_, _, addr) if addr == b.address));
    assert_eq!(active.negotiation.as_ref().unwrap().2, Some((&b).into()));
    drop((result, active));
    assert!(scheduler(&pool).lock().negotiating.is_empty());
    assert_eq!(address(&next(&pool, &key).await), b.address);
}

#[tokio::test(start_paused = true)]
async fn tokio_isolation_zero_pool_wait_never_claims_another_recovery_or_reports_a_false_cap() {
    let pool = service(2)
        .with_tcp_wait(Some(Duration::ZERO), 1, 2, |_| {})
        .unwrap();
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let a = member(1, 1);
    pool.publish_members(&key.origin, &[a]);
    make_due(&pool, &key, a).await;
    let leader = next(&pool, &key).await;
    isolated(&pool, &key).await;
    assert_eq!(pool.snapshot().waiters, 0);
    drop(leader);
    assert_eq!(address(&next(&pool, &key).await), a.address);
}

#[tokio::test(start_paused = true)]
async fn tokio_isolation_late_h1_return_cannot_rejoin_after_recovery() {
    let pool = service(2);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let a = member(1, 1);
    pool.publish_members(&key.origin, &[a]);
    let old = establish(&pool, &key, a, make_h1_conn().await).await;
    let old_group = old.task_group.clone().unwrap();
    make_due(&pool, &key, a).await;
    let _new = attach(&pool, &key, next(&pool, &key).await, make_h1_conn().await).await;
    assert_eq!(pool.snapshot().in_flight_requests, 2);
    assert!(!old_group.is_closing());
    yield_now().await;
    pool.checkin(key.clone(), old);
    assert!(old_group.is_closing());
    assert_eq!(pool.snapshot().reusable_connections, 0);
    assert!(matches!(next(&pool, &key).await, TcpAdmission::Dial(..)));
}

#[tokio::test(start_paused = true)]
async fn tokio_recovery_ignores_expired_handshakes_from_retired_physical_connections() {
    let pool = service(2);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let a = member(1, 1);
    pool.publish_members(&key.origin, &[a]);
    let TcpAdmission::Dial(dials, _active) = next(&pool, &key).await else {
        panic!()
    };
    let (candidate, _ticket, _observe) = dials.start::<DevPollRuntime>().await.unwrap();
    let deadline =
        AttemptTimeouts::with_clock(pool.clock(), Some(Duration::from_millis(100)), None)
            .start_connection()
            .acquisition_deadline();
    let mut old = Box::pin(dials.while_current::<DevPollRuntime, _>(
        candidate.physical_id(),
        deadline,
        pending::<()>(),
    ));
    assert!(poll(&mut old).is_pending());
    make_due(&pool, &key, a).await;
    let _new = attach(&pool, &key, next(&pool, &key).await, make_h1_conn().await).await;
    drop(old);
    fail(&pool, &key, a);
    assert!(matches!(next(&pool, &key).await, TcpAdmission::Dial(..)));
}

#[tokio::test(start_paused = true)]
async fn tokio_recovery_success_resumes_the_original_h1_wait_policy() {
    let pool = service(2).with_max_active_per_host(NonZeroUsize::new(1));
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let a = member(1, 1);
    pool.publish_members(&key.origin, &[a]);
    make_due(&pool, &key, a).await;
    let leader = next(&pool, &key).await;
    let mut follower = Box::pin(balanced::<DevPollRuntime, _>(
        &pool,
        &key,
        AddressFamily::Any,
        /* reuse */ true,
    ));
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    assert!(
        follower
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let _busy = attach(&pool, &key, leader, make_h1_conn().await).await;
    assert_ne!(wakes.0.load(Ordering::SeqCst), 0);
    assert!(matches!(
        poll(&mut follower),
        Poll::Ready(Err(AioductError::PoolLimit {
            kind: PoolLimitKind::MaxConnectionsPerKey,
            ..
        }))
    ));
    assert_eq!(pool.snapshot().waiters, 0);
}

#[tokio::test(start_paused = true)]
async fn tokio_cancelled_recovery_hands_off_after_h1_disposal() {
    let pool = service(2).with_max_active_per_host(NonZeroUsize::new(1));
    let auto = key();
    let mut h1 = auto.clone();
    h1.protocol = ProtocolHint::Http1;
    let a = member(1, 1);
    pool.publish_members(&auto.origin, &[a]);
    make_due(&pool, &h1, a).await;
    let TcpAdmission::Dial(dials, active) = next(&pool, &h1).await else {
        panic!()
    };
    let (candidate, ticket, observe) = dials.start::<DevPollRuntime>().await.unwrap();
    let (lifetime, returned) = ticket.start().unwrap();
    let mut follower = Box::pin(next(&pool, &auto));
    assert!(poll(&mut follower).is_pending());
    drop((candidate, dials, active));
    assert!(poll(&mut follower).is_pending());
    assert_eq!(pool.snapshot().waiters, 1);
    lifetime.finish(Ok(()));
    returned.send(()).unwrap();
    observe.run().await;
    assert_eq!(address(&follower.await), a.address);
    assert_eq!(pool.snapshot().waiters, 0);
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[tokio::test(start_paused = true)]
async fn tokio_withdrawn_quic_dial_waits_for_its_slot_when_only_a_recovery_is_due() {
    let pool = service(2)
        .with_max_active_per_host(NonZeroUsize::new(1))
        .with_tcp_wait(Some(Duration::ZERO), 1, 2, |_| {})
        .unwrap();
    let mut key = key();
    key.select_h3_endpoint(&"service.test".parse().unwrap(), None);
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    fail(&pool, &key, a);
    fail(&pool, &key, a);
    let TcpAdmission::Dial(dials, _active) = next(&pool, &key).await else {
        panic!()
    };
    let (candidate, ticket, observe) = dials.start::<DevPollRuntime>().await.unwrap();
    let (lifetime, returned) = ticket.start().unwrap();
    let id = candidate.physical_id();
    advance(Duration::from_millis(250)).await;
    pool.publish_members(&key.origin, &[a]);
    drop(candidate);
    let mut release = Box::pin(dials.release_withdrawn(id));
    assert!(poll(&mut release).is_pending());
    lifetime.finish(Ok(()));
    returned.send(()).unwrap();
    observe.run().await;
    release.await;
    assert_eq!(address(&next(&pool, &key).await), a.address);
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[tokio::test(start_paused = true)]
async fn tokio_quic_endpoint_loss_only_counts_on_an_exclusive_socket() {
    for cap in [0, 2] {
        let pool = service(2).with_max_active_per_host(NonZeroUsize::new(cap));
        let mut key = key();
        key.select_h3_endpoint(&"service.test".parse().unwrap(), None);
        let a = member(1, 1);
        pool.publish_members(&key.origin, &[a]);
        for _ in 0..2 {
            let TcpAdmission::Dial(dials, _active) = next(&pool, &key).await else {
                panic!()
            };
            let (candidate, ticket, observation) = dials.start::<DevPollRuntime>().await.unwrap();
            dials.quic_setup_failed(
                candidate.physical_id(),
                &crate::h3_transport::test_peer::udp_endpoint_loss(),
            );
            drop((ticket, candidate));
            observation.run().await;
        }
        if cap == 0 {
            assert_eq!(address(&next(&pool, &key).await), a.address);
        } else {
            isolated(&pool, &key).await;
        }
    }
}
