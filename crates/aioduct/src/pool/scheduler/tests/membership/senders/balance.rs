use std::collections::{BTreeSet, HashSet};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use tokio::task::yield_now;

use super::*;
use crate::error::PoolLimitKind;
use crate::pool::ActiveStreamPermit;
use crate::pool::scheduler::{AcquireError, Balance, WaiterId};
use crate::response::ResponseBody;

pub(super) fn scheduler(pool: &Pool) -> Scheduler<Connection> {
    pool.inner.lock().unwrap().physical.clone()
}

pub(super) fn deadlines(physical: &Scheduler<Connection>) -> BTreeSet<(Instant, WaiterId)> {
    physical.lock().waiter_deadlines.clone()
}

pub(super) fn balanced_ticket(
    physical: &Scheduler<Connection>,
    key: &PoolKey,
    deadline: Option<Instant>,
) -> Acquire<Connection> {
    let mut request = physical.acquire_tcp(
        key.clone(),
        /* reuse */ true,
        deadline,
        /* queue */ true,
    );
    request.balance = Some(Balance {
        recovery_peers: Default::default(),
        family: AddressFamily::Any,
        tried: Default::default(),
    });
    request
}

// Advance only the scheduler clock, between entering the lock and claiming the offer.
pub(super) fn poll_across_cutoff(
    request: &mut Acquire<Connection>,
    start: Instant,
    cutoff: Instant,
) -> Poll<Result<Acquired<Connection>, AcquireError>> {
    let mut first = Some(start);
    request.poll_with_clock(&mut Context::from_waker(Waker::noop()), || {
        first.take().unwrap_or(cutoff)
    })
}

pub(super) async fn next(pool: &Pool, key: &PoolKey) -> TcpAdmission<BoxBodySend> {
    balanced::<TokioRuntime, _>(pool, key, AddressFamily::Any, /* reuse */ true)
        .await
        .unwrap()
}

pub(super) async fn reused(pool: &Pool, key: &PoolKey) -> Connection {
    let TcpAdmission::Reuse(conn) = next(pool, key).await else {
        panic!("expected reuse");
    };
    conn
}

async fn open(pool: &Pool, key: &PoolKey) -> Connection {
    finish_dial(pool, key, next(pool, key).await).await
}

async fn finish_dial(
    pool: &Pool,
    key: &PoolKey,
    admission: TcpAdmission<BoxBodySend>,
) -> Connection {
    let conn = if key.protocol == ProtocolHint::Http1 {
        make_h1_conn().await
    } else {
        make_h2_conn().await
    };
    attach(pool, key, admission, conn).await
}

async fn finish(pool: &Pool, key: &PoolKey, conn: Connection) {
    if conn.is_h1() {
        yield_now().await;
        pool.checkin(key.clone(), conn);
    } else {
        drop(conn);
        yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn tokio_stale_use_begins_on_claim_after_a_queued_offer() {
    for protocol in [ProtocolHint::Http1, ProtocolHint::Auto] {
        let pool = pool(1, 1, 1);
        let mut key = key();
        key.protocol = protocol;
        let a = member(1, 1);
        let observer = observe_members(
            &pool,
            &key,
            &[a],
            TokioRuntime::now() + Duration::from_secs(2),
        );
        let first = open(&pool, &key).await;
        let physical = first.physical_id;
        let mut request = Box::pin(reused(&pool, &key));
        assert!(poll(&mut request).is_pending());
        tokio::time::advance(Duration::from_secs(3)).await;
        finish(&pool, &key, first).await;
        assert!(observer.take().is_empty());
        let second = request.await;
        assert_eq!(second.physical_id, physical);
        assert_eq!(
            observer.take(),
            [EndpointEventKind::StaleStarted(EndpointIdentity {
                address: a.address,
                generation: a.generation,
            })]
        );
        finish(&pool, &key, second).await;
        let _third = reused(&pool, &key).await;
        assert!(observer.take().is_empty());
    }
}

#[tokio::test]
async fn tokio_balanced_h1_and_h2_rotate_on_ties_and_skip_a_busy_member() {
    for protocol in [ProtocolHint::Http1, ProtocolHint::Auto] {
        for cap in [0, 2] {
            let pool = pool(cap, 1, 3);
            let mut key = key();
            key.protocol = protocol;
            let (a, b) = (member(1, 1), member(2, 2));
            pool.publish_members(&key.origin, &[a, b]);
            let first = open(&pool, &key).await;
            let x = first.physical_id;
            finish(&pool, &key, first).await;
            let second = open(&pool, &key).await;
            let y = second.physical_id;
            assert_ne!(x, y);
            finish(&pool, &key, second).await;
            for expected in [x, y, x, y] {
                let conn = reused(&pool, &key).await;
                assert_eq!(conn.physical_id, expected);
                finish(&pool, &key, conn).await;
            }
            let held = reused(&pool, &key).await;
            assert_eq!(held.physical_id, x);
            pool.publish_members(&key.origin, &[b, a]);
            for _ in 0..4 {
                let other = reused(&pool, &key).await;
                assert_eq!(other.physical_id, y);
                finish(&pool, &key, other).await;
            }
            finish(&pool, &key, held).await;
            assert_eq!(pool.snapshot().connections, 2);
            assert_eq!(reused(&pool, &key).await.physical_id, x);
        }
    }
}

#[tokio::test]
async fn tokio_streaming_load_follows_the_response_and_excludes_retained_credit() {
    let pool = pool(2, 1, 4);
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    let mut first = establish(&pool, &key, a, make_h2_conn().await).await;
    let second = establish(&pool, &key, b, make_h2_conn().await).await;
    drop(second);
    let Some(ActiveStreamPermit::H2(mut lease)) = first.take_active_stream_permit() else {
        panic!()
    };
    drop(lease.submit(()));
    let body = lease.receive(ResponseBody::<crate::mode::SendMode>::from_boxed(
        crate::body::box_send_body(
            Full::new(Bytes::from_static(b"data: event\n\n")).map_err(|never| match never {}),
        ),
    ));
    drop(first);
    for _ in 0..4 {
        assert_eq!(reused(&pool, &key).await.remote_addr, Some(b.address));
    }
    body.collect().await.unwrap();
    let mut cancelled = reused(&pool, &key).await;
    assert_eq!(cancelled.remote_addr, Some(a.address));
    let Some(ActiveStreamPermit::H2(mut lease)) = cancelled.take_active_stream_permit() else {
        panic!()
    };
    drop(lease.submit(()));
    let _held_a = reuse(&pool, &key, a).await;
    let _held_b = reuse(&pool, &key, b).await;
    drop(lease);
    drop(cancelled);
    // A still owes a strict stream charge. Each member now has one live
    // exchange, so the next two requests should see equal business load.
    assert_eq!(pool.snapshot().in_flight_requests, 3);
    for expected in [b, a, b, a] {
        assert_eq!(
            reused(&pool, &key).await.remote_addr,
            Some(expected.address)
        );
    }
}

#[tokio::test]
async fn tokio_idle_subset_is_stable_until_concurrency_requires_more_members() {
    let members = [member(1, 1), member(2, 2), member(3, 3), member(4, 4)];
    for protocol in [ProtocolHint::Http1, ProtocolHint::Auto] {
        let mut key = key();
        key.protocol = protocol;
        let pool = pool(0, 1, 4).with_max_idle_per_host(2);
        pool.publish_members(&key.origin, &members);
        for _ in 0..2 {
            finish(&pool, &key, open(&pool, &key).await).await;
        }
        let mut hot = HashSet::new();
        for _ in 0..10 {
            let conn = reused(&pool, &key).await;
            hot.insert(conn.remote_addr.unwrap());
            finish(&pool, &key, conn).await;
        }
        assert_eq!(hot.len(), 2);
        assert_eq!(pool.snapshot().connections, 2);
        let mut active = Vec::new();
        for _ in 0..4 {
            let conn = match next(&pool, &key).await {
                TcpAdmission::Reuse(conn) => conn,
                dial => finish_dial(&pool, &key, dial).await,
            };
            active.push(conn);
        }
        assert_eq!(
            active
                .iter()
                .map(|c| c.remote_addr)
                .collect::<HashSet<_>>()
                .len(),
            4
        );
        for conn in active {
            finish(&pool, &key, conn).await;
        }
        assert_eq!(pool.snapshot().reusable_connections, 2);
        for _ in 0..6 {
            finish(&pool, &key, reused(&pool, &key).await).await;
        }
    }
}

#[tokio::test]
async fn tokio_zero_idle_rotates_all_members_and_a_full_route_keeps_reusable_senders() {
    let key = key();
    for (cap, idle, expected) in [(0, 0, 4), (2, 10, 2)] {
        let pool = pool(cap, 1, 2).with_max_idle_per_host(idle);
        pool.publish_members(
            &key.origin,
            &[member(1, 1), member(2, 2), member(3, 3), member(4, 4)],
        );
        let mut seen = Vec::new();
        for i in 0..8 {
            let conn = if i < expected || idle == 0 {
                open(&pool, &key).await
            } else {
                reused(&pool, &key).await
            };
            seen.push(conn.remote_addr.unwrap());
            finish(&pool, &key, conn).await;
        }
        assert_eq!(seen.iter().collect::<HashSet<_>>().len(), expected);
        assert_eq!(seen[..4], seen[4..]);
        assert_eq!(pool.snapshot().reusable_connections, expected.min(idle));
    }
}

#[tokio::test]
async fn tokio_first_available_negotiation_serves_the_original_fifo() {
    for slow_first in [true, false] {
        let pool = pool(2, 1, 2);
        let key = key();
        pool.publish_members(&key.origin, &[member(1, 1), member(2, 2)]);
        let a = next(&pool, &key).await;
        let b = next(&pool, &key).await;
        assert_ne!(address(&a), address(&b));
        let (_slow, fast) = if slow_first { (a, b) } else { (b, a) };
        let mut older = Box::pin(next(&pool, &key));
        let mut younger = Box::pin(next(&pool, &key));
        assert!(poll(&mut older).is_pending() && poll(&mut younger).is_pending());
        let first = attach(&pool, &key, fast, make_h2_conn().await).await;
        // Publication offers the last stream without a poll from either follower.
        assert_eq!(pool.snapshot().in_flight_requests, 2);
        assert!(poll(&mut younger).is_pending());
        let TcpAdmission::Reuse(assigned) = older.await else {
            panic!()
        };
        assert_eq!(assigned.physical_id, first.physical_id);
        drop(assigned);
        assert_eq!(address(&younger.await), first.remote_addr.unwrap());
        assert_eq!(reused(&pool, &key).await.physical_id, first.physical_id);
        assert_eq!(pool.snapshot().waiters, 0);
    }
}

#[tokio::test]
async fn tokio_balanced_h1_followers_share_the_first_negotiated_peer_after_retargeting() {
    for slow_first in [true, false] {
        let pool = pool(0, 1, 2);
        let key = key();
        pool.publish_members(&key.origin, &[member(1, 1), member(2, 2)]);
        let a = next(&pool, &key).await;
        let b = next(&pool, &key).await;
        let (_slow, fast) = if slow_first { (a, b) } else { (b, a) };
        let peer = address(&fast);
        let mut older = Box::pin(next(&pool, &key));
        let mut younger = Box::pin(next(&pool, &key));
        assert!(poll(&mut older).is_pending() && poll(&mut younger).is_pending());
        let _first = attach(&pool, &key, fast, make_h1_conn().await).await;

        // Both followers can start H1 without waiting for another handshake.
        // Keep each dial alive while checking the next ticket.
        let mut pending = Vec::new();
        for follower in [&mut older, &mut younger] {
            let Poll::Ready(TcpAdmission::Dial(mut dials, mut active)) = poll(follower) else {
                panic!("a follower is still waiting for negotiation");
            };
            assert_eq!(dials.member_address(), Some(peer));
            assert_eq!(
                dials.direct_protocol(&[peer], &mut active, |_| true),
                ProtocolHint::Http1
            );
            pending.push((dials, active));
        }
        // A later arrival did not wait for this negotiation.
        let TcpAdmission::Dial(mut dials, mut active) = next(&pool, &key).await else {
            panic!("expected a new negotiation");
        };
        assert_eq!(dials.member_address(), Some(peer));
        assert_eq!(
            dials.direct_protocol(&[peer], &mut active, |_| true),
            ProtocolHint::Auto
        );
    }
}

#[tokio::test]
async fn tokio_balanced_h1_followers_require_the_same_member_generation() {
    for renewed in [true, false] {
        let pool = pool(0, 1, 1);
        let key = key();
        let a = member(1, 1);
        pool.publish_members(&key.origin, &[a]);
        let dial = next(&pool, &key).await;
        let mut waiting = Box::pin(next(&pool, &key));
        assert!(poll(&mut waiting).is_pending());
        let _held = attach(&pool, &key, dial, make_h1_conn().await).await;
        let current = if renewed { a } else { member(1, 2) };
        let cutoff = Instant::now() + Duration::from_secs(60);
        pool.member_publisher(&key.origin)
            .publish([(&current, Some(cutoff))].into_iter())
            .run();
        let TcpAdmission::Dial(mut dials, mut active) = waiting.await else {
            panic!("expected a follower dial");
        };
        let expected = if renewed {
            ProtocolHint::Http1
        } else {
            ProtocolHint::Auto
        };
        assert_eq!(
            dials.direct_protocol(&[a.address], &mut active, |_| true),
            expected
        );
    }
}

#[tokio::test]
async fn tokio_balanced_checkout_retires_expired_h1_before_the_reaper_runs() {
    let pool = Pool::new()
        .with_idle_timeout(Duration::from_secs(10))
        .with_max_active_per_host(NonZeroUsize::new(1))
        .with_tcp_wait(None, 1, 8, |_| {})
        .unwrap();
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let a = member(1, 1);
    pool.publish_members(&key.origin, &[a]);
    let (group, lifetime, receipt) = cache_h1(&pool, &key, a).await;
    let physical = scheduler(&pool);
    physical
        .lock()
        .cached
        .get_mut(&key)
        .unwrap()
        .back_mut()
        .unwrap()
        .idle_since = Instant::now() - Duration::from_secs(12);

    // Closing requests disposal. The physical slot stays charged until confirmed.
    let result =
        balanced::<TokioRuntime, _>(&pool, &key, AddressFamily::Any, /* reuse */ true).await;
    assert!(matches!(
        result,
        Err(AioductError::PoolLimit {
            kind: PoolLimitKind::MaxConnectionsPerKey,
            ..
        })
    ));
    assert!(group.is_closing());
    assert!(!physical.lock().cached.contains_key(&key));
    assert_eq!(pool.snapshot().connections, 1);
    assert_eq!(pool.snapshot().idle_timeout_evictions, 1);
    lifetime.finish(Ok(()));
    receipt.await;
    assert_eq!(pool.snapshot().connections, 0);
    assert!(matches!(next(&pool, &key).await, TcpAdmission::Dial(..)));
}

#[tokio::test]
async fn tokio_late_completion_only_credits_the_withdrawn_generation() {
    let pool = pool(0, 1, 4);
    let key = key();
    let (a, b, new_a) = (member(1, 1), member(2, 2), member(1, 3));
    pool.publish_members(&key.origin, &[a, b]);
    let old = establish(&pool, &key, a, make_h2_conn().await).await;
    let extra = reuse(&pool, &key, a).await;
    let _held_b = establish(&pool, &key, b, make_h2_conn().await).await;
    pool.publish_members(&key.origin, &[b, new_a]);
    let replacement = open(&pool, &key).await;
    assert_eq!(replacement.remote_addr, Some(new_a.address));
    assert_ne!(replacement.physical_id, old.physical_id);
    drop((old, extra));
    for expected in [b, new_a, b, new_a] {
        assert_eq!(
            reused(&pool, &key).await.remote_addr,
            Some(expected.address)
        );
    }
}

#[tokio::test]
async fn tokio_balanced_expansion_obeys_member_and_physical_limits() {
    let pool = pool(3, 2, 1);
    let key = key();
    pool.publish_members(&key.origin, &[member(1, 1), member(2, 2)]);
    let first = open(&pool, &key).await;
    let second = open(&pool, &key).await;
    let third = open(&pool, &key).await;
    assert_ne!(first.remote_addr, second.remote_addr);
    assert_eq!(third.remote_addr, first.remote_addr);
    let mut waiting = Box::pin(next(&pool, &key));
    assert!(poll(&mut waiting).is_pending());
    assert_eq!(pool.snapshot().connections, 3);
    let original = third.physical_id;
    drop(third);
    let TcpAdmission::Reuse(conn) = waiting.await else {
        panic!()
    };
    assert_eq!(conn.physical_id, original);
    assert_eq!(pool.snapshot().connections, 3);
}

#[tokio::test]
async fn tokio_balanced_expired_claim_returns_cached_h1_to_the_pool() {
    let pool = pool(1, 1, 1);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let a = member(1, 1);
    let start = Instant::now();
    let cutoff = start + Duration::from_secs(60);
    pool.member_publisher(&key.origin)
        .publish([(&a, Some(cutoff))].into_iter())
        .run();
    let held = open(&pool, &key).await;
    let original = held.physical_id;
    finish(&pool, &key, held).await;

    // Nobody was waiting at checkin. Expire the later handoff before claim.
    let physical = scheduler(&pool);
    let mut request = balanced_ticket(&physical, &key, None);
    let result = poll_across_cutoff(&mut request, start, cutoff);
    assert!(matches!(result, Poll::Ready(Err(AcquireError::Stale))));
    assert_eq!(pool.snapshot().reusable_connections, 1);
    pool.publish_members(&key.origin, &[a]);
    assert_eq!(reused(&pool, &key).await.physical_id, original);
}

#[tokio::test]
async fn tokio_balanced_claim_rechecks_expiry_after_reserving_a_stream() {
    for queued in [false, true] {
        let pool = pool(1, 1, 1);
        let key = key();
        let a = member(1, 1);
        let start = Instant::now();
        let cutoff = start + Duration::from_secs(60);
        pool.member_publisher(&key.origin)
            .publish([(&a, Some(cutoff))].into_iter())
            .run();
        let held = open(&pool, &key).await;
        let budget = held.exchange_budget.clone().unwrap();
        let physical = scheduler(&pool);
        let mut request = balanced_ticket(&physical, &key, None);
        if queued {
            assert!(poll(&mut request).is_pending());
        }
        drop(held);

        let result = poll_across_cutoff(&mut request, start, cutoff);
        assert!(matches!(result, Poll::Ready(Err(AcquireError::Stale))));
        assert_eq!(budget.inventory(), (0, true, true));
        assert_eq!(pool.snapshot().waiters, 0);
        pool.publish_members(&key.origin, &[a]);
        assert_eq!(reused(&pool, &key).await.remote_addr, Some(a.address));
    }
}

#[tokio::test]
async fn tokio_balanced_expiry_at_claim_preserves_the_ticket_and_deadline() {
    let pool = pool(2, 1, 1);
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    let start = Instant::now();
    let cutoff = start + Duration::from_secs(30);
    let deadline = cutoff + Duration::from_secs(30);
    pool.member_publisher(&key.origin)
        .publish([(&a, Some(cutoff)), (&b, None)].into_iter())
        .run();
    let first = establish(&pool, &key, a, make_h2_conn().await).await;
    let second = establish(&pool, &key, b, make_h2_conn().await).await;
    let physical = scheduler(&pool);
    let enqueue = || {
        let mut request = balanced_ticket(&physical, &key, Some(deadline));
        assert!(poll(&mut request).is_pending());
        request
    };
    let mut older = enqueue();
    let mut younger = enqueue();
    let tickets = deadlines(&physical);
    drop(first);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(poll_across_cutoff(&mut older, start, cutoff).is_pending());
    assert_eq!(deadlines(&physical), tickets);
    assert_eq!(pool.snapshot().in_flight_requests, 1);
    drop(second);
    assert!(younger.poll_with_clock(&mut cx, || cutoff).is_pending());
    let Poll::Ready(Ok(Acquired::Stream(conn, _))) = older.poll_with_clock(&mut cx, || cutoff)
    else {
        panic!("the oldest ticket should receive the unexpired stream");
    };
    assert_eq!(conn.remote_addr, Some(b.address));
}

#[tokio::test]
async fn tokio_balanced_expansion_reuses_credit_returned_on_another_member_before_claim() {
    let pool = pool(3, 2, 1);
    let key = key();
    pool.publish_members(&key.origin, &[member(1, 1), member(2, 2)]);
    let first = open(&pool, &key).await;
    let second = open(&pool, &key).await;
    let spare = next(&pool, &key).await;
    assert!(matches!(spare, TcpAdmission::Dial(..)));
    let mut waiting = Box::pin(next(&pool, &key));
    assert!(poll(&mut waiting).is_pending());
    drop(spare);
    let physical = scheduler(&pool);
    let selected = {
        let state = physical.lock();
        let waiter = state.waiters.first_key_value().unwrap().1;
        assert!(matches!(waiter.assignment, Some(Assignment::Dial(_))));
        waiter.member.unwrap().address
    };
    let (held, freed) = if first.remote_addr == Some(selected) {
        (first, second)
    } else {
        (second, first)
    };
    let target = freed.physical_id;
    drop(freed);
    let Poll::Ready(TcpAdmission::Reuse(conn)) = poll(&mut waiting) else {
        panic!("the returned stream should replace the unclaimed expansion");
    };
    assert_eq!(conn.physical_id, target);
    assert_eq!(pool.snapshot().connections, 2);
    assert_eq!(pool.snapshot().in_flight_requests, 2);
    assert!(physical.lock().negotiating.is_empty());
    // Both members now carry one request. The next tie follows the reuse.
    assert_eq!(address(&next(&pool, &key).await), selected);
    drop((held, conn));
}

#[tokio::test]
async fn tokio_balanced_fresh_h2_publication_revokes_a_dial_at_the_member_limit() {
    let pool = pool(2, 1, 1);
    let key = key();
    pool.publish_members(&key.origin, &[member(1, 1)]);
    let fresh =
        balanced::<TokioRuntime, _>(&pool, &key, AddressFamily::Any, /* reuse */ false)
            .await
            .unwrap();
    let first = next(&pool, &key).await;
    let mut waiting = Box::pin(next(&pool, &key));
    assert!(poll(&mut waiting).is_pending());
    let physical = scheduler(&pool);
    let tickets = deadlines(&physical);
    drop(first);
    assert_eq!(pool.snapshot().connections, 2);

    // Another request publishes a full H2 while the replacement dial is unclaimed.
    let full = finish_dial(&pool, &key, fresh).await;
    assert!(poll(&mut waiting).is_pending());
    assert_eq!(deadlines(&physical), tickets);
    assert!(physical.lock().negotiating.is_empty());
    assert_eq!(pool.snapshot().connections, 1);
    let original = full.physical_id;
    drop(full);
    let TcpAdmission::Reuse(conn) = waiting.await else {
        panic!("the original ticket should use the returned stream");
    };
    assert_eq!(conn.physical_id, original);
}

#[tokio::test]
async fn tokio_balanced_fallback_dial_yields_to_preferred_credit_before_claim() {
    let v4 = member(1, 1);
    let v6 = Member {
        address: ([0u16, 0, 0, 0, 0, 0, 0, 1], 443).into(),
        ..member(2, 2)
    };
    for (family, preferred, fallback) in [
        (AddressFamily::PreferIpv4, v4, v6),
        (AddressFamily::PreferIpv6, v6, v4),
    ] {
        let pool = pool(2, 1, 1);
        let key = key();
        pool.publish_members(&key.origin, &[preferred, fallback]);
        let held = establish(&pool, &key, preferred, make_h2_conn().await).await;
        let first = next(&pool, &key).await;
        assert_eq!(address(&first), fallback.address);
        let mut waiting = Box::pin(balanced::<TokioRuntime, _>(
            &pool, &key, family, /* reuse */ true,
        ));
        assert!(poll(&mut waiting).is_pending());
        drop(first);
        assert_eq!(pool.snapshot().connections, 2);
        let original = held.physical_id;
        drop(held);
        let Poll::Ready(Ok(TcpAdmission::Reuse(conn))) = poll(&mut waiting) else {
            panic!("the preferred family has a reusable stream");
        };
        assert_eq!(conn.physical_id, original);
        assert_eq!(pool.snapshot().connections, 1);
        assert!(scheduler(&pool).lock().negotiating.is_empty());
    }
}

#[tokio::test]
async fn tokio_balanced_fallback_expansion_prefers_restored_primary_credit() {
    let pool = pool(4, 2, 1);
    let key = key();
    let a = member(1, 1);
    let b = Member {
        address: ([0u16, 0, 0, 0, 0, 0, 0, 1], 443).into(),
        ..member(2, 2)
    };
    pool.publish_members(&key.origin, &[a, b]);
    let preferred = establish(&pool, &key, a, make_h2_conn().await).await;
    let _second = establish(&pool, &key, a, make_h2_conn().await).await;
    let fallback = establish(&pool, &key, b, make_h2_conn().await).await;
    let dial = next(&pool, &key).await;
    assert_eq!(address(&dial), b.address);
    let mut waiting = Box::pin(balanced::<TokioRuntime, _>(
        &pool,
        &key,
        AddressFamily::PreferIpv4,
        /* reuse */ true,
    ));
    assert!(poll(&mut waiting).is_pending());
    drop(dial);
    assert_eq!(pool.snapshot().connections, 4);
    // Both connections regain credit before the watcher or caller runs.
    let original = preferred.physical_id;
    drop((preferred, fallback));
    let Poll::Ready(Ok(TcpAdmission::Reuse(conn))) = poll(&mut waiting) else {
        panic!("expected reuse");
    };
    assert_eq!(conn.physical_id, original);
    assert_eq!(pool.snapshot().connections, 3);
}

#[tokio::test]
async fn tokio_balanced_family_fallback_reuses_credit_before_a_cold_dial() {
    let pool = pool(3, 1, 2);
    let key = key();
    let a = member(1, 1);
    let b = Member {
        address: ([0u16, 0, 0, 0, 0, 0, 0, 1], 443).into(),
        ..member(2, 2)
    };
    let c = Member {
        address: ([0u16, 0, 0, 0, 0, 0, 0, 2], 443).into(),
        ..member(3, 3)
    };
    pool.publish_members(&key.origin, &[a, b, c]);
    let _first = establish(&pool, &key, a, make_h2_conn().await).await;
    let _other = reuse(&pool, &key, a).await;
    let _second = establish(&pool, &key, b, make_h2_conn().await).await;
    let preferred = || {
        balanced::<TokioRuntime, _>(
            &pool,
            &key,
            AddressFamily::PreferIpv4,
            /* reuse */ true,
        )
    };
    let fallback = preferred().await.unwrap();
    assert!(matches!(&fallback, TcpAdmission::Reuse(conn) if conn.remote_addr == Some(b.address)));
    assert_eq!(pool.snapshot().connections, 2);
    assert_eq!(address(&preferred().await.unwrap()), c.address);
    drop(fallback);
    // Outside a fallback, the cold member still wins on load. This also
    // holds when discovery no longer has any preferred addresses.
    assert_eq!(address(&next(&pool, &key).await), c.address);
    pool.publish_members(&key.origin, &[b, c]);
    assert_eq!(address(&preferred().await.unwrap()), c.address);
}

#[tokio::test]
async fn tokio_cancelled_h2_offer_refunds_load_and_credit_before_reselection() {
    for free_other_streams in [true, false] {
        let pool = pool(2, 1, 2);
        let key = key();
        let (a, b) = (member(1, 1), member(2, 2));
        pool.publish_members(&key.origin, &[a, b]);
        let first_a = establish(&pool, &key, a, make_h2_conn().await).await;
        let first_b = establish(&pool, &key, b, make_h2_conn().await).await;
        let second_a = reuse(&pool, &key, a).await;
        let _second_b = reuse(&pool, &key, b).await;
        let mut older = Box::pin(next(&pool, &key));
        let mut younger = Box::pin(next(&pool, &key));
        assert!(poll(&mut older).is_pending() && poll(&mut younger).is_pending());

        let physical = scheduler(&pool);
        let id_a = first_a.physical_id.unwrap();
        drop(second_a);
        let mut effects = Default::default();
        physical.lock().schedule_key(&key, None, &mut effects);
        effects.run();
        {
            let state = physical.lock();
            let mut waiters = state.waiters.values();
            let offered = &waiters.next().unwrap().assignment;
            assert!(matches!(offered, Some(Assignment::Stream(id, _)) if *id == id_a));
            assert!(waiters.next().unwrap().assignment.is_none());
        }

        // Do not yield to the watcher. With spare streams A must win 0 to 1.
        // With both senders full the cancelled offer is the only usable credit.
        if free_other_streams {
            drop((first_a, first_b));
        }
        drop(older);
        {
            let state = physical.lock();
            let offered = &state.waiters.first_key_value().unwrap().1.assignment;
            assert!(matches!(offered, Some(Assignment::Stream(id, _)) if *id == id_a));
        }
        assert_eq!(address(&younger.await), a.address);
        assert_eq!(
            pool.snapshot().in_flight_requests,
            if free_other_streams { 1 } else { 3 }
        );
    }
}

#[tokio::test]
async fn tokio_h2_withdrawal_refunds_only_the_offer_and_defers_retirement() {
    let pool = pool(1, 1, 2);
    let key = key();
    pool.publish_members(&key.origin, &[member(1, 1)]);
    let dial = next(&pool, &key).await;
    let mut waiting = Box::pin(next(&pool, &key));
    assert!(poll(&mut waiting).is_pending());
    let mut first = finish_dial(&pool, &key, dial).await;
    let group = first.task_group.clone().unwrap();
    let budget = first.exchange_budget.clone().unwrap();
    assert_eq!(pool.snapshot().in_flight_requests, 2);

    // Abandon the submitted request. Its charge survives the last live
    // owner's departure, while the unclaimed stream is fully refundable.
    let Some(ActiveStreamPermit::H2(mut lease)) = first.take_active_stream_permit() else {
        panic!("expected an H2 lease");
    };
    drop(lease.submit(()));
    drop(lease);
    drop(first);
    let mut change = Box::pin(budget.change());
    assert!(poll(&mut change).is_pending());
    let publication = pool.member_publisher(&key.origin).publish([].into_iter());
    assert_eq!(budget.inventory().0, 1);
    assert!(!group.is_closing());
    assert!(poll(&mut change).is_pending());
    publication.run();
    assert!(group.is_closing());
    assert!(poll(&mut change).is_ready());
    assert_eq!(budget.inventory().0, 1);
}

#[tokio::test]
async fn tokio_simultaneous_h1_expiry_returns_all_offers_before_reselection() {
    let pool = pool(2, 1, 1);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let (a, b, c) = (member(1, 1), member(2, 2), member(3, 3));
    pool.publish_members(&key.origin, &[a, b]);
    let first = establish(&pool, &key, a, make_h1_conn().await).await;
    let second = acquire::<TokioRuntime, _>(&pool, &key, b).await.unwrap();
    let mut older = Box::pin(next(&pool, &key));
    let mut younger = Box::pin(next(&pool, &key));
    assert!(poll(&mut older).is_pending() && poll(&mut younger).is_pending());
    let physical = scheduler(&pool);
    let tickets = deadlines(&physical);
    finish(&pool, &key, first).await;
    drop(second);
    {
        let state = physical.lock();
        let mut waiters = state.waiters.values();
        let first = waiters.next().unwrap();
        let second = waiters.next().unwrap();
        assert!(matches!(first.assignment, Some(Assignment::Reuse(_))));
        assert_eq!(first.member, Some((&a).into()));
        assert!(matches!(second.assignment, Some(Assignment::Dial(_))));
        assert_eq!(second.member, Some((&b).into()));
    }

    // Returning A keeps its physical slot. Only B's unstarted dial can
    // immediately make room for C, and the oldest ticket gets first refusal.
    let expired = Some(Instant::now());
    pool.member_publisher(&key.origin)
        .publish([(&a, expired), (&b, expired), (&c, None)].into_iter())
        .run();
    assert_eq!(deadlines(&physical), tickets);
    assert!(poll(&mut younger).is_pending());
    let Poll::Ready(dial) = poll(&mut older) else {
        panic!("the oldest ticket should have the replacement dial");
    };
    assert_eq!(address(&dial), c.address);
    drop(dial);
    assert_eq!(address(&younger.await), c.address);
}

#[tokio::test]
async fn tokio_balanced_h1_retargets_an_unclaimed_offer_without_losing_fifo() {
    let pool = pool(2, 1, 1);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    let first = establish(&pool, &key, a, make_h1_conn().await).await;
    let second = establish(&pool, &key, b, make_h1_conn().await).await;
    let mut older = Box::pin(next(&pool, &key));
    let mut younger = Box::pin(next(&pool, &key));
    assert!(poll(&mut older).is_pending() && poll(&mut younger).is_pending());
    let physical = scheduler(&pool);
    let tickets = deadlines(&physical);
    finish(&pool, &key, first).await;
    pool.publish_members(&key.origin, &[b]);
    assert_eq!(deadlines(&physical), tickets);
    let original = second.physical_id;
    finish(&pool, &key, second).await;
    assert!(poll(&mut younger).is_pending());
    drop(older);
    let TcpAdmission::Reuse(conn) = younger.await else {
        panic!()
    };
    assert_eq!(conn.physical_id, original);
    assert_eq!(pool.snapshot().waiters, 0);
}
