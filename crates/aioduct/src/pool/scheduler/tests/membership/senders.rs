#[cfg(feature = "rustls")]
use std::future::ready;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::task::Poll;
use std::time::Instant;

#[cfg(feature = "rustls")]
use aioduct_test_server::tls::generate_self_signed;

use super::*;
use crate::body::BoxBodySend;
use crate::endpoint_discovery::membership::Membership;
use crate::observer::{EndpointEventKind, EndpointEvents, EndpointRecorder};
use crate::pool::PooledConnection;
use crate::pool::scheduler::Assignment;
use crate::pool::tests_tokio::{make_h1_conn, make_h2_conn};
#[cfg(feature = "rustls")]
use crate::pool::{AliasAdmission, AliasResolution};
use crate::runtime::TokioRuntime;
use crate::runtime::task_group::TaskGroup;
use crate::runtime::transport::TransportLifetime;
#[cfg(feature = "rustls")]
use crate::tls::{Certificate, RustlsConnector};
use crate::{
    ClientSideLoadBalancingConfig, EndpointAnswer, EndpointFamilies, EndpointIdentity,
    EndpointOutcome, EndpointScope,
};

type Pool = ConnectionPool<BoxBodySend>;
type Connection = PooledConnection<BoxBodySend>;

fn observe_members(
    pool: &Pool,
    key: &PoolKey,
    members: &[Member],
    valid_until: Instant,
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
        .observe(EndpointEvents::subscribe(&observer).as_ref());
    let mut table = Membership::new(AddressFamily::Any, None).unwrap();
    let round = table.begin(EndpointFamilies::Both, None);
    table.observe(
        round,
        TokioRuntime::now(),
        Ok(EndpointAnswer {
            scope: EndpointScope {
                fqdn: None,
                view: Default::default(),
                families: EndpointFamilies::Both,
            },
            families: EndpointFamilies::Both,
            outcome: EndpointOutcome::Addresses(members.iter().map(|m| m.address).collect()),
            valid_until: Some(valid_until),
        }),
    );
    publisher
        .publish_view(&table, &ClientSideLoadBalancingConfig::default())
        .run();
    assert_eq!(observer.take().len(), members.len());
    observer
}

fn pool(cap: usize, expand: usize, streams: usize) -> Pool {
    Pool::new_with_clock(TokioRuntime::now)
        .with_max_active_per_host(NonZeroUsize::new(cap))
        .with_max_active_streams_per_connection(NonZeroUsize::new(streams))
        .with_tcp_wait(Some(Duration::from_secs(30)), expand, 8, |_| {})
        .unwrap()
}

async fn establish(pool: &Pool, key: &PoolKey, selected: Member, conn: Connection) -> Connection {
    let admission = acquire::<TokioRuntime, _>(pool, key, selected)
        .await
        .unwrap();
    assert_eq!(address(&admission), selected.address);
    attach(pool, key, admission, conn).await
}

async fn attach(
    pool: &Pool,
    key: &PoolKey,
    admission: TcpAdmission<BoxBodySend>,
    mut conn: Connection,
) -> Connection {
    let selected = address(&admission);
    let TcpAdmission::Dial(dials, mut active) = admission else {
        panic!("expected a fresh member connection")
    };
    let (candidate, _ticket, _receipt) = dials.start::<TokioRuntime>().await.unwrap();
    conn.remote_addr = Some(selected);
    conn.task_group = Some(candidate.group());
    assert!(candidate.attach(&mut conn));
    pool.attach_active_reservation(&mut conn, &mut active);
    if conn.is_h1() {
        active.established(&conn);
        return conn;
    }
    conn.sans = Arc::from(["other.test".to_owned()]);
    let first = publish_sender(pool, key, conn);
    active.established(&first);
    first
}

fn publish_sender(pool: &Pool, key: &PoolKey, mut conn: Connection) -> Connection {
    tokio::spawn(pool.track_exchanges(key, &mut conn, true));
    let permit = conn.take_active_stream_permit();
    let first = conn.clone_multiplex_sender(permit).unwrap();
    conn.key = None;
    pool.checkin(key.clone(), conn);
    first
}

async fn reuse(pool: &Pool, key: &PoolKey, selected: Member) -> Connection {
    let TcpAdmission::Reuse(conn) = acquire::<TokioRuntime, _>(pool, key, selected)
        .await
        .unwrap()
    else {
        panic!("expected a reusable connection")
    };
    assert_eq!(conn.remote_addr, Some(selected.address));
    conn
}

#[tokio::test]
async fn tokio_h2_publication_and_reuse_are_per_member_across_protocol_hints() {
    for cap in [0, 2] {
        let pool = pool(cap, 1, 2);
        let key = key();
        let mut explicit = key.clone();
        explicit.protocol = ProtocolHint::Http2;
        let (a, b) = (member(1, 1), member(2, 2));
        pool.publish_members(&key.origin, &[a, b]);
        let first = establish(&pool, &key, a, make_h2_conn().await).await;
        let second = establish(&pool, &explicit, b, make_h2_conn().await).await;
        assert_ne!(first.physical_id, second.physical_id);
        assert!(pool.inner.lock().unwrap().san_index.is_empty());
        assert!(pool.checkout(&key).is_none());
        pool.publish_members(&key.origin, &[b, a]);
        for _ in 0..3 {
            assert_eq!(
                reuse(&pool, &explicit, a).await.physical_id,
                first.physical_id
            );
            assert_eq!(reuse(&pool, &key, b).await.physical_id, second.physical_id);
        }
        assert_eq!(pool.snapshot().connections, 2);
        let group = second.task_group.clone().unwrap();
        pool.publish_members(&key.origin, &[a]);
        assert!(!group.is_closing());
        assert_eq!(pool.snapshot().draining_connections, 1);
        assert_eq!(pool.snapshot().in_flight_requests, 2);
        assert_eq!(reuse(&pool, &key, a).await.physical_id, first.physical_id);
        drop(second);
        assert!(group.is_closing());
    }
}

#[tokio::test]
async fn tokio_h2_expansion_shares_a_physical_limit_and_reassigns_a_stream_offer() {
    let pool = pool(3, 2, 1);
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    let first = establish(&pool, &key, a, make_h2_conn().await).await;
    let second = establish(&pool, &key, b, make_h2_conn().await).await;
    let extra = establish(&pool, &key, a, make_h2_conn().await).await;
    let mut older = Box::pin(acquire::<TokioRuntime, _>(&pool, &key, b));
    let mut younger = Box::pin(acquire::<TokioRuntime, _>(&pool, &key, a));
    assert!(poll(&mut older).is_pending() && poll(&mut younger).is_pending());
    let physical = pool.inner.lock().unwrap().physical.clone();
    let tickets = physical.lock().waiter_deadlines.clone();
    assert_eq!(tickets.len(), 2);
    assert_eq!(pool.snapshot().connections, 3);
    let old_id = second.physical_id.unwrap();
    drop(second);
    let mut effects = Default::default();
    physical.lock().schedule_key(&key, None, &mut effects);
    effects.run();
    assert!(
        matches!(physical.lock().waiters.first_key_value().unwrap().1.assignment,
        Some(Assignment::Stream(id, _)) if id == old_id)
    );
    pool.publish_members(&key.origin, &[a]);
    assert_eq!(physical.lock().waiter_deadlines, tickets);
    assert_eq!(pool.snapshot().in_flight_requests, 2);
    let expected = first.physical_id;
    drop(first);
    assert!(poll(&mut younger).is_pending());
    let TcpAdmission::Reuse(claimed) = older.await.unwrap() else {
        panic!()
    };
    assert_eq!(claimed.physical_id, expected);
    assert_eq!(claimed.remote_addr, Some(a.address));
    assert_eq!(pool.snapshot().waiters, 1);
    drop(extra);
    assert!(matches!(younger.await, Ok(TcpAdmission::Reuse(_))));
}

#[tokio::test]
async fn tokio_h1_withdrawal_reclaims_handoffs_and_rejects_a_late_return() {
    let pool = pool(2, 1, 1);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    let first = establish(&pool, &key, a, make_h1_conn().await).await;
    let second = establish(&pool, &key, b, make_h1_conn().await).await;
    let group = second.task_group.clone().unwrap();
    let mut waiting = Box::pin(acquire::<TokioRuntime, _>(&pool, &key, b));
    assert!(poll(&mut waiting).is_pending());
    tokio::task::yield_now().await;
    pool.checkin(key.clone(), second);
    let physical = pool.inner.lock().unwrap().physical.clone();
    assert!(matches!(
        physical
            .lock()
            .waiters
            .first_key_value()
            .unwrap()
            .1
            .assignment,
        Some(Assignment::Reuse(_))
    ));
    let tickets = physical.lock().waiter_deadlines.clone();
    pool.publish_members(&key.origin, &[a]);
    assert_eq!(physical.lock().waiter_deadlines, tickets);
    assert!(group.is_closing());
    let first_id = first.physical_id;
    pool.checkin(key.clone(), first);
    let TcpAdmission::Reuse(claimed) = waiting.await.unwrap() else {
        panic!()
    };
    assert_eq!(claimed.physical_id, first_id);
    let group = claimed.task_group.clone().unwrap();
    pool.publish_members(&key.origin, &[member(1, 3)]);
    assert!(!group.is_closing());
    assert_eq!(pool.snapshot().in_flight_requests, 1);
    pool.checkin(key, claimed);
    assert!(group.is_closing());
    assert!(physical.lock().cached.is_empty());
}

#[tokio::test]
async fn tokio_withdrawal_before_first_claim_and_peer_mismatch_reject_the_handshake() {
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    for withdrawn in [true, false] {
        let pool = pool(1, 1, 2);
        pool.publish_members(&key.origin, &[a, b]);
        let TcpAdmission::Dial(dials, _active) =
            acquire::<TokioRuntime, _>(&pool, &key, b).await.unwrap()
        else {
            panic!()
        };
        let (candidate, _ticket, receipt) = dials.start::<TokioRuntime>().await.unwrap();
        let mut conn = make_h2_conn().await;
        conn.remote_addr = Some(if withdrawn { b.address } else { a.address });
        if withdrawn {
            pool.publish_members(&key.origin, &[a, member(2, 3)]);
        }
        assert!(!candidate.attach(&mut conn));
        assert!(conn.physical_id.is_none());
        assert_eq!(pool.snapshot().in_flight_requests, 0);
        receipt.run().await;
        assert_eq!(pool.snapshot().connections, 0);
    }
}

#[tokio::test]
async fn tokio_waiting_for_local_credit_preserves_another_members_idle_sender() {
    let pool = pool(2, 1, 1);
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    let _held = establish(&pool, &key, a, make_h2_conn().await).await;
    let spare = establish(&pool, &key, b, make_h2_conn().await).await;
    let id = spare.physical_id;
    drop(spare);
    let mut waiting = Box::pin(acquire::<TokioRuntime, _>(&pool, &key, a));
    assert!(poll(&mut waiting).is_pending());
    assert_eq!(pool.snapshot().reusable_connections, 1);
    assert_eq!(reuse(&pool, &key, b).await.physical_id, id);
}

#[tokio::test]
async fn tokio_h1_cache_shares_its_idle_limit_and_withdraws_only_the_old_generation() {
    let pool = pool(0, 1, 1).with_max_idle_per_host(2);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let (a, b, c) = (member(1, 1), member(2, 2), member(3, 3));
    pool.publish_members(&key.origin, &[a, b, c]);
    let first = establish(&pool, &key, a, make_h1_conn().await).await;
    let second = establish(&pool, &key, b, make_h1_conn().await).await;
    let third = establish(&pool, &key, c, make_h1_conn().await).await;
    tokio::task::yield_now().await;
    let group_a = first.task_group.clone().unwrap();
    let group_b = second.task_group.clone().unwrap();
    let id_c = third.physical_id;
    pool.checkin(key.clone(), first);
    pool.checkin(key.clone(), second);
    pool.checkin(key.clone(), third);
    assert!(group_a.is_closing());
    assert!(!group_b.is_closing());
    assert_eq!(pool.snapshot().reusable_connections, 2);
    assert!(pool.checkout(&key).is_none());
    let returned = reuse(&pool, &key, b).await;
    pool.checkin(key.clone(), returned);
    pool.publish_members(&key.origin, &[member(2, 4), c]);
    assert!(group_b.is_closing());
    assert_eq!(pool.snapshot().reusable_connections, 1);
    assert_eq!(reuse(&pool, &key, c).await.physical_id, id_c);
}

async fn cache_h1(
    pool: &Pool,
    key: &PoolKey,
    selected: Member,
) -> (
    TaskGroup,
    TransportLifetime,
    impl Future<Output = ()> + use<>,
) {
    let TcpAdmission::Dial(dials, mut active) = acquire::<TokioRuntime, _>(pool, key, selected)
        .await
        .unwrap()
    else {
        panic!("expected an H1 dial");
    };
    let (candidate, ticket, receipt) = dials.start::<TokioRuntime>().await.unwrap();
    let (lifetime, returned) = ticket.start().unwrap();
    let mut spare = make_h1_conn().await;
    spare.remote_addr = Some(selected.address);
    spare.task_group = Some(candidate.group());
    let group = candidate.group();
    assert!(candidate.attach(&mut spare));
    pool.attach_active_reservation(&mut spare, &mut active);
    active.established(&spare);
    tokio::task::yield_now().await;
    pool.checkin(key.clone(), spare);

    returned.send(()).unwrap();
    (group, lifetime, receipt.run())
}

#[tokio::test]
async fn tokio_failed_disposal_keeps_its_charge_but_another_spare_can_retire() {
    let pool = pool(2, 1, 1);
    let key = key();
    let (a, b, c) = (member(1, 1), member(2, 2), member(3, 3));
    pool.publish_members(&key.origin, &[a, b, c]);
    let (first, failed, first_receipt) = cache_h1(&pool, &key, a).await;
    let (second, closed, second_receipt) = cache_h1(&pool, &key, b).await;
    let mut waiter = Box::pin(acquire::<TokioRuntime, _>(&pool, &key, c));
    assert!(poll(&mut waiter).is_pending());
    assert!(first.is_closing());
    assert!(!second.is_closing());
    drop(failed);
    first_receipt.await;
    assert!(poll(&mut waiter).is_pending());
    assert!(second.is_closing());
    assert_eq!(pool.snapshot().connections, 2);
    closed.finish(Ok(()));
    second_receipt.await;
    assert!(matches!(waiter.await, Ok(TcpAdmission::Dial(..))));
    assert_eq!(pool.snapshot().connections, 1);
}

#[tokio::test]
async fn tokio_retargeted_waiter_reclaims_an_idle_slot_and_waits_for_disposal() {
    let pool = pool(2, 1, 1);
    let key = key();
    let (a, b, c) = (member(1, 1), member(2, 2), member(3, 3));
    pool.publish_members(&key.origin, &[a, b]);
    let held = establish(&pool, &key, a, make_h2_conn().await).await;
    let (group, lifetime, receipt) = cache_h1(&pool, &key, b).await;
    let mut waiter = Box::pin(acquire::<TokioRuntime, _>(&pool, &key, a));
    assert!(poll(&mut waiter).is_pending());
    assert_eq!(pool.snapshot().reusable_connections, 1);
    let scheduler = pool.inner.lock().unwrap().physical.clone();
    let tickets = scheduler.lock().waiter_deadlines.clone();
    // A keeps its claimed exchange. The same ticket now needs a physical slot for C.
    pool.publish_members(&key.origin, &[c, b]);
    assert!(poll(&mut waiter).is_pending());
    assert!(group.is_closing(), "B must retire without another arrival");
    assert!(!held.task_group.as_ref().unwrap().is_closing());
    assert_eq!(scheduler.lock().waiter_deadlines, tickets);
    assert_eq!(pool.snapshot().connections, 2);
    lifetime.finish(Ok(()));
    receipt.await;
    let TcpAdmission::Dial(next, _active) = waiter.await.unwrap() else {
        panic!("expected a dial for C");
    };
    assert_eq!(next.member_address(), Some(c.address));
    assert_eq!(pool.snapshot().waiters, 0);
}

#[tokio::test]
async fn tokio_pending_disposal_covers_one_cold_negotiation_across_hints() {
    let pool = pool(3, 1, 1);
    let key = key();
    let mut explicit = key.clone();
    explicit.protocol = ProtocolHint::Http2;
    let (a, b, c, d, e) = (
        member(1, 1),
        member(2, 2),
        member(3, 3),
        member(4, 4),
        member(5, 5),
    );
    pool.publish_members(&key.origin, &[a, b, c, d, e]);
    let _held = establish(&pool, &key, a, make_h2_conn().await).await;
    let spare_b = establish(&pool, &key, b, make_h2_conn().await).await;
    let spare_c = establish(&pool, &key, c, make_h2_conn().await).await;
    drop((spare_b, spare_c));
    assert_eq!(pool.snapshot().reusable_connections, 2);
    let mut cold = Box::pin(acquire::<TokioRuntime, _>(&pool, &key, d));
    assert!(poll(&mut cold).is_pending());
    assert_eq!(pool.snapshot().reusable_connections, 1);
    assert_eq!(pool.snapshot().draining_connections, 1);
    // Neither a local credit waiter nor a follower of D needs another slot.
    let mut local = Box::pin(acquire::<TokioRuntime, _>(&pool, &key, a));
    assert!(poll(&mut local).is_pending());
    assert_eq!(pool.snapshot().reusable_connections, 1);
    let mut follower = Box::pin(acquire::<TokioRuntime, _>(&pool, &explicit, d));
    assert!(poll(&mut follower).is_pending());
    assert!(poll(&mut cold).is_pending());
    assert_eq!(pool.snapshot().reusable_connections, 1);
    let mut independent = Box::pin(acquire::<TokioRuntime, _>(&pool, &key, e));
    assert!(poll(&mut independent).is_pending());
    assert_eq!(pool.snapshot().draining_connections, 2);
    assert_eq!(pool.snapshot().connections, 3);
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn tokio_alias_credit_skips_an_owner_waiter_for_a_different_member() {
    let pool = pool(1, 1, 1);
    let owner = key();
    let alias = PoolKey::new(Scheme::HTTPS, "alias.test".parse().unwrap());
    let selected = member(1, 1);
    let addr = member(2, 2).address;
    let cert = generate_self_signed(&["service.test", "alias.test"]);
    let tls = Arc::new(RustlsConnector::with_extra_roots(&[Certificate::from_der(
        cert.cert_der.to_vec(),
    )]));
    let (dials, _active) = pool.reserve_tcp(&owner).unwrap();
    let (candidate, _ticket, _completion) = dials.start::<TokioRuntime>().await.unwrap();
    let mut conn = make_h2_conn().await;
    conn.task_group = Some(candidate.group());
    conn.remote_addr = Some(addr);
    assert!(candidate.attach(&mut conn));
    conn.sans = Arc::from(["alias.test".to_owned()]);
    conn.peer_chain = Some(Arc::from([cert.cert_der]));
    let _notify = tokio::spawn(pool.track_exchanges(&owner, &mut conn, true));
    let first = conn.take_active_stream_permit();
    let id = conn.physical_id;
    pool.checkin(owner.clone(), conn);
    pool.publish_members(&owner.origin, &[selected]);
    let _busy = pool.reserve_tcp(&alias).unwrap();
    let mut managed = Box::pin(acquire::<TokioRuntime, _>(&pool, &owner, selected));
    assert!(poll(&mut managed).is_pending());
    let mut timeout = AttemptTimeouts::default().start_connection();
    let mut other = Box::pin(pool.acquire_routed::<TokioRuntime>(
        &alias,
        true,
        &mut timeout,
        None,
        None,
        ready(AliasResolution::Resolved(AliasAdmission {
            target: alias.clone(),
            addrs: vec![addr],
            alternate: false,
            excluded: None,
            tls,
        })),
    ));
    assert!(poll(&mut other).is_pending());
    drop(first);
    let physical = pool.inner.lock().unwrap().physical.clone();
    let mut effects = Default::default();
    physical.lock().schedule_key(&owner, id, &mut effects);
    effects.run();
    assert!(
        poll(&mut managed).is_pending(),
        "managed ticket claimed an untagged connection"
    );
    assert!(matches!(
        poll(&mut other),
        Poll::Ready(Ok(Some(TcpAdmission::Reuse(_))))
    ));
}

#[tokio::test]
async fn tokio_stale_h1_stops_checkout_and_reconfirmation_preserves_the_sender() {
    let pool = pool(1, 1, 1);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let a = member(1, 1);
    pool.publish_members(&key.origin, &[a]);
    let conn = establish(&pool, &key, a, make_h1_conn().await).await;
    let id = conn.physical_id;
    tokio::task::yield_now().await;
    pool.checkin(key.clone(), conn);
    assert_eq!(pool.snapshot().reusable_connections, 1);
    let publisher = pool.member_publisher(&key.origin);
    publisher
        .publish([(&a, Some(Instant::now()))].into_iter())
        .run();
    assert_eq!(pool.snapshot().reusable_connections, 0);
    assert!(matches!(
        acquire::<TokioRuntime, _>(&pool, &key, a).await,
        Err(AioductError::NoAvailableEndpoints {
            reason: NoEndpointsReason::MaxStaleExceeded
        })
    ));
    assert_eq!(pool.snapshot().connections, 1);
    pool.publish_members(&key.origin, &[a]);
    assert_eq!(reuse(&pool, &key, a).await.physical_id, id);
}

#[tokio::test]
async fn tokio_stale_initial_selection_reuses_the_replacements_cached_h1() {
    let pool = pool(1, 1, 1);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    let conn = establish(&pool, &key, b, make_h1_conn().await).await;
    let id = conn.physical_id;
    tokio::task::yield_now().await;
    pool.checkin(key.clone(), conn);
    pool.member_publisher(&key.origin)
        .publish([(&a, Some(Instant::now())), (&b, None)].into_iter())
        .run();
    let mut request = Box::pin(acquire::<TokioRuntime, _>(&pool, &key, a));
    let Poll::Ready(Ok(TcpAdmission::Reuse(conn))) = poll(&mut request) else {
        panic!("expected immediate reuse of the eligible sender");
    };
    assert_eq!(conn.physical_id, id);
    assert_eq!(conn.remote_addr, Some(b.address));
}

#[tokio::test(start_paused = true)]
async fn tokio_h1_expiry_before_claim_finds_an_already_cached_replacement() {
    let pool = pool(2, 1, 1);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    let first = establish(&pool, &key, a, make_h1_conn().await).await;
    let second = establish(&pool, &key, b, make_h1_conn().await).await;
    let id = second.physical_id;
    let mut waiting = Box::pin(acquire::<TokioRuntime, _>(&pool, &key, a));
    assert!(poll(&mut waiting).is_pending());
    tokio::task::yield_now().await;
    pool.checkin(key.clone(), first);
    pool.checkin(key.clone(), second);
    let until = TokioRuntime::now() + Duration::from_millis(10);
    pool.member_publisher(&key.origin)
        .publish([(&a, Some(until)), (&b, None)].into_iter())
        .run();
    // No new publication, capacity notification or sender return after expiry.
    TokioRuntime::sleep_until(until).await;
    let Poll::Ready(Ok(TcpAdmission::Reuse(conn))) = poll(&mut waiting) else {
        panic!("the original ticket must claim the cached replacement");
    };
    assert_eq!(conn.physical_id, id);
    assert_eq!(pool.snapshot().waiters, 0);
}

#[tokio::test]
async fn tokio_expired_h2_offer_keeps_ticket_and_skips_another_stale_address() {
    let pool = pool(2, 1, 1);
    let key = key();
    let (a, b, c) = (member(1, 1), member(2, 2), member(3, 3));
    pool.publish_members(&key.origin, &[a, b, c]);
    let a_stream = establish(&pool, &key, a, make_h2_conn().await).await;
    let b_stream = establish(&pool, &key, b, make_h2_conn().await).await;
    let mut parked = Box::pin(acquire::<TokioRuntime, _>(&pool, &key, b));
    assert!(poll(&mut parked).is_pending());
    let physical = pool.inner.lock().unwrap().physical.clone();
    let tickets = physical.lock().waiter_deadlines.clone();
    drop(b_stream);
    let mut effects = Default::default();
    physical.lock().schedule_key(&key, None, &mut effects);
    effects.run();
    assert!(matches!(
        physical
            .lock()
            .waiters
            .first_key_value()
            .unwrap()
            .1
            .assignment,
        Some(Assignment::Stream(..))
    ));
    let expired = Some(Instant::now());
    pool.member_publisher(&key.origin)
        .publish([(&c, expired), (&b, expired), (&a, None)].into_iter())
        .run();
    assert_eq!(physical.lock().waiter_deadlines, tickets);
    assert!(poll(&mut parked).is_pending());
    assert_eq!(pool.snapshot().in_flight_requests, 1);
    drop(a_stream);
    let TcpAdmission::Reuse(conn) = parked.await.unwrap() else {
        panic!("expected A")
    };
    assert_eq!(conn.remote_addr, Some(a.address));
    pool.publish_members(&key.origin, &[a, b, c]);
    assert_eq!(reuse(&pool, &key, b).await.remote_addr, Some(b.address));
}

#[tokio::test]
async fn tokio_stale_dial_rejects_start_and_first_exchange_after_handshake() {
    let key = key();
    let a = member(1, 1);
    for started in [false, true] {
        let pool = pool(1, 1, 1);
        pool.publish_members(&key.origin, &[a]);
        let TcpAdmission::Dial(dials, _active) =
            acquire::<TokioRuntime, _>(&pool, &key, a).await.unwrap()
        else {
            panic!("expected a fresh dial")
        };
        let expire = || {
            pool.member_publisher(&key.origin)
                .publish([(&a, Some(Instant::now()))].into_iter())
                .run()
        };
        if started {
            let (candidate, _ticket, receipt) = dials.start::<TokioRuntime>().await.unwrap();
            let mut conn = make_h2_conn().await;
            conn.remote_addr = Some(a.address);
            expire();
            assert!(!candidate.attach(&mut conn));
            assert!(conn.physical_id.is_none());
            receipt.run().await;
        } else {
            expire();
            assert!(dials.start::<TokioRuntime>().await.is_err());
        }
        assert_eq!(pool.snapshot().connections, 0);
    }
}

mod balance;
mod dialing;
#[cfg(all(feature = "http3", feature = "rustls"))]
mod h3;
mod isolation;
