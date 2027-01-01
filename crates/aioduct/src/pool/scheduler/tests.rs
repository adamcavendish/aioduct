use std::future::pending;
use std::pin::pin;
use std::task::Wake;

use super::*;
#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "rustls"
))]
use crate::body::BoxBodySend;
#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "rustls"
))]
use crate::pool::{AliasAdmission, ConnectionPool};
#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "rustls"
))]
use crate::runtime::test_runtime::DevPollRuntime;

#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
mod h3_candidates;
#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
mod h3_waiters;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod hyper;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod membership;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod tcp;

fn key(host: &str) -> PoolKey {
    PoolKey::new(http::uri::Scheme::HTTP, host.parse().unwrap())
}

fn pool<T>(connections: usize, idle: usize, waiters: usize) -> Scheduler<T> {
    Scheduler::new(
        Limits {
            connections,
            idle,
            waiters,
            idle_timeout: Duration::from_secs(60),
            lifetime: None,
        },
        MonoClock::system(),
    )
}

fn poll<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    Pin::new(future).poll(&mut Context::from_waker(Waker::noop()))
}

fn take<T>(future: &mut Acquire<T>) -> Acquired<T> {
    match poll(future) {
        Poll::Ready(Ok(value)) => value,
        _ => panic!("expected assignment"),
    }
}

fn reserve<T>(pool: &Scheduler<T>, key: &PoolKey) -> Reservation<T> {
    let Acquired::Dial(reservation) = take(&mut pool.acquire(key.clone(), None)) else {
        panic!("expected fresh reservation")
    };
    reservation
}

fn dial<T>(pool: &Scheduler<T>, key: &PoolKey) -> Candidate<T> {
    reserve(pool, key).start().unwrap()
}

fn finish<T>(completion: &Completion<T>) {
    completion.io_disposed();
    assert!(
        pin!(completion.tasks_disposed())
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    );
}

fn charged<T>(pool: &Scheduler<T>) -> usize {
    let state = pool.0.lock().unwrap();
    let charged = state.counts.values().map(|usage| usage.total).sum();
    assert_eq!(state.physical.len(), charged);
    charged
}

fn wait<T>(pool: &Scheduler<T>, key: &PoolKey) -> Acquire<T> {
    pool.acquire(
        key.clone(),
        Some(pool.now().saturating_add(Duration::from_secs(30))),
    )
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
#[derive(Default)]
struct WakeCount(AtomicU64);

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "rustls"
))]
#[tokio::test]
async fn tokio_rejecting_a_provisional_alias_wakes_the_waiter_at_h1_capacity() {
    let one = NonZeroUsize::new(1);
    let pool = ConnectionPool::<BoxBodySend>::for_runtime::<DevPollRuntime>()
        .with_max_active_per_host(one)
        .with_max_active_streams_per_connection(one)
        .with_tcp_wait(None, 1, 4, ConnectionPool::ensure_reaper::<DevPollRuntime>)
        .unwrap();
    let scheduler = pool.inner.lock().unwrap().physical.clone();
    let owner = PoolKey::new(http::uri::Scheme::HTTPS, "a.example".parse().unwrap());
    let target = PoolKey::new(http::uri::Scheme::HTTPS, "b.example".parse().unwrap());
    let addr = "127.0.0.1:443".parse().unwrap();
    let cert = aioduct_test_server::tls::generate_self_signed(&["a.example", "b.example"]);
    let tls = crate::tls::RustlsConnector::with_extra_roots(&[crate::tls::Certificate::from_der(
        cert.cert_der.to_vec(),
    )]);
    // A has an H2 connection, but its only stream is busy when B queues.
    let (dials, _active) = pool.reserve_tcp(&owner).unwrap();
    let (candidate, _ticket, _completion) = dials.start::<DevPollRuntime>().await.unwrap();
    let mut conn = crate::pool::tests_tokio::make_h2_conn().await;
    conn.task_group = Some(candidate.group());
    candidate.attach(&mut conn);
    let owner_id = conn.physical_id.unwrap();
    conn.remote_addr = Some(addr);
    conn.sans = Box::from(["b.example".to_owned()]);
    conn.peer_chain = Some(Arc::from([cert.cert_der]));
    let _notify = pool.track_exchanges(&owner, &mut conn, true);
    let first = conn.take_active_stream_permit().unwrap();
    pool.checkin(owner, conn);

    // Both requests allow reuse and queueing during protocol negotiation.
    let acquire = || scheduler.acquire_tcp(target.clone(), true, None, true);
    let Acquired::Dial(reservation) = take(&mut acquire()) else {
        panic!("the first request to B must initiate negotiation")
    };
    let target_id = reservation.id;
    let _dial = reservation.start().unwrap();
    let mut waiter = acquire();
    let count = Arc::new(WakeCount::default());
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(Pin::new(&mut waiter).poll(&mut cx).is_pending());
    let mut setup = Effects::default();
    scheduler.register_alias(
        &waiter,
        AliasAdmission {
            target: target.clone(),
            addrs: vec![addr],
            alternate: false,
            excluded: None,
            tls,
        },
        &mut pool.inner.lock().unwrap(),
        &mut setup,
    );
    setup.run();
    assert_eq!(count.0.load(Ordering::SeqCst), 0);

    // Defer the out-of-lock certificate check until B fills its only slot with H1.
    drop(first);
    let mut check = Effects::default();
    scheduler
        .lock()
        .offer_alias_streams(owner_id, None, pool.now(), &mut check);
    assert_eq!(check.alias_check_len(), 1);
    let mut attach = Effects::default();
    scheduler.attach_h1(target_id, &target, &mut attach);
    attach.run();
    scheduler.finish_negotiation(&target, target_id, None, Some(addr));
    assert!(Pin::new(&mut waiter).poll(&mut cx).is_pending());
    count.0.store(0, Ordering::SeqCst);

    // A 421 from A invalidates B's provisional offer before verification returns.
    let mut reject = Effects::default();
    scheduler.reject_queued_alias(owner_id, &target, &mut reject);
    reject.run();
    check.run();
    assert!(
        count.0.load(Ordering::SeqCst) > 0,
        "the waiter must be woken even though B has no capacity to offer"
    );
    assert!(matches!(
        poll(&mut waiter),
        Poll::Ready(Err(AcquireRejection::Capacity))
    ));
}

#[test]
fn idle_reuse_keeps_the_physical_slot_and_identity() {
    let pool = pool(1, 1, 4);
    let key = key("example.test");
    let candidate = dial(&pool, &key);
    let completion = candidate.completion();
    let lease = candidate.establish(7).unwrap();
    let id = lease.id;
    lease.checkin(key.clone());
    assert_eq!(charged(&pool), 1);
    for _ in 0..32 {
        let Acquired::Reuse(mut lease) = take(&mut pool.acquire(key.clone(), None)) else {
            panic!("idle transport must be reused at the physical cap")
        };
        assert_eq!(lease.id, id);
        assert_eq!(*lease.value_mut(), 7);
        lease.checkin(key.clone());
        assert_eq!(charged(&pool), 1);
    }
    pool.retire(id);
    assert_eq!(charged(&pool), 1);
    finish(&completion);
    assert_eq!(charged(&pool), 0);
}

#[test]
fn unused_reservation_returns_immediately_but_cancelled_candidate_needs_both_receipts() {
    let pool = pool::<()>(1, 1, 4);
    let key = key("example.test");
    drop(take(&mut pool.acquire(key.clone(), None)));
    assert_eq!(charged(&pool), 0);
    let candidate = dial(&pool, &key);
    let completion = candidate.completion();
    drop(candidate);
    assert_eq!(charged(&pool), 1);
    assert!(
        pin!(completion.tasks_disposed())
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    );
    assert_eq!(charged(&pool), 1, "task disposal is not I/O disposal");
    completion.io_disposed();
    assert_eq!(charged(&pool), 0);
    let replacement = dial(&pool, &key);
    finish(&completion);
    assert_eq!(
        charged(&pool),
        1,
        "late duplicate receipt must not release the replacement"
    );
    finish(&replacement.completion());
}

#[test]
fn fifo_handoff_precedes_idle_zero_and_new_arrivals() {
    let pool = pool(1, 0, 4);
    let key = key("example.test");
    let candidate = dial(&pool, &key);
    let completion = candidate.completion();
    let lease = candidate.establish(1).unwrap();
    let id = lease.id;
    let mut first = wait(&pool, &key);
    let mut second = wait(&pool, &key);
    assert!(poll(&mut first).is_pending());
    assert!(poll(&mut second).is_pending());
    lease.checkin(key.clone());
    assert!(!completion.group.is_closing());
    assert!(matches!(
        poll(&mut pool.acquire(key.clone(), None)),
        Poll::Ready(Err(AcquireRejection::Capacity))
    ));
    let Acquired::Reuse(lease) = take(&mut first) else {
        panic!("direct handoff")
    };
    assert_eq!(lease.id, id);
    lease.checkin(key.clone());
    let Acquired::Reuse(lease) = take(&mut second) else {
        panic!("direct handoff")
    };
    assert_eq!(lease.id, id);
    lease.checkin(key);
    assert!(
        completion.group.is_closing(),
        "idle=0 closes after waiters are served"
    );
    assert_eq!(charged(&pool), 1);
    finish(&completion);
}

#[test]
fn cancelling_an_assigned_waiter_transfers_the_resource_once() {
    let pool = pool(1, 0, 2);
    let key = key("example.test");
    let candidate = dial(&pool, &key);
    let completion = candidate.completion();
    let lease = candidate.establish(1).unwrap();
    let mut first = wait(&pool, &key);
    let mut second = wait(&pool, &key);
    assert!(poll(&mut first).is_pending());
    assert!(poll(&mut second).is_pending());
    lease.checkin(key.clone());
    assert_eq!(
        pool.0.lock().unwrap().waiters.len(),
        2,
        "assignment keeps its waiter budget"
    );
    drop(first);
    let Acquired::Reuse(lease) = take(&mut second) else {
        panic!("handoff lost")
    };
    assert_eq!(pool.0.lock().unwrap().waiters.len(), 0);
    assert_eq!(charged(&pool), 1);
    drop(lease);
    finish(&completion);
}

#[test]
fn invalidated_assignment_keeps_fifo_ticket_and_deadline() {
    let pool = pool(1, 1, 2);
    let key = key("example.test");
    let candidate = dial(&pool, &key);
    let completion = candidate.completion();
    let lease = candidate.establish(1).unwrap();
    let mut first = wait(&pool, &key);
    let mut second = wait(&pool, &key);
    assert!(poll(&mut first).is_pending());
    assert!(poll(&mut second).is_pending());
    let ticket = first.ticket.unwrap();
    let deadline = first.deadline.unwrap();
    lease.checkin(key.clone());
    pool.retire(completion.id);
    {
        let state = pool.0.lock().unwrap();
        let waiter = &state.waiters[&ticket];
        assert!(waiter.assignment.is_none());
        assert_eq!(waiter.deadline, Some(deadline));
        assert_eq!(state.waiters.len(), 2);
    }
    finish(&completion);
    assert!(poll(&mut second).is_pending());
    let Acquired::Dial(reservation) = take(&mut first) else {
        panic!("oldest gets replacement")
    };
    drop(reservation);
    assert!(matches!(take(&mut second), Acquired::Dial(_)));
    assert_eq!(charged(&pool), 0);
}

#[test]
fn expired_assignment_returns_capacity_and_waiter_budget_without_caller_polling() {
    let pool = pool::<()>(1, 0, 1);
    let key = key("example.test");
    let initial = take(&mut pool.acquire(key.clone(), None));
    let mut waiter = wait(&pool, &key);
    assert!(poll(&mut waiter).is_pending());
    drop(initial);
    assert_eq!(charged(&pool), 1, "assigned dial is already charged");
    let deadline = waiter.deadline.unwrap();
    pool.expire(deadline);
    assert_eq!(charged(&pool), 0);
    assert!(pool.0.lock().unwrap().waiters.is_empty());
    assert!(matches!(
        waiter.poll_with_clock(&mut Context::from_waker(Waker::noop()), || deadline),
        Poll::Ready(Err(AcquireRejection::Timeout))
    ));
}

#[test]
fn full_waiter_budget_reclaims_an_expired_ticket_from_another_key() {
    let pool = pool::<()>(1, 0, 1);
    let a = key("a.test");
    let b = key("b.test");
    let _a = reserve(&pool, &a);
    let _b = reserve(&pool, &b);
    let start = pool.now();
    let end = start.plus(Duration::from_secs(10));
    let mut expired = pool.acquire(a, Some(end));
    let mut next = pool.acquire(b, Some(end.plus(Duration::from_secs(5))));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(expired.poll_with_clock(&mut cx, || start).is_pending());
    assert!(next.poll_with_clock(&mut cx, || end).is_pending());
    assert!(matches!(
        expired.poll_with_clock(&mut cx, || end),
        Poll::Ready(Err(AcquireRejection::Timeout))
    ));
    assert_eq!(pool.0.lock().unwrap().waiters.len(), 1);
}

#[test]
fn deadline_listener_rearms_only_for_an_earlier_ticket() {
    let pool = pool::<()>(1, 0, 3);
    let key = key("clock.test");
    let _held = reserve(&pool, &key);
    let later = pool.now().plus(Duration::from_secs(60));
    let earlier = later.minus(Duration::from_secs(30));
    let (end, mut changed) = pool.listen_for_deadline();
    assert!(end.is_none() && poll(&mut changed).is_pending());
    let mut first = pool.acquire(key.clone(), Some(later));
    assert!(poll(&mut first).is_pending());
    assert!(poll(&mut changed).is_ready());
    let (end, mut changed) = pool.listen_for_deadline();
    assert_eq!(end, Some(later));
    let mut second = pool.acquire(key.clone(), Some(later));
    assert!(poll(&mut second).is_pending());
    assert!(poll(&mut changed).is_pending());
    let mut third = pool.acquire(key, Some(earlier));
    assert!(poll(&mut third).is_pending());
    assert!(poll(&mut changed).is_ready());
    assert_eq!(pool.listen_for_deadline().0, Some(earlier));
    drop(third);
    assert_eq!(pool.listen_for_deadline().0, Some(later));
    pool.expire_waiters(later);
    let state = pool.0.lock().unwrap();
    assert!(state.waiters.is_empty() && state.waiter_deadlines.is_empty());
}

#[test]
fn waiters_are_globally_bounded_across_keys_including_assignments() {
    let pool = pool::<()>(1, 0, 1);
    let a = key("a.test");
    let b = key("b.test");
    let a_lease = take(&mut pool.acquire(a.clone(), None));
    let b_lease = take(&mut pool.acquire(b.clone(), None));
    let mut a_waiter = wait(&pool, &a);
    assert!(poll(&mut a_waiter).is_pending());
    drop(a_lease);
    assert!(matches!(
        poll(&mut wait(&pool, &b)),
        Poll::Ready(Err(AcquireRejection::QueueFull))
    ));
    drop(a_waiter);
    assert!(poll(&mut wait(&pool, &b)).is_pending());
    drop(b_lease);
    assert_eq!(charged(&pool), 0);
}

#[test]
fn protocol_fallback_does_not_move_or_duplicate_capacity() {
    let pool = pool(1, 1, 1);
    let h1 = key("example.test");
    let mut h2 = h1.clone();
    h2.protocol = super::super::ProtocolHint::H2c;
    let candidate = dial(&pool, &h2);
    let completion = candidate.completion();
    candidate.establish(1).unwrap().checkin(h1.clone());
    assert!(matches!(
        poll(&mut pool.acquire(h2, None)),
        Poll::Ready(Err(AcquireRejection::Capacity))
    ));
    let Acquired::Reuse(lease) = take(&mut pool.acquire(h1, None)) else {
        panic!("fallback lookup")
    };
    assert_eq!(lease.id, completion.id);
    assert_eq!(charged(&pool), 1);
    drop(lease);
    finish(&completion);
}

#[test]
fn blocked_key_does_not_hold_up_another_eligible_key() {
    let pool = pool::<()>(1, 1, 2);
    let a = key("a.test");
    let b = key("b.test");
    let a_reservation = take(&mut pool.acquire(a.clone(), None));
    let b_reservation = take(&mut pool.acquire(b.clone(), None));
    let mut first = wait(&pool, &a);
    let mut second = wait(&pool, &b);
    assert!(poll(&mut first).is_pending());
    assert!(poll(&mut second).is_pending());
    drop(b_reservation);
    assert!(matches!(take(&mut second), Acquired::Dial(_)));
    assert!(poll(&mut first).is_pending());
    drop(a_reservation);
}

#[test]
fn delayed_future_disposal_keeps_slot_after_io_disposal() {
    let pool = pool::<()>(1, 1, 1);
    let key = key("example.test");
    let candidate = dial(&pool, &key);
    let completion = candidate.completion();
    let task = completion.group.track(pending()).unwrap();
    drop(candidate);
    completion.io_disposed();
    let mut tasks = pin!(completion.tasks_disposed());
    assert!(
        tasks
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(charged(&pool), 1);
    drop(task);
    assert!(
        tasks
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    );
    assert_eq!(charged(&pool), 0);
}

#[test]
fn waiter_and_receipts_do_not_keep_a_pool_alive() {
    let pool = pool::<()>(1, 1, 1);
    let key = key("example.test");
    let candidate = dial(&pool, &key);
    let completion = candidate.completion();
    let mut waiter = wait(&pool, &key);
    assert!(poll(&mut waiter).is_pending());
    let weak = Arc::downgrade(&pool.0);
    drop(pool);
    assert!(weak.upgrade().is_none());
    assert!(completion.group.is_closing());
    assert!(matches!(
        poll(&mut waiter),
        Poll::Ready(Err(AcquireRejection::Closed))
    ));
    drop(candidate);
    finish(&completion);
}

#[test]
fn wake_and_value_drop_can_reenter_pool() {
    struct Reenter {
        pool: Weak<Mutex<State<Reenter>>>,
    }
    impl Drop for Reenter {
        fn drop(&mut self) {
            if let Some(pool) = self.pool.upgrade() {
                assert!(pool.try_lock().is_ok());
            }
        }
    }
    struct ReenterWake(Weak<Mutex<State<Reenter>>>);
    impl Wake for ReenterWake {
        fn wake(self: Arc<Self>) {
            if let Some(pool) = self.0.upgrade() {
                assert!(pool.try_lock().is_ok());
            }
        }
    }
    let pool = pool(1, 0, 1);
    let key = key("example.test");
    let candidate = dial(&pool, &key);
    let completion = candidate.completion();
    let lease = candidate
        .establish(Reenter {
            pool: Arc::downgrade(&pool.0),
        })
        .unwrap();
    let mut waiter = wait(&pool, &key);
    let waker = Waker::from(Arc::new(ReenterWake(Arc::downgrade(&pool.0))));
    assert!(
        Pin::new(&mut waiter)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    lease.checkin(key);
    drop(waiter); // Returns the assigned value, then evicts it outside the lock.
    finish(&completion);
}

#[test]
fn competing_claim_cancel_and_close_never_overbook() {
    for _ in 0..64 {
        let pool = pool::<()>(1, 1, 2);
        let key = key("example.test");
        let candidate = dial(&pool, &key);
        let completion = candidate.completion();
        let lease = candidate.establish(()).unwrap();
        let mut first = wait(&pool, &key);
        let mut second = wait(&pool, &key);
        assert!(poll(&mut first).is_pending());
        assert!(poll(&mut second).is_pending());
        let barrier = Arc::new(std::sync::Barrier::new(3));
        std::thread::scope(|scope| {
            let start = barrier.clone();
            scope.spawn(move || {
                start.wait();
                lease.checkin(key);
            });
            let start = barrier.clone();
            scope.spawn(move || {
                start.wait();
                drop(first);
            });
            barrier.wait();
            pool.retire(completion.id);
        });
        assert!(charged(&pool) <= 1);
        finish(&completion);
        assert!(matches!(take(&mut second), Acquired::Dial(_)));
        assert_eq!(charged(&pool), 0);
        assert!(pool.0.lock().unwrap().waiters.is_empty());
    }
}

#[test]
fn io_destructor_must_return_before_the_slot_can_be_reused() {
    struct DelayedDrop {
        entered: std::sync::mpsc::Sender<()>,
        proceed: Arc<std::sync::Barrier>,
    }
    impl Drop for DelayedDrop {
        fn drop(&mut self) {
            self.entered.send(()).unwrap();
            self.proceed.wait();
        }
    }
    let pool = pool::<()>(1, 1, 1);
    let key = key("example.test");
    let (candidate, ticket, observe) = reserve(&pool, &key).start_with_ticket().unwrap();
    let completion = candidate.completion();
    let (entered, dropping) = std::sync::mpsc::channel();
    let proceed = Arc::new(std::sync::Barrier::new(2));
    let (lifetime, returned) = ticket.start().unwrap();
    returned.send(()).unwrap();
    let io = crate::runtime::tcp_transport::TcpTransport::connected(
        Ok(DelayedDrop {
            entered,
            proceed: proceed.clone(),
        }),
        lifetime,
    )
    .unwrap();
    drop(candidate);
    assert!(
        pin!(completion.tasks_disposed())
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    );
    let worker = std::thread::spawn(move || drop(io));
    dropping.recv_timeout(Duration::from_secs(5)).unwrap();
    let still_charged = charged(&pool);
    let acquisition = poll(&mut pool.acquire(key, None));
    proceed.wait();
    worker.join().unwrap();
    assert!(poll(&mut Box::pin(observe)).is_ready());
    assert_eq!(still_charged, 1);
    assert!(matches!(
        acquisition,
        Poll::Ready(Err(AcquireRejection::Capacity))
    ));
    assert_eq!(charged(&pool), 0);
}

#[test]
fn destructor_panic_does_not_certify_io_disposal() {
    struct PanicOnDrop;
    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            panic!("injected I/O destructor panic")
        }
    }
    let pool = pool::<()>(1, 1, 1);
    let (candidate, ticket, observe) = reserve(&pool, &key("example.test"))
        .start_with_ticket()
        .unwrap();
    let completion = candidate.completion();
    let (lifetime, returned) = ticket.start().unwrap();
    returned.send(()).unwrap();
    let io =
        crate::runtime::tcp_transport::TcpTransport::connected(Ok(PanicOnDrop), lifetime).unwrap();
    drop(candidate);
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(io))).is_err());
    assert!(
        pin!(completion.tasks_disposed())
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    );
    assert!(poll(&mut Box::pin(observe)).is_ready());
    assert_eq!(charged(&pool), 1, "unknown disposal must not free capacity");
}

#[test]
fn local_resources_do_not_require_send_or_sync() {
    let pool = pool(1, 1, 1);
    let key = key("local.test");
    let candidate = dial(&pool, &key);
    let completion = candidate.completion();
    let value = std::rc::Rc::new(std::cell::Cell::new(7));
    candidate
        .establish(value.clone())
        .unwrap()
        .checkin(key.clone());
    let Acquired::Reuse(mut lease) = take(&mut pool.acquire(key, None)) else {
        panic!("local reuse")
    };
    lease.value_mut().set(9);
    assert_eq!(value.get(), 9);
    drop(lease);
    finish(&completion);
    assert_eq!(charged(&pool), 0);
}

#[test]
fn idle_reuse_is_lifo_and_eviction_closes_the_oldest() {
    let pool = pool(3, 2, 1);
    let key = key("example.test");
    let candidates: Vec<_> = (0..3).map(|_| dial(&pool, &key)).collect();
    let completions: Vec<_> = candidates.iter().map(Candidate::completion).collect();
    for (index, candidate) in candidates.into_iter().enumerate() {
        candidate.establish(index).unwrap().checkin(key.clone());
    }
    assert!(completions[0].group.is_closing());
    assert_eq!(
        charged(&pool),
        3,
        "eviction initiates close without releasing its slot"
    );
    for index in [2, 1] {
        let Acquired::Reuse(mut lease) = take(&mut pool.acquire(key.clone(), None)) else {
            panic!("idle")
        };
        assert_eq!(*lease.value_mut(), index);
        drop(lease);
    }
    for completion in completions {
        finish(&completion);
    }
    assert_eq!(charged(&pool), 0);
}

#[test]
fn expired_first_assignment_is_replaced_before_assigning_to_younger_waiter() {
    let pool = Scheduler::new(
        Limits {
            connections: 2,
            idle: 2,
            waiters: 2,
            idle_timeout: Duration::from_secs(60),
            lifetime: None,
        },
        MonoClock::from_mono_fn(|| MonoTime::ZERO.saturating_add(Duration::from_secs(120))),
    );
    let key = key("example.test");
    let a = dial(&pool, &key);
    let b = dial(&pool, &key);
    let a_done = a.completion();
    let b_done = b.completion();
    let first_lease = a.establish(1).unwrap();
    let second_lease = b.establish(2).unwrap();
    let mut first = wait(&pool, &key);
    let mut second = wait(&pool, &key);
    assert!(poll(&mut first).is_pending());
    assert!(poll(&mut second).is_pending());
    first_lease.checkin(key.clone());
    // Age the assigned transport without advancing the waiter's deadline.
    pool.0
        .lock()
        .unwrap()
        .physical
        .get_mut(&a_done.id)
        .unwrap()
        .idle_since = MonoTime::ZERO;
    second_lease.checkin(key);
    let Acquired::Reuse(mut lease) = take(&mut first) else {
        panic!("oldest must receive the remaining eligible connection")
    };
    assert_eq!(*lease.value_mut(), 2);
    assert!(poll(&mut second).is_pending());
    drop(lease);
    finish(&a_done);
    finish(&b_done);
}

#[test]
fn h2_socket_disposal_waits_for_the_driver_and_explicit_retirement_can_interrupt_it() {
    for retire in [false, true] {
        let pool = pool::<()>(1, 1, 1);
        let (candidate, ticket, observe) =
            reserve(&pool, &key("h2.test")).start_with_ticket().unwrap();
        let completion = candidate.completion();
        let group = &completion.group;
        let (lifetime, returned) = ticket.start().unwrap();
        let (end, result) = futures_channel::oneshot::channel::<()>();
        // Single-task H2Driver owns the underlying socket lifetime directly so
        // disposal occurs only when the driver completes naturally or is retired.
        let natural_finish = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let natural_finish_driver = Arc::clone(&natural_finish);
        let mut driver = Box::pin(
            group
                .track(async move {
                    let _lifetime = lifetime;
                    if result.await.is_ok() {
                        natural_finish_driver.store(true, std::sync::atomic::Ordering::Release);
                    }
                    _lifetime.finish(Ok(()));
                })
                .unwrap(),
        );
        let lease = candidate.establish(()).unwrap();
        returned.send(()).unwrap();
        let mut observe = Box::pin(observe);
        assert!(poll(&mut driver).is_pending());
        assert!(poll(&mut observe).is_pending());
        assert!(!group.is_closing());
        if retire {
            pool.retire(lease.id);
        } else {
            end.send(()).unwrap();
        }
        assert!(poll(&mut driver).is_ready());
        assert_eq!(
            natural_finish.load(std::sync::atomic::Ordering::Acquire),
            !retire
        );
        if retire {
            // Dropping an explicit lifetime without `finish(Ok(()))` represents
            // unconfirmed disposal; in production `TransportSocket::drop` completes
            // the receipt. Here verify `observe` resolves after driver exit.
            assert!(poll(&mut observe).is_ready());
            assert!(poll(&mut Box::pin(completion.tasks_disposed())).is_ready());
        } else {
            assert!(poll(&mut observe).is_ready());
            assert_eq!(charged(&pool), 1);
            assert!(poll(&mut Box::pin(completion.tasks_disposed())).is_ready());
            assert_eq!(charged(&pool), 0);
        }
    }
}

#[test]
fn failed_or_missing_connector_receipt_keeps_the_physical_slot() {
    for lose_token in [false, true] {
        let pool = pool::<()>(1, 1, 1);
        let key = key("example.test");
        let (candidate, ticket, observe) = reserve(&pool, &key).start_with_ticket().unwrap();
        let completion = candidate.completion();
        let (lifetime, returned) = ticket.start().unwrap();
        returned.send(()).unwrap();
        if lose_token {
            drop(lifetime);
        } else {
            lifetime.finish(Err(std::io::Error::other("close failed")));
        }
        assert!(poll(&mut Box::pin(observe)).is_ready());
        drop(candidate);
        assert!(poll(&mut Box::pin(completion.tasks_disposed())).is_ready());
        assert_eq!(charged(&pool), 1);
        assert!(matches!(
            poll(&mut pool.acquire(key, None)),
            Poll::Ready(Err(AcquireRejection::Capacity))
        ));
    }
}

#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "tower"
))]
mod tower;

#[test]
fn discovery_and_fifo_waiters_compete_for_one_budget_and_release_on_drop_or_expiry() {
    let pool = pool::<()>(1, 0, 2);
    let key = key("service.test");
    let _reserved = reserve(&pool, &key);
    let mut fifo = wait(&pool, &key);
    assert!(poll(&mut fifo).is_pending());
    let follower = pool.wait_for_discovery(key.clone(), None).unwrap();
    assert!(pool.wait_for_discovery(key.clone(), None).is_none());
    assert!(matches!(
        poll(&mut wait(&pool, &key)),
        Poll::Ready(Err(AcquireRejection::QueueFull))
    ));
    drop(follower);
    let expired = pool
        .wait_for_discovery(key.clone(), Some(pool.now()))
        .unwrap();
    let mut next = wait(&pool, &key);
    assert!(poll(&mut next).is_pending());
    drop(expired);
    assert!(pool.wait_for_discovery(key.clone(), None).is_none());
    drop(fifo);
    let _unbounded = pool.wait_for_discovery(key.clone(), None).unwrap();
    drop(next);
    let _expired = pool
        .wait_for_discovery(key.clone(), Some(pool.now()))
        .unwrap();
    let _replacement = pool.wait_for_discovery(key.clone(), None).unwrap();
    assert!(pool.wait_for_discovery(key.clone(), None).is_none());
}

#[test]
fn unconfirmed_report_after_io_disposed_does_not_leak_physical_slot() {
    let pool = pool::<()>(1, 1, 1);
    let key = key("example.test");
    let candidate = reserve(&pool, &key).start().unwrap();
    let completion = candidate.completion();
    drop(candidate);
    completion.io_disposed();
    completion.report(Disposed::Unconfirmed);
    assert!(poll(&mut Box::pin(completion.tasks_disposed())).is_ready());
    assert_eq!(charged(&pool), 0);
}

#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "rustls"
))]
#[tokio::test]
async fn unlink_alias_synchronously_refunds_unbalanced_stream_offer_before_reschedule() {
    let one = NonZeroUsize::new(1);
    let pool = ConnectionPool::<BoxBodySend>::for_runtime::<DevPollRuntime>()
        .with_max_active_per_host(one)
        .with_max_active_streams_per_connection(one)
        .with_tcp_wait(
            Some(Duration::from_secs(5)),
            1,
            4,
            ConnectionPool::ensure_reaper::<DevPollRuntime>,
        )
        .unwrap();
    let scheduler = pool.inner.lock().unwrap().physical.clone();
    let owner = PoolKey::new(http::uri::Scheme::HTTPS, "a.example".parse().unwrap());
    let target = PoolKey::new(http::uri::Scheme::HTTPS, "b.example".parse().unwrap());
    let addr = "127.0.0.1:443".parse().unwrap();
    let cert = aioduct_test_server::tls::generate_self_signed(&["a.example", "b.example"]);
    let tls = crate::tls::RustlsConnector::with_extra_roots(&[crate::tls::Certificate::from_der(
        cert.cert_der.to_vec(),
    )]);

    // Install a non-balanced (`member == None`) H2 connection on A with limit 1.
    let (dials, _active) = pool.reserve_tcp(&owner).unwrap();
    let (candidate, _ticket, _completion) = dials.start::<DevPollRuntime>().await.unwrap();
    let mut conn = crate::pool::tests_tokio::make_h2_conn().await;
    assert!(conn.member.is_none());
    conn.task_group = Some(candidate.group());
    candidate.attach(&mut conn);
    let owner_id = conn.physical_id.unwrap();
    conn.remote_addr = Some(addr);
    conn.sans = Box::from(["b.example".to_owned()]);
    conn.peer_chain = Some(Arc::from([cert.cert_der]));
    let _notify = pool.track_exchanges(&owner, &mut conn, true);
    let first = conn.take_active_stream_permit().unwrap();
    pool.checkin(owner.clone(), conn);

    // Occupy B's single dial slot so the second request to B queues for aliasing.
    let Acquired::Dial(target_res) =
        take(&mut scheduler.acquire_tcp(target.clone(), true, None, true))
    else {
        panic!("first request to B must reserve B's single dial slot")
    };
    let _target_dial = target_res.start().unwrap();

    // Queue alias waiter B and exact owner waiter C while A's single slot is busy.
    let mut alias_waiter = scheduler.acquire_tcp(target.clone(), true, None, true);
    assert!(poll(&mut alias_waiter).is_pending());
    let mut setup = Effects::default();
    scheduler.register_alias(
        &alias_waiter,
        AliasAdmission {
            target: target.clone(),
            addrs: vec![addr],
            alternate: false,
            excluded: None,
            tls,
        },
        &mut pool.inner.lock().unwrap(),
        &mut setup,
    );
    setup.run();

    let mut owner_waiter = scheduler.acquire_tcp(owner.clone(), true, None, true);
    assert!(poll(&mut owner_waiter).is_pending());

    // Release the initial stream and offer the single slot provisionally to B.
    drop(first);
    let mut check = Effects::default();
    scheduler
        .lock()
        .offer_alias_streams(owner_id, None, pool.now(), &mut check);
    assert_eq!(check.alias_check_len(), 1);
    assert!(poll(&mut owner_waiter).is_pending());

    // Rejecting B's alias MUST refund B's provisional stream offer synchronously
    // under the scheduler lock BEFORE `state.schedule` runs (and BEFORE
    // `reject.run()` drops the unlinked stream), so C immediately claims A's
    // existing stream slot rather than waiting or starting a redundant dial.
    let mut reject = Effects::default();
    scheduler.reject_queued_alias(owner_id, &target, &mut reject);
    assert!(
        matches!(
            poll(&mut owner_waiter),
            Poll::Ready(Ok(Acquired::Stream(_, _)))
        ),
        "exact owner waiter must immediately receive the synchronously refunded stream slot"
    );
    reject.run();
    check.run();
}
