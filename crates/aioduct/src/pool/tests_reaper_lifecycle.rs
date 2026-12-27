use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Wake, Waker};

use super::*;
use crate::body::{BoxBodyLocal, BoxBodySend};
use crate::runtime::{RuntimeCompletion, RuntimeLocal};

thread_local! {
    static REAPER: RefCell<Option<Pin<Box<dyn Future<Output = ()>>>>> = const { RefCell::new(None) };
}

struct TestRuntime;

impl RuntimeCompletion for TestRuntime {
    type Mode = crate::mode::SendMode;
    type Sleep = <crate::runtime::resolve_plan::TestRuntime as RuntimeCompletion>::Sleep;

    fn now() -> Instant {
        crate::runtime::resolve_plan::TestRuntime::now()
    }

    fn system_time() -> std::time::SystemTime {
        crate::runtime::resolve_plan::TestRuntime::system_time()
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        crate::runtime::resolve_plan::TestRuntime::sleep(duration)
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        crate::runtime::resolve_plan::TestRuntime::sleep_until(deadline)
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, crate::AioductError> {
        crate::runtime::resolve_plan::TestRuntime::block_on(future)
    }
}

impl RuntimeLocal for TestRuntime {
    fn spawn_local<F: Future<Output = ()> + 'static>(future: F) {
        REAPER.with(|slot| {
            assert!(slot.borrow_mut().replace(Box::pin(future)).is_none());
        });
    }
}

impl RuntimePoll for TestRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        Self::spawn_local(future);
    }
}

fn assert_reaper_lifecycle<B: 'static>(
    pool: ConnectionPool<B>,
    start: impl Fn(&ConnectionPool<B>),
    drop_before_poll: bool,
) {
    let inner = Arc::downgrade(&pool.inner);
    let counters = Arc::downgrade(&pool.counters);
    start(&pool);
    let mut task = REAPER.with(|slot| slot.borrow_mut().take().unwrap());
    let mut cx = Context::from_waker(Waker::noop());

    if !drop_before_poll {
        let clone = pool.clone();
        start(&clone);
        assert!(task.as_mut().poll(&mut cx).is_pending());
        drop(pool);
        assert!(
            inner.upgrade().is_some(),
            "a client clone still owns the pool"
        );
        assert!(task.as_mut().poll(&mut cx).is_pending());
        drop(clone);
    } else {
        drop(pool);
    }

    assert!(
        inner.upgrade().is_none(),
        "the reaper must not retain the pool"
    );
    assert!(
        task.as_mut().poll(&mut cx).is_ready(),
        "the reaper must stop after pool drop"
    );
    assert!(
        counters.upgrade().is_none(),
        "the stopped reaper must release its counters"
    );
}

#[test]
fn send_reaper_releases_pool_while_sleeping() {
    assert_reaper_lifecycle(
        ConnectionPool::<BoxBodySend>::new(),
        ConnectionPool::ensure_reaper::<TestRuntime>,
        false,
    );
}

#[test]
fn local_reaper_releases_pool_while_sleeping() {
    assert_reaper_lifecycle(
        ConnectionPool::<BoxBodyLocal>::new(),
        ConnectionPool::ensure_reaper_local::<TestRuntime>,
        false,
    );
}

#[test]
fn send_reaper_stops_if_pool_dropped_before_start() {
    assert_reaper_lifecycle(
        ConnectionPool::<BoxBodySend>::new(),
        ConnectionPool::ensure_reaper::<TestRuntime>,
        true,
    );
}

#[test]
fn local_reaper_stops_if_pool_dropped_before_start() {
    assert_reaper_lifecycle(
        ConnectionPool::<BoxBodyLocal>::new(),
        ConnectionPool::ensure_reaper_local::<TestRuntime>,
        true,
    );
}

#[test]
fn zero_idle_timeout_has_no_periodic_idle_timer() {
    let pool = ConnectionPool::<BoxBodyLocal>::new().with_idle_timeout(Duration::ZERO);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        pin!(pool.reaper::<TestRuntime>())
            .as_mut()
            .poll(&mut cx)
            .is_ready()
    );
}

#[test]
fn fresh_only_wait_reaper_wakes_on_last_pool_drop() {
    check_wait_reaper_wakes_on_drop(ConnectionPool::new().without_connection_reuse());
}

#[test]
fn zero_idle_timeout_wait_reaper_wakes_on_last_pool_drop() {
    check_wait_reaper_wakes_on_drop(ConnectionPool::new().with_idle_timeout(Duration::ZERO));
}

fn check_wait_reaper_wakes_on_drop(pool: ConnectionPool<BoxBodySend>) {
    let start = ConnectionPool::ensure_reaper::<TestRuntime>;
    let pool = pool
        .with_max_active_per_host(Some(NonZeroUsize::MIN))
        .with_tcp_wait(Some(Duration::from_secs(60)), 1, 1, start)
        .unwrap();
    // An outstanding dial can keep the physical registry alive after the client.
    let mut effects = Effects::default();
    let _dials = pool
        .inner
        .lock()
        .unwrap()
        .physical
        .begin_tcp(
            &PoolKey::new(Scheme::HTTP, "pending.example".parse().unwrap()),
            &mut effects,
        )
        .unwrap();
    effects.run();
    assert_parked_until_drop(pool);
}

fn assert_parked_until_drop(pool: ConnectionPool<BoxBodySend>) {
    #[derive(Default)]
    struct Notified(AtomicBool);
    impl Wake for Notified {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    pool.ensure_reaper::<TestRuntime>();
    let mut task = REAPER.with(|slot| slot.borrow_mut().take().unwrap());
    let notified = Arc::<Notified>::default();
    let waker = Waker::from(notified.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(task.as_mut().poll(&mut cx).is_pending());
    assert!(
        !notified.0.load(Ordering::Relaxed),
        "an empty waiter queue should sleep without an idle timer"
    );
    drop(pool);
    assert!(notified.0.load(Ordering::Relaxed));
    assert!(task.as_mut().poll(&mut cx).is_ready());
}

#[test]
fn empty_pool_with_short_lifetime_parks_until_the_last_owner_drops() {
    let empty = || {
        ConnectionPool::new()
            .with_idle_timeout(Duration::ZERO)
            .with_max_lifetime(Duration::from_nanos(1))
    };
    assert_parked_until_drop(empty());
    check_wait_reaper_wakes_on_drop(empty());
}

#[test]
fn fake_runtime_reaper_prunes_idle_connections_and_expires_waiters_deterministically() {
    use std::io;

    use crate::runtime::fake::FakeRuntime;

    struct PendingIo;

    impl hyper::rt::Read for PendingIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl hyper::rt::Write for PendingIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    FakeRuntime::enter(|rt| {
        // 1. Idle connection pruning driven purely by FakeRuntime virtual time.
        let idle_key = PoolKey::new(Scheme::HTTP, "idle.example:80".parse().unwrap());
        let idle_pool = ConnectionPool::<BoxBodySend>::new()
            .with_clock(FakeRuntime::now)
            .with_max_idle_per_host(1)
            .with_idle_timeout(Duration::from_secs(30));
        idle_pool.ensure_reaper::<FakeRuntime>();

        let (sender, _driver) = rt
            .block_on(hyper::client::conn::http1::handshake(PendingIo))
            .unwrap();
        let conn = PooledConnection::new_h1(sender).with_created_at(FakeRuntime::now());
        idle_pool.checkin(idle_key.clone(), conn);
        rt.run_until_stalled();
        assert_eq!(idle_pool.snapshot().idle_timeout_evictions, 0);

        rt.advance_and_drive(Duration::from_secs(29));
        assert_eq!(idle_pool.snapshot().idle_timeout_evictions, 0);

        rt.advance_and_drive(Duration::from_secs(1));
        assert_eq!(idle_pool.snapshot().idle_timeout_evictions, 1);
        assert!(idle_pool.checkout(&idle_key).is_none());
        drop(idle_pool);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);

        // 2. Waiter deadline expiration under FakeRuntime without infinite-looping.
        let wait_key = PoolKey::new(Scheme::HTTP, "wait.example:80".parse().unwrap());
        let wait_pool = ConnectionPool::<BoxBodySend>::new()
            .with_clock(FakeRuntime::now)
            .with_max_active_per_host(Some(NonZeroUsize::MIN))
            .with_tcp_wait(
                Some(Duration::from_secs(10)),
                1,
                2,
                ConnectionPool::ensure_reaper::<FakeRuntime>,
            )
            .unwrap();
        wait_pool.ensure_reaper::<FakeRuntime>();

        let _held = wait_pool.reserve_tcp(&wait_key).unwrap();
        let deadline = FakeRuntime::now() + Duration::from_secs(10);
        let physical = wait_pool.inner.lock().unwrap().physical.clone();
        {
            let mut waiter = pin!(physical.acquire_tcp(wait_key, true, Some(deadline), true));

            #[derive(Default)]
            struct FlagWaker(AtomicBool);
            impl Wake for FlagWaker {
                fn wake(self: Arc<Self>) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            let woken = Arc::<FlagWaker>::default();
            let waker = Waker::from(Arc::clone(&woken));
            let mut cx = Context::from_waker(&waker);

            assert!(waiter.as_mut().poll(&mut cx).is_pending());
            rt.run_until_stalled();
            assert!(!woken.0.load(Ordering::SeqCst));

            rt.advance_and_drive(Duration::from_secs(9));
            assert!(!woken.0.load(Ordering::SeqCst));
            assert!(waiter.as_mut().poll(&mut cx).is_pending());

            rt.advance_and_drive(Duration::from_secs(1));
            assert!(woken.0.load(Ordering::SeqCst));
            assert!(matches!(
                waiter.as_mut().poll(&mut cx),
                Poll::Ready(Err(scheduler::AcquireRejection::Timeout))
            ));
        }

        drop(_held);
        drop(wait_pool);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);

        // 3. Mid-sleep `changed` wake: an earlier waiter deadline cancels the
        // longer idle timer and reschedules, and dropping the pool mid-sleep
        // exits cleanly without leaking timers.
        let key_a = PoolKey::new(Scheme::HTTP, "reschedule-a.example:80".parse().unwrap());
        let key_b = PoolKey::new(Scheme::HTTP, "reschedule-b.example:80".parse().unwrap());
        let mixed_pool = ConnectionPool::<BoxBodySend>::new()
            .with_clock(FakeRuntime::now)
            .with_max_idle_per_host(1)
            .with_idle_timeout(Duration::from_secs(30))
            .with_max_active_per_host(Some(NonZeroUsize::MIN))
            .with_tcp_wait(
                Some(Duration::from_secs(10)),
                1,
                2,
                ConnectionPool::ensure_reaper::<FakeRuntime>,
            )
            .unwrap();
        mixed_pool.ensure_reaper::<FakeRuntime>();

        let (sender_a, _driver_a) = rt
            .block_on(hyper::client::conn::http1::handshake(PendingIo))
            .unwrap();
        let conn_a = PooledConnection::new_h1(sender_a).with_created_at(FakeRuntime::now());
        mixed_pool.checkin(key_a, conn_a);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 1);

        // Advance 5s into the 30s idle sleep, then enqueue a 10s waiter on
        // `key_b` whose deadline (t=15s) precedes the idle sweep (t=30s).
        rt.advance_and_drive(Duration::from_secs(5));
        let held_b = mixed_pool.reserve_tcp(&key_b).unwrap();
        let waiter_deadline = FakeRuntime::now() + Duration::from_secs(10);
        let mixed_physical = mixed_pool.inner.lock().unwrap().physical.clone();
        {
            let mut waiter =
                pin!(mixed_physical.acquire_tcp(key_b, true, Some(waiter_deadline), true,));
            let mut noop_cx = Context::from_waker(Waker::noop());
            assert!(waiter.as_mut().poll(&mut noop_cx).is_pending());
            // `changed` wakes the reaper mid-sleep before 30s; it drops the 30s
            // timer and re-arms for the earlier 15s waiter deadline.
            rt.run_until_stalled();
            assert_eq!(rt.pending_timers(), 1);

            rt.advance_and_drive(Duration::from_secs(10));
            assert!(matches!(
                waiter.as_mut().poll(&mut noop_cx),
                Poll::Ready(Err(scheduler::AcquireRejection::Timeout))
            ));
        }
        // Now the reaper is back on the 30s idle sweep; dropping the pool at
        // t=20s wakes `changed` mid-sleep and stops the reaper with 0 timers.
        rt.advance_and_drive(Duration::from_secs(5));
        assert_eq!(rt.pending_timers(), 1);
        drop(held_b);
        drop(mixed_pool);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
    });
}

#[test]
fn scheduler_limits_reaper_single_clock_and_inventory_expiry_semantics() {
    use std::io;

    use crate::runtime::fake::FakeRuntime;

    struct PendingIo;

    impl hyper::rt::Read for PendingIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl hyper::rt::Write for PendingIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    FakeRuntime::enter(|rt| {
        let attach_candidate =
            |dials: DialCandidates<PooledConnection<BoxBodySend>>,
             conn: &mut PooledConnection<BoxBodySend>| {
                let (candidate, _ticket, observe) =
                    rt.block_on(dials.start::<FakeRuntime>()).unwrap();
                FakeRuntime::spawn_send(observe.run());
                conn.task_group = Some(candidate.group());
                assert!(candidate.attach(conn));
            };

        // 1. `with_idle_timeout` / `with_max_lifetime` sync `Scheduler::limits`
        //    even without calling `with_tcp_wait`, and `inventory` reflects
        //    exact-boundary H1 expiry + future-timestamp saturation without panic.
        let key = PoolKey::new(Scheme::HTTP, "limits-sync.example:80".parse().unwrap());
        let pool = ConnectionPool::<BoxBodySend>::new()
            .with_clock(FakeRuntime::now)
            .with_max_idle_per_host(2)
            .with_idle_timeout(Duration::from_secs(10))
            .with_max_lifetime(Duration::from_secs(25));

        let (sender, _driver) = rt
            .block_on(hyper::client::conn::http1::handshake(PendingIo))
            .unwrap();
        let (dials, mut active) = pool.reserve_tcp(&key).unwrap();
        let mut conn = PooledConnection::new_h1(sender).with_created_at(FakeRuntime::now());
        attach_candidate(dials, &mut conn);
        let mut attached_key = key.clone();
        pool.attach_tcp(&mut attached_key, &mut conn, &mut active);
        active.established(&conn);
        drop(active);

        pool.checkin(attached_key.clone(), conn);
        let discovery_active = pool.discovery_activity();
        let snap = pool.snapshot();
        assert_eq!(snap.connections, 1);
        assert_eq!(snap.reusable_connections, 1);
        assert_eq!(snap.draining_connections, 0);
        assert!(discovery_active(&key.origin, FakeRuntime::now()));

        // At 9s idle: still reusable and active under `Scheduler::limits`.
        rt.advance(Duration::from_secs(9));
        let snap = pool.snapshot();
        assert_eq!(snap.reusable_connections, 1);
        assert_eq!(snap.draining_connections, 0);
        assert!(
            discovery_active(&key.origin, FakeRuntime::now()),
            "Scheduler::limits.idle_timeout (10s) should keep origin active at 9s"
        );

        // At exact 10s idle boundary (`>= idle_timeout`): classified as draining
        // and inactive in `discovery_activity()` (reads `Scheduler::limits`, not
        // `PoolInner`, proving `with_idle_timeout` synced `Scheduler::limits`
        // without calling `with_tcp_wait`).
        rt.advance(Duration::from_secs(1));
        let snap = pool.snapshot();
        assert_eq!(snap.reusable_connections, 0);
        assert_eq!(snap.draining_connections, 1);
        assert!(
            !discovery_active(&key.origin, FakeRuntime::now()),
            "Scheduler::limits.idle_timeout (10s) must expire origin at 10s without with_tcp_wait"
        );

        // Also verify `with_max_lifetime(25s)` synced `Scheduler::limits.lifetime`:
        // create conn2 at t0 + 10s, hold it active until t0 + 30s, then check it
        // in so at t0 + 34s (age 24s < 25s, idle 4s < 10s) it is active, and at
        // t0 + 35s (age 25s == lifetime, idle 5s < 10s) it transitions inactive.
        let (sender2, _driver2) = rt
            .block_on(hyper::client::conn::http1::handshake(PendingIo))
            .unwrap();
        let (dials2, mut active2) = pool.reserve_tcp(&key).unwrap();
        let mut conn2 = PooledConnection::new_h1(sender2).with_created_at(FakeRuntime::now());
        attach_candidate(dials2, &mut conn2);
        let mut attached_key2 = key.clone();
        pool.attach_tcp(&mut attached_key2, &mut conn2, &mut active2);
        active2.established(&conn2);
        rt.advance(Duration::from_secs(20)); // conn2 lifetime = 20s
        drop(active2);
        pool.checkin(attached_key2, conn2);

        rt.advance(Duration::from_secs(4)); // lifetime = 24s (< 25s), idle = 4s (< 10s)
        assert!(
            discovery_active(&key.origin, FakeRuntime::now()),
            "Scheduler::limits.lifetime (25s) should remain active at 24s"
        );
        rt.advance(Duration::from_secs(1)); // lifetime = 25s (== 25s), idle = 5s (< 10s)
        assert!(
            !discovery_active(&key.origin, FakeRuntime::now()),
            "Scheduler::limits.lifetime (25s) must expire origin at 25s without with_tcp_wait"
        );
        drop(pool);
        rt.run_until_stalled();

        // 2. Single-clock reaper under FakeRuntime prunes cached entries using
        //    `R::now()` even when `ConnectionPool::new()` uses the default wall
        //    clock (which does not advance with `FakeRuntime`).
        let single_clock_key =
            PoolKey::new(Scheme::HTTP, "single-clock.example:80".parse().unwrap());
        let single_clock_pool = ConnectionPool::<BoxBodySend>::new()
            .with_max_idle_per_host(1)
            .with_idle_timeout(Duration::from_secs(10));
        single_clock_pool.ensure_reaper::<FakeRuntime>();

        // Advance FakeRuntime well ahead of wall clock so `FakeRuntime::now()`
        // diverges from `Instant::now()`.
        rt.advance(Duration::from_secs(100));
        let (sender2, _driver2) = rt
            .block_on(hyper::client::conn::http1::handshake(PendingIo))
            .unwrap();
        let conn2 = PooledConnection::new_h1(sender2).with_created_at(FakeRuntime::now());
        ConnectionPool::checkin_at(
            &single_clock_pool.inner,
            single_clock_key,
            conn2,
            Some(FakeRuntime::now()),
        );
        rt.run_until_stalled();
        assert_eq!(single_clock_pool.snapshot().idle_timeout_evictions, 0);

        rt.advance_and_drive(Duration::from_secs(10));
        assert_eq!(
            single_clock_pool.snapshot().idle_timeout_evictions,
            1,
            "reaper must prune cached entries using the same R::now() clock as scheduler handoffs"
        );
        drop(single_clock_pool);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);

        // 3. H1 warm-handoff (`Phase::Assigned`) past `idle_timeout` is
        //    classified as `draining_connections == 1` by `inventory()`.
        let handoff_key = PoolKey::new(Scheme::HTTP, "handoff.example:80".parse().unwrap());
        let handoff_pool = ConnectionPool::<BoxBodySend>::new()
            .with_clock(FakeRuntime::now)
            .with_max_active_per_host(Some(NonZeroUsize::MIN))
            .with_idle_timeout(Duration::from_secs(5))
            .with_tcp_wait(
                Some(Duration::from_secs(30)),
                1,
                1,
                ConnectionPool::ensure_reaper::<FakeRuntime>,
            )
            .unwrap();
        let (dials, mut active) = handoff_pool.reserve_tcp(&handoff_key).unwrap();
        let (sender_h1, _driver_h1) = rt
            .block_on(hyper::client::conn::http1::handshake(PendingIo))
            .unwrap();
        let mut h1_conn = PooledConnection::new_h1(sender_h1).with_created_at(FakeRuntime::now());
        attach_candidate(dials, &mut h1_conn);
        let mut hk = handoff_key.clone();
        handoff_pool.attach_tcp(&mut hk, &mut h1_conn, &mut active);
        active.established(&h1_conn);
        drop(active);

        let physical = handoff_pool.inner.lock().unwrap().physical.clone();
        let waiter_deadline = FakeRuntime::now() + Duration::from_secs(30);
        {
            let mut waiter =
                pin!(physical.acquire_tcp(hk.clone(), true, Some(waiter_deadline), true));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(waiter.as_mut().poll(&mut cx).is_pending());

            // Check in `h1_conn`: hands off to the queued waiter (`Phase::Assigned`),
            // not cached, with `idle_since == now`.
            handoff_pool.checkin(hk.clone(), h1_conn);
            let snap_before = handoff_pool.snapshot();
            assert_eq!(snap_before.connections, 1);
            assert_eq!(snap_before.draining_connections, 0);

            // Advance to exact `idle_timeout` without polling waiter: assigned
            // warm handoff is now idle-expired -> `draining_connections == 1`.
            rt.advance(Duration::from_secs(5));
            let snap_expired = handoff_pool.snapshot();
            assert_eq!(
                snap_expired.draining_connections, 1,
                "idle-expired Assigned H1 handoff must report draining_connections == 1"
            );
        }
        drop(handoff_pool);
        rt.run_until_stalled();

        // 4. H2 busy connection: past `idle_timeout` stays active (not
        //    draining), past `max_lifetime` reports `draining_connections == 1`.
        let h2_key = PoolKey::with_hint(
            Scheme::HTTPS,
            "h2-inv.example:443".parse().unwrap(),
            ProtocolHint::Http2,
        );
        let h2_pool = ConnectionPool::<BoxBodySend>::new()
            .with_clock(FakeRuntime::now)
            .with_idle_timeout(Duration::from_secs(5))
            .with_max_lifetime(Duration::from_secs(15));
        let (dials, mut h2_active) = h2_pool.reserve_tcp(&h2_key).unwrap();
        let (h2_conn, _h2_driver) =
            crate::h2_transport::handshake::<FakeRuntime, _, H2Body<BoxBodySend>>(PendingIo, None);
        let mut h2_pooled = PooledConnection::new_h2(h2_conn).with_created_at(FakeRuntime::now());
        attach_candidate(dials, &mut h2_pooled);
        let mut h2_k = h2_key.clone();
        h2_pool.attach_tcp(&mut h2_k, &mut h2_pooled, &mut h2_active);
        let _notify = h2_pool.track_exchanges(&h2_k, &mut h2_pooled, true);
        let permit = h2_pooled.active_stream_permit.take();
        let h2_first = h2_pooled
            .clone_multiplex_sender(permit)
            .expect("H2 clone_multiplex_sender");
        h2_pool.checkin(h2_k.clone(), h2_pooled);
        h2_active.established(&h2_first);
        drop(h2_active);

        // `h2_first` holds the initial `active_stream_permit` so the H2
        // connection is busy (`in_flight_requests == 1`).
        let snap_h2 = h2_pool.snapshot();
        assert_eq!(snap_h2.connections, 1);
        assert_eq!(snap_h2.in_flight_requests, 1);
        assert_eq!(snap_h2.draining_connections, 0);

        // Advance past `idle_timeout` (5s) while busy: still active, NOT draining.
        rt.advance(Duration::from_secs(6));
        let snap_h2_busy = h2_pool.snapshot();
        assert_eq!(
            snap_h2_busy.draining_connections, 0,
            "busy H2 connection past idle_timeout must not be reported as draining"
        );

        // Advance to exact `max_lifetime` (15s total): now draining even while busy.
        rt.advance(Duration::from_secs(9));
        let snap_h2_life = h2_pool.snapshot();
        assert_eq!(
            snap_h2_life.draining_connections, 1,
            "H2 connection at exact max_lifetime boundary must report draining_connections == 1"
        );
        drop(h2_first);
        drop(h2_pool);
        rt.run_until_stalled();

        // 5. Future `created` / `idle_since` timestamp (`> now`) never panics in
        //    `Scheduler::inventory()` (`saturating_duration_since`).
        let future_key = PoolKey::new(Scheme::HTTP, "future-ts.example:80".parse().unwrap());
        let future_pool = ConnectionPool::<BoxBodySend>::new()
            .with_clock(FakeRuntime::now)
            .with_idle_timeout(Duration::from_secs(10))
            .with_max_lifetime(Duration::from_secs(30));
        let (dials, mut future_active) = future_pool.reserve_tcp(&future_key).unwrap();
        let (sender_fut, _driver_fut) = rt
            .block_on(hyper::client::conn::http1::handshake(PendingIo))
            .unwrap();
        let future_ts = FakeRuntime::now() + Duration::from_secs(120);
        let mut fut_conn = PooledConnection::new_h1(sender_fut).with_created_at(future_ts);
        attach_candidate(dials, &mut fut_conn);
        let mut fk = future_key.clone();
        future_pool.attach_tcp(&mut fk, &mut fut_conn, &mut future_active);
        future_active.established(&fut_conn);
        drop(future_active);
        let fut_id = fut_conn.physical_id.expect("attached physical id");
        ConnectionPool::checkin_at(&future_pool.inner, fk, fut_conn, Some(future_ts));
        future_pool
            .inner
            .lock()
            .unwrap()
            .physical
            .set_physical_created_at(fut_id, future_ts);
        let snap_future = future_pool.snapshot();
        assert_eq!(snap_future.connections, 1);
        assert_eq!(snap_future.reusable_connections, 1);
        assert_eq!(snap_future.draining_connections, 0);
        drop(future_pool);
        rt.run_until_stalled();
    });
}
