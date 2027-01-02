use std::cell::{Cell, RefCell};
use std::future::Future;
use std::io;
#[cfg(debug_assertions)]
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::task::{Context, Poll, Wake, Waker};

use super::*;
use crate::body::{BoxBodyLocal, BoxBodySend};
use crate::core::time::MonoTime;
use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};
use crate::runtime::hyper_io::HyperIo;
use crate::runtime::time::MonoClock;
use crate::runtime::{RuntimeCompletion, RuntimeLocal};

struct PendingIo;

impl PollRead for PendingIo {
    fn poll_read(&mut self, _cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        Poll::Pending
    }
}

impl PollWrite for PendingIo {
    fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        Poll::Pending
    }

    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

thread_local! {
    static REAPER: RefCell<Option<Pin<Box<dyn Future<Output = ()>>>>> = const { RefCell::new(None) };
}

struct TestRuntime;

impl RuntimeCompletion for TestRuntime {
    type Mode = crate::mode::SendMode;
    type Sleep = <crate::runtime::resolve_plan::TestRuntime as RuntimeCompletion>::Sleep;

    fn now() -> MonoTime {
        crate::runtime::resolve_plan::TestRuntime::now()
    }

    fn system_time() -> std::time::SystemTime {
        crate::runtime::resolve_plan::TestRuntime::system_time()
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        crate::runtime::resolve_plan::TestRuntime::sleep(duration)
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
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
        "the reaper must not retain the pool or its counters"
    );
    assert!(
        task.as_mut().poll(&mut cx).is_ready(),
        "the reaper must stop after pool drop"
    );
}

#[test]
fn send_reaper_releases_pool_while_sleeping() {
    assert_reaper_lifecycle(
        ConnectionPool::<BoxBodySend>::for_runtime::<TestRuntime>(),
        ConnectionPool::ensure_reaper::<TestRuntime>,
        false,
    );
}

#[test]
fn local_reaper_releases_pool_while_sleeping() {
    assert_reaper_lifecycle(
        ConnectionPool::<BoxBodyLocal>::for_runtime::<TestRuntime>(),
        ConnectionPool::ensure_reaper_local::<TestRuntime>,
        false,
    );
}

#[test]
fn send_reaper_stops_if_pool_dropped_before_start() {
    assert_reaper_lifecycle(
        ConnectionPool::<BoxBodySend>::for_runtime::<TestRuntime>(),
        ConnectionPool::ensure_reaper::<TestRuntime>,
        true,
    );
}

#[test]
fn local_reaper_stops_if_pool_dropped_before_start() {
    assert_reaper_lifecycle(
        ConnectionPool::<BoxBodyLocal>::for_runtime::<TestRuntime>(),
        ConnectionPool::ensure_reaper_local::<TestRuntime>,
        true,
    );
}

#[test]
fn zero_idle_timeout_has_no_periodic_idle_timer() {
    let pool = ConnectionPool::<BoxBodyLocal>::for_runtime::<TestRuntime>()
        .with_idle_timeout(Duration::ZERO);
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
    check_wait_reaper_wakes_on_drop(
        ConnectionPool::for_runtime::<TestRuntime>().without_connection_reuse(),
    );
}

#[test]
fn zero_idle_timeout_wait_reaper_wakes_on_last_pool_drop() {
    check_wait_reaper_wakes_on_drop(
        ConnectionPool::for_runtime::<TestRuntime>().with_idle_timeout(Duration::ZERO),
    );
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
        ConnectionPool::for_runtime::<TestRuntime>()
            .with_idle_timeout(Duration::ZERO)
            .with_max_lifetime(Duration::from_nanos(1))
    };
    assert_parked_until_drop(empty());
    check_wait_reaper_wakes_on_drop(empty());
}

#[test]
fn fake_runtime_reaper_prunes_idle_connections_and_expires_waiters_deterministically() {
    FakeRuntime::enter(|rt| {
        // 1. Idle connection pruning driven purely by FakeRuntime virtual time.
        let idle_key = PoolKey::new(Scheme::HTTP, "idle.example:80".parse().unwrap());
        let idle_pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
            .with_max_idle_per_host(1)
            .with_idle_timeout(Duration::from_secs(30));
        idle_pool.ensure_reaper::<FakeRuntime>();

        let (sender, _driver) = rt
            .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                PendingIo,
            )))
            .unwrap();
        let conn = PooledConnection::new_h1(sender).with_created_at(idle_pool.now());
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
        let wait_pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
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
        let deadline = wait_pool.now().saturating_add(Duration::from_secs(10));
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
        let mixed_pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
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
            .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                PendingIo,
            )))
            .unwrap();
        let conn_a = PooledConnection::new_h1(sender_a).with_created_at(mixed_pool.now());
        mixed_pool.checkin(key_a, conn_a);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 1);

        // Advance 5s into the 30s idle sleep, then enqueue a 10s waiter on
        // `key_b` whose deadline (t=15s) precedes the idle sweep (t=30s).
        rt.advance_and_drive(Duration::from_secs(5));
        let held_b = mixed_pool.reserve_tcp(&key_b).unwrap();
        let waiter_deadline = mixed_pool.now().saturating_add(Duration::from_secs(10));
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
        let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
            .with_max_idle_per_host(2)
            .with_idle_timeout(Duration::from_secs(10))
            .with_max_lifetime(Duration::from_secs(25));

        let (sender, _driver) = rt
            .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                PendingIo,
            )))
            .unwrap();
        let (dials, mut active) = pool.reserve_tcp(&key).unwrap();
        let mut conn = PooledConnection::new_h1(sender).with_created_at(pool.now());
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
        assert!(discovery_active(&key.origin, pool.now()));

        // At 9s idle: still reusable and active under `Scheduler::limits`.
        rt.advance(Duration::from_secs(9));
        let snap = pool.snapshot();
        assert_eq!(snap.reusable_connections, 1);
        assert_eq!(snap.draining_connections, 0);
        assert!(
            discovery_active(&key.origin, pool.now()),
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
            !discovery_active(&key.origin, pool.now()),
            "Scheduler::limits.idle_timeout (10s) must expire origin at 10s without with_tcp_wait"
        );

        // Also verify `with_max_lifetime(25s)` synced `Scheduler::limits.lifetime`:
        // create conn2 at t0 + 10s, hold it active until t0 + 30s, then check it
        // in so at t0 + 34s (age 24s < 25s, idle 4s < 10s) it is active, and at
        // t0 + 35s (age 25s == lifetime, idle 5s < 10s) it transitions inactive.
        let (sender2, _driver2) = rt
            .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                PendingIo,
            )))
            .unwrap();
        let (dials2, mut active2) = pool.reserve_tcp(&key).unwrap();
        let mut conn2 = PooledConnection::new_h1(sender2).with_created_at(pool.now());
        attach_candidate(dials2, &mut conn2);
        let mut attached_key2 = key.clone();
        pool.attach_tcp(&mut attached_key2, &mut conn2, &mut active2);
        active2.established(&conn2);
        rt.advance(Duration::from_secs(20)); // conn2 lifetime = 20s
        drop(active2);
        pool.checkin(attached_key2, conn2);

        rt.advance(Duration::from_secs(4)); // lifetime = 24s (< 25s), idle = 4s (< 10s)
        assert!(
            discovery_active(&key.origin, pool.now()),
            "Scheduler::limits.lifetime (25s) should remain active at 24s"
        );
        rt.advance(Duration::from_secs(1)); // lifetime = 25s (== 25s), idle = 5s (< 10s)
        assert!(
            !discovery_active(&key.origin, pool.now()),
            "Scheduler::limits.lifetime (25s) must expire origin at 25s without with_tcp_wait"
        );
        drop(pool);
        rt.run_until_stalled();

        // 2. Single-clock reaper under FakeRuntime prunes cached entries using
        //    the pool's shared `MonoClock` even when FakeRuntime's virtual
        //    clock diverges well ahead of wall-clock `Instant::now()`.
        let single_clock_key =
            PoolKey::new(Scheme::HTTP, "single-clock.example:80".parse().unwrap());
        let single_clock_pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
            .with_max_idle_per_host(1)
            .with_idle_timeout(Duration::from_secs(10));
        single_clock_pool.ensure_reaper::<FakeRuntime>();

        // Advance FakeRuntime well ahead of wall clock so `FakeRuntime::now()`
        // diverges from `Instant::now()`.
        rt.advance(Duration::from_secs(100));
        let (sender2, _driver2) = rt
            .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                PendingIo,
            )))
            .unwrap();
        let conn2 = PooledConnection::new_h1(sender2).with_created_at(single_clock_pool.now());
        ConnectionPool::checkin_at(
            &single_clock_pool.inner,
            single_clock_key,
            conn2,
            Some(single_clock_pool.now()),
        );
        rt.run_until_stalled();
        assert_eq!(single_clock_pool.snapshot().idle_timeout_evictions, 0);

        rt.advance_and_drive(Duration::from_secs(10));
        assert_eq!(
            single_clock_pool.snapshot().idle_timeout_evictions,
            1,
            "reaper must prune cached entries using the same MonoClock as scheduler handoffs"
        );
        drop(single_clock_pool);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);

        // 3. H1 warm-handoff (`Phase::Assigned`) past `idle_timeout` is
        //    classified as `draining_connections == 1` by `inventory()`.
        let handoff_key = PoolKey::new(Scheme::HTTP, "handoff.example:80".parse().unwrap());
        let handoff_pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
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
            .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                PendingIo,
            )))
            .unwrap();
        let mut h1_conn = PooledConnection::new_h1(sender_h1).with_created_at(handoff_pool.now());
        attach_candidate(dials, &mut h1_conn);
        let mut hk = handoff_key.clone();
        handoff_pool.attach_tcp(&mut hk, &mut h1_conn, &mut active);
        active.established(&h1_conn);
        drop(active);

        let physical = handoff_pool.inner.lock().unwrap().physical.clone();
        let waiter_deadline = handoff_pool.now().saturating_add(Duration::from_secs(30));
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
        let h2_pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
            .with_idle_timeout(Duration::from_secs(5))
            .with_max_lifetime(Duration::from_secs(15));
        let (dials, mut h2_active) = h2_pool.reserve_tcp(&h2_key).unwrap();
        let (h2_conn, _h2_driver) =
            crate::h2_transport::handshake::<FakeRuntime, _, H2Body<BoxBodySend>>(PendingIo, None);
        let mut h2_pooled = PooledConnection::new_h2(h2_conn).with_created_at(h2_pool.now());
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
        let future_pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
            .with_idle_timeout(Duration::from_secs(10))
            .with_max_lifetime(Duration::from_secs(30));
        let (dials, mut future_active) = future_pool.reserve_tcp(&future_key).unwrap();
        let (sender_fut, _driver_fut) = rt
            .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                PendingIo,
            )))
            .unwrap();
        let future_ts = future_pool.now().saturating_add(Duration::from_secs(120));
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

#[test]
fn duration_max_idle_and_lifetime_keep_lossless_deadline_and_park_reaper() {
    FakeRuntime::enter(|rt| {
        let key = PoolKey::new(Scheme::HTTP, "max-dur.example:80".parse().unwrap());
        let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
            .with_max_idle_per_host(1)
            .with_idle_timeout(Duration::MAX)
            .with_max_lifetime(Duration::MAX);
        pool.ensure_reaper::<FakeRuntime>();

        let (sender, _driver) = rt
            .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                PendingIo,
            )))
            .unwrap();
        let (dials, mut active) = pool.reserve_tcp(&key).unwrap();
        let (candidate, _ticket, observe) = rt.block_on(dials.start::<FakeRuntime>()).unwrap();
        FakeRuntime::spawn_send(observe.run());
        let created = pool.now();
        let expected_deadline = created
            .checked_add(Duration::MAX)
            .expect("MonoTime::ZERO + Duration::MAX fits losslessly in 96-bit MonoTime");
        let mut conn = PooledConnection::new_h1(sender).with_created_at(created);
        conn.task_group = Some(candidate.group());
        assert!(candidate.attach(&mut conn));
        let mut attached_key = key.clone();
        pool.attach_tcp(&mut attached_key, &mut conn, &mut active);
        active.established(&conn);
        drop(active);
        assert_eq!(
            conn.lifetime_deadline(Some(Duration::MAX)),
            Some(expected_deadline)
        );
        pool.checkin(attached_key.clone(), conn);
        rt.run_until_stalled();

        // Reaper keeps the lossless `Duration::MAX` deadline and arms one bounded timer segment.
        assert_eq!(
            pool.inner.lock().unwrap().next_expiry,
            Some(expected_deadline)
        );
        assert_eq!(rt.pending_timers(), 1);
        rt.advance_and_drive(crate::runtime::time::MAX_SLEEP_SEGMENT);
        assert_eq!(rt.pending_timers(), 1);
        let snap = pool.snapshot();
        assert_eq!(snap.reusable_connections, 1);
        assert_eq!(snap.idle_timeout_evictions, 0);
        assert_eq!(snap.max_lifetime_evictions, 0);

        // Native 96-bit `MonoTime` reaches `expected_deadline` losslessly without
        // premature eviction: 1 second before `Duration::MAX`, the connection is
        // still alive with 1 timer armed; advancing the final second evicts it
        // cleanly and leaves zero armed timers.
        rt.advance_to(expected_deadline.minus(Duration::from_secs(1)));
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 1);
        assert_eq!(pool.snapshot().idle_timeout_evictions, 0);
        assert_eq!(pool.snapshot().max_lifetime_evictions, 0);

        rt.advance_and_drive(Duration::from_secs(1));
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(pool.snapshot().idle_timeout_evictions, 1);
        assert_eq!(pool.snapshot().max_lifetime_evictions, 0);
        assert!(pool.checkout(&attached_key).is_none());

        drop(pool);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
    });
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "MonoClock must match the driving RuntimeCompletion")]
fn reaper_rejects_mismatched_runtime_clock_in_debug_builds() {
    FakeRuntime::enter(|_| {
        let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>();
        let mut cx = Context::from_waker(Waker::noop());
        let _ = pin!(pool.reaper::<FakeLocalRuntime>())
            .as_mut()
            .poll(&mut cx);
    });
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "MonoClock must match the driving RuntimeCompletion")]
fn acquire_tcp_rejects_mismatched_runtime_clock_in_debug_builds() {
    FakeRuntime::enter(|_| {
        let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>();
        let key = PoolKey::new(Scheme::HTTP, "mismatch.example:80".parse().unwrap());
        let mut deadline =
            crate::client::AttemptTimeouts::with_clock(pool.clock(), None, None).start_connection();
        let mut cx = Context::from_waker(Waker::noop());
        let _ =
            pin!(pool.acquire_tcp::<FakeLocalRuntime>(&key, TcpReuse::Exact, &mut deadline, None,))
                .as_mut()
                .poll(&mut cx);
    });
}

#[cfg(debug_assertions)]
#[test]
fn pool_entry_points_reject_mismatched_timeline_deadlines_in_debug_builds() {
    fn assert_timeline_mismatch_panic(f: impl FnOnce()) {
        let err = catch_unwind(AssertUnwindSafe(f))
            .expect_err("expected timeline mismatch panic in debug build");
        let msg = err
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| err.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("<non-string panic>");
        assert!(
            msg.contains("MonoClock instances must share one monotonic Timeline"),
            "unexpected panic payload: {msg}"
        );
    }

    FakeRuntime::enter(|rt| {
        let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>();
        let key = PoolKey::new(
            Scheme::HTTP,
            "timeline-mismatch.example:80".parse().unwrap(),
        );
        let _ = pool.clock();
        rt.advance(Duration::from_millis(1));
        let other_clock = MonoClock::system();

        assert_timeline_mismatch_panic(|| {
            let mut deadline = crate::client::AttemptTimeouts::with_clock(other_clock, None, None)
                .start_connection();
            let mut cx = Context::from_waker(Waker::noop());
            let _ =
                pin!(pool.acquire_tcp::<FakeRuntime>(&key, TcpReuse::Exact, &mut deadline, None))
                    .as_mut()
                    .poll(&mut cx);
        });

        let (mut dials, mut active) = pool.reserve_tcp(&key).unwrap();
        assert_timeline_mismatch_panic(|| {
            let budget = crate::client::AttemptTimeouts::with_clock(other_clock, None, None)
                .start_connection();
            let mut cx = Context::from_waker(Waker::noop());
            let _ = pin!(dials.race::<FakeRuntime, (), _>(
                &mut active,
                budget,
                None,
                |_| {},
                |_, _| std::future::ready(Ok(())),
                |_, _, _| {},
            ))
            .as_mut()
            .poll(&mut cx);
        });
        assert_timeline_mismatch_panic(|| {
            let budget = crate::client::AttemptTimeouts::with_clock(other_clock, None, None)
                .start_connection();
            let mut cx = Context::from_waker(Waker::noop());
            let _ = pin!(dials.wait_for_failover::<FakeRuntime>(budget))
                .as_mut()
                .poll(&mut cx);
        });
    });
}

#[test]
fn near_mono_time_max_deadlines_return_none_without_premature_eviction_or_reaper_spin() {
    thread_local! {
        static MAX_CLOCK: Cell<MonoTime> = const { Cell::new(MonoTime::MAX) };
    }
    fn read_max_clock() -> MonoTime {
        MAX_CLOCK.with(Cell::get)
    }

    FakeRuntime::enter(|rt| {
        let near_max = MonoTime::MAX.minus(Duration::from_secs(5));
        MAX_CLOCK.with(|c| c.set(near_max));

        let key = PoolKey::new(Scheme::HTTP, "near-max.example:80".parse().unwrap());
        let pool =
            ConnectionPool::<BoxBodySend>::new_with_clock(MonoClock::from_mono_fn(read_max_clock))
                .without_reaper()
                .with_max_idle_per_host(2)
                .with_idle_timeout(Duration::from_secs(10))
                .with_max_lifetime(Duration::from_secs(10));

        let (sender, _driver) = rt
            .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                PendingIo,
            )))
            .unwrap();
        let (dials, mut active) = pool.reserve_tcp(&key).unwrap();
        let (cand, _ticket, _obs) = dials.start_first_for_test().unwrap();
        let mut conn = PooledConnection::new_h1(sender).with_created_at(near_max);
        conn.task_group = Some(cand.group());
        assert!(cand.attach(&mut conn));
        let mut attached_key = key.clone();
        pool.attach_tcp(&mut attached_key, &mut conn, &mut active);
        active.established(&conn);
        drop(active);

        // `near_max + 10s` exceeds `MonoTime::MAX`, so deadline is unreachable (`None`).
        assert_eq!(conn.lifetime_deadline(Some(Duration::from_secs(10))), None);

        // Also exercise `Scheduler`'s `Limits::expired`, `Lease::checkin`, and
        // `State::handoff_deadline` directly at `MonoTime::MAX` with
        // `created = idle_since = near_max`.
        let sched = scheduler::Scheduler::new(
            scheduler::Limits {
                connections: 1,
                idle: 1,
                waiters: 1,
                idle_timeout: Duration::from_secs(10),
                lifetime: Some(Duration::from_secs(10)),
            },
            MonoClock::from_mono_fn(read_max_clock),
        );
        let mut acq = sched.acquire(key.clone(), None);
        let mut noop_cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Ok(scheduler::Acquired::Dial(res))) = Pin::new(&mut acq).poll(&mut noop_cx)
        else {
            panic!("expected fresh dial reservation");
        };
        let lease = res.start().unwrap().establish(1u8).unwrap();
        lease.checkin(key.clone());

        // Advance clock to exact `MonoTime::MAX` (only 5s elapsed < 10s timeout).
        MAX_CLOCK.with(|c| c.set(MonoTime::MAX));

        // Check in the attached physical H1 at `MonoTime::MAX` with
        // `previous_idle_since = Some(near_max)`, pinning `checkin_at`,
        // `State::offer_h1`, and `Scheduler::inventory` at `MonoTime::MAX`.
        ConnectionPool::checkin_at(&pool.inner, attached_key.clone(), conn, Some(near_max));
        let snap_near_max = pool.snapshot();
        assert_eq!(snap_near_max.reusable_connections, 1);
        assert_eq!(snap_near_max.draining_connections, 0);
        assert_eq!(snap_near_max.idle_timeout_evictions, 0);
        assert_eq!(snap_near_max.max_lifetime_evictions, 0);

        // Scheduler `expire_handoffs` / `handoff_deadline` must neither expire the
        // live entry nor return `Some(MonoTime::MAX)`.
        let mut sched_effects = Effects::default();
        assert_eq!(
            sched.expire_handoffs(MonoTime::MAX, &mut sched_effects),
            None
        );
        sched_effects.run();
        let mut sched_acq = sched.acquire(key.clone(), None);
        let Poll::Ready(Ok(scheduler::Acquired::Reuse(lease2))) =
            Pin::new(&mut sched_acq).poll(&mut noop_cx)
        else {
            panic!("expected scheduler reuse at MonoTime::MAX");
        };
        // Re-check-in `lease2` AT `MonoTime::MAX` (`created = near_max`) to pin `Lease::checkin`.
        lease2.checkin(key.clone());
        let mut sched_acq2 = sched.acquire(key.clone(), None);
        assert!(matches!(
            Pin::new(&mut sched_acq2).poll(&mut noop_cx),
            Poll::Ready(Ok(scheduler::Acquired::Reuse(_)))
        ));

        // Pool cache `reap_expired` must agree: NOT expired, and `next_expiry`
        // stays `None` so the reaper parks instead of spinning at `MonoTime::MAX`.
        let mut retired = Vec::new();
        let mut effects = Effects::default();
        {
            let mut guard = pool.inner.lock().unwrap();
            let policy = guard.cache_policy();
            let inner = &mut *guard;
            let mut meta = CacheMetadata::new(policy, &pool.inner.counters, &mut inner.san_index);
            inner.next_expiry = None;
            inner.physical.reap_expired(
                MonoTime::MAX,
                &mut meta,
                &mut inner.next_expiry,
                &mut retired,
                &mut effects,
            );
            assert_eq!(
                inner.next_expiry, None,
                "unrepresentable deadlines past MonoTime::MAX must not arm a MonoTime::MAX spin loop"
            );
        }
        effects.run();
        assert!(retired.is_empty());

        // Checkout must also agree and return the live connection (no premature eviction).
        let checked_out = pool.checkout(&attached_key);
        assert!(checked_out.is_some());
        assert_eq!(pool.snapshot().max_lifetime_evictions, 0);
        assert_eq!(pool.snapshot().idle_timeout_evictions, 0);
        drop(checked_out);

        // Also test H2 `ExchangeBudget` + `reconcile_multiplex_cache` at `near_max`:
        // poll `track_exchanges` across the idle transition so `reconcile_multiplex_cache`
        // actually executes, verifying `expires == None`, `eligible_at(MAX) == true`,
        // direct `reserve_checked` agreement, and `next_expiry == None`.
        MAX_CLOCK.with(|c| c.set(near_max));
        let h2_key = PoolKey::with_hint(
            Scheme::HTTPS,
            "near-max-h2.example:443".parse().unwrap(),
            ProtocolHint::Http2,
        );
        let (h2_conn, _h2_driver) =
            crate::h2_transport::handshake::<FakeRuntime, _, H2Body<BoxBodySend>>(PendingIo, None);
        let mut h2_pooled = PooledConnection::new_h2(h2_conn).with_created_at(near_max);
        h2_pooled.task_group = Some(crate::runtime::task_group::TaskGroup::default());
        {
            let mut notify = pin!(pool.track_exchanges(&h2_key, &mut h2_pooled, true));
            let h2_budget = h2_pooled.exchange_budget.clone().unwrap();
            let first_permit = h2_pooled.take_active_stream_permit();
            pool.checkin(h2_key.clone(), h2_pooled);
            assert!(notify.as_mut().poll(&mut noop_cx).is_pending());
            drop(first_permit);
            // Poll watcher after transition to idle so `reconcile_multiplex_cache` runs.
            assert!(notify.as_mut().poll(&mut noop_cx).is_pending());
            assert_eq!(pool.inner.lock().unwrap().next_expiry, None);

            MAX_CLOCK.with(|c| c.set(MonoTime::MAX));
            let direct_permit =
                h2_budget.reserve_checked(MonoTime::MAX, Duration::from_secs(10), None);
            assert!(
                direct_permit.is_some(),
                "ExchangeBudget::reserve_checked must not prematurely expire at MonoTime::MAX"
            );
            // Restore `near_max` before dropping `direct_permit` so `idle_since` stays `near_max`.
            MAX_CLOCK.with(|c| c.set(near_max));
            drop(direct_permit);
            MAX_CLOCK.with(|c| c.set(MonoTime::MAX));

            assert!(
                pool.checkout(&h2_key).is_some(),
                "H2 ExchangeBudget must not prematurely expire at MonoTime::MAX after only 5s"
            );
            assert_eq!(pool.inner.lock().unwrap().next_expiry, None);
        }

        // Verify synthetic future timestamps (`> now`) with `Duration::ZERO` limits
        // agree across H1 (`IdleConnection::expiry`, `Limits::expired`, `Lease::checkin`,
        // `reap_expired`, `Scheduler::inventory`, `checkin_at`) and H2
        // (`ExchangeBudget::{eligible_at, reserve_checked}`).
        let zero_key = PoolKey::new(Scheme::HTTP, "zero-future.example:80".parse().unwrap());
        let zero_pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
            .without_reaper()
            .with_max_idle_per_host(2)
            .with_idle_timeout(Duration::ZERO)
            .with_max_lifetime(Duration::ZERO);
        let (sender_z, _driver_z) = rt
            .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                PendingIo,
            )))
            .unwrap();
        let future_ts = zero_pool.now().plus(Duration::from_secs(5));
        let (dials_z, mut active_z) = zero_pool.reserve_tcp(&zero_key).unwrap();
        let (cand_z, _t_z, obs_z) = rt.block_on(dials_z.start::<FakeRuntime>()).unwrap();
        FakeRuntime::spawn_send(obs_z.run());
        let mut conn_z = PooledConnection::new_h1(sender_z);
        conn_z.task_group = Some(cand_z.group());
        assert!(cand_z.attach(&mut conn_z));
        let mut zk = zero_key.clone();
        zero_pool.attach_tcp(&mut zk, &mut conn_z, &mut active_z);
        active_z.established(&conn_z);
        drop(active_z);
        let zid = conn_z.physical_id.unwrap();
        conn_z = conn_z.with_created_at(future_ts);
        zero_pool
            .inner
            .lock()
            .unwrap()
            .physical
            .set_physical_created_at(zid, future_ts);
        ConnectionPool::checkin_at(&zero_pool.inner, zk.clone(), conn_z, Some(future_ts));
        let mut retired_z = Vec::new();
        let mut effects_z = Effects::default();
        {
            let mut guard = zero_pool.inner.lock().unwrap();
            let policy = guard.cache_policy();
            let inner = &mut *guard;
            let now = inner.now();
            let mut meta =
                CacheMetadata::new(policy, &zero_pool.inner.counters, &mut inner.san_index);
            inner.next_expiry = None;
            inner.physical.reap_expired(
                now,
                &mut meta,
                &mut inner.next_expiry,
                &mut retired_z,
                &mut effects_z,
            );
            assert_eq!(inner.next_expiry, Some(future_ts));
        }
        effects_z.run();
        assert!(retired_z.is_empty());
        let snap_z = zero_pool.snapshot();
        assert_eq!(snap_z.reusable_connections, 1);
        assert_eq!(snap_z.draining_connections, 0);
        assert!(zero_pool.checkout(&zk).is_some());

        // Pin `Limits::expired` and `Lease::checkin` on future `created` / `idle_since`
        // with `Duration::ZERO` limits against `saturating_duration_since` regression.
        let t_future = MonoTime::ZERO.plus(Duration::from_secs(5));
        MAX_CLOCK.with(|c| c.set(t_future));
        let zero_sched = scheduler::Scheduler::new(
            scheduler::Limits {
                connections: 1,
                idle: 1,
                waiters: 1,
                idle_timeout: Duration::from_secs(10),
                lifetime: Some(Duration::ZERO),
            },
            MonoClock::from_mono_fn(read_max_clock),
        );
        let mut z_acq = zero_sched.acquire(zero_key.clone(), None);
        let Poll::Ready(Ok(scheduler::Acquired::Dial(z_res))) =
            Pin::new(&mut z_acq).poll(&mut noop_cx)
        else {
            panic!("expected fresh dial for zero_sched");
        };
        let z_lease = z_res.start().unwrap().establish(2u8).unwrap(); // created = t_future
        MAX_CLOCK.with(|c| c.set(MonoTime::ZERO));
        // `created = t_future`, `lifetime = Some(0)`, `now = ZERO`: must NOT expire in `Lease::checkin`.
        z_lease.checkin(zero_key.clone());
        let mut z_acq2 = zero_sched.acquire(zero_key.clone(), None);
        let Poll::Ready(Ok(scheduler::Acquired::Reuse(z_lease2))) =
            Pin::new(&mut z_acq2).poll(&mut noop_cx)
        else {
            panic!(
                "Lease::checkin and Limits::expired must not expire future created at lifetime == 0"
            );
        };
        // Check in at `t_future` (`idle_since = t_future`), then lower `idle_timeout` to ZERO
        // and step `now` back to `ZERO`: `Limits::expired` must keep it alive with deadline `t_future`.
        zero_sched.set_max_lifetime(None);
        MAX_CLOCK.with(|c| c.set(t_future));
        z_lease2.checkin(zero_key.clone());
        zero_sched.set_idle_timeout(Duration::ZERO);
        MAX_CLOCK.with(|c| c.set(MonoTime::ZERO));
        let mut z_sched_effects = Effects::default();
        assert_eq!(
            zero_sched.expire_handoffs(MonoTime::ZERO, &mut z_sched_effects),
            Some(t_future)
        );
        z_sched_effects.run();
        let mut z_acq3 = zero_sched.acquire(zero_key.clone(), None);
        assert!(matches!(
            Pin::new(&mut z_acq3).poll(&mut noop_cx),
            Poll::Ready(Ok(scheduler::Acquired::Reuse(_)))
        ));

        // Also check H2 `ExchangeBudget` at `(future_idle_since, idle_timeout == Duration::ZERO)`
        // and untracked H2 retirement in `checkin_at` when `idle_timeout == ZERO` and `now >= since`.
        let zero_h2_pool =
            ConnectionPool::<BoxBodySend>::new_with_clock(MonoClock::from_mono_fn(read_max_clock))
                .without_reaper()
                .with_max_idle_per_host(2)
                .with_idle_timeout(Duration::ZERO);
        MAX_CLOCK.with(|c| c.set(t_future));
        let (h2_z_conn, _h2_z_driver) =
            crate::h2_transport::handshake::<FakeRuntime, _, H2Body<BoxBodySend>>(PendingIo, None);
        let mut h2_z_pooled = PooledConnection::new_h2(h2_z_conn).with_created_at(t_future);
        h2_z_pooled.task_group = Some(crate::runtime::task_group::TaskGroup::default());
        let h2_z_key = PoolKey::with_hint(
            Scheme::HTTPS,
            "zero-future-h2.example:443".parse().unwrap(),
            ProtocolHint::Http2,
        );
        let _notify_z = zero_h2_pool.track_exchanges(&h2_z_key, &mut h2_z_pooled, true);
        let z_budget = h2_z_pooled.exchange_budget.clone().unwrap();
        let first_z_permit = h2_z_pooled.take_active_stream_permit();
        zero_h2_pool.checkin(h2_z_key.clone(), h2_z_pooled);
        drop(first_z_permit); // sets `budget.idle_since = t_future`

        // Direct `reserve_checked` boundary checks: alive at `now < t_future`, expired at `now == t_future`.
        let z_direct = z_budget.reserve_checked(MonoTime::ZERO, Duration::ZERO, None);
        assert!(
            z_direct.is_some(),
            "reserve_checked must keep future idle_since alive when idle_timeout == 0"
        );
        drop(z_direct); // `MAX_CLOCK` is still `t_future`, keeping `idle_since == t_future`.
        assert!(
            z_budget
                .reserve_checked(t_future, Duration::ZERO, None)
                .is_none(),
            "reserve_checked must reject when now >= idle_since + 0"
        );

        // Step synthetic clock earlier than `idle_since` (`now < t_future`).
        MAX_CLOCK.with(|c| c.set(MonoTime::ZERO));
        assert!(
            zero_h2_pool.checkout(&h2_z_key).is_some(),
            "H2 ExchangeBudget must agree with checked_add when idle_since > now and idle_timeout == 0"
        );
        assert_eq!(zero_h2_pool.snapshot().checkout_not_ready_evictions, 0);

        // Untracked H2 with `idle_timeout == ZERO` and `previous_idle_since <= now` retires immediately.
        let (h2_untracked, _h2_untracked_driver) =
            crate::h2_transport::handshake::<FakeRuntime, _, H2Body<BoxBodySend>>(PendingIo, None);
        let untracked_key = PoolKey::with_hint(
            Scheme::HTTPS,
            "zero-untracked-h2.example:443".parse().unwrap(),
            ProtocolHint::Http2,
        );
        ConnectionPool::checkin_at(
            &zero_h2_pool.inner,
            untracked_key.clone(),
            PooledConnection::new_h2(h2_untracked).with_created_at(MonoTime::ZERO),
            Some(MonoTime::ZERO),
        );
        assert_eq!(zero_h2_pool.snapshot().idle_timeout_evictions, 1);
        assert!(zero_h2_pool.checkout(&untracked_key).is_none());

        drop(zero_h2_pool);
        drop(zero_pool);
        drop(pool);
        rt.run_until_stalled();
    });
}

#[test]
fn fake_local_runtime_reaper_and_acquire_tcp_parity() {
    FakeLocalRuntime::enter(|rt| {
        let key = PoolKey::new(Scheme::HTTP, "local-reaper.example:80".parse().unwrap());
        let pool = ConnectionPool::<BoxBodyLocal>::for_runtime::<FakeLocalRuntime>()
            .with_max_idle_per_host(1)
            .with_idle_timeout(Duration::from_secs(15))
            .with_max_active_per_host(Some(NonZeroUsize::MIN))
            .with_tcp_wait(
                Some(Duration::from_secs(5)),
                1,
                2,
                ConnectionPool::ensure_reaper_local::<FakeLocalRuntime>,
            )
            .unwrap();
        pool.ensure_reaper_local::<FakeLocalRuntime>();

        // 1. Local reaper prunes idle connection deterministically on FakeLocalRuntime.
        let (sender, _driver) = rt
            .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                PendingIo,
            )))
            .unwrap();
        let conn = PooledConnection::new_h1(sender).with_created_at(pool.now());
        pool.checkin(key.clone(), conn);
        rt.run_until_stalled();
        rt.advance_and_drive(Duration::from_secs(14));
        assert_eq!(pool.snapshot().idle_timeout_evictions, 0);
        rt.advance_and_drive(Duration::from_secs(1));
        assert_eq!(pool.snapshot().idle_timeout_evictions, 1);

        // 2. Local `acquire_tcp` waiter times out deterministically on FakeLocalRuntime.
        let _held = pool.reserve_tcp(&key).unwrap();
        {
            let mut deadline = crate::client::AttemptTimeouts::with_clock(pool.clock(), None, None)
                .start_connection();
            let mut waiter = pin!(pool.acquire_tcp::<FakeLocalRuntime>(
                &key,
                TcpReuse::Exact,
                &mut deadline,
                None,
            ));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(waiter.as_mut().poll(&mut cx).is_pending());
            rt.advance_and_drive(Duration::from_secs(4));
            assert!(waiter.as_mut().poll(&mut cx).is_pending());
            rt.advance_and_drive(Duration::from_secs(1));
            assert!(matches!(
                waiter.as_mut().poll(&mut cx),
                Poll::Ready(Err(crate::AioductError::PoolWaitTimeout))
            ));
        }

        drop(_held);
        drop(pool);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
    });
}

#[cfg(debug_assertions)]
#[test]
fn debug_clock_coherence_rejects_system_and_mismatched_runtimes_on_entry() {
    fn assert_clock_mismatch_panic(f: impl FnOnce()) {
        let err = catch_unwind(AssertUnwindSafe(f))
            .expect_err("expected runtime clock coherence panic in debug build");
        let msg = err
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| err.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("<non-string panic>");
        assert!(
            msg.contains("MonoClock must match the driving RuntimeCompletion"),
            "unexpected panic payload: {msg}"
        );
    }

    FakeRuntime::enter(|rt| {
        let key = PoolKey::new(Scheme::HTTP, "coherence.example:80".parse().unwrap());

        // `ConnectionPool::new()` (`MonoClock::system()`) must be rejected by FakeRuntime.
        let sys_pool = ConnectionPool::<BoxBodySend>::new();
        assert_clock_mismatch_panic(|| {
            sys_pool.ensure_reaper::<FakeRuntime>();
        });
        assert!(
            !sys_pool.is_reaper_spawned(),
            "rejected ensure_reaper must not latch reaper_spawned"
        );
        assert_clock_mismatch_panic(|| {
            let mut deadline =
                crate::client::AttemptTimeouts::for_runtime::<FakeRuntime>(None, None)
                    .start_connection();
            let mut cx = Context::from_waker(Waker::noop());
            let _ = pin!(sys_pool.acquire_tcp::<FakeRuntime>(
                &key,
                TcpReuse::Exact,
                &mut deadline,
                None,
            ))
            .as_mut()
            .poll(&mut cx);
        });

        // `DialCandidates` entry points reject mismatched runtimes even on fast/empty paths.
        let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>();
        assert_clock_mismatch_panic(|| {
            pool.ensure_reaper_local::<FakeLocalRuntime>();
        });
        assert!(
            !pool.is_reaper_spawned(),
            "rejected ensure_reaper_local must not latch reaper_spawned"
        );

        let (dials_for_id, _active_for_id) = pool.reserve_tcp(&key).unwrap();
        let (cand_for_id, _ticket_for_id, _observe_for_id) =
            rt.block_on(dials_for_id.start::<FakeRuntime>()).unwrap();
        let pid = cand_for_id.physical_id();
        drop(cand_for_id);

        let (mut dials, mut active) = pool.reserve_tcp(&key).unwrap();
        assert_clock_mismatch_panic(|| {
            let mut cx = Context::from_waker(Waker::noop());
            let _ = pin!(dials.start::<FakeLocalRuntime>())
                .as_mut()
                .poll(&mut cx);
        });
        assert_clock_mismatch_panic(|| {
            let budget =
                crate::client::AttemptTimeouts::for_runtime::<FakeLocalRuntime>(None, None)
                    .start_connection();
            let mut cx = Context::from_waker(Waker::noop());
            let _ = pin!(dials.wait_for_failover::<FakeLocalRuntime>(budget))
                .as_mut()
                .poll(&mut cx);
        });
        assert_clock_mismatch_panic(|| {
            let budget =
                crate::client::AttemptTimeouts::for_runtime::<FakeLocalRuntime>(None, None)
                    .start_connection()
                    .acquisition_deadline();
            let mut cx = Context::from_waker(Waker::noop());
            let _ = pin!(dials.while_current::<FakeLocalRuntime, _>(pid, budget, async {}))
                .as_mut()
                .poll(&mut cx);
        });
        assert_clock_mismatch_panic(|| {
            let budget =
                crate::client::AttemptTimeouts::for_runtime::<FakeLocalRuntime>(None, None)
                    .start_connection();
            let mut cx = Context::from_waker(Waker::noop());
            let _ = pin!(dials.race::<FakeLocalRuntime, (), _>(
                &mut active,
                budget,
                None,
                |_| {},
                |_, _| std::future::ready(Ok(())),
                |_, _, _| {},
            ))
            .as_mut()
            .poll(&mut cx);
        });
        #[cfg(all(feature = "http3", feature = "rustls"))]
        assert_clock_mismatch_panic(|| {
            let budget = crate::client::AttemptTimeouts::for_runtime::<TestRuntime>(None, None)
                .start_connection()
                .acquisition_deadline();
            let mut cx = Context::from_waker(Waker::noop());
            let _ = pin!(dials.race_quic::<TestRuntime, (), _>(
                &mut active,
                &[],
                || true,
                None,
                |_, _| std::future::ready(Ok(())),
                budget,
            ))
            .as_mut()
            .poll(&mut cx);
        });
    });
}

#[test]
fn for_runtime_pool_constructs_outside_fake_runtime_and_anchors_lazily() {
    let key = PoolKey::new(Scheme::HTTP, "lazy-anchor.example:80".parse().unwrap());

    // Constructing, cloning, and wiring pool handles must not call `R::now()`
    // before entering `FakeRuntime::enter` / `FakeLocalRuntime::enter`.
    let send_pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
        .with_max_idle_per_host(1)
        .with_idle_timeout(Duration::from_secs(10));
    let send_clone = send_pool.clone();
    let send_activity = send_pool.discovery_activity();
    let _send_pub = send_pool.member_publisher(&key.origin);

    let local_pool = ConnectionPool::<BoxBodyLocal>::for_runtime::<FakeLocalRuntime>()
        .with_max_idle_per_host(1)
        .with_idle_timeout(Duration::from_secs(10));
    let local_clone = local_pool.clone();

    #[cfg(debug_assertions)]
    {
        let err = catch_unwind(AssertUnwindSafe(|| {
            send_pool.ensure_reaper_local::<FakeLocalRuntime>();
        }))
        .expect_err("mismatched runtime must panic before lazy clock anchoring");
        let msg = err
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| err.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("<non-string>");
        assert!(
            msg.contains("MonoClock must match the driving RuntimeCompletion"),
            "unexpected panic payload: {msg}"
        );
        assert!(!send_pool.is_reaper_spawned());
    }

    // Weak handles from a dropped, never-anchored pool must short-circuit
    // cleanly outside any runtime context without forcing lazy clock init.
    let dropped_pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>();
    let dropped_activity = dropped_pool.discovery_activity();
    let dropped_pub = dropped_pool.member_publisher(&key.origin);
    drop(dropped_pool);
    assert!(!dropped_activity(&key.origin, MonoTime::ZERO));
    let dummy_member = crate::endpoint_discovery::membership::Member {
        address: "127.0.0.1:80".parse().unwrap(),
        generation: 1,
        sources: Default::default(),
    };
    dropped_pub
        .publish([(&dummy_member, Some(MonoTime::ZERO))].into_iter())
        .run();

    FakeRuntime::enter(|rt| {
        rt.advance(Duration::from_secs(5));
        send_pool.ensure_reaper::<FakeRuntime>();
        let t0 = send_pool.now();
        rt.advance(Duration::from_secs(2));
        assert_eq!(
            send_clone.now(),
            t0.plus(Duration::from_secs(2)),
            "cloned pool must share one lazily anchored Timeline"
        );
        let (sender, _driver) = rt
            .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                PendingIo,
            )))
            .unwrap();
        send_pool.checkin(
            key.clone(),
            PooledConnection::new_h1(sender).with_created_at(send_clone.now()),
        );
        rt.run_until_stalled();
        assert!(send_activity(&key.origin, send_pool.now()));

        rt.advance_and_drive(Duration::from_secs(10));
        assert!(!send_activity(&key.origin, send_pool.now()));
        assert_eq!(send_clone.snapshot().idle_timeout_evictions, 1);
        drop(send_clone);
        drop(send_pool);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
    });

    FakeLocalRuntime::enter(|rt| {
        rt.advance(Duration::from_secs(3));
        local_pool.ensure_reaper_local::<FakeLocalRuntime>();
        let t0 = local_pool.now();
        rt.advance(Duration::from_secs(2));
        assert_eq!(
            local_clone.now(),
            t0.plus(Duration::from_secs(2)),
            "cloned local pool must share one lazily anchored Timeline"
        );
        let (sender, _driver) = rt
            .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                PendingIo,
            )))
            .unwrap();
        local_pool.checkin(
            key.clone(),
            PooledConnection::new_h1(sender).with_created_at(local_clone.now()),
        );
        rt.run_until_stalled();
        rt.advance_and_drive(Duration::from_secs(10));
        assert_eq!(local_clone.snapshot().idle_timeout_evictions, 1);
        drop(local_clone);
        drop(local_pool);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
    });
}

#[test]
fn reconcile_multiplex_cache_preserves_idle_reconcile_on_busy_wake_and_pre_checkin() {
    FakeRuntime::enter(|rt| {
        // 1. Busy wake (`2 -> 1` while `max_active_streams == 2`): `reconcile_multiplex_cache`
        //    runs with `idle_end == None` and MUST NOT clear `reconcile_on_idle`, both
        //    with and without an unrelated connection arming `next_expiry`.
        for with_unrelated_h1 in [false, true] {
            let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
                .with_max_idle_per_host(2)
                .with_idle_timeout(Duration::from_secs(10))
                .with_max_active_streams_per_connection(NonZeroUsize::new(2));
            pool.ensure_reaper::<FakeRuntime>();

            if with_unrelated_h1 {
                let h1_key = PoolKey::new(Scheme::HTTP, "unrelated-h1.example:80".parse().unwrap());
                let (h1_sender, _h1_driver) = rt
                    .block_on(hyper::client::conn::http1::handshake(HyperIo::new(
                        PendingIo,
                    )))
                    .unwrap();
                pool.checkin(
                    h1_key,
                    PooledConnection::new_h1(h1_sender).with_created_at(pool.now()),
                );
            }

            let h2_key = PoolKey::with_hint(
                Scheme::HTTPS,
                "busy-wake-h2.example:443".parse().unwrap(),
                ProtocolHint::Http2,
            );
            let (h2_conn, _h2_driver) =
                crate::h2_transport::handshake::<FakeRuntime, _, H2Body<BoxBodySend>>(
                    PendingIo, None,
                );
            let mut h2_pooled = PooledConnection::new_h2(h2_conn).with_created_at(pool.now());
            h2_pooled.task_group = Some(crate::runtime::task_group::TaskGroup::default());
            let notify = pool.track_exchanges(&h2_key, &mut h2_pooled, true);
            let budget = h2_pooled.exchange_budget.clone().unwrap();
            let first = h2_pooled.take_active_stream_permit();
            let second = budget
                .reserve(None)
                .ok()
                .expect("second stream within cap 2");
            pool.checkin(h2_key.clone(), h2_pooled);
            FakeRuntime::spawn_send(notify);
            rt.run_until_stalled();

            // Dropping `second` (`2 -> 1`) wakes `track_exchanges` because `was_full && charged < limit`.
            // `reconcile_multiplex_cache` runs while busy (`idle_end == None`) and MUST keep
            // `reconcile_on_idle` armed even when an unrelated H1 has set `next_expiry`.
            rt.advance_and_drive(Duration::from_secs(3));
            drop(second);
            rt.run_until_stalled();
            assert!(
                budget.reconcile_on_idle(),
                "busy wake (2 -> 1) must preserve reconcile_on_idle (with_unrelated_h1={with_unrelated_h1})"
            );

            // Dropping `first` (`1 -> 0`) at t=6s MUST still wake `track_exchanges` and
            // schedule the H2 idle expiry for t=16s.
            rt.advance_and_drive(Duration::from_secs(3));
            drop(first);
            rt.run_until_stalled();
            if !with_unrelated_h1 {
                assert_eq!(
                    pool.inner.lock().unwrap().next_expiry,
                    Some(pool.now().plus(Duration::from_secs(10))),
                    "1 -> 0 transition must schedule H2 idle expiry after busy wake"
                );
                assert_eq!(rt.pending_timers(), 1);
                assert!(!budget.reconcile_on_idle());
            }

            // With an unrelated H1 due at t=10s, advance to t=10s first so the
            // reaper records `last_sweep = 10s` (batched next sweep at t=20s).
            if with_unrelated_h1 {
                rt.advance_and_drive(Duration::from_secs(4)); // t=10s: H1 swept, H2 still cached
                assert_eq!(pool.snapshot().idle_timeout_evictions, 1);
                rt.advance_and_drive(Duration::from_secs(5)); // t=15s: 9s idle
            } else {
                rt.advance_and_drive(Duration::from_secs(9)); // t=15s: 9s idle
            }
            assert!(
                pool.inner
                    .lock()
                    .unwrap()
                    .physical
                    .lock()
                    .cached
                    .contains_key(&h2_key),
                "H2 connection should remain cached at 9s idle (with_unrelated_h1={with_unrelated_h1})"
            );

            // Without H1, reaper evicts H2 at exact t=16s (+1s); with H1 swept
            // at t=10s, sweep batching aligns the next sweep to t=20s (+5s).
            let remaining = if with_unrelated_h1 {
                Duration::from_secs(5)
            } else {
                Duration::from_secs(1)
            };
            rt.advance_and_drive(remaining);
            let expected_evictions = if with_unrelated_h1 { 2 } else { 1 };
            assert!(
                !pool
                    .inner
                    .lock()
                    .unwrap()
                    .physical
                    .lock()
                    .cached
                    .contains_key(&h2_key),
                "reaper itself (not lazy checkout) must evict H2 after idle timeout (with_unrelated_h1={with_unrelated_h1})"
            );
            assert_eq!(pool.snapshot().idle_timeout_evictions, expected_evictions);
            assert!(pool.checkout(&h2_key).is_none());

            drop(pool);
            rt.run_until_stalled();
            assert_eq!(rt.pending_timers(), 0);
        }

        // 2. Pre-checkin wake (`!present_in_cache`): `reconcile_multiplex_cache` must
        //    neither arm a phantom `next_expiry` nor clear `reconcile_on_idle`, so once
        //    checked in busy and later idled, the reaper still evicts it on schedule.
        let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FakeRuntime>()
            .with_max_idle_per_host(2)
            .with_idle_timeout(Duration::from_secs(10))
            .with_max_active_streams_per_connection(NonZeroUsize::new(2));
        pool.ensure_reaper::<FakeRuntime>();

        let h2_key = PoolKey::with_hint(
            Scheme::HTTPS,
            "pre-checkin-h2.example:443".parse().unwrap(),
            ProtocolHint::Http2,
        );
        let (h2_conn, _h2_driver) =
            crate::h2_transport::handshake::<FakeRuntime, _, H2Body<BoxBodySend>>(PendingIo, None);
        let mut h2_pooled = PooledConnection::new_h2(h2_conn).with_created_at(pool.now());
        h2_pooled.task_group = Some(crate::runtime::task_group::TaskGroup::default());
        let notify = pool.track_exchanges(&h2_key, &mut h2_pooled, true);
        let budget = h2_pooled.exchange_budget.clone().unwrap();
        let first = h2_pooled.take_active_stream_permit();
        FakeRuntime::spawn_send(notify);
        rt.run_until_stalled();

        // Transition `1 -> 0` BEFORE `checkin`: watcher runs `reconcile_multiplex_cache`
        // while `!present_in_cache`. Must NOT set `next_expiry` or arm a reaper timer.
        drop(first);
        rt.run_until_stalled();
        assert_eq!(
            pool.inner.lock().unwrap().next_expiry,
            None,
            "absent-from-cache reconcile must not arm a phantom next_expiry"
        );
        assert_eq!(rt.pending_timers(), 0);

        // Now mark busy again, check in while busy (`next_expiry` still None), then drop
        // to idle: `reconcile_on_idle` must still be armed so the reaper evicts after 10s.
        let busy_permit = budget
            .reserve(None)
            .ok()
            .expect("reserve stream before checkin");
        pool.checkin(h2_key.clone(), h2_pooled);
        rt.run_until_stalled();
        assert_eq!(pool.inner.lock().unwrap().next_expiry, None);
        assert_eq!(rt.pending_timers(), 0);

        drop(busy_permit);
        rt.run_until_stalled();
        assert_eq!(
            pool.inner.lock().unwrap().next_expiry,
            Some(pool.now().plus(Duration::from_secs(10)))
        );
        assert_eq!(rt.pending_timers(), 1);

        rt.advance_and_drive(Duration::from_secs(10));
        assert_eq!(pool.snapshot().idle_timeout_evictions, 1);
        assert!(pool.checkout(&h2_key).is_none());

        drop(pool);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
    });
}
