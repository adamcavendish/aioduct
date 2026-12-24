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
