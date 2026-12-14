use std::pin::Pin;
use std::sync::mpsc;
use std::task::Context;
use std::time::Instant;

use futures_util::FutureExt;
use smol::block_on;

use super::super::tests::wake_signal;
use super::*;

const WAIT: Duration = Duration::from_secs(2);

fn stalled(pool: &Arc<Pool>, client: &Arc<Client>, host: &str, port: u16) -> mpsc::Sender<()> {
    let (started, ready) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let lookup = pool.lookup(
        Some(client.clone()),
        host.into(),
        port,
        None,
        move |_, _| {
            started.send(()).unwrap();
            gate.recv_timeout(WAIT).unwrap();
            Ok(Vec::new())
        },
    );
    let mut lookup = Box::pin(lookup);
    assert!(lookup.as_mut().now_or_never().is_none());
    ready.recv_timeout(WAIT).unwrap();
    // The receiver goes away while the worker is still in the OS call.
    drop(lookup);
    release
}

fn successful(_: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
}

fn park<F: Future>(future: Pin<&mut F>) -> mpsc::Receiver<()> {
    let (waker, wakes) = wake_signal();
    assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
    wakes
}

#[test]
fn unrelated_completions_leave_client_and_name_waiters_asleep() {
    let pool = Arc::new(Pool::new(3, 2, WAIT));
    let client = Arc::new(Client::default());
    let other = Arc::new(Client::default());
    let first = stalled(&pool, &client, "first.test", 443);
    let second = stalled(&pool, &client, "second.test", 443);
    let (waker, wakes) = wake_signal();
    let mut cx = Context::from_waker(&waker);
    let mut waiting: Vec<_> = (0..256)
        .map(|i| {
            Box::pin(pool.lookup(
                Some(client.clone()),
                format!("next-{i}.test"),
                443,
                None,
                successful,
            ))
        })
        .collect();
    let mut same = Box::pin(pool.lookup(
        Some(client.clone()),
        "FIRST.test".into(),
        443,
        None,
        successful,
    ));
    let name_wakes = park(same.as_mut());
    for _ in 0..10 {
        for lookup in &mut waiting {
            assert!(lookup.as_mut().poll(&mut cx).is_pending());
        }
        block_on(pool.lookup(
            Some(other.clone()),
            "other.test".into(),
            443,
            None,
            successful,
        ))
        .unwrap();
    }
    assert_eq!(wakes.try_iter().count(), 0);
    second.send(()).unwrap();
    wakes.recv_timeout(WAIT).unwrap();
    // One free client slot can admit only one of the distinct names.
    assert!(name_wakes.try_recv().is_err());
    assert!(wakes.try_recv().is_err());
    drop(waiting);
    first.send(()).unwrap();
    name_wakes.recv_timeout(WAIT).unwrap();
    block_on(same).unwrap();
}

#[test]
fn cancelling_a_notified_waiter_passes_on_the_free_slot() {
    let pool = Arc::new(Pool::new(1, 1, WAIT));
    let release = stalled(&pool, &Arc::default(), "busy.test", 80);
    let mut cancelled = Box::pin(pool.lookup(None, "first.test".into(), 80, None, successful));
    let mut survivor = Box::pin(pool.lookup(None, "second.test".into(), 80, None, successful));
    let first = park(cancelled.as_mut());
    let second = park(survivor.as_mut());
    release.send(()).unwrap();
    first.recv_timeout(WAIT).unwrap();
    assert!(second.try_recv().is_err());
    drop(cancelled);
    second.recv_timeout(WAIT).unwrap();
    block_on(survivor).unwrap();
}

#[test]
fn a_name_that_became_busy_after_wake_does_not_strand_another_waiter() {
    let pool = Arc::new(Pool::new(2, 2, WAIT));
    let a = stalled(&pool, &Arc::default(), "a.test", 80);
    let b = stalled(&pool, &Arc::default(), "b.test", 80);
    let client = Arc::new(Client::default());
    let (release, gate) = mpsc::channel();
    let mut first = Box::pin(pool.lookup(
        Some(client.clone()),
        "same.test".into(),
        80,
        None,
        move |host, port| {
            gate.recv_timeout(WAIT).unwrap();
            successful(host, port)
        },
    ));
    let mut same = Box::pin(pool.lookup(Some(client), "same.test".into(), 80, None, successful));
    let mut other = Box::pin(pool.lookup(None, "other.test".into(), 80, None, successful));
    let first_wake = park(first.as_mut());
    let same_wake = park(same.as_mut());
    let other_wake = park(other.as_mut());

    // Both slots open before either future polls again.
    a.send(()).unwrap();
    b.send(()).unwrap();
    first_wake.recv_timeout(WAIT).unwrap();
    same_wake.recv_timeout(WAIT).unwrap();
    assert!(other_wake.try_recv().is_err());
    assert!(first.as_mut().now_or_never().is_none());
    let retry = park(same.as_mut());
    other_wake.recv_timeout(WAIT).unwrap();
    block_on(other).unwrap();
    assert!(retry.try_recv().is_err());
    release.send(()).unwrap();
    block_on(first).unwrap();
    retry.recv_timeout(WAIT).unwrap();
    block_on(same).unwrap();
}

#[test]
fn active_calls_own_capacity_after_cancellation() {
    let pool = Arc::new(Pool::new(3, 2, WAIT));
    let a = Arc::new(Client::default());
    let b = Arc::new(Client::default());
    let first = stalled(&pool, &a, "first.test", 443);
    let second = stalled(&pool, &a, "second.test", 443);
    let mut next =
        Box::pin(pool.lookup(Some(a.clone()), "next.test".into(), 443, None, successful));
    assert!(next.as_mut().now_or_never().is_none());
    // A different client can still use the same name.
    let third = stalled(&pool, &b, "first.test", 443);
    let mut independent = Box::pin(pool.lookup(None, "direct.test".into(), 443, None, successful));
    assert!(independent.as_mut().now_or_never().is_none());
    assert_eq!(pool.state.lock().workers, 3);
    third.send(()).unwrap();
    block_on(independent).unwrap();
    assert!(next.as_mut().now_or_never().is_none());
    second.send(()).unwrap();
    block_on(next).unwrap();
    first.send(()).unwrap();
}

#[test]
fn same_service_stays_busy_but_another_port_can_progress() {
    let pool = Arc::new(Pool::new(3, 2, WAIT));
    let client = Arc::new(Client::default());
    let release = stalled(&pool, &client, "EXAMPLE.test", 443);
    let lookup = |port| {
        pool.lookup(
            Some(client.clone()),
            "example.test".into(),
            port,
            None,
            successful,
        )
    };
    let mut retry = Box::pin(lookup(443));
    assert!(retry.as_mut().now_or_never().is_none());
    assert_eq!(block_on(lookup(8443)).unwrap()[0].port(), 8443);
    assert!(retry.as_mut().now_or_never().is_none());
    release.send(()).unwrap();
    assert_eq!(block_on(retry).unwrap()[0].port(), 443);
}

#[test]
fn cancelling_a_waiter_never_submits_it() {
    let pool = Arc::new(Pool::new(1, 1, WAIT));
    let release = stalled(&pool, &Arc::default(), "busy.test", 80);
    let (started, observed) = mpsc::channel();
    let cancelled = pool.lookup(None, "cancelled.test".into(), 80, None, move |_, _| {
        started.send(()).unwrap();
        Ok(Vec::new())
    });
    assert!(cancelled.now_or_never().is_none());
    assert_eq!(observed.try_recv(), Err(mpsc::TryRecvError::Disconnected));
    release.send(()).unwrap();
    block_on(pool.lookup(None, "after.test".into(), 80, None, successful)).unwrap();
}

#[test]
fn workers_start_on_demand_and_retire_after_idle() {
    let pool = Arc::new(Pool::new(1, 1, Duration::from_millis(10)));
    let lookup = || pool.lookup(None, "wait.test".into(), 80, None, successful);
    drop(lookup());
    assert_eq!(pool.state.lock().workers, 0);
    block_on(lookup()).unwrap();
    let deadline = Instant::now() + WAIT;
    while pool.state.lock().workers != 0 {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }
    block_on(lookup()).unwrap();
}

#[test]
fn lookup_errors_and_unwinding_do_not_strand_the_worker() {
    let pool = Arc::new(Pool::new(1, 1, WAIT));
    let failure = pool.lookup(None, "failure.test".into(), 80, None, |_, _| {
        Err(io::Error::from_raw_os_error(42))
    });
    assert_eq!(block_on(failure).unwrap_err().raw_os_error(), Some(42));
    let panicking = pool.lookup(None, "panic.test".into(), 80, None, |_, _| panic!("lookup"));
    assert!(block_on(panicking).is_err());
    block_on(pool.lookup(None, "next.test".into(), 80, None, successful)).unwrap();
}
