use std::future::Future;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use super::*;
use crate::core::time::MonoTime;
use crate::runtime::RuntimeCompletion;
use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};
use crate::runtime::time::MonoClock;

#[test]
fn retained_wait_cannot_hold_a_ready_socket_after_revocation() {
    let (ticket, receipt) = DialTicket::new();
    let control = ticket.control().clone();
    let (task, wait) = supervise(ticket, |lifetime| async move {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        super::super::tcp_transport::TcpTransport::connected(Ok(listener), lifetime)
    });
    let mut task = std::pin::pin!(task);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(task.as_mut().poll(&mut cx).is_pending());
    let mut receipt = std::pin::pin!(receipt.disposed());
    assert!(receipt.as_mut().poll(&mut cx).is_pending());
    control.close();
    assert!(task.as_mut().poll(&mut cx).is_ready());
    assert!(matches!(
        receipt.as_mut().poll(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(
        matches!(std::pin::pin!(wait).poll(&mut cx), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted)
    );
}

#[test]
fn cancellation_distinguishes_revocation_from_an_invocation_before_its_first_poll_returns() {
    let (unused, _receipt) = DialTicket::new();
    let revoked = unused.control().clone();
    revoked.close();
    assert!(unused.start().is_err());
    assert!(!revoked.was_invoked());

    let (ticket, _receipt) = DialTicket::new();
    let running = ticket.control().clone();
    let (lifetime, returned) = ticket.start().unwrap();
    running.close();
    assert!(running.was_invoked());
    lifetime.finish(Ok(()));
    returned.send(()).unwrap();
}

#[test]
fn close_is_sticky_across_cancelled_and_repeated_waits() {
    let (ticket, receipt) = DialTicket::new();
    let control = ticket.control().clone();
    let (mut lifetime, returned) = ticket.start().unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        std::pin::pin!(lifetime.close_requested())
            .poll(&mut cx)
            .is_pending()
    );
    control.close();
    for _ in 0..2 {
        assert!(
            std::pin::pin!(lifetime.close_requested())
                .poll(&mut cx)
                .is_ready()
        );
    }
    lifetime.finish(Ok(()));
    let mut receipt = std::pin::pin!(receipt.disposed());
    assert!(
        receipt.as_mut().poll(&mut cx).is_pending(),
        "connector is still running"
    );
    returned.send(()).unwrap();
    assert!(matches!(
        receipt.as_mut().poll(&mut cx),
        Poll::Ready(Ok(()))
    ));
}

fn assert_socket_setup_defers_both_clocks<R: RuntimeCompletion>(
    rt: &crate::runtime::fake::FakeHandle,
) {
    let clock = MonoClock::for_runtime::<R>();
    let (ticket, _receipt) = DialTicket::new();
    let (mut start, mut stagger) = AttemptStart::channel_for(clock);
    let mut fallback = start.fallback_clock().unwrap();
    let tcp = start.track_tcp().unwrap();
    let (ready, setup) = oneshot::channel();
    let (done, connect) = oneshot::channel();
    let (task, _wait) = supervise(ticket.with_start(start), |lifetime| async move {
        let control = lifetime.defer_start();
        setup.await.unwrap();
        control.begin_connect()?.observe(connect).await.unwrap();
        lifetime.finish(Ok(()));
        Err::<(), _>(io::ErrorKind::ConnectionRefused.into())
    });
    let mut task = std::pin::pin!(task);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(task.as_mut().poll(&mut cx).is_pending());
    assert_eq!(stagger.try_recv().unwrap(), None);
    assert_eq!(fallback.try_recv().unwrap(), None);
    rt.advance(Duration::from_millis(15));
    ready.send(()).unwrap();
    assert!(task.as_mut().poll(&mut cx).is_pending());
    let at = stagger.try_recv().unwrap().unwrap();
    assert_eq!(at, MonoTime::ZERO.plus(Duration::from_millis(15)));
    assert_eq!(fallback.try_recv().unwrap(), Some(at));
    let cutoff = at.plus(crate::happy_eyeballs::HAPPY_EYEBALLS_DELAY);
    assert!(!tcp.stalled_at(cutoff.minus(Duration::from_nanos(1))));
    assert!(tcp.stalled_at(cutoff));
    rt.advance(Duration::from_millis(5));
    done.send(()).unwrap();
    assert!(task.as_mut().poll(&mut cx).is_ready());
    let end = clock.now();
    assert_eq!(end, MonoTime::ZERO.plus(Duration::from_millis(20)));
    assert!(tcp.pending_at(end.minus(Duration::from_nanos(1))));
    assert!(!tcp.pending_at(end));
    assert!(!tcp.stalled_at(end));
    assert!(!tcp.stalled_at(end.plus(crate::happy_eyeballs::HAPPY_EYEBALLS_DELAY)));
}

#[test]
fn socket_setup_can_defer_both_clocks_until_connect() {
    FakeRuntime::enter(assert_socket_setup_defers_both_clocks::<FakeRuntime>);
    FakeLocalRuntime::enter(assert_socket_setup_defers_both_clocks::<FakeLocalRuntime>);
}

fn assert_revocation_during_socket_setup_unblocks_race<R: RuntimeCompletion>(
    _rt: &crate::runtime::fake::FakeHandle,
) {
    let clock = MonoClock::for_runtime::<R>();
    let (ticket, receipt) = DialTicket::new();
    let (mut start, mut stagger) = AttemptStart::channel_for(clock);
    let mut fallback = start.fallback_clock().unwrap();
    let (lifetime, returned) = ticket.with_start(start).start().unwrap();
    let native = lifetime.defer_start();
    let mut receipt = std::pin::pin!(receipt.disposed());
    let mut cx = Context::from_waker(Waker::noop());
    native.close();
    assert!(stagger.try_recv().is_err());
    assert!(fallback.try_recv().is_err());
    assert!(matches!(native.begin_connect(), Err(err) if err.kind() == io::ErrorKind::Interrupted));
    assert!(receipt.as_mut().poll(&mut cx).is_pending());
    lifetime.finish(Ok(()));
    assert!(receipt.as_mut().poll(&mut cx).is_pending());
    returned.send(()).unwrap();
    assert!(matches!(
        receipt.as_mut().poll(&mut cx),
        Poll::Ready(Ok(()))
    ));
}

#[test]
fn revocation_during_socket_setup_unblocks_the_race_before_disposal() {
    FakeRuntime::enter(assert_revocation_during_socket_setup_unblocks_race::<FakeRuntime>);
    FakeLocalRuntime::enter(
        assert_revocation_during_socket_setup_unblocks_race::<FakeLocalRuntime>,
    );
}
