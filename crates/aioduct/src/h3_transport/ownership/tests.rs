#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Barrier, mpsc};
use std::task::Wake;

use super::*;

struct TestFuture {
    poll: Box<dyn FnMut() -> Poll<u32> + Send>,
    drop: Option<Box<dyn FnOnce() + Send>>,
}

impl Future for TestFuture {
    type Output = u32;
    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u32> {
        (self.poll)()
    }
}

impl Drop for TestFuture {
    fn drop(&mut self) {
        if let Some(drop) = self.drop.take() {
            drop();
        }
    }
}

fn future(poll: impl FnMut() -> Poll<u32> + Send + 'static) -> (TestFuture, Arc<AtomicUsize>) {
    let drops = Arc::new(AtomicUsize::new(0));
    let count = drops.clone();
    (
        TestFuture {
            poll: Box::new(poll),
            drop: Some(Box::new(move || {
                count.fetch_add(1, Ordering::SeqCst);
            })),
        },
        drops,
    )
}

fn cause() -> Cause {
    super::super::lifecycle::driver_lost()
}

fn poll<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    Pin::new(future).poll(&mut Context::from_waker(Waker::noop()))
}

fn assert_closed<F: Future + Send>(opening: &mut Opening<F>) {
    let Poll::Ready(Err(error)) = poll(opening) else {
        panic!("missing close cause")
    };
    assert!(error.to_string().contains("driver stopped"), "{error}");
}

#[test]
fn close_disposes_unpolled_future_and_retained_wrapper_keeps_only_cause() {
    let owners = RequestOwners::default();
    let (future, drops) = future(|| panic!("must never poll after close"));
    let mut opening = owners.opening(future);
    assert_eq!(owners.active(), 1);
    owners.close(cause());
    owners.close(cause());
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(owners.active(), 0);
    assert_closed(&mut opening);
}

#[test]
fn late_registration_drops_before_return_without_polling() {
    let owners = RequestOwners::default();
    owners.close(cause());
    let observed = owners.clone();
    let future = TestFuture {
        poll: Box::new(|| panic!("late registration must not poll")),
        drop: Some(Box::new(move || assert_eq!(observed.active(), 1))),
    };
    let mut opening = owners.opening(future);
    assert_eq!(owners.active(), 0);
    assert_closed(&mut opening);
}

#[derive(Default)]
struct WakeCount(AtomicUsize);
impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn close_wakes_parked_opening_and_disposes_without_resuming_caller() {
    let owners = RequestOwners::default();
    let (future, drops) = future(|| Poll::Pending);
    let mut opening = owners.opening(future);
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    assert!(
        Pin::new(&mut opening)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    owners.close(cause());
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(owners.active(), 0);
    assert_closed(&mut opening);
}

#[test]
fn dropping_one_opening_does_not_cancel_a_sibling() {
    let owners = RequestOwners::default();
    let (first, drops) = future(|| Poll::Pending);
    let first = owners.opening(first);
    let (second, _) = future(|| Poll::Ready(17));
    let mut second = owners.opening(second);
    drop(first);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(owners.active(), 1);
    let Poll::Ready(Ok(result)) = poll(&mut second) else {
        panic!("sibling was cancelled")
    };
    assert_eq!(result.value, 17);
    // The result owns the handoff registration, not the caller's wrapper.
    drop(second);
    assert_eq!(owners.active(), 1);
    drop(result);
    assert_eq!(owners.active(), 0);
}

#[test]
fn disposal_registration_survives_a_blocked_reentrant_destructor() {
    let owners = RequestOwners::default();
    let (entered, waiting) = mpsc::channel();
    let barrier = Arc::new(Barrier::new(2));
    let release = barrier.clone();
    let observed = owners.clone();
    let mut opening = owners.opening(TestFuture {
        poll: Box::new(|| Poll::Pending),
        drop: Some(Box::new(move || {
            assert_eq!(observed.active(), 1);
            observed.close(cause());
            entered.send(()).unwrap();
            release.wait();
        })),
    });
    let closing = owners.clone();
    let thread = std::thread::spawn(move || closing.close(cause()));
    waiting.recv().unwrap();
    assert_eq!(owners.active(), 1);
    // A visible error is not proof that the destructor has returned.
    assert_closed(&mut opening);
    barrier.wait();
    thread.join().unwrap();
    assert_eq!(owners.active(), 0);
}

#[test]
fn close_racing_a_pending_poll_waits_for_its_owner_to_return() {
    close_during_poll(false);
}

#[test]
fn close_racing_a_ready_poll_keeps_the_response_handoff_registered() {
    close_during_poll(true);
}

fn close_during_poll(ready: bool) {
    let owners = RequestOwners::default();
    let (entered, waiting) = mpsc::channel();
    let barrier = Arc::new(Barrier::new(2));
    let release = barrier.clone();
    let (future, drops) = future(move || {
        entered.send(()).unwrap();
        release.wait();
        if ready {
            Poll::Ready(23)
        } else {
            Poll::Pending
        }
    });
    let mut opening = owners.opening(future);
    let thread = std::thread::spawn(move || poll(&mut opening));
    waiting.recv().unwrap();
    owners.close(cause());
    assert_eq!(owners.active(), 1);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    barrier.wait();
    let result = thread.join().unwrap();
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    if ready {
        let Poll::Ready(Ok(opened)) = result else {
            panic!("lost ready handoff")
        };
        assert_eq!(opened.value, 23);
        assert_eq!(owners.active(), 1);
        drop(opened);
    } else {
        assert!(matches!(result, Poll::Ready(Err(_))));
    }
    assert_eq!(owners.active(), 0);
}

#[test]
fn poll_unwind_disposes_owner_and_leaves_a_terminal_receipt() {
    let owners = RequestOwners::default();
    let (future, drops) = future(|| panic!("injected opening panic"));
    let mut opening = owners.opening(future);
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| poll(&mut opening))).is_err());
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(owners.active(), 0);
    assert_closed(&mut opening);
}
