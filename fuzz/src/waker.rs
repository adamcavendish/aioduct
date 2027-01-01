//! Minimal waker and bounded future-polling helpers for fuzz targets.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

/// Returns a waker that performs no scheduling action.
#[must_use]
pub fn noop_waker() -> Waker {
    Waker::noop().clone()
}

/// Returns a waker paired with a relaxed counter incremented on every wake.
#[must_use]
pub fn counting_waker() -> (Waker, Arc<AtomicUsize>) {
    struct SharedWake {
        count: Arc<AtomicUsize>,
    }

    impl Wake for SharedWake {
        fn wake(self: Arc<Self>) {
            self.count.fetch_add(1, Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.count.fetch_add(1, Ordering::Relaxed);
        }
    }

    let count = Arc::new(AtomicUsize::new(0));
    let waker = Waker::from(Arc::new(SharedWake {
        count: Arc::clone(&count),
    }));
    (waker, count)
}

/// Polls a pinned future once using a no-op waker.
pub fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    future.poll(&mut cx)
}

/// Polls a pinned future up to `max_polls` times, returning `None` if it stays pending.
pub fn poll_bounded<F: Future>(mut future: Pin<&mut F>, max_polls: usize) -> Option<F::Output> {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    for _ in 0..max_polls {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return Some(output);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future;
    use std::pin::pin;

    #[test]
    fn counting_waker_tracks_wakes() {
        let (waker, count) = counting_waker();
        waker.wake_by_ref();
        waker.wake();
        assert_eq!(count.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn poll_helpers_handle_ready_and_pending() {
        assert_eq!(poll_once(pin!(future::ready(7))), Poll::Ready(7));
        assert_eq!(poll_bounded(pin!(future::ready(9)), 4), Some(9));
        assert_eq!(poll_bounded(pin!(future::pending::<u8>()), 3), None);
    }
}
