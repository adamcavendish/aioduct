//! Driver-to-stream synchronization barrier (`ControlSync`) and lightweight
//! broadcast signal (`SignalEvent`) for HTTP/3 connection teardown and
//! coalesced `GOAWAY` observation (RFC 9114 §§5.2, 5.3).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Waker;

use event_listener::Event;

pub(in crate::h3_transport) struct SignalEvent {
    signalled: AtomicBool,
    notify: Event,
}

impl SignalEvent {
    pub(in crate::h3_transport) fn new() -> Self {
        Self {
            signalled: AtomicBool::new(false),
            notify: Event::new(),
        }
    }

    pub(in crate::h3_transport) fn signal(&self) {
        self.signalled.store(true, Ordering::Release);
        self.notify.notify(usize::MAX);
    }

    pub(in crate::h3_transport) async fn wait(&self) {
        loop {
            let listener = self.notify.listen();
            if self.signalled.load(Ordering::Acquire) {
                return;
            }
            listener.await;
        }
    }
}

#[derive(Clone, Default)]
pub(in crate::h3_transport) struct ControlSync(Arc<parking_lot::Mutex<ControlSyncState>>);

#[derive(Default)]
struct ControlSyncState {
    driver_waker: Option<Waker>,
    waiters: Vec<futures_channel::oneshot::Sender<()>>,
    finished: bool,
}

impl ControlSync {
    /// Wake `H3ClientDriver` and wait for one full `poll_drive` pass (or
    /// post-`outcome.finish` driver drop) so any buffered peer `GOAWAY` on
    /// the control stream and any terminal `lifecycle.cause()` are
    /// published before classifying a concurrent stream reset or close
    /// (RFC 9114 §§5.2, 5.3).
    pub(in crate::h3_transport) async fn sync(&self) {
        let (rx, waker) = {
            let mut state = self.0.lock();
            if state.finished {
                return;
            }
            state.waiters.retain(|tx| !tx.is_canceled());
            let (tx, rx) = futures_channel::oneshot::channel();
            state.waiters.push(tx);
            (rx, state.driver_waker.clone())
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        let _ = rx.await;
    }

    fn begin_poll(&self, waker: &Waker) -> Vec<futures_channel::oneshot::Sender<()>> {
        let new_waker = waker.clone();
        let (waiters, old_waker) = {
            let mut state = self.0.lock();
            if state.finished {
                (Vec::new(), Some(new_waker))
            } else {
                let old_waker = state.driver_waker.replace(new_waker);
                (std::mem::take(&mut state.waiters), old_waker)
            }
        };
        drop(old_waker);
        waiters
    }

    fn finish_pending_poll(
        &self,
        pre_waiters: Vec<futures_channel::oneshot::Sender<()>>,
        waker: &Waker,
    ) {
        for tx in pre_waiters {
            let _ = tx.send(());
        }
        let has_more = {
            let mut state = self.0.lock();
            state.waiters.retain(|tx| !tx.is_canceled());
            !state.waiters.is_empty()
        };
        if has_more {
            waker.wake_by_ref();
        }
    }

    /// Re-queue pre-poll waiters when a live poll hit its step cap and still
    /// has unread peer uni-stream work, waking the driver immediately so
    /// waiters do not observe stale control-stream state mid-drain.
    fn defer_more_work(
        &self,
        mut pre_waiters: Vec<futures_channel::oneshot::Sender<()>>,
        waker: &Waker,
    ) {
        let new_waker = waker.clone();
        let (finished, waiters_to_wake, old_waker) = {
            let mut state = self.0.lock();
            if state.finished {
                (true, pre_waiters, Some(new_waker))
            } else {
                let old_waker = state.driver_waker.replace(new_waker);
                state.waiters.retain(|tx| !tx.is_canceled());
                pre_waiters.retain(|tx| !tx.is_canceled());
                state.waiters.append(&mut pre_waiters);
                (false, Vec::new(), old_waker)
            }
        };
        drop(old_waker);
        if finished {
            for tx in waiters_to_wake {
                let _ = tx.send(());
            }
        } else {
            waker.wake_by_ref();
        }
    }

    /// Retain pre-poll waiters when `poll_drive` returns `Poll::Ready(_)` so
    /// `PreparedH3Connection::activate` publishes `lifecycle.cause()` via
    /// `outcome.finish(result)` before `H3ClientDriver::drop` calls
    /// [`Self::finish`] and wakes waiters.
    fn defer_until_finish(&self, mut pre_waiters: Vec<futures_channel::oneshot::Sender<()>>) {
        let (waiters_to_wake, old_waker) = {
            let mut state = self.0.lock();
            let old_waker = state.driver_waker.take();
            if state.finished {
                (pre_waiters, old_waker)
            } else {
                state.waiters.retain(|tx| !tx.is_canceled());
                pre_waiters.retain(|tx| !tx.is_canceled());
                state.waiters.append(&mut pre_waiters);
                (Vec::new(), old_waker)
            }
        };
        drop(old_waker);
        for tx in waiters_to_wake {
            let _ = tx.send(());
        }
    }

    pub(in crate::h3_transport) fn finish(&self) {
        let (waiters, old_waker) = {
            let mut state = self.0.lock();
            state.finished = true;
            (
                std::mem::take(&mut state.waiters),
                state.driver_waker.take(),
            )
        };
        drop(old_waker);
        for tx in waiters {
            let _ = tx.send(());
        }
    }
}

/// Ensures an unwinding `poll_drive` unblocks both pre-poll and mid-poll
/// `ControlSync` waiters even if the caller catches the panic without
/// dropping `H3ClientDriver`.
pub(super) struct ControlSyncPollGuard<'a> {
    sync: &'a ControlSync,
    pre_waiters: Vec<futures_channel::oneshot::Sender<()>>,
    armed: bool,
}

impl<'a> ControlSyncPollGuard<'a> {
    pub(super) fn new(sync: &'a ControlSync, waker: &Waker) -> Self {
        let pre_waiters = sync.begin_poll(waker);
        Self {
            sync,
            pre_waiters,
            armed: true,
        }
    }

    pub(super) fn complete_pending(mut self, waker: &Waker) {
        self.armed = false;
        let pre_waiters = std::mem::take(&mut self.pre_waiters);
        self.sync.finish_pending_poll(pre_waiters, waker);
    }

    pub(super) fn defer_more_work(mut self, waker: &Waker) {
        self.armed = false;
        let pre_waiters = std::mem::take(&mut self.pre_waiters);
        self.sync.defer_more_work(pre_waiters, waker);
    }

    pub(super) fn defer_until_driver_drop(mut self) {
        self.armed = false;
        let pre_waiters = std::mem::take(&mut self.pre_waiters);
        self.sync.defer_until_finish(pre_waiters);
    }
}

impl Drop for ControlSyncPollGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let pre_waiters = std::mem::take(&mut self.pre_waiters);
            drop(pre_waiters);
            self.sync.finish();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake, Waker};

    use super::{ControlSync, ControlSyncPollGuard};

    #[derive(Default)]
    struct CountingWaker(AtomicUsize);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn control_sync_wakes_driver_handles_mid_poll_waiters_and_defer_on_ready() {
        let sync = ControlSync::default();
        let driver_counter = Arc::new(CountingWaker::default());
        let driver_waker = Waker::from(Arc::clone(&driver_counter));
        let noop = Waker::noop();
        let mut waiter_cx = Context::from_waker(noop);

        // Waiter registered before driver's first poll resolves on first complete_pending.
        let mut pre = pin!(sync.sync());
        assert!(pre.as_mut().poll(&mut waiter_cx).is_pending());
        let guard = ControlSyncPollGuard::new(&sync, &driver_waker);

        // A waiter arriving mid-poll must re-wake the driver on complete_pending.
        let mut mid = pin!(sync.sync());
        assert!(mid.as_mut().poll(&mut waiter_cx).is_pending());
        let wakes_before = driver_counter.0.load(Ordering::SeqCst);
        guard.complete_pending(&driver_waker);
        assert!(pre.as_mut().poll(&mut waiter_cx).is_ready());
        assert!(mid.as_mut().poll(&mut waiter_cx).is_pending());
        assert!(driver_counter.0.load(Ordering::SeqCst) > wakes_before);

        // On terminal poll (`defer_until_driver_drop`), waiters stay parked
        // until `finish()` runs (after `outcome.finish` publishes `lifecycle.cause()`).
        let guard2 = ControlSyncPollGuard::new(&sync, &driver_waker);
        guard2.defer_until_driver_drop();
        assert!(mid.as_mut().poll(&mut waiter_cx).is_pending());
        sync.finish();
        assert!(mid.as_mut().poll(&mut waiter_cx).is_ready());

        // Subsequent sync calls after `finish()` resolve immediately.
        let mut late = pin!(sync.sync());
        assert!(late.as_mut().poll(&mut waiter_cx).is_ready());
    }

    #[test]
    fn control_sync_poll_guard_unblocks_pre_and_mid_waiters_on_unwind() {
        let sync = ControlSync::default();
        let driver_waker = Waker::noop().clone();
        let mut waiter_cx = Context::from_waker(Waker::noop());

        let mut pre = pin!(sync.sync());
        assert!(pre.as_mut().poll(&mut waiter_cx).is_pending());

        let mut mid = pin!(sync.sync());
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = ControlSyncPollGuard::new(&sync, &driver_waker);
            assert!(mid.as_mut().poll(&mut waiter_cx).is_pending());
            panic!("simulated unwind inside poll_inner");
        }));
        assert!(panicked.is_err());
        assert!(pre.as_mut().poll(&mut waiter_cx).is_ready());
        assert!(mid.as_mut().poll(&mut waiter_cx).is_ready());
    }

    #[test]
    fn control_sync_defer_more_work_parks_waiters_and_rewakes_driver() {
        let sync = ControlSync::default();
        let driver_counter = Arc::new(CountingWaker::default());
        let driver_waker = Waker::from(Arc::clone(&driver_counter));
        let mut waiter_cx = Context::from_waker(Waker::noop());

        let mut pre = pin!(sync.sync());
        assert!(pre.as_mut().poll(&mut waiter_cx).is_pending());

        // Cancelled waiter is pruned cleanly and must not trigger spurious wakeups.
        {
            let mut cancelled = pin!(sync.sync());
            assert!(cancelled.as_mut().poll(&mut waiter_cx).is_pending());
        }

        // Bounded poll with more uni work remaining must keep live waiters
        // parked and wake the driver to continue draining.
        let wakes_before = driver_counter.0.load(Ordering::SeqCst);
        let guard = ControlSyncPollGuard::new(&sync, &driver_waker);
        guard.defer_more_work(&driver_waker);
        assert!(pre.as_mut().poll(&mut waiter_cx).is_pending());
        assert!(driver_counter.0.load(Ordering::SeqCst) > wakes_before);

        // Once the follow-up poll finishes draining (`complete_pending`),
        // waiters wake cleanly.
        let guard2 = ControlSyncPollGuard::new(&sync, &driver_waker);
        guard2.complete_pending(&driver_waker);
        assert!(pre.as_mut().poll(&mut waiter_cx).is_ready());

        // If `finish()` races before `defer_more_work` / `defer_until_driver_drop`,
        // pre-poll waiters wake immediately and empty-waiter `defer_more_work`
        // does NOT spuriously wake the driver.
        let sync2 = ControlSync::default();
        let mut pre2 = pin!(sync2.sync());
        assert!(pre2.as_mut().poll(&mut waiter_cx).is_pending());
        let guard3 = ControlSyncPollGuard::new(&sync2, &driver_waker);
        sync2.finish();
        guard3.defer_more_work(&driver_waker);
        assert!(pre2.as_mut().poll(&mut waiter_cx).is_ready());

        let wakes_after_finish = driver_counter.0.load(Ordering::SeqCst);
        let guard4 = ControlSyncPollGuard::new(&sync2, &driver_waker);
        guard4.defer_more_work(&driver_waker);
        assert_eq!(driver_counter.0.load(Ordering::SeqCst), wakes_after_finish);

        let sync3 = ControlSync::default();
        let mut pre3 = pin!(sync3.sync());
        assert!(pre3.as_mut().poll(&mut waiter_cx).is_pending());
        let guard5 = ControlSyncPollGuard::new(&sync3, &driver_waker);
        sync3.finish();
        guard5.defer_until_driver_drop();
        assert!(pre3.as_mut().poll(&mut waiter_cx).is_ready());
    }
}
