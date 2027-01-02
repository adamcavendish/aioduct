use super::*;
use std::future::{pending, ready};
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Waker;

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod hyper;

struct Dropped(Arc<AtomicUsize>);
impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn cancellation_waits_for_the_future_destructor() {
    struct DelayedDrop {
        entered: std::sync::mpsc::Sender<()>,
        proceed: Arc<std::sync::Barrier>,
        disposed: Arc<AtomicUsize>,
    }
    impl Drop for DelayedDrop {
        fn drop(&mut self) {
            self.entered.send(()).unwrap();
            self.proceed.wait();
            self.disposed.fetch_add(1, Ordering::SeqCst);
        }
    }
    let group = TaskGroup::default();
    let (entered, wait_for_drop) = std::sync::mpsc::channel();
    let proceed = Arc::new(std::sync::Barrier::new(2));
    let disposed = Arc::new(AtomicUsize::new(0));
    let payload = DelayedDrop {
        entered,
        proceed: proceed.clone(),
        disposed: disposed.clone(),
    };
    let task = group
        .track(async move {
            let _payload = payload;
            pending::<()>().await;
        })
        .unwrap();
    let mut drained = pin!(group.drained());
    assert!(poll_once(drained.as_mut()).is_pending());
    group.close();
    let worker = std::thread::spawn(move || drop(task));
    wait_for_drop
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    assert_eq!(disposed.load(Ordering::SeqCst), 0);
    assert!(poll_once(drained.as_mut()).is_pending());
    proceed.wait();
    worker.join().unwrap();
    assert_eq!(disposed.load(Ordering::SeqCst), 1);
    assert!(poll_once(drained.as_mut()).is_ready());
}

#[test]
fn normal_completion_does_not_retain_task_history() {
    let group = TaskGroup::default();
    let count = Arc::new(AtomicUsize::new(0));
    for _ in 0..1024 {
        let payload = Dropped(count.clone());
        let mut task = pin!(
            group
                .track(async move {
                    drop(payload);
                })
                .unwrap(),
        );
        assert!(poll_once(task.as_mut()).is_ready());
        assert!(group.0.lock().unwrap().tasks.is_empty());
    }
    assert_eq!(count.load(Ordering::SeqCst), 1024);
    assert!(!group.is_closing());
    group.close();
    assert!(poll_once(pin!(group.drained())).is_ready());
}

#[test]
fn destroying_one_pending_task_cancels_its_siblings() {
    let group = TaskGroup::default();
    let first = group.track(pending()).unwrap();
    let mut second = pin!(group.track(pending()).unwrap());
    assert!(poll_once(second.as_mut()).is_pending());
    drop(first);
    assert!(group.is_closing());
    assert!(poll_once(second.as_mut()).is_ready());
    assert!(poll_once(pin!(group.drained())).is_ready());
}

#[test]
fn cancelled_drain_observers_do_not_accumulate() {
    let group = TaskGroup::default();
    for _ in 0..1024 {
        let mut drained = Box::pin(group.drained());
        assert!(poll_once(drained.as_mut()).is_pending());
        drop(drained);
        assert!(group.0.lock().unwrap().observers.is_empty());
    }
    group.close();
}

#[test]
fn wrapping_identity_never_replaces_a_live_registration() {
    let group = TaskGroup::default();
    let first = group.track(pending()).unwrap();
    group.0.lock().unwrap().next_id = u64::MAX;
    let last = group.track(pending()).unwrap();
    let wrapped = group.track(pending()).unwrap();
    assert_eq!(group.0.lock().unwrap().tasks.len(), 3);
    group.close();
    for task in [first, last, wrapped] {
        assert!(poll_once(pin!(task)).is_ready());
    }
    assert!(poll_once(pin!(group.drained())).is_ready());
}

#[test]
fn close_racing_registration_destroys_every_future() {
    let group = TaskGroup::default();
    let barrier = Arc::new(std::sync::Barrier::new(17));
    let dropped = Arc::new(AtomicUsize::new(0));
    let threads: Vec<_> = (0..16)
        .map(|_| {
            let group = group.clone();
            let barrier = barrier.clone();
            let payload = Dropped(dropped.clone());
            std::thread::spawn(move || {
                barrier.wait();
                if let Some(task) = group.track(async move {
                    drop(payload);
                }) {
                    assert!(poll_once(pin!(task)).is_ready());
                }
            })
        })
        .collect();
    barrier.wait();
    group.close();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(dropped.load(Ordering::SeqCst), 16);
    assert!(poll_once(pin!(group.drained())).is_ready());
    assert!(group.track(ready(())).is_none());
}

#[test]
fn local_tasks_can_retain_non_send_values() {
    struct LocalDrop(std::rc::Rc<std::cell::Cell<bool>>);
    impl Drop for LocalDrop {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    let group = TaskGroup::default();
    let disposed = std::rc::Rc::new(std::cell::Cell::new(false));
    let payload = LocalDrop(disposed.clone());
    let mut task = pin!(
        group
            .track(async move {
                let _payload = payload;
                pending::<()>().await;
            })
            .unwrap(),
    );
    assert!(poll_once(task.as_mut()).is_pending());
    group.close();
    assert!(poll_once(task.as_mut()).is_ready());
    assert!(disposed.get());
    assert!(poll_once(pin!(group.drained())).is_ready());
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn runtime_close<R: crate::runtime::RuntimePoll>() {
    let group = TaskGroup::default();
    let count = Arc::new(AtomicUsize::new(0));
    for _ in 0..64 {
        let payload = Dropped(count.clone());
        R::spawn_send(
            group
                .track(async move {
                    let _payload = payload;
                    pending::<()>().await;
                })
                .unwrap(),
        );
    }
    group.close();
    assert!(
        crate::timeout::race_deadline(group.drained(), R::sleep(std::time::Duration::from_secs(5)))
            .await
            .is_some()
    );
    assert_eq!(count.load(Ordering::SeqCst), 64);
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokio_disposes_tasks_before_drain() {
    runtime_close::<crate::runtime::TokioRuntime>().await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_disposes_tasks_before_drain() {
    smol::block_on(runtime_close::<crate::runtime::SmolRuntime>());
}

#[cfg(feature = "compio")]
#[test]
fn compio_disposes_local_tasks_before_drain() {
    use crate::runtime::{RuntimeCompletion, RuntimeLocal};
    compio_runtime::Runtime::new().unwrap().block_on(async {
        let group = TaskGroup::default();
        let count = Arc::new(AtomicUsize::new(0));
        for _ in 0..64 {
            let payload = Dropped(count.clone());
            let local = std::rc::Rc::new(());
            crate::runtime::CompioRuntime::spawn_local(
                group
                    .track(async move {
                        let _payload = payload;
                        let _local = local;
                        pending::<()>().await;
                    })
                    .unwrap(),
            );
        }
        group.close();
        assert!(
            crate::timeout::race_deadline(
                group.drained(),
                crate::runtime::CompioRuntime::sleep(std::time::Duration::from_secs(5))
            )
            .await
            .is_some()
        );
        assert_eq!(count.load(Ordering::SeqCst), 64);
    });
}

#[test]
fn pool_retirement_defers_while_guard_is_active_and_keeps_polling_inner_future() {
    let group = TaskGroup::default();
    let defer = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let guard = Arc::clone(&defer);
    let inner_polls = Arc::new(AtomicUsize::new(0));
    let polls = Arc::clone(&inner_polls);
    let dropped = Arc::new(AtomicUsize::new(0));
    let payload = Dropped(Arc::clone(&dropped));

    let mut task = pin!(
        group
            .track_with_retirement_deferral(
                move || {
                    let polls = Arc::clone(&polls);
                    async move {
                        let _payload = payload;
                        std::future::poll_fn(|_| {
                            polls.fetch_add(1, Ordering::SeqCst);
                            Poll::<()>::Pending
                        })
                        .await;
                    }
                },
                move || guard.load(Ordering::Acquire),
            )
            .unwrap(),
    );
    let mut drained = pin!(group.drained());

    assert!(poll_once(task.as_mut()).is_pending());
    assert_eq!(inner_polls.load(Ordering::SeqCst), 1);

    group.retire();
    assert!(poll_once(task.as_mut()).is_pending());
    assert_eq!(inner_polls.load(Ordering::SeqCst), 2);
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    assert!(poll_once(drained.as_mut()).is_pending());

    // Subsequent polls while still flushing keep polling the inner future.
    assert!(poll_once(task.as_mut()).is_pending());
    assert_eq!(inner_polls.load(Ordering::SeqCst), 3);
    assert_eq!(dropped.load(Ordering::SeqCst), 0);

    // Once the deferral guard clears, the next poll drops and drains.
    defer.store(false, Ordering::Release);
    assert!(poll_once(task.as_mut()).is_ready());
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert!(poll_once(drained.as_mut()).is_ready());
}

#[test]
fn close_cancels_immediately_even_when_retirement_deferral_is_active() {
    let group = TaskGroup::default();
    let dropped = Arc::new(AtomicUsize::new(0));
    let payload = Dropped(Arc::clone(&dropped));

    let mut task = pin!(
        group
            .track_with_retirement_deferral(
                move || async move {
                    let _payload = payload;
                    pending::<()>().await;
                },
                || true,
            )
            .unwrap(),
    );
    let mut drained = pin!(group.drained());

    assert!(poll_once(task.as_mut()).is_pending());
    group.close();
    assert!(poll_once(task.as_mut()).is_ready());
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert!(poll_once(drained.as_mut()).is_ready());
}

#[test]
fn inner_future_completion_ends_deferred_retirement_immediately() {
    let group = TaskGroup::default();
    let finish_inner = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&finish_inner);
    let dropped = Arc::new(AtomicUsize::new(0));
    let payload = Dropped(Arc::clone(&dropped));

    let mut task = pin!(
        group
            .track_with_retirement_deferral(
                move || async move {
                    let _payload = payload;
                    std::future::poll_fn(|_| {
                        if flag.load(Ordering::Acquire) {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                    .await;
                },
                || true,
            )
            .unwrap(),
    );
    let mut drained = pin!(group.drained());

    assert!(poll_once(task.as_mut()).is_pending());
    group.retire();
    assert!(poll_once(task.as_mut()).is_pending());
    assert_eq!(dropped.load(Ordering::SeqCst), 0);

    finish_inner.store(true, Ordering::Release);
    assert!(poll_once(task.as_mut()).is_ready());
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert!(poll_once(drained.as_mut()).is_ready());
}
