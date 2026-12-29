//! Own a physical candidate through setup and the caller's synchronous claim.
//!
//! The supervisor keeps driving setup when a caller requests close. Only
//! the wait for a completed result to be claimed is itself cancellable.

use std::future::Future;
use std::sync::{Arc, Mutex, Weak};

use futures_channel::oneshot;

use super::{AcquireRejection, Candidate, Completion, Lease};
#[cfg(all(test, feature = "compio"))]
use crate::runtime::RuntimeLocal;
#[cfg(all(test, any(feature = "tokio", feature = "smol")))]
use crate::runtime::RuntimePoll;
use crate::runtime::task_group::CloseOnDrop;

struct SetupResult<T, D> {
    candidate: Candidate<T>,
    value: T,
    dispose: D,
}

/// The supervisor is the sole owner of this guard. Its destruction withdraws
/// the offer even if the caller keeps the notification or is mid-claim.
struct Offer<T, D: FnOnce(T, Completion<T>)>(Arc<Mutex<Option<SetupResult<T, D>>>>);

impl<T, D: FnOnce(T, Completion<T>)> Drop for Offer<T, D> {
    fn drop(&mut self) {
        let pending = self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(result) = pending {
            (result.dispose)(result.value, result.candidate.completion());
        }
    }
}

/// A notification only. A retained ticket cannot prevent pool-initiated disposal.
#[must_use]
pub(super) struct Ready<T, D> {
    offer: Weak<Mutex<Option<SetupResult<T, D>>>>,
    claimed: oneshot::Sender<()>,
    close: CloseOnDrop,
}

impl<T, D: FnOnce(T, Completion<T>)> Ready<T, D> {
    pub(super) fn claim(self) -> Result<Lease<T>, AcquireRejection> {
        let result = self
            .offer
            .upgrade()
            .and_then(|offer| offer.lock().unwrap_or_else(|e| e.into_inner()).take())
            .ok_or(AcquireRejection::Closed)?;
        // The scheduler serializes lease establishment against retirement.
        // The candidate stays charged while either side disposes a lost race.
        let lease = result
            .candidate
            .establish_with(result.value, result.dispose)?;
        self.close.disarm();
        let _ = self.claimed.send(());
        Ok(lease)
    }
}

pub(super) async fn handoff<T, E, D>(
    receiver: oneshot::Receiver<Result<Ready<T, D>, E>>,
    close: CloseOnDrop,
) -> Option<Result<Ready<T, D>, E>> {
    let result = receiver.await.ok()?;
    // A successful notification now has its own close guard.
    close.disarm();
    Some(result)
}

pub(super) async fn run<T, E, F, D, X>(
    candidate: Candidate<T>,
    setup: F,
    disposer: D,
    failure: X,
    sender: oneshot::Sender<Result<Ready<T, D>, E>>,
) where
    F: Future<Output = Result<T, E>>,
    D: FnOnce(T, Completion<T>),
    X: FnOnce(Completion<T>),
{
    let completion = candidate.completion();
    let result = setup.await;
    match result {
        Ok(value) => {
            drop(failure);
            let offer = Offer(Arc::new(Mutex::new(Some(SetupResult {
                candidate,
                value,
                dispose: disposer,
            }))));
            let (claimed, acknowledgement) = oneshot::channel();
            let ready = Ready {
                offer: Arc::downgrade(&offer.0),
                claimed,
                close: completion.group.close_on_drop(),
            };
            let mut transferred = false;
            let publish = async {
                if sender.send(Ok(ready)).is_ok() {
                    transferred = acknowledgement.await.is_ok();
                }
            };
            // Close can revoke a published result without another caller poll.
            // Registration also rejects publication when close preceded setup.
            if let Some(wait_for_claim) = completion.group.track(publish) {
                wait_for_claim.await;
            }
            drop(offer);
            if transferred {
                return;
            }
        }
        Err(error) => {
            let _ = sender.send(Err(error));
            drop(disposer);
            failure(completion.clone());
            drop(candidate);
        }
    }
    completion.tasks_disposed().await;
}

/// Spawn a Send setup supervisor on a poll-based runtime.
#[cfg(all(test, any(feature = "tokio", feature = "smol")))]
pub(super) fn spawn_send<R, T, E, F, D, X>(
    candidate: Candidate<T>,
    setup: F,
    disposer: D,
    failure: X,
) -> impl Future<Output = Option<Result<Ready<T, D>, E>>> + Send
where
    R: RuntimePoll,
    T: Send + 'static,
    E: Send + 'static,
    F: Future<Output = Result<T, E>> + Send + 'static,
    D: FnOnce(T, Completion<T>) + Send + 'static,
    X: FnOnce(Completion<T>) + Send + 'static,
{
    let (sender, receiver) = oneshot::channel();
    let close = candidate.completion.group.close_on_drop();
    R::spawn_send(run(candidate, setup, disposer, failure, sender));
    handoff(receiver, close)
}

/// Spawn a local setup supervisor for completion-based runtimes.
#[cfg(all(test, feature = "compio"))]
pub(super) fn spawn_local<R, T, E, F, D, X>(
    candidate: Candidate<T>,
    setup: F,
    disposer: D,
    failure: X,
) -> impl Future<Output = Option<Result<Ready<T, D>, E>>>
where
    R: RuntimeLocal,
    T: 'static,
    E: 'static,
    F: Future<Output = Result<T, E>> + 'static,
    D: FnOnce(T, Completion<T>) + 'static,
    X: FnOnce(Completion<T>) + 'static,
{
    let (sender, receiver) = oneshot::channel();
    let close = candidate.completion.group.close_on_drop();
    R::spawn_local(run(candidate, setup, disposer, failure, sender));
    handoff(receiver, close)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    fn key() -> super::super::PoolKey {
        super::super::PoolKey::new(http::uri::Scheme::HTTP, "example.test".parse().unwrap())
    }

    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
    fn make_runtime_pool<R: crate::runtime::RuntimeCompletion, T>() -> super::super::Scheduler<T> {
        super::super::Scheduler::new(
            super::super::Limits {
                connections: 1,
                idle: 1,
                waiters: 4,
                idle_timeout: Duration::from_secs(60),
                lifetime: None,
            },
            crate::runtime::time::MonoClock::for_runtime::<R>(),
        )
    }

    fn make_pool<T>() -> super::super::Scheduler<T> {
        super::super::Scheduler::new(
            super::super::Limits {
                connections: 1,
                idle: 1,
                waiters: 4,
                idle_timeout: Duration::from_secs(60),
                lifetime: None,
            },
            crate::runtime::time::MonoClock::system(),
        )
    }

    fn dial<T>(pool: &super::super::Scheduler<T>) -> super::super::Candidate<T> {
        let mut acquire = pool.acquire(key(), None);
        match Pin::new(&mut acquire).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Ok(super::super::Acquired::Dial(reservation))) => {
                reservation.start().unwrap()
            }
            _ => panic!("expected a fresh candidate"),
        }
    }

    fn charged<T>(pool: &super::super::Scheduler<T>) -> usize {
        pool.0
            .lock()
            .unwrap()
            .counts
            .values()
            .map(|usage| usage.total)
            .sum()
    }

    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
    async fn wait_for_release<R: crate::runtime::RuntimeCompletion, T>(
        pool: &super::super::Scheduler<T>,
    ) {
        let deadline = pool.now().saturating_add(Duration::from_secs(5));
        let waiter = pool.acquire(key(), Some(deadline));
        let acquired = crate::timeout::race_deadline(
            waiter,
            pool.clock_for_runtime::<R>().sleep_until::<R>(deadline),
        )
        .await
        .expect("candidate still charged")
        .unwrap();
        assert!(matches!(acquired, super::super::Acquired::Dial(_)));
        drop(acquired);
        assert_eq!(charged(pool), 0);
    }

    struct Probe {
        drops: Arc<AtomicUsize>,
    }

    impl Probe {
        fn new(drops: Arc<AtomicUsize>) -> Self {
            Self { drops }
        }
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn dispose_probe(value: Probe, completion: Completion<Probe>) {
        drop(value);
        completion.io_disposed();
    }

    fn failure_probe(completion: Completion<Probe>) {
        completion.io_disposed();
    }

    #[test]
    fn retirement_reclaims_a_published_result_while_the_caller_is_paused() {
        for receive_before_retire in [false, true] {
            let pool = make_pool();
            let candidate = dial(&pool);
            let id = candidate.completion().id;
            let drops = Arc::new(AtomicUsize::new(0));
            let (send, mut receive) = oneshot::channel();
            let mut supervisor = std::pin::pin!(run(
                candidate,
                async { Ok::<_, ()>(Probe::new(drops.clone())) },
                dispose_probe,
                failure_probe,
                send,
            ));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(supervisor.as_mut().poll(&mut cx).is_pending());
            let retained = receive_before_retire.then(|| receive.try_recv().unwrap().unwrap());
            pool.retire(id);
            assert!(
                supervisor.as_mut().poll(&mut cx).is_ready(),
                "retirement must progress without polling or dropping the caller"
            );
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert_eq!(charged(&pool), 0);
            let replacement = dial(&pool);
            let stale = retained
                .unwrap_or_else(|| receive.try_recv().unwrap().unwrap())
                .unwrap();
            assert!(matches!(stale.claim(), Err(AcquireRejection::Closed)));
            assert_eq!(charged(&pool), 1);
            assert!(!replacement.completion().group.is_closing());
        }
    }

    #[test]
    fn pool_close_during_setup_disposes_late_success_without_publication() {
        let pool = make_pool();
        let drops = Arc::new(AtomicUsize::new(0));
        let (finish, pending) = oneshot::channel();
        let (send, mut receive) = oneshot::channel();
        let mut supervisor = std::pin::pin!(run(
            dial(&pool),
            pending,
            dispose_probe,
            failure_probe,
            send,
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(supervisor.as_mut().poll(&mut cx).is_pending());
        pool.close();
        assert_eq!(charged(&pool), 1);
        assert!(supervisor.as_mut().poll(&mut cx).is_pending());
        assert!(finish.send(Probe::new(drops.clone())).is_ok());
        assert!(supervisor.as_mut().poll(&mut cx).is_ready());
        assert!(receive.try_recv().is_err(), "no ready ticket was published");
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(charged(&pool), 0);
    }

    #[test]
    fn setup_error_waits_for_positive_io_disposal() {
        let pool = make_pool::<Probe>();
        let candidate = dial(&pool);
        let completion = candidate.completion();
        let (send, mut receive) = oneshot::channel();
        let mut supervisor = std::pin::pin!(run(
            candidate,
            async { Err("late cleanup") },
            dispose_probe,
            |_| {},
            send
        ));
        assert!(
            supervisor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        );
        assert!(matches!(receive.try_recv(), Ok(Some(Err("late cleanup")))));
        assert_eq!(charged(&pool), 1);
        completion.io_disposed();
        assert_eq!(charged(&pool), 0);
    }

    #[test]
    fn completed_io_and_protocol_tasks_wait_for_the_setup_owner() {
        let pool = make_pool::<Probe>();
        let candidate = dial(&pool);
        let completion = candidate.completion();
        let (finish, pending) = oneshot::channel::<()>();
        let (send, _receive) = oneshot::channel();
        let mut supervisor = std::pin::pin!(run(
            candidate,
            async {
                pending.await.unwrap();
                Err::<Probe, _>("setup ended")
            },
            dispose_probe,
            |_| {},
            send,
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(supervisor.as_mut().poll(&mut cx).is_pending());
        completion.io_disposed();
        assert!(
            std::pin::pin!(completion.tasks_disposed())
                .as_mut()
                .poll(&mut cx)
                .is_ready()
        );
        assert_eq!(charged(&pool), 1, "the setup future is still running");
        finish.send(()).unwrap();
        assert!(supervisor.as_mut().poll(&mut cx).is_ready());
        assert_eq!(charged(&pool), 0);
    }

    #[cfg(any(feature = "tokio", feature = "smol"))]
    async fn send_scenarios<R>()
    where
        R: RuntimePoll,
    {
        // N=1 remains charged when the caller abandons its handoff. The
        // replacement cannot start until the supervised setup finishes.
        let pool = make_runtime_pool::<R, Probe>();
        let candidate = dial(&pool);
        let completion = candidate.completion();
        let (send, receive) = futures_channel::oneshot::channel::<Result<Probe, &'static str>>();
        let setup = async move { receive.await.map_err(|_| "setup channel closed")? };
        let handoff =
            spawn_send::<R, _, _, _, _, _>(candidate, setup, dispose_probe, failure_probe);
        drop(handoff);
        assert!(completion.group.is_closing());
        assert_eq!(charged(&pool), 1);
        let mut replacement = pool.acquire(key(), None);
        assert!(matches!(
            Pin::new(&mut replacement).poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(super::super::AcquireRejection::Capacity))
        ));
        let drops = Arc::new(AtomicUsize::new(0));
        assert!(send.send(Ok(Probe::new(drops.clone()))).is_ok());
        wait_for_release::<R, _>(&pool).await;
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        // Abandon a notification that the caller has already received.
        let pool = make_runtime_pool::<R, Probe>();
        let drops = Arc::new(AtomicUsize::new(0));
        let setup_drops = Arc::clone(&drops);
        let candidate = dial(&pool);
        let handoff = spawn_send::<R, _, _, _, _, _>(
            candidate,
            async move { Ok::<_, &'static str>(Probe::new(setup_drops)) },
            dispose_probe,
            failure_probe,
        );
        let ready = handoff.await.unwrap().unwrap();
        assert_eq!(charged(&pool), 1);
        drop(ready);
        wait_for_release::<R, _>(&pool).await;
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        // A close racing a ready result rejects the claim and invokes the
        // disposer exactly once.
        let pool = make_runtime_pool::<R, Probe>();
        let drops = Arc::new(AtomicUsize::new(0));
        let dispose_calls = Arc::new(AtomicUsize::new(0));
        let setup_drops = Arc::clone(&drops);
        let candidate = dial(&pool);
        let id = candidate.completion().id;
        let dispose_count = Arc::clone(&dispose_calls);
        let handoff = spawn_send::<R, _, _, _, _, _>(
            candidate,
            async move { Ok::<_, &'static str>(Probe::new(setup_drops)) },
            move |value, completion| {
                dispose_count.fetch_add(1, Ordering::SeqCst);
                dispose_probe(value, completion);
            },
            failure_probe,
        );
        let ready = handoff.await.unwrap().unwrap();
        pool.retire(id);
        assert!(ready.claim().is_err());
        wait_for_release::<R, _>(&pool).await;
        assert_eq!(dispose_calls.load(Ordering::SeqCst), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        // A setup failure has its own explicit no-resource receipt.
        let pool = make_runtime_pool::<R, Probe>();
        let failures = Arc::new(AtomicUsize::new(0));
        let candidate = dial(&pool);
        let failure_count = Arc::clone(&failures);
        let handoff = spawn_send::<R, _, _, _, _, _>(
            candidate,
            async { Err::<Probe, _>("dial failed") },
            dispose_probe,
            move |completion| {
                failure_count.fetch_add(1, Ordering::SeqCst);
                completion.io_disposed();
            },
        );
        match handoff.await.unwrap() {
            Err("dial failed") => {}
            _ => panic!("expected setup failure"),
        }
        wait_for_release::<R, _>(&pool).await;
        assert_eq!(failures.load(Ordering::SeqCst), 1);

        // An asynchronous disposer keeps the physical slot charged until its
        // receipt, even though the supervisor task has already joined.
        let pool = make_runtime_pool::<R, Probe>();
        let drops = Arc::new(AtomicUsize::new(0));
        let setup_drops = Arc::clone(&drops);
        let candidate = dial(&pool);
        let (started, disposing) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let handoff = spawn_send::<R, _, _, _, _, _>(
            candidate,
            async move { Ok::<_, &'static str>(Probe::new(setup_drops)) },
            move |value, completion| {
                R::spawn_send(async move {
                    started.send(()).unwrap();
                    released.await.unwrap();
                    drop(value);
                    completion.io_disposed();
                });
            },
            failure_probe,
        );
        drop(handoff.await.unwrap().unwrap());
        disposing.await.unwrap();
        assert_eq!(charged(&pool), 1);
        release.send(()).unwrap();
        wait_for_release::<R, _>(&pool).await;
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn tokio_candidate_setup_supervision() {
        send_scenarios::<crate::runtime::TokioRuntime>().await;
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_candidate_setup_supervision() {
        smol::block_on(send_scenarios::<crate::runtime::SmolRuntime>());
    }

    #[cfg(feature = "compio")]
    async fn local_scenarios<R>()
    where
        R: RuntimeLocal,
    {
        let pool = make_runtime_pool::<R, std::rc::Rc<()>>();
        let candidate = dial(&pool);
        let completion = candidate.completion();
        let (finish, pending) = oneshot::channel();
        let handoff = spawn_local::<R, _, _, _, _, _>(
            candidate,
            pending,
            |resource, completion| {
                drop(resource);
                completion.io_disposed();
            },
            |completion| completion.io_disposed(),
        );
        drop(handoff);
        assert!(completion.group.is_closing());
        assert_eq!(charged(&pool), 1);
        let resource = std::rc::Rc::new(());
        finish.send(resource.clone()).unwrap();
        wait_for_release::<R, _>(&pool).await;
        assert_eq!(std::rc::Rc::strong_count(&resource), 1);

        let pool = make_runtime_pool::<R, Probe>();
        let drops = Arc::new(AtomicUsize::new(0));
        let setup_drops = Arc::clone(&drops);
        let candidate = dial(&pool);
        let handoff = spawn_local::<R, _, _, _, _, _>(
            candidate,
            async move { Ok::<_, &'static str>(Probe::new(setup_drops)) },
            dispose_probe,
            failure_probe,
        );
        let ready = handoff.await.unwrap().unwrap();
        assert_eq!(charged(&pool), 1);
        drop(ready);
        wait_for_release::<R, _>(&pool).await;
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        let pool = make_runtime_pool::<R, Probe>();
        let candidate = dial(&pool);
        let handoff = spawn_local::<R, _, _, _, _, _>(
            candidate,
            async { Err::<Probe, _>("dial failed") },
            dispose_probe,
            failure_probe,
        );
        assert!(matches!(handoff.await.unwrap(), Err("dial failed")));
        wait_for_release::<R, _>(&pool).await;
    }

    #[cfg(feature = "compio")]
    #[test]
    fn compio_candidate_setup_supervision() {
        compio_runtime::Runtime::new()
            .unwrap()
            .block_on(local_scenarios::<crate::runtime::CompioRuntime>());
    }
}
