#[cfg(any(
    all(test, any(feature = "tokio", feature = "compio")),
    feature = "__bench"
))]
use std::future::Future;
#[cfg(any(
    all(test, any(feature = "tokio", feature = "compio")),
    feature = "__bench"
))]
use std::marker::PhantomData;
use std::task::Poll;

#[cfg(all(test, feature = "compio"))]
use super::RuntimeLocal;
#[cfg(any(all(test, feature = "tokio"), feature = "__bench"))]
use super::RuntimePoll;

// A blocking session's executor stops between calls. A task on another
// session must be able to drive the same lookup. The smol executor remains
// active independently of block_on, as do ordinary background workers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Session(Option<usize>);

#[cfg(any(feature = "tokio", feature = "compio"))]
scoped_tls::scoped_thread_local!(static SESSION: Session);

impl Session {
    #[cfg(any(feature = "tokio", feature = "compio"))]
    pub(super) fn enter<T, U>(runtime: &T, run: impl FnOnce() -> U) -> U {
        // The runtime has a stable address in its Arc or Rc. It drops its
        // tasks before releasing the allocation. Never dereference this ID.
        let session = Self(Some(std::ptr::from_ref(runtime).addr()));
        SESSION.set(&session, run)
    }

    pub(crate) fn current() -> Self {
        #[cfg(any(feature = "tokio", feature = "compio"))]
        if SESSION.is_set() {
            return SESSION.with(|session| *session);
        }
        Self(None)
    }
}

/// Send executor for hyper's HTTP/2 test servers and benchmarks — spawns onto
/// a work-stealing pool.
#[cfg(any(all(test, feature = "tokio"), feature = "__bench"))]
pub(crate) struct PollExecutor<R>(PhantomData<fn() -> R>);

#[cfg(any(all(test, feature = "tokio"), feature = "__bench"))]
impl<R> Clone for PollExecutor<R> {
    fn clone(&self) -> Self {
        *self
    }
}

#[cfg(any(all(test, feature = "tokio"), feature = "__bench"))]
impl<R> Copy for PollExecutor<R> {}

#[cfg(any(all(test, feature = "tokio"), feature = "__bench"))]
impl<R, F> hyper::rt::Executor<F> for PollExecutor<R>
where
    R: RuntimePoll,
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, fut: F) {
        R::spawn_send(fut);
    }
}

/// Create a [`PollExecutor`] for the given runtime.
#[cfg(any(all(test, feature = "tokio"), feature = "__bench"))]
pub(crate) fn poll_executor<R: RuntimePoll>() -> PollExecutor<R> {
    PollExecutor(PhantomData)
}

/// `!Send` executor for hyper's HTTP/2 test servers — spawns on the current
/// thread's event loop. Used by completion-based runtimes (compio).
#[cfg(all(test, feature = "compio"))]
pub(crate) struct CompletionExecutor<R>(PhantomData<fn() -> R>);

#[cfg(all(test, feature = "compio"))]
impl<R> Clone for CompletionExecutor<R> {
    fn clone(&self) -> Self {
        *self
    }
}

#[cfg(all(test, feature = "compio"))]
impl<R> Copy for CompletionExecutor<R> {}

#[cfg(all(test, feature = "compio"))]
impl<R, F> hyper::rt::Executor<F> for CompletionExecutor<R>
where
    R: RuntimeLocal,
    F: Future<Output = ()> + 'static,
{
    fn execute(&self, fut: F) {
        R::spawn_local(fut);
    }
}

/// Create a [`CompletionExecutor`] for the given runtime.
#[cfg(all(test, feature = "compio"))]
pub(crate) fn completion_executor<R: RuntimeLocal>() -> CompletionExecutor<R> {
    CompletionExecutor(PhantomData)
}

/// Give other tasks a turn even when all the awaited operations were ready.
pub(crate) async fn yield_once() {
    let mut yielded = false;
    futures_util::future::poll_fn(move |context| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            context.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}
