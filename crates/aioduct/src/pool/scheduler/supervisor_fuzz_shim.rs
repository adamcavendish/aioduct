//! Thin internal fuzz facade for `pool::scheduler::supervisor`.
//!
//! Keeps [`Scheduler`], [`Candidate`], [`Completion`], [`Ready`], [`Lease`],
//! and `supervisor::{run, handoff}` crate-private behind opaque wrappers.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use futures_channel::oneshot;
use http::uri::{Authority, Scheme};

use super::supervisor::{Ready, handoff, run};
use super::{AcquireRejection, Acquired, Candidate, Completion, Lease, Limits, Scheduler};
use crate::core::time::MonoTime;
use crate::pool::PoolKey;
use crate::runtime::time::MonoClock;

/// Opaque completion receipt for a supervised candidate attempt.
pub struct FuzzSupervisorCompletion<T>(Completion<T>);

impl<T> Clone for FuzzSupervisorCompletion<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> FuzzSupervisorCompletion<T> {
    /// Mark the candidate's I/O resources as disposed.
    pub fn io_disposed(&self) {
        self.0.io_disposed();
    }

    /// Poll `tasks_disposed()` once with a no-op waker during teardown.
    pub fn tasks_disposed_poll_once(&self) {
        let mut tasks = std::pin::pin!(self.0.tasks_disposed());
        let _ = tasks.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    }

    /// Close the candidate's underlying `TaskGroup`.
    pub fn close_group(&self) {
        self.0.group.close();
    }

    /// Return whether the candidate's underlying `TaskGroup` is closing.
    pub fn is_group_closing(&self) -> bool {
        self.0.group.is_closing()
    }
}

/// Opaque lease obtained by claiming a [`FuzzSupervisorReady`] ticket.
pub struct FuzzSupervisorLease<T>(Lease<T>);

impl<T> FuzzSupervisorLease<T> {
    /// Check the lease back into the scheduler under the key for `key_idx`.
    pub fn checkin(self, key_idx: u8) {
        self.0.checkin(make_key(key_idx));
    }
}

type BoxedDisposer<T> = Box<dyn FnOnce(T, Completion<T>) + 'static>;

/// Opaque ready notification produced by `supervisor::handoff`.
pub struct FuzzSupervisorReady<T> {
    ready: Ready<T, BoxedDisposer<T>>,
}

impl<T> FuzzSupervisorReady<T> {
    /// Attempt to claim the lease; returns `Err(true)` if closed, `Err(false)`
    /// for any unexpected rejection variant.
    pub fn claim(self) -> Result<FuzzSupervisorLease<T>, bool> {
        self.ready
            .claim()
            .map(FuzzSupervisorLease)
            .map_err(|err| err == AcquireRejection::Closed)
    }
}

/// Boxed supervisor driver future.
pub type FuzzSupervisorFuture = Pin<Box<dyn Future<Output = ()>>>;

/// Boxed caller handoff future.
pub type FuzzSupervisorHandoff<T> =
    Pin<Box<dyn Future<Output = Option<Result<FuzzSupervisorReady<T>, &'static str>>>>>;

/// Opaque started candidate ready to be driven by `supervisor::run`.
pub struct FuzzSupervisorCandidate<T>(Candidate<T>);

impl<T: 'static> FuzzSupervisorCandidate<T> {
    /// Return a cloned completion receipt for this candidate.
    pub fn completion(&self) -> FuzzSupervisorCompletion<T> {
        FuzzSupervisorCompletion(self.0.completion())
    }

    /// Pair this candidate with `supervisor::run` and `supervisor::handoff`.
    pub fn spawn_supervised<F, D, X>(
        self,
        setup: F,
        disposer: D,
        failure: X,
    ) -> (FuzzSupervisorFuture, FuzzSupervisorHandoff<T>)
    where
        F: Future<Output = Result<T, &'static str>> + 'static,
        D: FnOnce(T, FuzzSupervisorCompletion<T>) + 'static,
        X: FnOnce(FuzzSupervisorCompletion<T>) + 'static,
    {
        let (send, recv) = oneshot::channel();
        let close = self.0.completion().group.close_on_drop();
        let boxed_disposer: BoxedDisposer<T> =
            Box::new(move |val, comp| disposer(val, FuzzSupervisorCompletion(comp)));
        let boxed_failure = move |comp: Completion<T>| failure(FuzzSupervisorCompletion(comp));
        let sup: FuzzSupervisorFuture =
            Box::pin(run(self.0, setup, boxed_disposer, boxed_failure, send));
        let handoff_fut: FuzzSupervisorHandoff<T> = Box::pin(async move {
            handoff(recv, close)
                .await
                .map(|res| res.map(|ready| FuzzSupervisorReady { ready }))
        });
        (sup, handoff_fut)
    }
}

/// Opaque scheduler wrapper for deterministic supervisor fuzzing.
pub struct FuzzSupervisorPool<T>(Scheduler<T>);

impl<T: 'static> FuzzSupervisorPool<T> {
    /// Create a new bounded scheduler with a zeroed monotonic clock.
    pub fn new(limit: usize) -> Self {
        Self(Scheduler::new(
            Limits {
                connections: limit,
                idle: limit,
                waiters: 4,
                idle_timeout: Duration::from_secs(30),
                lifetime: None,
            },
            MonoClock::from_mono_fn(|| MonoTime::ZERO),
        ))
    }

    /// Attempt to acquire and start a new candidate slot for `key_idx`.
    pub fn dial(&self, key_idx: u8) -> Option<FuzzSupervisorCandidate<T>> {
        let mut acq = self.0.acquire(make_key(key_idx), None);
        match Pin::new(&mut acq).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Ok(Acquired::Dial(res))) => res.start().ok().map(FuzzSupervisorCandidate),
            Poll::Ready(Ok(Acquired::Reuse(_)))
            | Poll::Ready(Ok(Acquired::Stream(_, _)))
            | Poll::Ready(Err(_))
            | Poll::Pending => None,
        }
    }

    /// Retire the physical record associated with `comp`.
    pub fn retire(&self, comp: &FuzzSupervisorCompletion<T>) {
        self.0.retire(comp.0.id);
    }

    /// Close the scheduler.
    pub fn close(&self) {
        self.0.close();
    }

    /// Assert zero leaked slots, physical records, waiters, and idle entries.
    pub fn assert_drained_clean(&self) {
        let state = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        let charged: usize = state.counts.values().map(|usage| usage.total).sum();
        assert_eq!(charged, 0, "supervisor leaked charged slots");
        assert!(
            state.physical.is_empty(),
            "supervisor leaked physical records"
        );
        assert!(state.waiters.is_empty(), "supervisor leaked waiters");
        assert!(state.idle.is_empty(), "supervisor leaked idle records");
    }
}

fn make_key(idx: u8) -> PoolKey {
    match idx % 2 {
        0 => PoolKey::new(Scheme::HTTP, Authority::from_static("sup-a.pool.test:80")),
        _ => PoolKey::new(Scheme::HTTPS, Authority::from_static("sup-b.pool.test:443")),
    }
}
