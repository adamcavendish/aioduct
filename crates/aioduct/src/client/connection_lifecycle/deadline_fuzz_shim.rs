//! Thin internal fuzz facade for `client::connection_deadline` and `FirstByte`.
//!
//! Keeps [`AttemptTimeouts`], [`ConnectionDeadline`], [`DispatchDeadline`],
//! [`FirstByte`], and [`ProxyStepResult`] crate-private behind opaque wrappers.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Waker};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request};
use http_body::Body;
use http_body_util::{BodyExt, Empty};

use crate::body::{BoxBodyLocal, BoxBodySend};
use crate::client::connection_deadline::ProxyStepResult;
use crate::client::{AttemptTimeouts, ConnectionDeadline, DispatchDeadline};
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::mode::{LocalMode, SendMode};
use crate::runtime::RuntimeCompletion;
use crate::timeout::FirstByte;

/// Opaque wrapper around `DispatchDeadline`.
#[derive(Clone, Copy)]
pub struct FuzzDispatchDeadline(pub(super) DispatchDeadline);

impl FuzzDispatchDeadline {
    /// Return the winning deadline timestamp, if any.
    pub fn end(&self) -> Option<MonoTime> {
        self.0.end()
    }

    /// Return the connect-phase deadline timestamp, if any.
    pub fn connect_end(&self) -> Option<MonoTime> {
        self.0.connect_end()
    }

    /// Return the error associated with this deadline expiring.
    pub fn timeout_error(&self) -> AioductError {
        self.0.timeout_error()
    }

    /// Check whether this deadline has already elapsed.
    pub fn check(&self) -> Result<(), AioductError> {
        self.0.check()
    }

    /// Run `future` only if this deadline has not yet expired.
    pub async fn before_dispatch<F: Future>(self, future: F) -> Result<F::Output, AioductError> {
        self.0.before_dispatch(future).await
    }
}

/// Opaque wrapper around `FirstByte`.
pub struct FuzzFirstByte(pub(super) FirstByte);

impl FuzzFirstByte {
    /// Construct a `FirstByte` deadline anchored to runtime `R`.
    pub fn with_runtime<R: RuntimeCompletion>(duration: Duration) -> Self {
        let clock = crate::clock::MonoClock::for_runtime::<R>();
        Self(FirstByte::with_clock(clock, duration))
    }

    /// Return the active first-byte deadline timestamp, if armed.
    pub fn deadline(&self) -> Option<MonoTime> {
        self.0.deadline()
    }

    /// Clear any active first-byte deadline.
    pub fn clear(&self) {
        self.0.clear();
    }

    /// Arm the deadline by completing a synthetic empty `SendMode` upload body.
    pub fn finish_send(&self) {
        let body: BoxBodySend =
            crate::body::box_send_body(Empty::<Bytes>::new().map_err(|never| match never {}));
        if let Ok(req) = Request::builder().method(Method::POST).uri("/").body(body) {
            let mut prepared = self.0.prepare_for_mode::<SendMode>(req);
            let mut cx = Context::from_waker(Waker::noop());
            let _ = Pin::new(prepared.body_mut()).poll_frame(&mut cx);
        }
    }

    /// Arm the deadline by completing a synthetic empty `LocalMode` upload body.
    pub fn finish_local(&self) {
        let body: BoxBodyLocal = Box::pin(Empty::<Bytes>::new().map_err(|never| match never {}));
        if let Ok(req) = Request::builder().method(Method::POST).uri("/").body(body) {
            let mut prepared = self.0.prepare_for_mode::<LocalMode>(req);
            let mut cx = Context::from_waker(Waker::noop());
            let _ = Pin::new(prepared.body_mut()).poll_frame(&mut cx);
        }
    }
}

/// Public mirror of `connection_deadline::ProxyStepResult`.
pub enum FuzzProxyStepResult<T, E> {
    /// The inner proxy step completed before the deadline.
    Ready(Result<T, E>),
    /// The acquisition deadline expired first.
    DeadlineExpired(AioductError),
}

/// Opaque wrapper around `ConnectionDeadline`.
pub struct FuzzConnectionDeadline(ConnectionDeadline);

impl FuzzConnectionDeadline {
    /// Compute a pool-wait deadline from `limit`.
    pub fn pool_wait_deadline(&self, limit: Duration) -> Option<MonoTime> {
        self.0.pool_wait_deadline(limit)
    }

    /// Return the combined acquisition deadline.
    pub fn acquisition_deadline(&self) -> FuzzDispatchDeadline {
        FuzzDispatchDeadline(self.0.acquisition_deadline())
    }

    /// Return the combined admission deadline including optional `pool_end`.
    pub fn admission_deadline(&self, pool_end: Option<MonoTime>) -> FuzzDispatchDeadline {
        FuzzDispatchDeadline(self.0.admission_deadline(pool_end))
    }

    /// Return remaining connect budget or `ConnectTimeout` if elapsed.
    pub fn remaining(&self) -> Result<Option<Duration>, AioductError> {
        self.0.remaining()
    }

    /// Transition out of the pool-wait phase.
    pub fn end_pool_wait(&mut self) {
        self.0.end_pool_wait();
    }

    /// Drive `future` under `ConnectionDeadline::run`.
    pub async fn run<R: RuntimeCompletion, F, T>(&self, future: F) -> Result<T, AioductError>
    where
        F: Future<Output = Result<T, AioductError>>,
    {
        self.0.run::<R, _, _>(future).await
    }

    /// Drive `future` under `ConnectionDeadline::run_proxy_step`.
    pub async fn run_proxy_step<R: RuntimeCompletion, F, T, E>(
        &self,
        future: F,
    ) -> FuzzProxyStepResult<T, E>
    where
        F: Future<Output = Result<T, E>>,
    {
        match self.0.run_proxy_step::<R, _, _, _>(future).await {
            ProxyStepResult::Ready(res) => FuzzProxyStepResult::Ready(res),
            ProxyStepResult::DeadlineExpired(err) => FuzzProxyStepResult::DeadlineExpired(err),
        }
    }
}

/// Opaque wrapper around `AttemptTimeouts`.
pub struct FuzzAttemptTimeouts(AttemptTimeouts);

impl FuzzAttemptTimeouts {
    /// Construct timeouts anchored to runtime `R`.
    pub fn with_runtime<R: RuntimeCompletion>(
        connect: Option<Duration>,
        total: Option<Duration>,
    ) -> Self {
        let clock = crate::clock::MonoClock::for_runtime::<R>();
        Self(AttemptTimeouts::with_clock(clock, connect, total))
    }

    /// Return the current monotonic timestamp from the underlying clock.
    pub fn now(&self) -> MonoTime {
        self.0.now()
    }

    /// Return an unbounded recovery deadline.
    pub fn no_recovery_deadline(&self) -> FuzzDispatchDeadline {
        FuzzDispatchDeadline(self.0.no_recovery_deadline())
    }

    /// Compute the recovery deadline given an optional active `FuzzFirstByte`.
    pub fn recovery_deadline(&self, first_byte: Option<&FuzzFirstByte>) -> FuzzDispatchDeadline {
        FuzzDispatchDeadline(self.0.recovery_deadline(first_byte.map(|fb| &fb.0)))
    }

    /// Start a new connection deadline bound to `recovery`.
    pub fn start_connection_for(&self, recovery: FuzzDispatchDeadline) -> FuzzConnectionDeadline {
        FuzzConnectionDeadline(self.0.start_connection_for(recovery.0))
    }

    /// Return the overall request deadline.
    pub fn request_deadline(&self) -> FuzzDispatchDeadline {
        FuzzDispatchDeadline(self.0.request_deadline())
    }

    /// Return the remaining overall request duration, if bounded.
    pub fn request_remaining(&self) -> Option<Duration> {
        self.0.request_remaining()
    }

    /// Return whether `err` represents overall request timeout exhaustion.
    pub fn request_timed_out(&self, err: &AioductError) -> bool {
        self.0.request_timed_out(err)
    }
}
