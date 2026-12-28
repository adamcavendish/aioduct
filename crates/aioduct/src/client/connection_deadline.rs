use std::future::Future;
use std::time::{Duration, Instant};

use crate::error::AioductError;
use crate::runtime::RuntimeCompletion;

/// The overall clock starts once per request attempt. Each new connection
/// acquisition starts its own connect clock, including after protocol fallback.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AttemptTimeouts {
    now: fn() -> Instant,
    connect: Option<Duration>,
    request: Option<(Instant, Duration)>,
}

#[cfg(test)]
impl Default for AttemptTimeouts {
    fn default() -> Self {
        Self {
            now: Instant::now,
            connect: None,
            request: None,
        }
    }
}

impl AttemptTimeouts {
    #[cfg(test)]
    pub(crate) fn new(connect: Option<Duration>, total: Option<Duration>) -> Self {
        Self::with_clock(Instant::now, connect, total)
    }

    pub(crate) fn for_runtime<R: RuntimeCompletion>(
        connect: Option<Duration>,
        total: Option<Duration>,
    ) -> Self {
        Self::with_clock(R::now, connect, total)
    }

    pub(crate) fn with_clock(
        now: fn() -> Instant,
        connect: Option<Duration>,
        total: Option<Duration>,
    ) -> Self {
        Self {
            now,
            connect,
            request: total.map(|limit| (now(), limit)),
        }
    }

    pub(crate) fn now(self) -> Instant {
        (self.now)()
    }

    pub(crate) fn request_budget(self) -> Option<(Instant, Duration)> {
        self.request
    }

    pub(crate) fn request_remaining(self) -> Option<Duration> {
        self.request_remaining_at((self.now)())
    }

    fn request_remaining_at(self, now: Instant) -> Option<Duration> {
        self.request.map(|(start, limit)| {
            if now >= start {
                limit.saturating_sub(now.saturating_duration_since(start))
            } else {
                limit.saturating_add(start.saturating_duration_since(now))
            }
        })
    }

    pub(crate) fn request_deadline(self) -> DispatchDeadline {
        DispatchDeadline {
            now: self.now,
            end: self
                .request
                .and_then(|(start, limit)| start.checked_add(limit)),
            kind: DeadlineKind::Request,
        }
    }

    pub(super) fn no_recovery_deadline(self) -> DispatchDeadline {
        DispatchDeadline::with_clock(self.now)
    }

    pub(super) fn recovery_deadline(
        self,
        clock: Option<&crate::timeout::FirstByte>,
    ) -> DispatchDeadline {
        self.request_deadline().with_earlier(
            clock.and_then(crate::timeout::FirstByte::deadline),
            DeadlineKind::FirstByte,
        )
    }

    pub(crate) fn request_timed_out(self, error: &AioductError) -> bool {
        matches!(error, AioductError::Timeout) && self.request_remaining() == Some(Duration::ZERO)
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn start_connection(self) -> ConnectionDeadline {
        self.start_connection_for(DispatchDeadline::with_clock(self.now))
    }

    /// A fresh connect clock can start while an earlier send's first-byte
    /// deadline is still running. The pool needs that absolute deadline too.
    pub(super) fn start_connection_for(self, recovery: DispatchDeadline) -> ConnectionDeadline {
        ConnectionDeadline {
            now: self.now,
            started: (self.now)(),
            timeout: self.connect,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            pool_wait_end: None,
            request: if recovery.end.is_some() {
                recovery
            } else {
                self.request_deadline()
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
enum DeadlineKind {
    #[default]
    Request,
    FirstByte,
    Connect,
    PoolWait,
}

/// The earliest absolute deadline for the current phase of dispatch.
/// Guards preparation only. A submitted request can have a final response ready.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DispatchDeadline {
    now: fn() -> Instant,
    pub(crate) end: Option<Instant>,
    kind: DeadlineKind,
}

#[cfg(test)]
impl Default for DispatchDeadline {
    fn default() -> Self {
        Self::with_clock(Instant::now)
    }
}

impl DispatchDeadline {
    fn with_clock(now: fn() -> Instant) -> Self {
        Self {
            now,
            end: None,
            kind: DeadlineKind::Request,
        }
    }

    #[cfg(any(test, all(feature = "http3", feature = "rustls")))]
    pub(crate) fn none_for_runtime<R: RuntimeCompletion>() -> Self {
        Self::with_clock(R::now)
    }

    fn with_earlier(self, other: Option<Instant>, kind: DeadlineKind) -> Self {
        if let Some(end) = other
            && self.end.is_none_or(|current| end < current)
        {
            return Self {
                now: self.now,
                end: Some(end),
                kind,
            };
        }
        self
    }

    /// Only an actual connect budget can implicate a pending dial.
    pub(crate) fn connect_end(self) -> Option<Instant> {
        self.end
            .filter(|_| matches!(self.kind, DeadlineKind::Connect))
    }

    pub(crate) fn timeout_error(self) -> AioductError {
        match self.kind {
            DeadlineKind::Request => AioductError::Timeout,
            DeadlineKind::FirstByte => AioductError::ReadTimeout,
            DeadlineKind::Connect => AioductError::ConnectTimeout,
            DeadlineKind::PoolWait => crate::AioductError::PoolWaitTimeout,
        }
    }

    pub(crate) fn check(self) -> Result<(), AioductError> {
        if self.end.is_some_and(|end| (self.now)() >= end) {
            return Err(self.timeout_error());
        }
        Ok(())
    }

    pub(crate) fn before_dispatch<F: Future>(self, future: F) -> BeforeDispatch<F> {
        BeforeDispatch {
            deadline: self,
            future,
        }
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn guard_h3_opening(self, request: &mut http::Request<crate::body::BoxBodySend>) {
        if self.end.is_some() {
            request.extensions_mut().insert(self);
        }
    }
}

pin_project_lite::pin_project! {
    pub(crate) struct BeforeDispatch<F> {
        deadline: DispatchDeadline,
        #[pin]
        future: F,
    }
}

impl<F: Future> Future for BeforeDispatch<F> {
    type Output = Result<F::Output, AioductError>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.project();
        this.deadline.check()?;
        this.future.poll(cx).map(Ok)
    }
}

/// One absolute budget for a fresh connection acquisition.
///
/// Each phase receives only the time left from the original budget. A new
/// value is created only when dispatch starts a distinct fresh acquisition.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnectionDeadline {
    now: fn() -> Instant,
    started: Instant,
    timeout: Option<Duration>,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) pool_wait_end: Option<Instant>,
    pub(crate) request: DispatchDeadline,
}

impl ConnectionDeadline {
    pub(crate) fn admission_deadline(self, pool_end: Option<Instant>) -> DispatchDeadline {
        self.acquisition_deadline()
            .with_earlier(pool_end, DeadlineKind::PoolWait)
    }

    pub(crate) fn pool_wait_deadline(self, wait: Duration) -> Option<Instant> {
        if wait.is_zero() {
            return None;
        }
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if self.pool_wait_end.is_some() {
            return self.pool_wait_end;
        }
        (self.now)().checked_add(wait)
    }

    /// A route change before accepting a dial grant continues the same FIFO
    /// wait. Once accepted, setup and disposal use only the acquisition budget.
    pub(super) fn end_pool_wait(&mut self) {
        #[cfg(all(feature = "http3", feature = "rustls"))]
        {
            self.pool_wait_end = None;
        }
    }

    pub(crate) fn acquisition_deadline(self) -> DispatchDeadline {
        let connect = self
            .timeout
            .and_then(|limit| self.started.checked_add(limit));
        self.request.with_earlier(connect, DeadlineKind::Connect)
    }

    pub(crate) fn remaining(self) -> Result<Option<Duration>, AioductError> {
        let Some(timeout) = self.timeout else {
            return Ok(None);
        };
        let elapsed = (self.now)().saturating_duration_since(self.started);
        if elapsed >= timeout {
            return Err(AioductError::ConnectTimeout);
        }
        Ok(Some(timeout - elapsed))
    }

    pub(crate) fn check(self) -> Result<(), AioductError> {
        self.acquisition_deadline().check()
    }

    pub(crate) async fn run<R, F, T>(self, future: F) -> Result<T, AioductError>
    where
        R: RuntimeCompletion,
        F: Future<Output = Result<T, AioductError>>,
    {
        // The timer wakes a pending caller. Check the absolute deadline before
        // each poll as well: a late poll can otherwise launch another address.
        let future = std::pin::pin!(future);
        let result = self
            .acquisition_deadline()
            .before_dispatch(async {
                crate::timeout::connect_timeout::<R, _, _>(future, self.remaining()?).await
            })
            .await?;
        // If an inner operation with the same monotonic deadline returned a
        // timeout just as this budget elapsed, preserve the phase error.
        if result.as_ref().is_err_and(AioductError::is_timeout) {
            self.acquisition_deadline().check()?;
        }
        result
    }

    /// Run a single proxy establishment step under the shared connection budget,
    /// distinguishing deadline expiry from an inner step error so the proxy state
    /// machine can classify non-deadline failures by endpoint owner.
    pub(super) async fn run_proxy_step<R, F, T, E>(self, future: F) -> ProxyStepResult<T, E>
    where
        R: RuntimeCompletion,
        F: Future<Output = Result<T, E>>,
    {
        let future = std::pin::pin!(future);
        match self.run::<R, _, _>(async { Ok(future.await) }).await {
            Ok(result) => ProxyStepResult::Ready(result),
            Err(error) => ProxyStepResult::DeadlineExpired(error),
        }
    }
}

pub(super) enum ProxyStepResult<T, E> {
    Ready(Result<T, E>),
    DeadlineExpired(AioductError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::fake::FakeRuntime;

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[test]
    fn ending_a_pool_wait_preserves_the_acquisition_and_first_byte_deadlines() {
        let timeouts =
            AttemptTimeouts::new(Some(Duration::from_secs(5)), Some(Duration::from_secs(8)));
        let first_byte = Instant::now() + Duration::from_secs(4);
        let recovery = timeouts
            .request_deadline()
            .with_earlier(Some(first_byte), DeadlineKind::FirstByte);
        let mut dial = timeouts.start_connection_for(recovery);
        let started = dial.started;
        dial.pool_wait_end = Some(Instant::now());
        dial.end_pool_wait();
        let admission = dial.admission_deadline(dial.pool_wait_deadline(Duration::from_secs(10)));
        assert_eq!(admission.end, Some(first_byte));
        assert!(matches!(
            admission.timeout_error(),
            AioductError::ReadTimeout
        ));
        assert_eq!(dial.started, started);
        assert_eq!(dial.timeout, timeouts.connect);
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[test]
    fn reentered_admission_keeps_the_original_wait_and_the_earliest_timeout_kind() {
        let now = Instant::now();
        let mut dial = AttemptTimeouts::new(Some(Duration::from_secs(8)), None).start_connection();
        let end = now + Duration::from_secs(6);
        dial.pool_wait_end = Some(end);
        let pool = dial.pool_wait_deadline(Duration::from_secs(10));
        assert_eq!(pool, Some(end));
        assert!(matches!(
            dial.admission_deadline(pool).timeout_error(),
            AioductError::PoolWaitTimeout
        ));
        dial.timeout = Some(Duration::from_secs(4));
        assert!(matches!(
            dial.admission_deadline(pool).timeout_error(),
            AioductError::ConnectTimeout
        ));
        dial.request = DispatchDeadline::default().with_earlier(Some(now), DeadlineKind::FirstByte);
        assert!(matches!(
            dial.admission_deadline(pool).timeout_error(),
            AioductError::ReadTimeout
        ));
        dial.request = DispatchDeadline::default().with_earlier(Some(now), DeadlineKind::Request);
        assert!(matches!(
            dial.admission_deadline(pool).timeout_error(),
            AioductError::Timeout
        ));
    }

    #[test]
    fn recovery_reports_the_earlier_of_two_expired_deadlines() {
        let end = Instant::now();
        let total = AttemptTimeouts {
            now: Instant::now,
            connect: None,
            request: Some((end, Duration::ZERO)),
        }
        .request_deadline();
        let earlier = end - Duration::from_millis(1);
        assert!(matches!(
            total
                .with_earlier(Some(earlier), DeadlineKind::FirstByte)
                .check(),
            Err(AioductError::ReadTimeout)
        ));
        assert!(matches!(
            total
                .with_earlier(Some(end), DeadlineKind::FirstByte)
                .check(),
            Err(AioductError::Timeout)
        ));
        assert!(matches!(
            total
                .with_earlier(Some(Instant::now()), DeadlineKind::FirstByte)
                .check(),
            Err(AioductError::Timeout)
        ));
    }

    #[test]
    fn deadline_without_timeout_has_no_remaining_limit() {
        let deadline = AttemptTimeouts::default().start_connection();

        assert_eq!(deadline.remaining().unwrap(), None);
        assert!(deadline.check().is_ok());

        let none = DispatchDeadline::none_for_runtime::<FakeRuntime>();
        assert_eq!(none.end, None);
        assert!(none.check().is_ok());
    }

    #[test]
    fn deadline_reports_a_decreasing_remaining_budget() {
        FakeRuntime::enter(|rt| {
            let deadline =
                AttemptTimeouts::for_runtime::<FakeRuntime>(Some(Duration::from_millis(100)), None)
                    .start_connection();
            let first = deadline.remaining().unwrap().unwrap();
            assert_eq!(first, Duration::from_millis(100));
            rt.advance(Duration::from_millis(25));
            let second = deadline.remaining().unwrap().unwrap();
            assert_eq!(second, Duration::from_millis(75));
            assert!(second < first);
        });
    }

    #[test]
    fn expired_deadline_is_a_connect_timeout() {
        FakeRuntime::enter(|rt| {
            let deadline =
                AttemptTimeouts::for_runtime::<FakeRuntime>(Some(Duration::from_millis(10)), None)
                    .start_connection();
            rt.advance(Duration::from_millis(9));
            assert!(deadline.check().is_ok());
            rt.advance(Duration::from_millis(1));
            assert!(matches!(
                deadline.check(),
                Err(AioductError::ConnectTimeout)
            ));
        });
    }

    #[test]
    fn sequential_phases_share_one_budget() {
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            let deadline =
                AttemptTimeouts::for_runtime::<FakeRuntime>(Some(Duration::from_millis(200)), None)
                    .start_connection();
            rt.block_on(async {
                deadline
                    .run::<FakeRuntime, _, _>(async {
                        FakeRuntime::sleep(Duration::from_millis(40)).await;
                        Ok(())
                    })
                    .await
                    .unwrap();
                assert_eq!(FakeRuntime::now(), start + Duration::from_millis(40));

                let result = deadline
                    .run::<FakeRuntime, _, ()>(std::future::pending())
                    .await;

                assert!(matches!(result, Err(AioductError::ConnectTimeout)));
                assert_eq!(FakeRuntime::now(), start + Duration::from_millis(200));
            });
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn run_preserves_inner_dns_timeout_with_remaining_budget_and_upgrades_on_expiry() {
        use std::io::ErrorKind;

        use crate::dns::DnsError;
        use crate::runtime::fake::FakeRuntime;

        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();

            // 1. Inner DNS timeout returned while outer connect budget still has remaining time
            //    is preserved as AioductError::Dns(...) instead of ConnectTimeout.
            let deadline =
                AttemptTimeouts::for_runtime::<FakeRuntime>(Some(Duration::from_millis(500)), None)
                    .start_connection();
            let preserved = rt.block_on(deadline.run::<FakeRuntime, _, ()>(async {
                FakeRuntime::sleep(Duration::from_millis(50)).await;
                Err(AioductError::Dns(DnsError::TimedOut))
            }));
            assert!(matches!(
                preserved,
                Err(AioductError::Dns(DnsError::TimedOut))
            ));
            assert_eq!(FakeRuntime::now(), start + Duration::from_millis(50));

            // 2. Inner DNS Connect(TimedOut) completing at exact outer connect deadline expiry
            //    is promoted to the phase timeout (ConnectTimeout).
            let exact_connect =
                AttemptTimeouts::for_runtime::<FakeRuntime>(Some(Duration::from_millis(100)), None)
                    .start_connection();
            let upgraded = rt.block_on(exact_connect.run::<FakeRuntime, _, ()>(async {
                rt.advance(Duration::from_millis(100));
                Err(AioductError::Dns(DnsError::Connect {
                    kind: ErrorKind::TimedOut,
                    os_code: None,
                    message: "connect timed out".to_owned(),
                }))
            }));
            assert!(matches!(upgraded, Err(AioductError::ConnectTimeout)));

            // 3. Inner DNS timeout completing at exact outer request deadline expiry
            //    is promoted to AioductError::Timeout.
            let exact_request =
                AttemptTimeouts::for_runtime::<FakeRuntime>(None, Some(Duration::from_millis(100)))
                    .start_connection();
            let upgraded_req = rt.block_on(exact_request.run::<FakeRuntime, _, ()>(async {
                rt.advance(Duration::from_millis(100));
                Err(AioductError::Dns(DnsError::TimedOut))
            }));
            assert!(matches!(upgraded_req, Err(AioductError::Timeout)));
        });
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn run_proxy_step_distinguishes_ready_results_from_deadline_expiry() {
        use crate::runtime::TokioRuntime;

        let deadline =
            AttemptTimeouts::new(Some(Duration::from_millis(200)), None).start_connection();
        let ready_ok = deadline
            .run_proxy_step::<TokioRuntime, _, _, AioductError>(async { Ok::<_, AioductError>(42) })
            .await;
        assert!(matches!(ready_ok, ProxyStepResult::Ready(Ok(42))));

        let inner_timeout = deadline
            .run_proxy_step::<TokioRuntime, _, (), AioductError>(async {
                Err(AioductError::Timeout)
            })
            .await;
        assert!(matches!(
            inner_timeout,
            ProxyStepResult::Ready(Err(AioductError::Timeout))
        ));

        let expired_connect =
            AttemptTimeouts::new(Some(Duration::from_millis(10)), None).start_connection();
        let connect_expired = expired_connect
            .run_proxy_step::<TokioRuntime, _, (), AioductError>(std::future::pending())
            .await;
        assert!(matches!(
            connect_expired,
            ProxyStepResult::DeadlineExpired(AioductError::ConnectTimeout)
        ));

        let expired_request = AttemptTimeouts::new(None, Some(Duration::ZERO)).start_connection();
        let polled = std::sync::atomic::AtomicBool::new(false);
        let request_expired = expired_request
            .run_proxy_step::<TokioRuntime, _, (), AioductError>(async {
                polled.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
            .await;
        assert!(matches!(
            request_expired,
            ProxyStepResult::DeadlineExpired(AioductError::Timeout)
        ));
        assert!(!polled.load(std::sync::atomic::Ordering::SeqCst));
    }
}
