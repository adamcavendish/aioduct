use std::future::Future;
use std::time::Duration;

use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::runtime::RuntimeCompletion;
use crate::runtime::time::RaceDeadline;

/// The overall clock starts once per request attempt. Each new connection
/// acquisition starts its own connect clock, including after protocol fallback.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AttemptTimeouts {
    clock: MonoClock,
    connect: Option<Duration>,
    request: Option<(MonoTime, Duration)>,
}

#[cfg(test)]
impl Default for AttemptTimeouts {
    fn default() -> Self {
        Self {
            clock: MonoClock::system(),
            connect: None,
            request: None,
        }
    }
}

impl AttemptTimeouts {
    #[cfg(test)]
    pub(crate) fn new(connect: Option<Duration>, total: Option<Duration>) -> Self {
        Self::with_clock(MonoClock::system(), connect, total)
    }

    #[cfg(test)]
    pub(crate) fn for_runtime<R: RuntimeCompletion>(
        connect: Option<Duration>,
        total: Option<Duration>,
    ) -> Self {
        Self::with_clock(MonoClock::for_runtime::<R>(), connect, total)
    }

    pub(crate) fn with_clock(
        clock: MonoClock,
        connect: Option<Duration>,
        total: Option<Duration>,
    ) -> Self {
        Self {
            clock,
            connect,
            request: total.map(|limit| (clock.now(), limit)),
        }
    }

    pub(crate) fn clock(self) -> MonoClock {
        self.clock
    }

    pub(crate) fn now(self) -> MonoTime {
        self.clock.now()
    }

    pub(crate) fn request_remaining(self) -> Option<Duration> {
        self.request.map(|(start, limit)| {
            start
                .saturating_add(limit)
                .saturating_duration_since(self.clock.now())
        })
    }

    pub(crate) fn request_deadline(self) -> DispatchDeadline {
        DispatchDeadline::bounded(
            self.clock,
            self.request
                .map(|(start, limit)| start.saturating_add(limit)),
            DeadlineKind::Request,
        )
    }

    pub(super) fn no_recovery_deadline(self) -> DispatchDeadline {
        DispatchDeadline::none()
    }

    pub(super) fn recovery_deadline(
        self,
        clock: Option<&crate::timeout::FirstByte>,
    ) -> DispatchDeadline {
        if let Some(first_byte) = clock {
            self.clock.assert_same_timeline(first_byte.clock());
        }
        self.request_deadline().with_earlier(
            self.clock,
            clock.and_then(crate::timeout::FirstByte::deadline),
            DeadlineKind::FirstByte,
        )
    }

    pub(crate) fn request_timed_out(self, error: &AioductError) -> bool {
        matches!(error, AioductError::Timeout) && self.request_remaining() == Some(Duration::ZERO)
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn start_connection(self) -> ConnectionDeadline {
        self.start_connection_for(DispatchDeadline::none())
    }

    /// A fresh connect clock can start while an earlier send's first-byte
    /// deadline is still running. The pool needs that absolute deadline too.
    pub(super) fn start_connection_for(self, recovery: DispatchDeadline) -> ConnectionDeadline {
        recovery.assert_same_timeline(self.clock);
        ConnectionDeadline {
            clock: self.clock,
            started: self.clock.now(),
            timeout: self.connect,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            pool_wait_end: None,
            request: if recovery.end().is_some() {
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

#[derive(Clone, Copy, Debug)]
struct BoundedDeadline {
    clock: MonoClock,
    end: MonoTime,
    kind: DeadlineKind,
}

/// The earliest absolute deadline for the current phase of dispatch.
/// Guards preparation only. A submitted request can have a final response ready.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DispatchDeadline {
    bounded: Option<BoundedDeadline>,
}

impl DispatchDeadline {
    pub(crate) const fn none() -> Self {
        Self { bounded: None }
    }

    fn bounded(clock: MonoClock, end: Option<MonoTime>, kind: DeadlineKind) -> Self {
        Self {
            bounded: end.map(|end| BoundedDeadline { clock, end, kind }),
        }
    }

    pub(crate) const fn end(self) -> Option<MonoTime> {
        match self.bounded {
            Some(bounded) => Some(bounded.end),
            None => None,
        }
    }

    pub(crate) const fn clock_and_end(self) -> Option<(MonoClock, MonoTime)> {
        match self.bounded {
            Some(bounded) => Some((bounded.clock, bounded.end)),
            None => None,
        }
    }

    pub(crate) fn assert_same_timeline(self, clock: MonoClock) {
        if let Some(bounded) = self.bounded {
            clock.assert_same_timeline(bounded.clock);
        }
    }

    fn with_earlier(self, clock: MonoClock, other: Option<MonoTime>, kind: DeadlineKind) -> Self {
        if let Some(existing) = self.bounded {
            existing.clock.assert_same_timeline(clock);
        }
        if let Some(end) = other
            && self.bounded.is_none_or(|current| end < current.end)
        {
            return Self {
                bounded: Some(BoundedDeadline { clock, end, kind }),
            };
        }
        self
    }

    /// Only an actual connect budget can implicate a pending dial.
    pub(crate) fn connect_end(self) -> Option<MonoTime> {
        self.bounded
            .filter(|bounded| matches!(bounded.kind, DeadlineKind::Connect))
            .map(|bounded| bounded.end)
    }

    /// Only an actual connect budget can implicate a pending dial.
    pub(crate) const fn connect_clock_and_end(self) -> Option<(MonoClock, MonoTime)> {
        match self.bounded {
            Some(BoundedDeadline {
                clock,
                end,
                kind: DeadlineKind::Connect,
            }) => Some((clock, end)),
            _ => None,
        }
    }

    pub(crate) fn timeout_error(self) -> AioductError {
        match self
            .bounded
            .map(|b| b.kind)
            .unwrap_or(DeadlineKind::Request)
        {
            DeadlineKind::Request => AioductError::Timeout,
            DeadlineKind::FirstByte => AioductError::ReadTimeout,
            DeadlineKind::Connect => AioductError::ConnectTimeout,
            DeadlineKind::PoolWait => crate::AioductError::PoolWaitTimeout,
        }
    }

    pub(crate) fn check(self) -> Result<(), AioductError> {
        if let Some(bounded) = self.bounded
            && bounded.clock.now() >= bounded.end
        {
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
    pub(super) fn guard_h3_opening<B>(self, request: &mut http::Request<B>) {
        if self.bounded.is_some() {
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
    clock: MonoClock,
    started: MonoTime,
    timeout: Option<Duration>,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) pool_wait_end: Option<MonoTime>,
    pub(crate) request: DispatchDeadline,
}

impl ConnectionDeadline {
    pub(crate) fn clock(self) -> MonoClock {
        self.clock
    }

    pub(crate) fn admission_deadline(self, pool_end: Option<MonoTime>) -> DispatchDeadline {
        self.acquisition_deadline()
            .with_earlier(self.clock, pool_end, DeadlineKind::PoolWait)
    }

    pub(crate) fn pool_wait_deadline(self, wait: Duration) -> Option<MonoTime> {
        if wait.is_zero() {
            return None;
        }
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if self.pool_wait_end.is_some() {
            return self.pool_wait_end;
        }
        Some(self.clock.now().saturating_add(wait))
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
        let connect = self.timeout.map(|limit| self.started.saturating_add(limit));
        self.request
            .with_earlier(self.clock, connect, DeadlineKind::Connect)
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn remaining(self) -> Result<Option<Duration>, AioductError> {
        let Some(timeout) = self.timeout else {
            return Ok(None);
        };
        let elapsed = self.clock.now().saturating_duration_since(self.started);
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
        self.clock.assert_runtime::<R>();
        let deadline = self.acquisition_deadline();
        // The timer wakes a pending caller. RaceDeadline also checks the
        // absolute deadline before each poll so a late poll cannot launch
        // another address.
        let result = match deadline.clock_and_end() {
            Some((clock, end)) => RaceDeadline::<R, _>::new(clock, end, future)
                .await
                .unwrap_or_else(|| Err(deadline.timeout_error())),
            None => future.await,
        };
        // If an inner operation with the same monotonic deadline returned a
        // timeout just as this budget elapsed, preserve the phase error.
        if result.as_ref().is_err_and(AioductError::is_timeout) {
            deadline.check()?;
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
        let clock = timeouts.clock();
        let first_byte = clock.now().plus(Duration::from_secs(4));
        let recovery = timeouts.request_deadline().with_earlier(
            clock,
            Some(first_byte),
            DeadlineKind::FirstByte,
        );
        let mut dial = timeouts.start_connection_for(recovery);
        let started = dial.started;
        dial.pool_wait_end = Some(clock.now());
        dial.end_pool_wait();
        let admission = dial.admission_deadline(dial.pool_wait_deadline(Duration::from_secs(10)));
        assert_eq!(admission.end(), Some(first_byte));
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
        let mut dial = AttemptTimeouts::new(Some(Duration::from_secs(8)), None).start_connection();
        let clock = dial.clock();
        let now = clock.now();
        let end = now.plus(Duration::from_secs(6));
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
        dial.request =
            DispatchDeadline::none().with_earlier(clock, Some(now), DeadlineKind::FirstByte);
        assert!(matches!(
            dial.admission_deadline(pool).timeout_error(),
            AioductError::ReadTimeout
        ));
        dial.request =
            DispatchDeadline::none().with_earlier(clock, Some(now), DeadlineKind::Request);
        assert!(matches!(
            dial.admission_deadline(pool).timeout_error(),
            AioductError::Timeout
        ));
    }

    #[test]
    fn recovery_reports_the_earlier_of_two_expired_deadlines() {
        let clock = MonoClock::system();
        let end = clock.now();
        let total = AttemptTimeouts {
            clock,
            connect: None,
            request: Some((end, Duration::ZERO)),
        }
        .request_deadline();
        let earlier = end.minus(Duration::from_millis(1));
        assert!(matches!(
            total
                .with_earlier(clock, Some(earlier), DeadlineKind::FirstByte)
                .check(),
            Err(AioductError::ReadTimeout)
        ));
        assert!(matches!(
            total
                .with_earlier(clock, Some(end), DeadlineKind::FirstByte)
                .check(),
            Err(AioductError::Timeout)
        ));
        assert!(matches!(
            total
                .with_earlier(clock, Some(clock.now()), DeadlineKind::FirstByte)
                .check(),
            Err(AioductError::Timeout)
        ));
    }

    #[test]
    fn deadline_without_timeout_has_no_remaining_limit() {
        FakeRuntime::enter(|rt| {
            let timeouts = AttemptTimeouts::for_runtime::<FakeRuntime>(None, None);
            let reads_before = rt.mono_reads();
            assert_eq!(timeouts.request_remaining(), None);
            let deadline = timeouts.start_connection();
            assert_eq!(deadline.remaining().unwrap(), None);
            assert!(deadline.check().is_ok());

            let none = DispatchDeadline::none();
            assert_eq!(none.end(), None);
            assert!(none.check().is_ok());
            assert_eq!(
                rt.block_on(none.before_dispatch(std::future::ready(7_u8)))
                    .unwrap(),
                7
            );
            assert_eq!(
                rt.mono_reads(),
                reads_before + 1,
                "only start_connection should read the clock; unbounded request_remaining and DispatchDeadline::none must perform zero reads"
            );
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock instances must share one monotonic Timeline")]
    fn recovery_deadline_rejects_mismatched_first_byte_timeline_in_debug_builds() {
        use http_body_util::BodyExt;

        FakeRuntime::enter(|rt| {
            let clock_a = MonoClock::for_runtime::<FakeRuntime>();
            rt.advance(Duration::from_millis(1));
            let clock_b = MonoClock::for_runtime::<FakeRuntime>();
            let timeouts = AttemptTimeouts::with_clock(clock_a, None, Some(Duration::from_secs(5)));
            let fb = crate::timeout::FirstByte::with_clock(clock_b, Duration::from_secs(1));
            let req = http::Request::new(crate::body::box_send_body(
                http_body_util::Empty::new().map_err(|never| match never {}),
            ));
            let _prepared = fb.prepare_for_mode::<crate::mode::SendMode>(req);
            let _ = timeouts.recovery_deadline(Some(&fb));
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock instances must share one monotonic Timeline")]
    fn start_connection_for_rejects_mismatched_recovery_timeline_in_debug_builds() {
        FakeRuntime::enter(|rt| {
            let clock_a = MonoClock::for_runtime::<FakeRuntime>();
            rt.advance(Duration::from_millis(1));
            let clock_b = MonoClock::for_runtime::<FakeRuntime>();
            let timeouts_a =
                AttemptTimeouts::with_clock(clock_a, Some(Duration::from_secs(1)), None);
            let timeouts_b =
                AttemptTimeouts::with_clock(clock_b, None, Some(Duration::from_secs(5)));
            let _ = timeouts_a.start_connection_for(timeouts_b.request_deadline());
        });
    }

    #[test]
    fn duration_max_budgets_never_drop_deadlines() {
        FakeRuntime::enter(|_rt| {
            let timeouts = AttemptTimeouts::for_runtime::<FakeRuntime>(
                Some(Duration::MAX),
                Some(Duration::MAX),
            );
            assert_eq!(
                timeouts.request_deadline().end(),
                Some(MonoTime::ZERO.saturating_add(Duration::MAX))
            );
            let dial = timeouts.start_connection();
            assert_eq!(
                dial.acquisition_deadline().end(),
                Some(MonoTime::ZERO.saturating_add(Duration::MAX))
            );
            assert_eq!(
                dial.pool_wait_deadline(Duration::MAX),
                Some(MonoTime::ZERO.saturating_add(Duration::MAX))
            );
        });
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

    #[test]
    fn run_proxy_step_distinguishes_ready_results_from_deadline_expiry() {
        use crate::runtime::fake::FakeRuntime;

        FakeRuntime::enter(|rt| {
            rt.block_on(async {
                let deadline = AttemptTimeouts::for_runtime::<FakeRuntime>(
                    Some(Duration::from_millis(200)),
                    None,
                )
                .start_connection();
                let ready_ok = deadline
                    .run_proxy_step::<FakeRuntime, _, _, AioductError>(async {
                        Ok::<_, AioductError>(42)
                    })
                    .await;
                assert!(matches!(ready_ok, ProxyStepResult::Ready(Ok(42))));

                let inner_timeout = deadline
                    .run_proxy_step::<FakeRuntime, _, (), AioductError>(async {
                        Err(AioductError::Timeout)
                    })
                    .await;
                assert!(matches!(
                    inner_timeout,
                    ProxyStepResult::Ready(Err(AioductError::Timeout))
                ));

                let expired_connect = AttemptTimeouts::for_runtime::<FakeRuntime>(
                    Some(Duration::from_millis(10)),
                    None,
                )
                .start_connection();
                let connect_expired = expired_connect
                    .run_proxy_step::<FakeRuntime, _, (), AioductError>(std::future::pending())
                    .await;
                assert!(matches!(
                    connect_expired,
                    ProxyStepResult::DeadlineExpired(AioductError::ConnectTimeout)
                ));

                let expired_request =
                    AttemptTimeouts::for_runtime::<FakeRuntime>(None, Some(Duration::ZERO))
                        .start_connection();
                let polled = std::sync::atomic::AtomicBool::new(false);
                let request_expired = expired_request
                    .run_proxy_step::<FakeRuntime, _, (), AioductError>(async {
                        polled.store(true, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    })
                    .await;
                assert!(matches!(
                    request_expired,
                    ProxyStepResult::DeadlineExpired(AioductError::Timeout)
                ));
                assert!(!polled.load(std::sync::atomic::Ordering::SeqCst));
            });
        });
    }
}
