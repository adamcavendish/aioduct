use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use aioduct::__fuzz::client_connection_lifecycle::{
    FuzzAttemptTimeouts, FuzzDispatchDeadline, FuzzFirstByte, FuzzProxyStepResult,
};
use aioduct::error::AioductError;
use aioduct::runtime::{MonoTime, RuntimeCompletion};

use crate::virtual_clock::{ClockGuard, FuzzSendRuntime, poll_ready_fut};

const MAX_OPS: usize = 64;

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzDurationSpec {
    None,
    Zero,
    Max,
    Nanos(u64),
}

impl FuzzDurationSpec {
    fn to_option(self) -> Option<Duration> {
        match self {
            Self::None => None,
            Self::Zero => Some(Duration::ZERO),
            Self::Max => Some(Duration::MAX),
            Self::Nanos(ns) => Some(Duration::from_nanos(ns)),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzDeadlineOp {
    AdvanceNanos(u64),
    CheckInvariants,
    PollBeforeDispatch {
        target: u8,
        pool_wait_ns: Option<u64>,
    },
    RunConnection {
        inner_delay_ns: Option<u64>,
        inner_outcome: u8,
    },
    RunProxyStep {
        inner_delay_ns: Option<u64>,
        inner_outcome: u8,
    },
    StartFirstByte {
        local_mode: bool,
        duration: FuzzDurationSpec,
    },
    ClearFirstByte,
    EndPoolWait,
    RestartConnection,
}

fn saturating_deadline(start: MonoTime, dur: Option<Duration>) -> Option<MonoTime> {
    dur.map(|limit| start.saturating_add(limit))
}

fn fold_earlier(
    candidates: &[(Option<MonoTime>, AioductError)],
) -> (Option<MonoTime>, AioductError) {
    let mut best_end: Option<MonoTime> = None;
    let mut best_err = AioductError::Timeout;
    for (end_opt, err) in candidates {
        if let Some(end) = *end_opt
            && best_end.is_none_or(|current| end < current)
        {
            best_end = Some(end);
            best_err = err.clone();
        }
    }
    (best_end, best_err)
}

fn assert_deadline_matches(
    actual: FuzzDispatchDeadline,
    expected_end: Option<MonoTime>,
    expected_err: &AioductError,
    now: MonoTime,
    label: &str,
) {
    assert_eq!(actual.end(), expected_end, "{label}: end mismatch");
    if expected_end.is_some() {
        assert_eq!(
            &actual.timeout_error(),
            expected_err,
            "{label}: timeout_error mismatch"
        );
        assert_eq!(
            actual.connect_end(),
            expected_end.filter(|_| matches!(expected_err, AioductError::ConnectTimeout)),
            "{label}: connect_end mismatch"
        );
    } else {
        assert_eq!(actual.connect_end(), None, "{label}: unset connect_end");
    }
    if expected_end.is_some_and(|end| now >= end) {
        assert_eq!(
            actual.check(),
            Err(expected_err.clone()),
            "{label}: expired check() must fail with winning error"
        );
    } else {
        assert!(
            actual.check().is_ok(),
            "{label}: unexpired check() must pass"
        );
    }
}

pub(crate) fn run_connection_deadline_sequence(
    connect: FuzzDurationSpec,
    total: FuzzDurationSpec,
    initial_first_byte: FuzzDurationSpec,
    ops: &[FuzzDeadlineOp],
) {
    let clock = ClockGuard::enter();
    let connect_dur = connect.to_option();
    let total_dur = total.to_option();
    let timeouts = FuzzAttemptTimeouts::with_runtime::<FuzzSendRuntime>(connect_dur, total_dur);
    let start = timeouts.now();

    let no_recovery = timeouts.no_recovery_deadline();
    assert_eq!(no_recovery.end(), None);
    assert_eq!(no_recovery.connect_end(), None);
    assert!(no_recovery.check().is_ok());

    let mut first_byte_opt = initial_first_byte
        .to_option()
        .map(FuzzFirstByte::with_runtime::<FuzzSendRuntime>);
    let mut dial_started = timeouts.now();
    let initial_recovery = timeouts.recovery_deadline(first_byte_opt.as_ref());
    let mut dial = timeouts.start_connection_for(initial_recovery);

    let request_end = saturating_deadline(start, total_dur);
    let mut active_recovery_base = if initial_recovery.end().is_some() {
        initial_recovery
    } else {
        timeouts.request_deadline()
    };

    for op in ops.iter().take(MAX_OPS) {
        let now = timeouts.now();
        match *op {
            FuzzDeadlineOp::AdvanceNanos(delta_ns) => {
                clock.advance(delta_ns.min(100_000_000_000));
            }
            FuzzDeadlineOp::CheckInvariants => {
                let expected_req_rem = total_dur
                    .map(|limit| limit.saturating_sub(now.saturating_duration_since(start)));
                assert_eq!(timeouts.request_remaining(), expected_req_rem);

                let req_dl = timeouts.request_deadline();
                assert_deadline_matches(
                    req_dl,
                    request_end,
                    &AioductError::Timeout,
                    now,
                    "request_deadline",
                );

                let zero_rem = expected_req_rem == Some(Duration::ZERO);
                assert_eq!(timeouts.request_timed_out(&AioductError::Timeout), zero_rem);
                assert!(!timeouts.request_timed_out(&AioductError::ConnectTimeout));
                assert!(!timeouts.request_timed_out(&AioductError::ReadTimeout));
                assert!(!timeouts.request_timed_out(&AioductError::PoolWaitTimeout));

                let fb_end = first_byte_opt.as_ref().and_then(FuzzFirstByte::deadline);
                let rec_dl = timeouts.recovery_deadline(first_byte_opt.as_ref());
                let (exp_rec_end, exp_rec_err) = fold_earlier(&[
                    (request_end, AioductError::Timeout),
                    (fb_end, AioductError::ReadTimeout),
                ]);
                assert_deadline_matches(
                    rec_dl,
                    exp_rec_end,
                    &exp_rec_err,
                    now,
                    "recovery_deadline",
                );

                assert_eq!(dial.pool_wait_deadline(Duration::ZERO), None);
                assert_eq!(
                    dial.pool_wait_deadline(Duration::MAX),
                    Some(now.saturating_add(Duration::MAX))
                );

                let conn_end = saturating_deadline(dial_started, connect_dur);
                let (exp_acq_end, exp_acq_err) = fold_earlier(&[
                    (
                        active_recovery_base.end(),
                        active_recovery_base.timeout_error(),
                    ),
                    (conn_end, AioductError::ConnectTimeout),
                ]);
                let acq = dial.acquisition_deadline();
                assert_deadline_matches(
                    acq,
                    exp_acq_end,
                    &exp_acq_err,
                    now,
                    "acquisition_deadline",
                );

                let elapsed = now.saturating_duration_since(dial_started);
                match connect_dur {
                    None => assert_eq!(dial.remaining(), Ok(None)),
                    Some(limit) if elapsed >= limit => {
                        assert_eq!(dial.remaining(), Err(AioductError::ConnectTimeout));
                    }
                    Some(limit) => {
                        assert_eq!(dial.remaining(), Ok(Some(limit - elapsed)));
                    }
                }
            }
            FuzzDeadlineOp::PollBeforeDispatch {
                target,
                pool_wait_ns,
            } => {
                let dl = match target % 4 {
                    0 => timeouts.request_deadline(),
                    1 => timeouts.recovery_deadline(first_byte_opt.as_ref()),
                    2 => dial.acquisition_deadline(),
                    _ => {
                        let pool_end = pool_wait_ns
                            .map(Duration::from_nanos)
                            .and_then(|d| dial.pool_wait_deadline(d));
                        let adm = dial.admission_deadline(pool_end);
                        let (exp_end, exp_err) = fold_earlier(&[
                            (
                                dial.acquisition_deadline().end(),
                                dial.acquisition_deadline().timeout_error(),
                            ),
                            (pool_end, AioductError::PoolWaitTimeout),
                        ]);
                        assert_deadline_matches(adm, exp_end, &exp_err, now, "admission_deadline");
                        adm
                    }
                };
                let polled = Arc::new(AtomicBool::new(false));
                let polled_inner = Arc::clone(&polled);
                let result = poll_ready_fut(dl.before_dispatch(async move {
                    polled_inner.store(true, Ordering::SeqCst);
                    123u32
                }));
                if dl.end().is_some_and(|end| now >= end) {
                    assert_eq!(result, Some(Err(dl.timeout_error())));
                    assert!(
                        !polled.load(Ordering::SeqCst),
                        "expired before_dispatch must fail closed without polling inner future"
                    );
                } else {
                    assert_eq!(result, Some(Ok(123u32)));
                    assert!(polled.load(Ordering::SeqCst));
                }
            }
            FuzzDeadlineOp::RunConnection {
                inner_delay_ns,
                inner_outcome,
            } => {
                let acq = dial.acquisition_deadline();
                let delay = inner_delay_ns.map(|ns| Duration::from_nanos(ns.min(5_000_000_000)));
                let outcome = {
                    let mut fut = pin!(dial.run::<FuzzSendRuntime, _, u32>(async move {
                        match delay {
                            Some(d) => FuzzSendRuntime::sleep(d).await,
                            None => std::future::pending::<()>().await,
                        }
                        match inner_outcome % 4 {
                            0 => Ok(7u32),
                            1 => Err(AioductError::Timeout),
                            2 => Err(AioductError::ConnectTimeout),
                            _ => Err(AioductError::InvalidUrl("inner".to_owned())),
                        }
                    }));
                    let mut cx = Context::from_waker(Waker::noop());
                    let mut out = None;
                    for _ in 0..4 {
                        if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                            out = Some(res);
                            break;
                        }
                        let step_ns = delay
                            .and_then(|d| u64::try_from(d.as_nanos()).ok())
                            .unwrap_or(5_000_000_000)
                            .min(5_000_000_000);
                        let acq_rem = acq.end().and_then(|end| {
                            u64::try_from(end.saturating_duration_since(timeouts.now()).as_nanos())
                                .ok()
                        });
                        let jump = match (delay, acq_rem) {
                            (None, Some(rem)) => rem,
                            (Some(_), Some(rem)) => rem.min(step_ns),
                            _ => step_ns,
                        };
                        if jump == 0 {
                            break;
                        }
                        clock.advance(jump);
                    }
                    out
                };
                assert_eq!(
                    clock.pending_timers(),
                    0,
                    "ConnectionDeadline::run must leak zero timers"
                );
                if let Some(res) = outcome {
                    if acq.end().is_some_and(|end| now >= end) {
                        assert_eq!(res, Err(acq.timeout_error()));
                    } else if let Err(err) = res
                        && err.is_timeout()
                        && acq.end().is_some_and(|end| timeouts.now() >= end)
                    {
                        assert_eq!(err, acq.timeout_error());
                    }
                }
            }
            FuzzDeadlineOp::RunProxyStep {
                inner_delay_ns,
                inner_outcome,
            } => {
                let acq = dial.acquisition_deadline();
                let delay = inner_delay_ns.map(|ns| Duration::from_nanos(ns.min(5_000_000_000)));
                let step_out = {
                    let mut fut = pin!(
                        dial.run_proxy_step::<FuzzSendRuntime, _, u32, AioductError>(async move {
                            match delay {
                                Some(d) => FuzzSendRuntime::sleep(d).await,
                                None => std::future::pending::<()>().await,
                            }
                            match inner_outcome % 3 {
                                0 => Ok(9u32),
                                1 => Err(AioductError::Timeout),
                                _ => Err(AioductError::InvalidUrl("proxy".to_owned())),
                            }
                        })
                    );
                    let mut cx = Context::from_waker(Waker::noop());
                    let mut out = None;
                    for _ in 0..4 {
                        if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                            out = Some(res);
                            break;
                        }
                        let acq_rem = acq.end().and_then(|end| {
                            u64::try_from(end.saturating_duration_since(timeouts.now()).as_nanos())
                                .ok()
                        });
                        let jump = acq_rem.unwrap_or(1_000_000).min(5_000_000_000);
                        if jump == 0 {
                            break;
                        }
                        clock.advance(jump);
                    }
                    out
                };
                assert_eq!(
                    clock.pending_timers(),
                    0,
                    "ConnectionDeadline::run_proxy_step must leak zero timers"
                );
                if let Some(res) = step_out {
                    match res {
                        FuzzProxyStepResult::Ready(Ok(val)) => assert_eq!(val, 9u32),
                        FuzzProxyStepResult::Ready(Err(err)) => {
                            assert!(matches!(
                                err,
                                AioductError::Timeout | AioductError::InvalidUrl(_)
                            ));
                        }
                        FuzzProxyStepResult::DeadlineExpired(err) => {
                            assert!(err.is_timeout());
                            if acq.end().is_some_and(|end| now >= end) {
                                assert_eq!(err, acq.timeout_error());
                            }
                        }
                    }
                }
            }
            FuzzDeadlineOp::StartFirstByte {
                local_mode,
                duration,
            } => {
                if let Some(dur) = duration.to_option() {
                    let fb = FuzzFirstByte::with_runtime::<FuzzSendRuntime>(dur);
                    if local_mode {
                        fb.finish_local();
                    } else {
                        fb.finish_send();
                    }
                    let expected_end = saturating_deadline(timeouts.now(), Some(dur));
                    assert_eq!(fb.deadline(), expected_end);
                    first_byte_opt = Some(fb);
                } else {
                    first_byte_opt = None;
                }
            }
            FuzzDeadlineOp::ClearFirstByte => {
                if let Some(fb) = first_byte_opt.as_ref() {
                    fb.clear();
                    assert_eq!(fb.deadline(), None);
                }
            }
            FuzzDeadlineOp::EndPoolWait => {
                dial.end_pool_wait();
            }
            FuzzDeadlineOp::RestartConnection => {
                dial_started = timeouts.now();
                let recovery = timeouts.recovery_deadline(first_byte_opt.as_ref());
                dial = timeouts.start_connection_for(recovery);
                active_recovery_base = if recovery.end().is_some() {
                    recovery
                } else {
                    timeouts.request_deadline()
                };
            }
        }
    }

    drop(first_byte_opt);
    assert_eq!(clock.pending_timers(), 0);
}
