//! Thin internal fuzz facade for `connection_lifecycle` observation and H2 recovery.

use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Empty};

use super::deadline_fuzz_shim::FuzzFirstByte;
use super::mock_io_fuzz_shim::FuzzSendConn;
use super::{
    ConnectionSource, H2Recovery, HttpEngineCore, observe_connection_acquired,
    observe_pool_lookup_result, observe_pool_lookup_start, observe_transport_retry,
};
use crate::body::BoxBodySend;
use crate::client::replay::{ReplayReason, RequestReplayPolicy, StaleReplayBudget};
use crate::client::request_replay::ReplayableRequestHead;
use crate::client::{AttemptTimeouts, BodyReplayability};
use crate::error::AioductError;
use crate::mode::SendMode;
use crate::observer::{AttemptObserver, RequestObservationHandle, RetryReason};
use crate::pool::ConnectionPool;
use crate::runtime::RuntimeCompletion;

/// Public mirror of `ReplayReason` variants exercised by lifecycle fuzzing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FuzzReplayReason {
    /// `ReplayReason::AmbiguousTransportFailure`.
    AmbiguousTransportFailure,
    /// `ReplayReason::ProvenUnprocessed`.
    ProvenUnprocessed,
    /// `ReplayReason::ExactRequestRecovered`.
    VersionFallback,
}

impl FuzzReplayReason {
    pub(super) fn into_inner(self) -> ReplayReason {
        match self {
            Self::AmbiguousTransportFailure => ReplayReason::AmbiguousTransportFailure,
            Self::ProvenUnprocessed => ReplayReason::ProvenUnprocessed,
            Self::VersionFallback => ReplayReason::ExactRequestRecovered,
        }
    }
}

/// Emit pool-lookup start and result observation events.
pub fn observe_pool_lookup(can_use_pool: bool, hit: bool, observer: Option<&AttemptObserver>) {
    observe_pool_lookup_start(can_use_pool, observer);
    observe_pool_lookup_result(can_use_pool, hit, observer);
}

/// Emit connection-acquired observation event for `conn`.
pub fn observe_acquired(conn: &FuzzSendConn, reused: bool, observer: Option<&AttemptObserver>) {
    let source = if reused {
        ConnectionSource::Reused
    } else {
        ConnectionSource::Fresh
    };
    observe_connection_acquired(&conn.0, source, observer);
}

/// Emit transport-retry observation event with optional `FuzzReplayReason`.
pub fn observe_retry(
    err: &AioductError,
    reason: Option<FuzzReplayReason>,
    observer: Option<&AttemptObserver>,
) {
    observe_transport_retry(err, reason.map(FuzzReplayReason::into_inner), observer);
}

/// Invoke `start_observed_attempt` twice and return `(before, after)` counters.
pub fn start_observed_attempt_twice(
    handle: &RequestObservationHandle,
    attempt: &AttemptObserver,
    uri: &Uri,
) -> Option<(u64, u64)> {
    let body: BoxBodySend =
        crate::body::box_send_body(Empty::<Bytes>::new().map_err(|never| match never {}));
    let counter = handle.attempt_counter()?;
    let mut req = Request::builder()
        .method(Method::GET)
        .uri("/")
        .body(body)
        .ok()?;
    req.extensions_mut().insert(counter.clone());
    req.extensions_mut().insert(attempt.clone());
    let before = counter.current();
    HttpEngineCore::<BoxBodySend>::start_observed_attempt(&mut req, uri);
    HttpEngineCore::<BoxBodySend>::start_observed_attempt(&mut req, uri);
    Some((before, counter.current()))
}

/// Inputs for [`test_claim_h2_recovery`].
pub struct FuzzH2RecoveryArgs {
    /// Whether to capture a `ReplayableRequestHead`.
    pub has_head: bool,
    /// `true` for POST, `false` for GET.
    pub is_post: bool,
    /// `0` = empty, `1` = replayable, `_` = one-shot.
    pub body_kind: u8,
    /// Replay reason to evaluate.
    pub reason: FuzzReplayReason,
    /// Whether the total request deadline is already expired.
    pub request_expired: bool,
    /// Error carried by `H2Recovery`.
    pub error: AioductError,
    /// Whether to pre-exhaust the stale replay budget.
    pub exhaust_budget: bool,
}

/// Outcomes returned by [`test_claim_h2_recovery`].
pub struct FuzzH2RecoveryOutcome {
    /// Error returned by `H2Recovery::new`, if rejected.
    pub new_err: Option<AioductError>,
    /// Whether `claim()` returned `Ok`.
    pub claimed_ok: bool,
    /// Whether the retry callback fired.
    pub retried: bool,
    /// Whether the callback received `RetryReason::StaleConnection`.
    pub got_stale: bool,
    /// Whether the returned deadline was unexpired.
    pub deadline_ok: bool,
    /// Whether `FirstByte` was cleared.
    pub first_byte_cleared: bool,
    /// Pool `stale_reuse_retries` counter after `claim()`.
    pub stale_reuse_retries: u64,
    /// Error returned by `claim()`, if rejected.
    pub claim_err: Option<AioductError>,
}

/// Exercise `H2Recovery::new` and `H2Recovery::claim` and return observed state.
pub fn test_claim_h2_recovery<R: RuntimeCompletion<Mode = SendMode>>(
    args: FuzzH2RecoveryArgs,
) -> Option<FuzzH2RecoveryOutcome> {
    let reason = args.reason.into_inner();
    let head = args
        .has_head
        .then(|| {
            let method = if args.is_post {
                Method::POST
            } else {
                Method::GET
            };
            Request::builder()
                .method(method)
                .uri("/h2")
                .body(Empty::<Bytes>::new())
                .ok()
                .map(|r| ReplayableRequestHead::capture(&r))
        })
        .flatten();
    let recovery = match H2Recovery::new(args.error.clone(), head, reason) {
        Ok(r) => r,
        Err(e) => {
            return Some(FuzzH2RecoveryOutcome {
                new_err: Some(e),
                claimed_ok: false,
                retried: false,
                got_stale: false,
                deadline_ok: false,
                first_byte_cleared: false,
                stale_reuse_retries: 0,
                claim_err: None,
            });
        }
    };
    let pool = ConnectionPool::<BoxBodySend>::for_runtime::<R>().without_reaper();
    let mut budget = StaleReplayBudget::default();
    let body = match args.body_kind % 3 {
        0 => BodyReplayability::Empty,
        1 => BodyReplayability::Replayable,
        _ => BodyReplayability::OneShot,
    };
    if args.exhaust_budget {
        let policy = RequestReplayPolicy::new(&Method::GET, BodyReplayability::Empty);
        let _ = budget.claim(policy, reason);
    }
    let total = args.request_expired.then_some(Duration::ZERO);
    let timeouts = AttemptTimeouts::with_clock(pool.clock(), None, total);
    let fb = FuzzFirstByte::with_runtime::<R>(Duration::from_secs(5));
    fb.finish_send();
    assert!(fb.deadline().is_some());
    let (mut retried, mut got_stale) = (false, false);
    let res = recovery.claim(&mut budget, &pool, body, timeouts, Some(&fb.0), |_, r| {
        retried = true;
        got_stale = matches!(r, RetryReason::StaleConnection);
    });
    let stale_reuse_retries = pool.snapshot().stale_reuse_retries;
    let first_byte_cleared = fb.deadline().is_none();
    match res {
        Ok((_, dl)) => Some(FuzzH2RecoveryOutcome {
            new_err: None,
            claimed_ok: true,
            retried,
            got_stale,
            deadline_ok: dl.check().is_ok(),
            first_byte_cleared,
            stale_reuse_retries,
            claim_err: None,
        }),
        Err(e) => Some(FuzzH2RecoveryOutcome {
            new_err: None,
            claimed_ok: false,
            retried,
            got_stale,
            deadline_ok: false,
            first_byte_cleared,
            stale_reuse_retries,
            claim_err: Some(e),
        }),
    }
}
