//! Thin internal fuzz facade for `connection_lifecycle` error classification,
//! target preparation, and closed-sender recovery checks.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use http::header::HOST;
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Empty};

use super::mock_io_fuzz_shim::FuzzSendConn;
use super::{AutomaticHost, HttpEngineCore, PooledSendOutcome, strip_automatic_host};
use crate::body::BoxBodySend;
use crate::client::RetryDispatch;
use crate::client::replay::ReplayReason;
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::h2_transport::state::RemoteGoAwayInfo;
use crate::mode::SendMode;
use crate::pool::HttpConnection;

/// Results from [`classify_error_on_conn`].
pub struct FuzzErrorClassOutcome {
    /// Result of `is_h2_goaway`.
    pub is_h2_goaway: bool,
    /// Result of `is_h2_proven_unprocessed` before setting proof.
    pub proven_unprocessed: bool,
    /// Whether `stale_replay_reason` returned `Some`.
    pub has_stale_reason: bool,
    /// Result of `should_evict_after_send_failure`.
    pub should_evict: bool,
    /// When `test_refusal_proof` is true, whether proof enabled `ProvenUnprocessed`.
    pub proven_refusal_ok: bool,
    /// Whether `remote_goaway()` was set after optional `mark_goaway`.
    pub remote_goaway_set: bool,
}

/// Forward `HttpEngineCore::is_stale_connection_error`.
pub fn is_stale_connection_error(err: &AioductError) -> bool {
    HttpEngineCore::<BoxBodySend>::is_stale_connection_error(err)
}

/// Exercise error-classification helpers and H2 GOAWAY tracking on `conn`.
pub fn classify_error_on_conn(
    conn: &mut FuzzSendConn,
    err: &AioductError,
    test_refusal_proof: bool,
    mark_goaway: bool,
) -> FuzzErrorClassOutcome {
    let is_h2_goaway = HttpEngineCore::<BoxBodySend>::is_h2_goaway(&conn.0, err);
    let proven_unprocessed = HttpEngineCore::<BoxBodySend>::is_h2_proven_unprocessed(&conn.0);
    let has_stale_reason =
        HttpEngineCore::<BoxBodySend>::stale_replay_reason(&conn.0, err).is_some();
    let should_evict = HttpEngineCore::<BoxBodySend>::should_evict_after_send_failure(&conn.0, err);
    let mut proven_refusal_ok = false;
    if test_refusal_proof {
        conn.0.h2_stream_proven_unprocessed = true;
        proven_refusal_ok = HttpEngineCore::<BoxBodySend>::is_h2_proven_unprocessed(&conn.0)
            && HttpEngineCore::<BoxBodySend>::stale_replay_reason(&conn.0, err)
                == Some(ReplayReason::ProvenUnprocessed);
        conn.0.h2_stream_proven_unprocessed = false;
    }
    let mut remote_goaway_set = false;
    if let HttpConnection::H2(sender) = &conn.0.conn {
        if mark_goaway {
            sender.control().mark_goaway(
                RemoteGoAwayInfo {
                    last_stream_id: 1,
                    error_code: 0,
                },
                MonoTime::ZERO,
            );
        }
        remote_goaway_set = sender.control().remote_goaway().is_some();
    }
    if matches!(conn.0.conn, HttpConnection::H2(_)) {
        conn.0.metrics.observe_closed(Some(err.clone()));
    }
    FuzzErrorClassOutcome {
        is_h2_goaway,
        proven_unprocessed,
        has_stale_reason,
        should_evict,
        proven_refusal_ok,
        remote_goaway_set,
    }
}

/// Exercise `prepare_request_target_for_connection` and `strip_automatic_host`.
pub fn prepare_and_strip_target(
    conn: &FuzzSendConn,
    method: Method,
    req_uri: Uri,
    full_uri: &Uri,
    explicit_host: bool,
) -> Option<(bool, Option<String>)> {
    let mut builder = Request::builder().method(method).uri(req_uri);
    if explicit_host {
        builder = builder.header(HOST, "custom.example");
    }
    let mut req = builder.body(Empty::<Bytes>::new()).ok()?;
    let auto = HttpEngineCore::<BoxBodySend>::prepare_request_target_for_connection(
        &mut req, &conn.0, full_uri,
    )
    .ok()?;
    let synthesized = auto == AutomaticHost::Synthesized;
    strip_automatic_host(&mut req, full_uri, auto);
    let host_after = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    Some((synthesized, host_after))
}

/// Exercise `try_send_on_pooled_connection` on a closed sender and return `(submitted, served, host)`.
pub fn recover_closed_sender(
    conn: &mut FuzzSendConn,
    uri: Uri,
    already_submitted: bool,
    explicit_host: bool,
) -> Option<(bool, u32, Option<String>)> {
    let retry = RetryDispatch::default();
    if already_submitted && !retry.hand_to_hyper() {
        return None;
    }
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .extension(retry.clone());
    if explicit_host {
        builder = builder.header(HOST, "explicit.example");
    }
    let body: BoxBodySend =
        crate::body::box_send_body(Empty::<Bytes>::new().map_err(|never| match never {}));
    let req = builder.body(body).ok()?;
    let res = {
        let mut fut = pin!(
            HttpEngineCore::<BoxBodySend>::try_send_on_pooled_connection::<SendMode>(
                &mut conn.0,
                req,
                uri,
            )
        );
        let Poll::Ready(res) = fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
            return None;
        };
        res
    };
    let request = match res {
        Err(
            PooledSendOutcome::PreSubmitRejected { request, .. }
            | PooledSendOutcome::Recovered { request, .. },
        ) => request,
        _ => return None,
    };
    let host = request
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    Some((retry.is_submitted(), conn.requests_served(), host))
}
