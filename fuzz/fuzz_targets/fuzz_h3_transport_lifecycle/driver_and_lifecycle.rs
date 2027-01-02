use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use aioduct::__fuzz::h3_proto::error::{H3ConnectionClose, H3ErrorCode, H3StreamRejection};
use aioduct::__fuzz::h3_transport::connection::{OpenRejection, prefer_local_close_cause};
use aioduct::__fuzz::h3_transport::error::{
    from_driver_termination, from_quic_connection_error, map_connection_error,
    map_h3_remote_closing, map_h3_stream_reset,
};
use aioduct::__fuzz::h3_transport::handshake::{
    HandshakeFailure, classify, connect_error_mapped, driver_can_explain_mapped, identity_failure,
    retryable,
};
use aioduct::__fuzz::h3_transport::lifecycle::{
    connection_error, established_driver_cause, h3_close_code, normalize_close_cause, pool_retired,
    prefer_driver_cause, setup_driver_cause, until_driver_ends,
};
use aioduct::__fuzz::h3_transport::ownership::Opening;
use aioduct::__fuzz::h3_transport::request::{
    H3ReplayEvidence, H3SendOutcome, can_promote_to_goaway, can_recover_opening_request,
    connection_is_unusable, downgrade_error_after_interim, h3_protocol_error, is_endpoint_failure,
    is_graceful_goaway_companion, prefer_driver_error, replay_evidence,
    should_replace_with_driver_cause,
};
use aioduct::__fuzz::h3_transport::response::ResponseBody;
use aioduct::__fuzz::h3_transport::shim::{
    FuzzBoxBodySend, box_send_body, is_h3_connection_unusable, is_h3_eligible_opening_error,
    is_h3_endpoint_failure, is_h3_no_error_equivalent, is_h3_or_quic, is_h3_recoverable_close,
    lifecycle_new,
};
use aioduct::__fuzz::quic::driver_state::{
    Driver, DriverRole, DriverTermination, HandleOwner, MappedConnectionClose, SocketOperation,
    should_record_io,
};
use aioduct::__fuzz::runtime::FuzzTaskGroup;
use aioduct::error::AioductError;
use aioduct::{HttpProtocolError, HttpProtocolVersion, PeerOrigin, QuicCloseKind};
use http_body::Body;

use crate::ownership_and_response::{ScriptBody, ScriptFuture};
use crate::types_and_mocks::*;

/// Fuzz `quic/driver_state.rs` (`Driver`, `DriverTermination`, `HandleOwner`, `should_record_io`).
pub fn run_driver_sequence(ops: &[FuzzDriverOp]) {
    let endpoint = Driver::endpoint();
    let mut conns: Vec<(Driver, (), Option<HandleOwner>)> = (0..4)
        .map(|_| {
            let conn_driver = endpoint.connection();
            let owner = HandleOwner {
                driver: conn_driver.clone(),
            };
            (conn_driver, (), Some(owner))
        })
        .collect();
    let mut endpoint_exit_recorded = false;
    let mut endpoint_exit_is_finished = false;
    let mut conn_has_direct_exit = [false; 4];

    for op in ops {
        match op {
            FuzzDriverOp::RecordEndpoint(exit) => {
                let term = build_driver_exit(exit, 0);
                let is_fin = matches!(term, DriverTermination::Finished(_));
                if !endpoint_exit_recorded {
                    endpoint_exit_recorded = true;
                    endpoint_exit_is_finished = is_fin;
                }
                endpoint.record_for_test(term);
                assert!(endpoint.outcome().is_some());
            }
            FuzzDriverOp::RecordConn { index, exit } => {
                let idx = (*index as usize) % conns.len();
                let term = build_driver_exit(exit, 0);
                let had = conns[idx].0.outcome().is_some();
                if !had {
                    conn_has_direct_exit[idx] = true;
                }
                conns[idx].0.record_for_test(term);
                assert!(conns[idx].0.outcome().is_some());
            }
            FuzzDriverOp::RememberClose { index, reason } => {
                let idx = (*index as usize) % conns.len();
                conns[idx].0.remember_close_reason(
                    reason
                        .as_ref()
                        .map(build_conn_error)
                        .and_then(|mapped| to_driver_reason(&mapped)),
                );
            }
            FuzzDriverOp::SetConnClose { index, reason } => {
                let _ = (index, reason);
            }
            FuzzDriverOp::DropConnRef { index } => {
                let _ = index;
            }
            FuzzDriverOp::FinishConn { index } => {
                let idx = (*index as usize) % conns.len();
                let before = conns[idx].0.outcome();
                let reason = None;
                conns[idx].0.record_finished(reason);
                let Some(after) = conns[idx].0.outcome() else {
                    unreachable!("finish must set outcome");
                };
                if let Some(before) = before {
                    assert!(Arc::ptr_eq(&before, &after));
                } else if !(endpoint_exit_recorded && !endpoint_exit_is_finished) {
                    conn_has_direct_exit[idx] = true;
                }
                if endpoint_exit_recorded
                    && !endpoint_exit_is_finished
                    && !conn_has_direct_exit[idx]
                {
                    assert!(matches!(*after, DriverTermination::EndpointLost(_)));
                }
            }
            FuzzDriverOp::FinishEndpoint => {
                let before = endpoint.outcome();
                endpoint.record_finished(None);
                endpoint_exit_recorded = true;
                if before.is_none() {
                    endpoint_exit_is_finished = true;
                }
                assert!(endpoint.outcome().is_some());
            }
            FuzzDriverOp::MarkDisposed {
                endpoint: is_ep,
                index,
            } => {
                if *is_ep {
                    endpoint.mark_disposed();
                    let waker = Waker::noop();
                    let mut cx = Context::from_waker(waker);
                    assert!(
                        Pin::new(&mut Box::pin(endpoint.disposed()))
                            .poll(&mut cx)
                            .is_ready()
                    );
                } else {
                    let idx = (*index as usize) % conns.len();
                    conns[idx].0.mark_disposed();
                    let waker = Waker::noop();
                    let mut cx = Context::from_waker(waker);
                    assert!(
                        Pin::new(&mut Box::pin(conns[idx].0.disposed()))
                            .poll(&mut cx)
                            .is_ready()
                    );
                }
            }
            FuzzDriverOp::DropHandleOwner { index } => {
                let idx = (*index as usize) % conns.len();
                if conns[idx].2.take().is_some() {
                    let waker = Waker::noop();
                    let mut cx = Context::from_waker(waker);
                    assert!(
                        Pin::new(&mut Box::pin(conns[idx].0.handles_disposed()))
                            .poll(&mut cx)
                            .is_ready()
                    );
                }
            }
            FuzzDriverOp::CheckSocketOp {
                is_endpoint,
                op,
                kind,
            } => {
                let sock_op = if op % 2 == 0 {
                    SocketOperation::Send
                } else {
                    SocketOperation::Receive
                };
                let io_kind = io_kind_from_byte(*kind);
                let role = if *is_endpoint {
                    DriverRole::Endpoint
                } else {
                    DriverRole::Connection
                };
                let record = should_record_io(role, sock_op, io_kind);
                if sock_op == SocketOperation::Send && io_kind == io::ErrorKind::WouldBlock {
                    assert!(!record);
                }
                if sock_op == SocketOperation::Receive && io_kind == io::ErrorKind::ConnectionReset
                {
                    assert!(!record);
                }
                if *is_endpoint && sock_op != SocketOperation::Receive {
                    assert!(!record);
                }
                if !*is_endpoint && sock_op == SocketOperation::Receive {
                    assert!(!record);
                }
            }
        }
    }

    // Verify endpoint Finished does not fabricate EndpointLost for untouched conns.
    if endpoint_exit_recorded && endpoint_exit_is_finished {
        for (i, (driver, _, _)) in conns.iter().enumerate() {
            if !conn_has_direct_exit[i]
                && let Some(exit) = driver.outcome()
            {
                assert!(!matches!(*exit, DriverTermination::EndpointLost(_)));
            }
        }
    }
    drop(conns);
}

/// Fuzz `lifecycle.rs` (`Lifecycle::terminate_with`, `normalize_close_cause`, `h3_close_code`).
pub fn run_lifecycle_sequence(ops: &[FuzzLifecycleOp]) {
    let endpoint = Driver::endpoint();
    let driver = endpoint.connection();
    let tasks = FuzzTaskGroup::default();
    let lifecycle = lifecycle_new(driver.clone(), tasks.clone());
    let conn_close = Arc::new(Mutex::new(None::<MappedConnectionClose>));
    let mut openings: Vec<Opening<ScriptFuture>> = Vec::new();
    let mut responses: Vec<ResponseBody<ScriptBody>> = Vec::new();
    let mut first_cause: Option<HttpProtocolError> = None;
    let mut close_code_recorded: Option<u32> = None;

    for op in ops {
        match op {
            FuzzLifecycleOp::RegisterOpening => {
                openings.push(lifecycle.requests.opening(ScriptFuture {
                    remaining_pending: 2,
                    value: 7,
                    polled: Arc::new(AtomicUsize::new(0)),
                    dropped: Arc::new(AtomicUsize::new(0)),
                    on_drop_close: None,
                }));
            }
            FuzzLifecycleOp::RegisterResponse => {
                responses.push(lifecycle.responses.register(ScriptBody {
                    frames: VecDeque::from([
                        FuzzResponseFrame::Data(b"ok".to_vec()),
                        FuzzResponseFrame::Pending,
                    ]),
                    dropped: Arc::new(AtomicBool::new(false)),
                    on_drop_close: None,
                }));
            }
            FuzzLifecycleOp::RecordDriver(exit) => {
                driver.record_for_test(build_driver_exit(exit, 0));
            }
            FuzzLifecycleOp::RetireByPool => {
                let was_closing = tasks.is_closing();
                tasks.retire();
                assert!(tasks.is_closing());
                if !was_closing {
                    assert!(tasks.retired_by_pool());
                }
            }
            FuzzLifecycleOp::SetConnectionClose(reason) => {
                *conn_close.lock().unwrap_or_else(|e| e.into_inner()) =
                    reason.as_ref().map(build_conn_error);
            }
            FuzzLifecycleOp::Terminate(spec) => {
                let raw_cause = build_protocol(spec);
                let had_reason = conn_close
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .and_then(to_driver_reason)
                    .is_some();
                let resulting = lifecycle.terminate_with(
                    raw_cause,
                    || {
                        conn_close
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .as_ref()
                            .and_then(to_driver_reason)
                    },
                    |code| {
                        close_code_recorded = Some(code);
                        *conn_close.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(MappedConnectionClose::LocallyClosed);
                    },
                );
                assert!(tasks.is_closing());
                assert_eq!(lifecycle.cause(), Some(resulting.clone()));
                if let Some(prev) = &first_cause {
                    assert_eq!(&resulting, prev);
                } else {
                    first_cause = Some(resulting.clone());
                    if !had_reason {
                        let expected_code = if is_h3_no_error_equivalent(&resulting) {
                            0x100
                        } else {
                            0x102
                        };
                        assert_eq!(close_code_recorded, Some(expected_code));
                    }
                }
                assert_eq!(lifecycle.requests.active(), 0);
                assert_eq!(lifecycle.responses.active(), 0);
            }
            FuzzLifecycleOp::PollOpening => {
                if let Some(op) = openings.first_mut() {
                    let _ = Pin::new(op).poll(&mut Context::from_waker(Waker::noop()));
                }
            }
            FuzzLifecycleOp::PollResponse => {
                if let Some(resp) = responses.first_mut() {
                    let _ = Pin::new(resp).poll_frame(&mut Context::from_waker(Waker::noop()));
                }
            }
        }
    }

    drop(openings);
    drop(responses);
    assert_eq!(lifecycle.requests.active(), 0);
    assert_eq!(lifecycle.responses.active(), 0);
}

/// Fuzz pure `lifecycle.rs`, `error.rs`, `handshake.rs`, and `request.rs` rules.
#[allow(clippy::too_many_arguments)]
pub fn check_lifecycle_error_handshake_and_request(
    cause_spec: &FuzzProtocolCause,
    conn_error_spec: &FuzzConnError,
    exit_spec: &FuzzDriverExit,
    op_byte: u8,
    retired_by_pool: bool,
    actual_hdr: usize,
    max_hdr: usize,
    reason_text: &str,
) {
    let cause = build_protocol(cause_spec);
    let conn_err = build_conn_error(conn_error_spec);
    let exit = build_driver_exit(exit_spec, 0);
    let op = operation_from_byte(op_byte);

    // 1. error.rs mappings
    let mapped_conn = map_connection_error(conn_err.clone());
    assert_eq!(mapped_conn.clone(), mapped_conn);
    let _ = format!("{mapped_conn:?} {mapped_conn}");

    let mapped_exit = from_driver_termination(&exit);
    let expect_ep_lost = matches!(exit, DriverTermination::EndpointLost(_));
    if let HttpProtocolError::QuicDriver { endpoint_lost, .. } = mapped_exit {
        assert_eq!(endpoint_lost, expect_ep_lost);
    }

    let _ = H3ConnectionClose::new(
        H3ErrorCode::H3_GENERAL_PROTOCOL_ERROR,
        reason_text.to_owned(),
    )
    .into_protocol_error();
    let _ = H3ConnectionClose::new(H3ErrorCode::H3_NO_ERROR, "").into_protocol_error();
    let _ = H3ConnectionClose::new(H3ErrorCode::H3_INTERNAL_ERROR, reason_text.to_owned())
        .into_protocol_error();
    let _ = map_h3_stream_reset(0x10b);
    let _ = H3StreamRejection::HeaderTooLarge {
        actual_size: actual_hdr as u64,
        max_size: max_hdr as u64,
    }
    .into_aioduct_error();
    let _ = H3StreamRejection::message_error(reason_text.to_owned()).into_aioduct_error();

    // 2. lifecycle.rs pure precedence & close code
    let code = h3_close_code(&cause);
    assert!(code == 0x100 || code == 0x102);
    assert_eq!(code == 0x100, is_h3_no_error_equivalent(&cause));

    let driver = Driver::endpoint();
    driver.record_for_test(build_driver_exit(exit_spec, 0));
    let normalized = normalize_close_cause(cause.clone(), &driver, retired_by_pool);
    let preferred = prefer_driver_cause(cause.clone(), &driver);
    if matches!(exit, DriverTermination::Finished(_)) {
        assert_eq!(preferred, cause);
    }
    if retired_by_pool
        && matches!(
            preferred,
            HttpProtocolError::QuicClosed {
                kind: QuicCloseKind::LocallyClosed,
                ..
            }
        )
    {
        assert_eq!(normalized, pool_retired());
    }

    let driver_reason = to_driver_reason(&conn_err);
    let setup = setup_driver_cause(&exit, driver_reason.clone());
    if let Some(reason) = driver_reason.clone()
        && !driver_can_explain_mapped(&conn_err)
    {
        assert_eq!(setup, from_quic_connection_error(reason));
    }
    let established = established_driver_cause(&exit, driver_reason.clone());
    if let Some(reason) = driver_reason
        && matches!(
            conn_err,
            MappedConnectionClose::ApplicationClosed { .. }
                | MappedConnectionClose::TimedOut
                | MappedConnectionClose::VersionMismatch
        )
    {
        assert_eq!(established, from_quic_connection_error(reason));
    }

    // until_driver_ends must let Finished(None) wait for the inner future.
    let ep = Driver::endpoint();
    ep.record_for_test(DriverTermination::Finished(None));
    let mut fut = Box::pin(until_driver_ends(&ep, async { 99u8 }));
    let res = Pin::new(&mut fut).poll(&mut Context::from_waker(Waker::noop()));
    assert!(matches!(res, Poll::Ready(Ok(99u8))));

    // 3. handshake.rs classification
    let ai_err = connection_error(cause.clone());
    let h_fail = classify(&ai_err);
    assert_eq!(retryable(&ai_err), h_fail != HandshakeFailure::Fatal);
    let wrapped = AioductError::Context {
        url: Some(Box::new(http::Uri::from_static("https://example.com/"))),
        remote_addr: None,
        source: Box::new(ai_err.clone()),
    };
    assert_eq!(
        classify(&wrapped) == HandshakeFailure::Fatal,
        h_fail == HandshakeFailure::Fatal
    );
    assert_eq!(identity_failure(&ai_err), identity_failure(&wrapped));
    if matches!(
        cause,
        HttpProtocolError::QuicTransport {
            origin: PeerOrigin::Remote,
            ..
        }
    ) {
        assert!(!identity_failure(&ai_err));
    }

    let ce = connect_error_mapped(conn_err.clone(), Some(&exit));
    let _ = retryable(&ce);
    let _ = identity_failure(&ce);
    if matches!(
        conn_err,
        MappedConnectionClose::VersionMismatch
            | MappedConnectionClose::ApplicationClosed { .. }
            | MappedConnectionClose::ConnectionClosed { .. }
    ) && !matches!(
        conn_err,
        MappedConnectionClose::ConnectionClosed { code: 2, .. }
    ) {
        assert_eq!(ce.http_protocol(), Some(&mapped_conn));
    }

    // 4. request.rs classifiers & prefix idempotence
    let ev = replay_evidence(&ai_err);
    match &cause {
        HttpProtocolError::Http3StreamReset {
            code: HttpProtocolError::H3_REQUEST_REJECTED,
            ..
        }
        | HttpProtocolError::Http3GoAway { .. } => {
            assert_eq!(ev, Some(H3ReplayEvidence::ProvenUnprocessed))
        }
        HttpProtocolError::Http3StreamReset {
            code: HttpProtocolError::H3_VERSION_FALLBACK,
            ..
        }
        | HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Remote,
            code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
            ..
        } => assert_eq!(ev, Some(H3ReplayEvidence::VersionFallback)),
        other if is_h3_or_quic(other) => assert_eq!(ev, Some(H3ReplayEvidence::Ambiguous)),
        _ => assert_eq!(ev, None),
    }

    assert_eq!(
        connection_is_unusable(&ai_err),
        is_h3_connection_unusable(&cause)
    );
    assert_eq!(is_endpoint_failure(&ai_err), is_h3_endpoint_failure(&cause));
    let _ = is_h3_recoverable_close(&cause);
    let _ = is_h3_eligible_opening_error(&cause);

    let prefixed_once = h3_protocol_error(op, cause.clone());
    let prefixed_twice = match &prefixed_once {
        AioductError::HttpProtocol(p) => h3_protocol_error(op, p.clone()),
        _ => unreachable!(),
    };
    assert_eq!(prefixed_once, prefixed_twice);

    // QuicTransport reason stays verbatim after operation prefixing.
    if matches!(cause, HttpProtocolError::QuicTransport { .. }) {
        assert_eq!(prefixed_once.http_protocol(), Some(&cause));
    }

    let lifecycle = lifecycle_new(driver, FuzzTaskGroup::default());
    let _ = prefer_driver_error(op, ai_err.clone(), &lifecycle);

    // 5. Rewritten request.rs & connection.rs pure decision helpers.
    let promotes = can_promote_to_goaway(&cause);
    assert_eq!(
        promotes,
        is_graceful_goaway_companion(&cause)
            || matches!(
                cause,
                HttpProtocolError::Http3StreamReset { code, .. }
                    if code != HttpProtocolError::H3_REQUEST_REJECTED
                        && code != HttpProtocolError::H3_VERSION_FALLBACK
            )
    );
    let other_cause = map_connection_error(conn_err.clone());
    let _ = should_replace_with_driver_cause(&cause, &other_cause);
    let goaway_proto = map_h3_remote_closing(4);
    assert!(!should_replace_with_driver_cause(
        &goaway_proto,
        &HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Remote,
            code: Some(HttpProtocolError::H3_NO_ERROR),
            message: "graceful".to_owned(),
        }
    ));
    assert!(should_replace_with_driver_cause(
        &goaway_proto,
        &HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Remote,
            code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
            message: "fallback".to_owned(),
        }
    ));
    let local_frame_err = H3ConnectionClose::frame_error("truncated").into_protocol_error();
    assert!(!should_replace_with_driver_cause(
        &local_frame_err,
        &HttpProtocolError::Timeout {
            version: Some(HttpProtocolVersion::Http3),
            message: "idle".to_owned(),
        }
    ));

    assert_eq!(
        can_recover_opening_request(None, &cause),
        is_h3_eligible_opening_error(&cause)
    );
    assert_eq!(
        can_recover_opening_request(Some(4), &cause),
        matches!(
            cause,
            HttpProtocolError::Http3GoAway { .. }
                | HttpProtocolError::Http3StreamReset {
                    code: HttpProtocolError::H3_REQUEST_REJECTED,
                    ..
                }
        )
    );

    let downgraded = downgrade_error_after_interim(ai_err.clone());
    match &cause {
        HttpProtocolError::Http3StreamReset {
            code: HttpProtocolError::H3_REQUEST_REJECTED,
            ..
        } => {
            assert!(matches!(
                downgraded.http_protocol(),
                Some(HttpProtocolError::Http3AmbiguousRejection {
                    code: HttpProtocolError::H3_REQUEST_REJECTED,
                    ..
                })
            ));
        }
        HttpProtocolError::Http3GoAway { .. } => {
            assert!(matches!(
                downgraded.http_protocol(),
                Some(HttpProtocolError::Http3Connection {
                    origin: PeerOrigin::Remote,
                    code: Some(HttpProtocolError::H3_NO_ERROR),
                    ..
                })
            ));
        }
        _ => assert_eq!(downgraded, ai_err),
    }

    let chosen_close = prefer_local_close_cause(Some(&cause), other_cause.clone());
    if matches!(
        other_cause,
        HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::LocallyClosed,
            ..
        }
    ) {
        assert_eq!(chosen_close, cause);
    }
    assert_eq!(
        prefer_local_close_cause(None, other_cause.clone()),
        other_cause
    );
    assert_eq!(
        OpenRejection::Unsent(cause.clone()).into_error(),
        OpenRejection::Failed(cause.clone()).into_error()
    );
    assert!(matches!(
        OpenRejection::WriteTimeout.into_error(),
        AioductError::WriteTimeout
    ));

    assert_eq!(
        H3SendOutcome::<FuzzBoxBodySend>::Failed(ai_err.clone()).into_error(),
        ai_err
    );
    let recovered = H3SendOutcome::Recovered {
        error: ai_err.clone(),
        request: Box::new(http::Request::new(box_send_body(ScriptBody {
            frames: VecDeque::new(),
            dropped: Arc::new(AtomicBool::new(false)),
            on_drop_close: None,
        }))),
    };
    if let H3SendOutcome::Recovered { request, .. } = &recovered {
        assert_eq!(request.method(), http::Method::GET);
    }
    assert!(format!("{recovered:?}").contains("Recovered"));
    assert_eq!(recovered.into_error(), ai_err);
    assert!(!op.to_string().is_empty());
}
