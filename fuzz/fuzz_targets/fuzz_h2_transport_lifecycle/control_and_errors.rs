use std::borrow::Cow;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Context;
use std::time::Duration;

use aioduct::__fuzz::clock::{FuzzMonoClock, MonoTime};
use aioduct::__fuzz::h2_proto::client::{ConnectionFault, PrefaceState, StreamFault};
use aioduct::__fuzz::h2_proto::frame::Reason;
use aioduct::__fuzz::h2_proto::settings::PeerConnectProtocolState;
use aioduct::__fuzz::h2_transport::H2SendOutcome;
use aioduct::__fuzz::h2_transport::body::H2RecvBody;
use aioduct::__fuzz::h2_transport::error::{
    H2ReplayEvidence, aioduct_error_to_io, connection_closed_error, isolate_upload_error,
    map_connection_fault, map_io_error, map_stream_fault, preface_timeout_error, protocol_error,
    remote_goaway_error,
};
use aioduct::__fuzz::h2_transport::shim::{
    attach_metrics_or_take_natural_close, finish_driver, h2_control_with_clock, terminate_admission,
};
use aioduct::__fuzz::h2_transport::state::{
    AdmissionPhase, DriverExit, H2OpenedResponse, MetricsAttachOutcome, RemoteGoAwayInfo,
};
use aioduct::error::{AioductError, HttpProtocolError, HttpProtocolVersion};
use bytes::Bytes;
use http::Request;
use http_body::Body;

use crate::io_and_clock::*;
use crate::wire_and_bodies::*;

// ── Track 0: error.rs and Debug/outcome invariants ───────────────────────────

/// Fuzz specification for `error.rs` and `H2SendOutcome` / `H2OpenedResponse`.
#[derive(Clone, Debug)]
pub(crate) struct FuzzErrorSpec {
    /// Selector byte for I/O error kinds.
    pub io_kind: u8,
    /// Selector byte for RFC 9113 reason codes.
    pub reason: u8,
    /// `last_stream_id` for `GOAWAY` tests.
    pub last_stream_id: u32,
    /// Whether `awaiting_body` is true when mapping `PeerEof`.
    pub awaiting_body: bool,
    /// Optional debug payload bytes for remote `GOAWAY`.
    pub debug_data: Vec<u8>,
}

/// Exercise every error mapper, replay-evidence classification, and `Debug`
/// formatter in `h2_transport/error.rs` and `h2_transport/mod.rs`.
pub(crate) fn run_error_and_debug_invariants(spec: FuzzErrorSpec) {
    let kind = io_error_kind_from_byte(spec.io_kind);
    let reason = reason_from_byte(spec.reason);
    let io_err = io::Error::new(kind, "synthetic io");
    let mapped_io = map_io_error(&io_err);
    assert_eq!(mapped_io.clone(), mapped_io);
    let back_io = aioduct_error_to_io(&mapped_io);
    assert_eq!(back_io.kind(), kind);

    let goaway_fault = ConnectionFault::RemoteGoAway {
        last_stream_id: spec.last_stream_id,
        error_code: reason.code(),
        debug_data: Bytes::from(spec.debug_data.into_iter().take(64).collect::<Vec<_>>()),
    };
    let goaway_err = map_connection_fault(&goaway_fault);
    assert_eq!(goaway_err.clone(), goaway_err);
    assert!(
        goaway_err
            .http_protocol()
            .is_some_and(HttpProtocolError::is_remote_h2_goaway)
    );
    assert_eq!(
        aioduct_error_to_io(&goaway_err).kind(),
        io::ErrorKind::BrokenPipe
    );

    let local_proto = map_connection_fault(&ConnectionFault::LocalProtocol {
        reason,
        message: "local proto",
    });
    assert_eq!(local_proto.clone(), local_proto);
    assert_ne!(local_proto, goaway_err);

    let ka_timeout = map_connection_fault(&ConnectionFault::KeepAliveTimeout);
    assert_eq!(
        ka_timeout.http_protocol(),
        Some(&HttpProtocolError::Timeout {
            version: Some(HttpProtocolVersion::Http2),
            message: "HTTP/2 keep-alive ping timed out".to_owned(),
        })
    );

    let peer_eof = map_connection_fault(&ConnectionFault::PeerEof);
    assert_eq!(
        aioduct_error_to_io(&peer_eof).kind(),
        io::ErrorKind::UnexpectedEof
    );

    // Stream faults & replay evidence contracts.
    let (u_goaway, ev) = map_stream_fault(
        &StreamFault::UnprocessedGoAway {
            last_stream_id: spec.last_stream_id,
            error_code: reason.code(),
        },
        None,
        spec.awaiting_body,
    );
    assert_eq!(ev, H2ReplayEvidence::ProvenUnprocessed);
    assert_eq!(
        aioduct_error_to_io(&u_goaway).kind(),
        io::ErrorKind::BrokenPipe
    );

    let (refused_err, refused_ev) = map_stream_fault(
        &StreamFault::UnprocessedRefusedStream,
        None,
        spec.awaiting_body,
    );
    assert_eq!(refused_ev, H2ReplayEvidence::ProvenUnprocessed);
    assert_eq!(
        aioduct_error_to_io(&refused_err).kind(),
        io::ErrorKind::BrokenPipe
    );

    let (rst_err, rst_ev) = map_stream_fault(
        &StreamFault::RemoteReset {
            error_code: reason.code(),
        },
        None,
        spec.awaiting_body,
    );
    assert_eq!(rst_ev, H2ReplayEvidence::Ambiguous);
    assert_eq!(
        aioduct_error_to_io(&rst_err).kind(),
        io::ErrorKind::BrokenPipe
    );

    let (hdr_big, ev) = map_stream_fault(&StreamFault::HeaderTooLarge, None, spec.awaiting_body);
    assert_eq!(ev, H2ReplayEvidence::Ambiguous);
    let _ = aioduct_error_to_io(&hdr_big);

    let (proto_sf, ev) = map_stream_fault(
        &StreamFault::Protocol {
            reason,
            message: Cow::Borrowed("bad frame"),
        },
        None,
        spec.awaiting_body,
    );
    assert_eq!(ev, H2ReplayEvidence::Ambiguous);
    let _ = aioduct_error_to_io(&proto_sf);

    let (cancel_sf, ev) = map_stream_fault(&StreamFault::Cancelled, None, spec.awaiting_body);
    assert_eq!(ev, H2ReplayEvidence::Ambiguous);
    let _ = aioduct_error_to_io(&cancel_sf);

    let (eof_sf, ev) = map_stream_fault(
        &StreamFault::ConnectionClosed(Some(ConnectionFault::PeerEof)),
        None,
        spec.awaiting_body,
    );
    assert_eq!(ev, H2ReplayEvidence::Ambiguous);
    assert_eq!(
        aioduct_error_to_io(&eof_sf).kind(),
        io::ErrorKind::UnexpectedEof
    );

    let (eof_with_transport, ev) = map_stream_fault(
        &StreamFault::ConnectionClosed(Some(ConnectionFault::PeerEof)),
        Some(&mapped_io),
        spec.awaiting_body,
    );
    assert_eq!(ev, H2ReplayEvidence::Ambiguous);
    assert_eq!(eof_with_transport, mapped_io);

    let (none_sf, ev) = map_stream_fault(
        &StreamFault::ConnectionClosed(None),
        None,
        spec.awaiting_body,
    );
    assert_eq!(ev, H2ReplayEvidence::Ambiguous);
    assert_eq!(none_sf, connection_closed_error());

    let (conn_sf, ev) = map_stream_fault(
        &StreamFault::ConnectionClosed(Some(ConnectionFault::KeepAliveTimeout)),
        None,
        spec.awaiting_body,
    );
    assert_eq!(ev, H2ReplayEvidence::Ambiguous);
    assert_eq!(conn_sf, ka_timeout);

    // Isolate upload error never leaks raw transport error identity.
    let isolated = isolate_upload_error(AioductError::BodyStream {
        message: "custom stream error".to_owned(),
    });
    assert_eq!(isolated.clone(), isolated);
    let _ = aioduct_error_to_io(&isolated);

    // Helper constructors and H2SendOutcome Debug/into_error.
    let _ = protocol_error(reason, "msg");
    let _ = remote_goaway_error(spec.last_stream_id, reason.code());
    let _ = preface_timeout_error();

    let mk_req = || Box::new(Request::new(Bytes::new()));
    let outcomes = [
        H2SendOutcome::PreSubmitRejected {
            error: goaway_err.clone(),
            request: mk_req(),
        },
        H2SendOutcome::Recovered {
            error: connection_closed_error(),
            request: mk_req(),
        },
        H2SendOutcome::ProvenUnprocessed(u_goaway),
        H2SendOutcome::StreamRejected(connection_closed_error()),
        H2SendOutcome::Failed(cancel_sf),
    ];
    for outcome in outcomes {
        let dbg = format!("{outcome:?}");
        assert!(!dbg.is_empty());
        let _ = outcome.into_error();
    }

    // H2OpenedResponse Debug & H2RecvBody::empty invariants.
    let opened = H2OpenedResponse {
        response: http::Response::new(()),
        body: H2RecvBody::empty(),
        upgrade: None,
    };
    assert!(!format!("{opened:?}").is_empty());
    assert!(opened.body.is_end_stream());
    assert_eq!(opened.body.size_hint().exact(), Some(0));
}

// ── Track 1: H2Control state machine under virtual clock ────────────────────

/// Operation on `H2Control`.
#[derive(Clone, Debug)]
pub(crate) enum FuzzControlOp {
    /// Set preface state (`0` = Pending, `1` = Valid, `2` = Invalid).
    SetPreface {
        /// Preface state selector.
        kind: u8,
        /// RFC 9113 reason byte for Invalid.
        reason: u8,
    },
    /// Set RFC 8441 connect protocol state.
    SetConnectProtocol {
        /// State selector (`0..=3`).
        kind: u8,
    },
    /// Mark remote `GOAWAY`.
    MarkGoAway {
        /// `last_stream_id`.
        last_stream_id: u32,
        /// Reason selector byte.
        reason: u8,
    },
    /// Mark transport closing with optional error.
    MarkTransportClosing {
        /// Include an I/O error.
        with_error: bool,
        /// I/O error kind selector.
        kind: u8,
    },
    /// Atomically terminate admission with optional invalid preface/connect protocol.
    TerminateAdmission {
        /// Include a connection fault error.
        with_error: bool,
        /// Mark preface invalid.
        invalid_preface: bool,
        /// Mark connect protocol invalid.
        invalid_connect_protocol: bool,
    },
    /// Request local graceful shutdown.
    RequestGracefulShutdown,
    /// Attach metrics via `attach_metrics_or_take_natural_close`.
    AttachMetrics,
    /// Finish the driver (`natural = true` for `DriverExit::Natural`).
    FinishDriver {
        /// Whether exit is natural or cancelled.
        natural: bool,
        /// Attach an error.
        with_error: bool,
    },
    /// Start or poll `wait_preface_within`.
    PollWaitPreface {
        /// Timeout in milliseconds (`0..=500`).
        timeout_ms: u16,
    },
    /// Drop in-flight `wait_preface_within` early.
    DropWaitPreface,
    /// Start or poll `wait_preface_for_reuse`.
    PollWaitReuse,
    /// Start or poll `wait_connect_protocol`.
    PollWaitConnectProtocol,
    /// Start or poll `admission_closed`.
    PollAdmissionClosed,
    /// Advance virtual clock.
    AdvanceClock {
        /// Milliseconds to advance (`0..=1000`).
        delta_ms: u16,
    },
}

/// Drive `H2Control` through arbitrary transitions and verify preface deadline,
/// admission monotonicity, metrics-once delivery, and zero leaked timers/wakers.
pub(crate) fn run_control_lifecycle_sequence(ops: Vec<FuzzControlOp>) {
    with_virtual_clock(|clock| {
        let mono_clock = FuzzMonoClock::for_runtime::<FuzzRuntime>();
        let control = Arc::new(h2_control_with_clock(1024, 16_384, mono_clock));
        let obs = RecordingConnObserver::default();
        let mut metrics_emitted_closed = 0usize;
        let mut driver_finished = false;
        type WaitPrefaceFut = Pin<Box<dyn Future<Output = Result<MonoTime, AioductError>>>>;
        type WaitReuseFut = Pin<Box<dyn Future<Output = Result<(), AioductError>>>>;
        let mut wait_preface: Option<WaitPrefaceFut> = None;
        let mut wait_reuse: Option<WaitReuseFut> = None;
        let mut wait_connect: Option<Pin<Box<dyn Future<Output = PeerConnectProtocolState>>>> =
            None;
        let mut wait_closed: Option<Pin<Box<dyn Future<Output = ()>>>> = None;
        let (waker, _wake_count) = counting_waker();
        let mut cx = Context::from_waker(&waker);

        for op in ops.into_iter().take(MAX_OPS) {
            match op {
                FuzzControlOp::SetPreface { kind, reason } => {
                    let now = mono_clock.now();
                    let state = match kind % 3 {
                        0 => PrefaceState::Pending,
                        1 => PrefaceState::Valid { observed_at: now },
                        _ => PrefaceState::Invalid {
                            reason: reason_from_byte(reason),
                            observed_at: now,
                            message: "invalid preface",
                        },
                    };
                    control.set_preface(state);
                }
                FuzzControlOp::SetConnectProtocol { kind } => {
                    let state = match kind % 4 {
                        0 => PeerConnectProtocolState::Pending,
                        1 => PeerConnectProtocolState::Disabled,
                        2 => PeerConnectProtocolState::Enabled,
                        _ => PeerConnectProtocolState::Invalid,
                    };
                    control.set_connect_protocol(state);
                }
                FuzzControlOp::MarkGoAway {
                    last_stream_id,
                    reason,
                } => {
                    control.mark_goaway(
                        RemoteGoAwayInfo {
                            last_stream_id,
                            error_code: reason_from_byte(reason).code(),
                        },
                        mono_clock.now(),
                    );
                }
                FuzzControlOp::MarkTransportClosing { with_error, kind } => {
                    let err = with_error.then(|| {
                        map_io_error(&io::Error::new(io_error_kind_from_byte(kind), "io"))
                    });
                    control.mark_transport_closing(err, mono_clock.now());
                }
                FuzzControlOp::TerminateAdmission {
                    with_error,
                    invalid_preface,
                    invalid_connect_protocol,
                } => {
                    let now = mono_clock.now();
                    let err = with_error.then(connection_closed_error);
                    let preface = invalid_preface.then_some(PrefaceState::Invalid {
                        reason: Reason::ProtocolError,
                        observed_at: now,
                        message: "bad preface",
                    });
                    let cp = invalid_connect_protocol.then_some(PeerConnectProtocolState::Invalid);
                    terminate_admission(&control, err, now, preface, cp);
                }
                FuzzControlOp::RequestGracefulShutdown => {
                    control.request_graceful_shutdown();
                }
                FuzzControlOp::AttachMetrics => {
                    if let Some(metrics) = make_metrics(&obs) {
                        match attach_metrics_or_take_natural_close(&control, metrics.clone()) {
                            MetricsAttachOutcome::AttachedOpen => {
                                assert_eq!(control.admission_phase(), AdmissionPhase::Open);
                            }
                            MetricsAttachOutcome::EmitClosed(err) => {
                                metrics_emitted_closed += 1;
                                metrics.observe_closed(err);
                            }
                            MetricsAttachOutcome::AlreadyCancelled => {}
                        }
                    }
                }
                FuzzControlOp::FinishDriver {
                    natural,
                    with_error,
                } => {
                    let exit = if natural {
                        DriverExit::Natural
                    } else {
                        DriverExit::Cancelled
                    };
                    let err = with_error.then(connection_closed_error);
                    let (metrics, final_err) = finish_driver(&control, err, mono_clock.now(), exit);
                    driver_finished = true;
                    assert_eq!(control.admission_phase(), AdmissionPhase::DriverFinished);
                    assert_eq!(control.pending_command_count(), 0);
                    assert!(!control.has_driver_waker());
                    assert!(!control.has_metrics());
                    if natural && let Some(m) = metrics {
                        metrics_emitted_closed += 1;
                        m.observe_closed(final_err);
                    }
                }
                FuzzControlOp::PollWaitPreface { timeout_ms } => {
                    let ctrl = Arc::clone(&control);
                    let fut = wait_preface.get_or_insert_with(|| {
                        Box::pin(async move {
                            ctrl.wait_preface_within::<FuzzRuntime>(Duration::from_millis(
                                u64::from(timeout_ms),
                            ))
                            .await
                        })
                    });
                    if fut.as_mut().poll(&mut cx).is_ready() {
                        wait_preface = None;
                    }
                }
                FuzzControlOp::DropWaitPreface => {
                    wait_preface = None;
                }
                FuzzControlOp::PollWaitReuse => {
                    let ctrl = Arc::clone(&control);
                    let fut = wait_reuse.get_or_insert_with(|| {
                        Box::pin(async move { ctrl.wait_preface_for_reuse().await })
                    });
                    if fut.as_mut().poll(&mut cx).is_ready() {
                        wait_reuse = None;
                    }
                }
                FuzzControlOp::PollWaitConnectProtocol => {
                    let ctrl = Arc::clone(&control);
                    let fut = wait_connect.get_or_insert_with(|| {
                        Box::pin(async move { ctrl.wait_connect_protocol().await })
                    });
                    if fut.as_mut().poll(&mut cx).is_ready() {
                        wait_connect = None;
                    }
                }
                FuzzControlOp::PollAdmissionClosed => {
                    let ctrl = Arc::clone(&control);
                    let fut = wait_closed.get_or_insert_with(|| {
                        Box::pin(async move { ctrl.admission_closed().await })
                    });
                    if fut.as_mut().poll(&mut cx).is_ready() {
                        wait_closed = None;
                    }
                }
                FuzzControlOp::AdvanceClock { delta_ms } => {
                    clock.advance(Duration::from_millis(u64::from(delta_ms)));
                }
            }
            if driver_finished {
                assert_eq!(control.admission_phase(), AdmissionPhase::DriverFinished);
                assert!(!control.is_accepting());
            }
        }

        // Teardown: drop all waiters, finish driver if not yet finished, verify zero leaks.
        drop(wait_preface);
        drop(wait_reuse);
        drop(wait_connect);
        drop(wait_closed);
        let _ = finish_driver(&control, None, mono_clock.now(), DriverExit::Cancelled);
        assert_eq!(control.pending_command_count(), 0);
        assert!(!control.has_driver_waker());
        assert!(!control.has_metrics());
        assert_eq!(obs.closed_events().len(), metrics_emitted_closed);
    });
}
