use std::cell::Cell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use aioduct::__fuzz::h2_proto::frame::{self, FrameHeader, Reason};
use aioduct::__fuzz::h2_proto::settings::{
    DEFAULT_INITIAL_WINDOW_SIZE, LocalSettings, SETTINGS_ENABLE_CONNECT_PROTOCOL,
    SETTINGS_INITIAL_WINDOW_SIZE,
};
use aioduct::__fuzz::h2_transport::shim::attach_fuzz_h2_permit;
use aioduct::__fuzz::h2_transport::state::AdmissionPhase;
use aioduct::__fuzz::h2_transport::{H2SendOutcome, handshake_with_runtime_clock};
use aioduct::error::{AioductError, HttpProtocolError};
use aioduct::io::{PollRead, PollWrite, ReadStatus};
use bytes::Bytes;
use http::StatusCode;
use http_body::Body;

use crate::driver::{FuzzMethod, build_request};
use crate::io_and_clock::*;
use crate::wire_and_bodies::*;

// ── Track 3: Focused Dekker cancellation, lease retention, and GOAWAY checks ─

/// Focused scenario verifying Dekker-ordered cancellation, socket-flushed upload
/// lease retention, `GOAWAY` replayability, and `UploadAborted` survival.
#[derive(Clone, Debug)]
pub(crate) struct FuzzInvariantSpec {
    /// Use `LocalMode` (`!Send`) body.
    pub local_mode: bool,
    /// Dekker cancel point (`0` = before queue drain, `1` = after open before send,
    /// `2` = after response arrived in channel before poll).
    pub dekker_point: u8,
    /// Chunk cap used while testing socket-flushed upload lease retention.
    pub write_chunk_cap: u8,
    /// Whether to inject a write error mid-flush.
    pub inject_write_error_mid_flush: bool,
    /// Whether to test `GOAWAY` replayability split.
    pub check_goaway_split: bool,
    /// Whether to test `RST_STREAM(NoError)` `UploadAborted` survival.
    pub check_upload_aborted: bool,
    /// Payload bytes for lease/data checks.
    pub payload: Vec<u8>,
}

/// Run focused lifecycle invariants for Dekker cancellation, socket-flushed
/// upload lease retention, `GOAWAY` replayability, and `UploadAborted`.
pub(crate) fn run_dekker_and_lease_checks(spec: FuzzInvariantSpec) {
    if spec.local_mode {
        let rc_counter = Rc::new(Cell::new(0usize));
        run_dekker_and_lease_checks_generic(spec, move |body_spec, ll, bd| LocalFuzzBody {
            core: CoreFuzzBody::new(body_spec, ll, bd),
            _not_send: Rc::clone(&rc_counter),
        });
    } else {
        run_dekker_and_lease_checks_generic(spec, |body_spec, ll, bd| SendFuzzBody {
            core: CoreFuzzBody::new(body_spec, ll, bd),
        });
    }
}

fn run_dekker_and_lease_checks_generic<B, F>(spec: FuzzInvariantSpec, mut make_body: F)
where
    B: Body<Data = LeasedBytes, Error = AioductError> + Unpin + 'static,
    F: FnMut(FuzzBodySpec, Arc<AtomicUsize>, Arc<AtomicUsize>) -> B,
{
    // 1. Dekker cancellation check.
    with_virtual_clock(|_clock| {
        let (io, peer) = mock_duplex(0, 0);
        let (conn, mut driver) =
            handshake_with_runtime_clock::<FuzzRuntime, _, B>(io, LocalSettings::default());
        let control = Arc::clone(conn.control());
        let live_leases = Arc::new(AtomicUsize::new(0));
        let body_drops = Arc::new(AtomicUsize::new(0));
        let (waker, _) = counting_waker();
        let mut cx = Context::from_waker(&waker);

        peer.push_bytes(&settings_wire(&[]));
        let _ = Pin::new(&mut driver).poll(&mut cx);

        let req = build_request(
            &FuzzMethod::Get,
            make_body(
                FuzzBodySpec {
                    initially_empty: true,
                    exact_hint: Some(0),
                    steps: Vec::new(),
                    payload: Vec::new(),
                    track_lease: false,
                },
                Arc::clone(&live_leases),
                Arc::clone(&body_drops),
            ),
        );
        let mut send_fut = Box::pin(conn.send_request(req));
        match spec.dekker_point % 3 {
            0 => {
                drop(send_fut);
                let _ = Pin::new(&mut driver).poll(&mut cx);
            }
            1 => {
                let _ = send_fut.as_mut().poll(&mut cx);
                let _ = Pin::new(&mut driver).poll(&mut cx);
                drop(send_fut);
                let _ = Pin::new(&mut driver).poll(&mut cx);
                let frames = parse_client_frames(&peer.snapshot_client_bytes());
                assert!(
                    frames
                        .iter()
                        .any(|(h, _)| h.frame_type == frame::TYPE_RST_STREAM && h.stream_id == 1),
                    "expected RST_STREAM(CANCEL) on Dekker drop after stream open"
                );
            }
            _ => {
                let _ = send_fut.as_mut().poll(&mut cx);
                let _ = Pin::new(&mut driver).poll(&mut cx);
                peer.push_bytes(&response_headers_wire(1, StatusCode::OK, None, false));
                peer.push_bytes(&data_wire(1, b"unread", false));
                let _ = Pin::new(&mut driver).poll(&mut cx);
                drop(send_fut);
                let _ = Pin::new(&mut driver).poll(&mut cx);
                let frames = parse_client_frames(&peer.snapshot_client_bytes());
                assert!(
                    frames
                        .iter()
                        .any(|(h, _)| h.frame_type == frame::TYPE_RST_STREAM && h.stream_id == 1),
                    "expected RST_STREAM(CANCEL) when dropping unread arrived response"
                );
            }
        }
        drop(conn);
        drop(driver);
        assert_eq!(control.admission_phase(), AdmissionPhase::DriverFinished);
        assert_eq!(control.pending_command_count(), 0);
        assert!(!control.has_driver_waker());
        assert_eq!(live_leases.load(Ordering::SeqCst), 0);
        assert_eq!(body_drops.load(Ordering::SeqCst), 1);
    });

    // 2. Socket-flushed upload lease retention check.
    with_virtual_clock(|_clock| {
        let cap = usize::from(spec.write_chunk_cap.clamp(1, 16));
        let (io, peer) = mock_duplex(0, cap);
        let (conn, mut driver) =
            handshake_with_runtime_clock::<FuzzRuntime, _, B>(io, LocalSettings::default());
        let control = Arc::clone(conn.control());
        let live_leases = Arc::new(AtomicUsize::new(0));
        let body_drops = Arc::new(AtomicUsize::new(0));
        let (waker, _) = counting_waker();
        let mut cx = Context::from_waker(&waker);

        peer.push_bytes(&settings_wire(&[]));
        let _ = Pin::new(&mut driver).poll(&mut cx);
        peer.set_pause_writes(true);

        let payload = if spec.payload.is_empty() {
            b"lease-retention-payload".to_vec()
        } else {
            spec.payload[..spec.payload.len().min(64)].to_vec()
        };
        let emitted_len = FuzzBodySpec::data_step_len(0x08, payload.len());
        let req = build_request(
            &FuzzMethod::Post,
            make_body(
                FuzzBodySpec {
                    initially_empty: false,
                    exact_hint: Some(emitted_len as u64),
                    steps: vec![0x08], // single data frame with end_stream
                    payload,
                    track_lease: true,
                },
                Arc::clone(&live_leases),
                Arc::clone(&body_drops),
            ),
        );
        let mut send_fut = Box::pin(conn.send_request(req));
        let _ = send_fut.as_mut().poll(&mut cx);
        let _ = Pin::new(&mut driver).poll(&mut cx);

        // Lease MUST remain live while outgoing bytes have not flushed to socket.
        assert_eq!(
            live_leases.load(Ordering::SeqCst),
            1,
            "upload lease released before socket flush"
        );

        // Lease stays live while outgoing bytes are paused, then releases after flush/error.
        if spec.inject_write_error_mid_flush {
            peer.inject_write_error(Some(io::ErrorKind::BrokenPipe));
        }
        peer.set_pause_writes(false);
        for _ in 0..32 {
            if Pin::new(&mut driver).poll(&mut cx).is_ready() {
                break;
            }
            if live_leases.load(Ordering::SeqCst) == 0 {
                break;
            }
        }
        assert_eq!(
            live_leases.load(Ordering::SeqCst),
            0,
            "upload lease leaked after socket flush / write error"
        );

        drop(send_fut);
        drop(conn);
        drop(driver);
        assert_eq!(control.pending_command_count(), 0);
        assert!(!control.has_driver_waker());
    });

    // 3. GOAWAY last_stream_id replayability split & clean remote close invariant.
    if spec.check_goaway_split {
        with_virtual_clock(|_clock| {
            let (io, peer) = mock_duplex(0, 0);
            let (conn, mut driver) =
                handshake_with_runtime_clock::<FuzzRuntime, _, B>(io, LocalSettings::default());
            let control = Arc::clone(conn.control());
            let obs = RecordingConnObserver::default();
            if let Some(metrics) = make_metrics(&obs) {
                driver.set_metrics(metrics);
            }
            let live_leases = Arc::new(AtomicUsize::new(0));
            let body_drops = Arc::new(AtomicUsize::new(0));
            let (waker, _) = counting_waker();
            let mut cx = Context::from_waker(&waker);

            peer.push_bytes(&settings_wire(&[]));
            let _ = Pin::new(&mut driver).poll(&mut cx);

            let mut f1 = Box::pin(conn.send_request(build_request(
                &FuzzMethod::Get,
                make_body(
                    FuzzBodySpec {
                        initially_empty: true,
                        exact_hint: Some(0),
                        steps: Vec::new(),
                        payload: Vec::new(),
                        track_lease: false,
                    },
                    Arc::clone(&live_leases),
                    Arc::clone(&body_drops),
                ),
            )));
            let mut f3 = Box::pin(conn.send_request(build_request(
                &FuzzMethod::Get,
                make_body(
                    FuzzBodySpec {
                        initially_empty: true,
                        exact_hint: Some(0),
                        steps: Vec::new(),
                        payload: Vec::new(),
                        track_lease: false,
                    },
                    Arc::clone(&live_leases),
                    Arc::clone(&body_drops),
                ),
            )));
            let _ = f1.as_mut().poll(&mut cx);
            let _ = f3.as_mut().poll(&mut cx);
            let _ = Pin::new(&mut driver).poll(&mut cx);

            // GOAWAY(last_stream_id = 1): stream 3 is ProvenUnprocessed, stream 1 survives.
            peer.push_bytes(&goaway_wire(1, Reason::NoError));
            let _ = Pin::new(&mut driver).poll(&mut cx);
            assert!(matches!(
                f3.as_mut().poll(&mut cx),
                Poll::Ready(Err(H2SendOutcome::ProvenUnprocessed(_)))
            ));

            peer.push_bytes(&response_headers_wire(1, StatusCode::OK, Some(2), false));
            peer.push_bytes(&data_wire(1, b"ok", true));
            if spec.inject_write_error_mid_flush {
                // Peer closing TCP right after GOAWAY(NO_ERROR) + final stream
                // response must NOT turn the clean GOAWAY close into BrokenPipe.
                peer.inject_write_error(Some(io::ErrorKind::BrokenPipe));
                peer.close_eof();
            }
            let _ = Pin::new(&mut driver).poll(&mut cx);
            let Poll::Ready(Ok(mut opened1)) = f1.as_mut().poll(&mut cx) else {
                #[allow(clippy::panic)]
                {
                    panic!("stream 1 <= GOAWAY last_stream_id must survive");
                }
            };
            while let Poll::Ready(Some(Ok(_))) = Pin::new(&mut opened1.body).poll_frame(&mut cx) {}
            drop(opened1);

            for _ in 0..8 {
                if Pin::new(&mut driver).poll(&mut cx).is_ready() {
                    break;
                }
            }
            assert!(
                driver.is_finished(),
                "driver must finish cleanly after GOAWAY(NO_ERROR) drains active streams"
            );
            let closed = obs.closed_events();
            assert_eq!(closed.len(), 1);
            assert!(
                closed[0].is_none(),
                "clean remote GOAWAY(NO_ERROR) close must report None, got {:?}",
                closed[0]
            );
            assert!(
                control
                    .rejection_error()
                    .http_protocol()
                    .is_some_and(HttpProtocolError::is_remote_h2_goaway),
                "post-GOAWAY rejection_error must preserve RemoteGoAway, got {:?}",
                control.rejection_error()
            );

            // New request after GOAWAY is rejected synchronously with RemoteGoAway.
            let mut f5 = Box::pin(conn.try_send_request(build_request(
                &FuzzMethod::Get,
                make_body(
                    FuzzBodySpec {
                        initially_empty: true,
                        exact_hint: Some(0),
                        steps: Vec::new(),
                        payload: Vec::new(),
                        track_lease: false,
                    },
                    Arc::clone(&live_leases),
                    Arc::clone(&body_drops),
                ),
            )));
            assert!(matches!(
                f5.as_mut().poll(&mut cx),
                Poll::Ready(Err(H2SendOutcome::PreSubmitRejected { ref error, .. }))
                    if error
                        .http_protocol()
                        .is_some_and(HttpProtocolError::is_remote_h2_goaway)
            ));

            drop(f1);
            drop(f3);
            drop(f5);
            drop(conn);
            drop(driver);
            assert_eq!(live_leases.load(Ordering::SeqCst), 0);
            let _ = parse_client_frames(&peer.snapshot_client_bytes());
        });
    }

    // 4. UploadAborted (RST_STREAM(NO_ERROR) after complete response) survives connection close.
    if spec.check_upload_aborted {
        with_virtual_clock(|_clock| {
            let (io, peer) = mock_duplex(0, 0);
            let (conn, mut driver) =
                handshake_with_runtime_clock::<FuzzRuntime, _, B>(io, LocalSettings::default());
            let live_leases = Arc::new(AtomicUsize::new(0));
            let body_drops = Arc::new(AtomicUsize::new(0));
            let (waker, _) = counting_waker();
            let mut cx = Context::from_waker(&waker);

            peer.push_bytes(&settings_wire(&[]));
            let _ = Pin::new(&mut driver).poll(&mut cx);

            let req = build_request(
                &FuzzMethod::Post,
                make_body(
                    FuzzBodySpec {
                        initially_empty: false,
                        exact_hint: None,
                        steps: vec![3], // stays pending
                        payload: Vec::new(),
                        track_lease: true,
                    },
                    Arc::clone(&live_leases),
                    Arc::clone(&body_drops),
                ),
            );
            let mut f = std::pin::pin!(conn.send_request(req));
            let _ = f.as_mut().poll(&mut cx);
            let _ = Pin::new(&mut driver).poll(&mut cx);

            peer.push_bytes(&response_headers_wire(1, StatusCode::OK, Some(5), false));
            peer.push_bytes(&data_wire(1, b"hello", true));
            peer.push_bytes(&rst_wire(1, Reason::NoError));
            let _ = Pin::new(&mut driver).poll(&mut cx);

            let poll = f.as_mut().poll(&mut cx);
            assert!(
                matches!(poll, Poll::Ready(Ok(_))),
                "expected Ok response, got {poll:?}"
            );
            let Poll::Ready(Ok(mut opened)) = poll else {
                return;
            };

            // Now abruptly close the connection BEFORE body chunks are read.
            peer.close_eof();
            let _ = Pin::new(&mut driver).poll(&mut cx);

            let frame_poll = Pin::new(&mut opened.body).poll_frame(&mut cx);
            assert!(
                matches!(
                    &frame_poll,
                    Poll::Ready(Some(Ok(frame)))
                        if frame.data_ref().map(Bytes::as_ref) == Some(b"hello".as_slice())
                ),
                "expected preserved response chunk, got {frame_poll:?}"
            );
            assert!(matches!(
                Pin::new(&mut opened.body).poll_frame(&mut cx),
                Poll::Ready(None)
            ));

            drop(opened);
            drop(conn);
            drop(driver);
            assert_eq!(live_leases.load(Ordering::SeqCst), 0);
        });
    }
}

// ── Tunnel I/O lifecycle: H2UpgradeIo bidirectional stream checks ────────────

/// Operation executed against an established `H2UpgradeIo` tunnel stream.
#[derive(Clone, Debug)]
pub(crate) enum FuzzTunnelOp {
    /// Call `poll_read` with the specified buffer capacity (`0` exercises the
    /// empty-buffer `InvalidInput` error; small caps split chunks into `read_buf`).
    Read {
        /// Read buffer capacity (clamped to `512`).
        cap: u16,
    },
    /// Call `poll_write` with the given bytes (empty slice allowed).
    Write {
        /// Payload bytes to write.
        data: Vec<u8>,
    },
    /// Call `poll_flush`.
    Flush,
    /// Call `poll_shutdown`.
    Shutdown,
    /// Peer sends a `DATA` frame on stream `1`.
    PeerSendData {
        /// Raw payload bytes (ignored when `fill_len` is `Some`).
        payload: Vec<u8>,
        /// Optional repeated-byte fill length (clamped to `MAX_DATA_CHUNK`).
        fill_len: Option<u16>,
        /// Whether to set `END_STREAM`.
        end_stream: bool,
    },
    /// Peer sends `WINDOW_UPDATE` on stream `0` or stream `1`.
    PeerSendWindowUpdate {
        /// Target connection window (`stream_id = 0`) instead of stream `1`.
        stream_zero: bool,
        /// Window increment.
        increment: u32,
    },
    /// Peer sends `RST_STREAM` on stream `1`.
    PeerSendRstStream {
        /// Error reason selector byte.
        reason: u8,
    },
    /// Peer sends `GOAWAY`.
    PeerSendGoAway {
        /// Last processed stream id.
        last_stream_id: u32,
        /// Error reason selector byte.
        reason: u8,
    },
    /// Peer closes the read half with EOF.
    PeerCloseEof,
    /// Inject a one-shot peer read error.
    PeerReadError {
        /// `io::ErrorKind` selector byte.
        kind: u8,
    },
    /// Set or clear a peer write error.
    PeerWriteError {
        /// Optional `io::ErrorKind` selector byte.
        kind: Option<u8>,
    },
    /// Set or clear a peer flush error.
    PeerFlushError {
        /// Optional `io::ErrorKind` selector byte.
        kind: Option<u8>,
    },
    /// Pause or resume peer writes (simulates socket backpressure).
    PeerPauseWrites(bool),
    /// Pause or resume peer flushes.
    PeerPauseFlush(bool),
    /// Poll the H2 driver up to `max_polls` times.
    StepDriver {
        /// Maximum poll iterations.
        max_polls: u8,
    },
    /// Drop the `H2UpgradeIo` tunnel early.
    DropTunnel,
}

/// Scenario driving an established `H2UpgradeIo` tunnel end-to-end across
/// `SendMode` or `LocalMode`, plain or Extended `CONNECT`, optional pooled
/// `ActiveStreamPermit::H2`, window backpressure, and fault injection.
#[derive(Clone, Debug)]
pub(crate) struct FuzzTunnelScenario {
    /// Use `LocalMode` (`!Send`) request body.
    pub local_mode: bool,
    /// Negotiate RFC 8441 Extended `CONNECT` instead of plain `CONNECT`.
    pub extended_connect: bool,
    /// Attach a real `ActiveStreamPermit::H2` lease to the tunnel.
    pub attach_permit: bool,
    /// Mark the attached `H2Lease` as submitted (exercises clean `complete()`
    /// vs dirty `Release::Abandoned` retirement on drop).
    pub permit_submitted: bool,
    /// Mock peer read chunk cap (`0` = unlimited).
    pub read_chunk_cap: u16,
    /// Mock peer write chunk cap (`0` = unlimited).
    pub write_chunk_cap: u16,
    /// Local `max_send_buf_size` (`0` = default).
    pub max_send_buf_size: usize,
    /// Local initial stream window size (`0` = default).
    pub initial_stream_window_size: u32,
    /// Local initial connection window size (`0` = default).
    pub initial_connection_window_size: u32,
    /// Optional peer `SETTINGS_INITIAL_WINDOW_SIZE` to trigger write backpressure.
    pub peer_initial_window_size: Option<u32>,
    /// Sequence of tunnel and peer operations.
    pub ops: Vec<FuzzTunnelOp>,
}

/// Execute an end-to-end `H2UpgradeIo` scenario verifying FIFO byte integrity
/// on both halves, outgoing frame validity, `ActiveStreamPermit::H2`
/// accounting, and leak-free teardown.
pub(crate) fn run_tunnel_io_sequence(scenario: FuzzTunnelScenario) {
    let live_leases = Arc::new(AtomicUsize::new(0));
    let body_drop_count = Arc::new(AtomicUsize::new(0));
    if scenario.local_mode {
        let rc_counter = Rc::new(Cell::new(0usize));
        run_tunnel_io_generic(
            scenario,
            live_leases,
            body_drop_count,
            move |spec, ll, bd| LocalFuzzBody {
                core: CoreFuzzBody::new(spec, ll, bd),
                _not_send: Rc::clone(&rc_counter),
            },
        );
    } else {
        run_tunnel_io_generic(scenario, live_leases, body_drop_count, |spec, ll, bd| {
            SendFuzzBody {
                core: CoreFuzzBody::new(spec, ll, bd),
            }
        });
    }
}

fn collect_stream_data_payloads(frames: &[(FrameHeader, Vec<u8>)], stream_id: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for (hdr, payload) in frames {
        if hdr.frame_type != frame::TYPE_DATA || hdr.stream_id != stream_id {
            continue;
        }
        let slice = if (hdr.flags & frame::FLAG_PADDED) != 0 {
            assert!(
                !payload.is_empty(),
                "outgoing padded DATA frame missing pad length byte"
            );
            let pad = usize::from(payload[0]);
            let rest = &payload[1..];
            assert!(
                pad <= rest.len(),
                "outgoing padded DATA frame pad length exceeds payload"
            );
            &rest[..rest.len() - pad]
        } else {
            payload.as_slice()
        };
        out.extend_from_slice(slice);
    }
    out
}

fn run_tunnel_io_generic<B, F>(
    scenario: FuzzTunnelScenario,
    live_leases: Arc<AtomicUsize>,
    body_drop_count: Arc<AtomicUsize>,
    mut make_body: F,
) where
    B: Body<Data = LeasedBytes, Error = AioductError> + Unpin + 'static,
    F: FnMut(FuzzBodySpec, Arc<AtomicUsize>, Arc<AtomicUsize>) -> B,
{
    with_virtual_clock(|clock| {
        let (io, peer) = mock_duplex(
            usize::from(scenario.read_chunk_cap),
            usize::from(scenario.write_chunk_cap),
        );
        let mut local = LocalSettings::default();
        if scenario.max_send_buf_size > 0 {
            local.max_send_buf_size = scenario.max_send_buf_size.clamp(1, 64 * 1024);
        }
        if scenario.initial_stream_window_size > 0 {
            local.initial_stream_window_size = scenario
                .initial_stream_window_size
                .clamp(1_024, 2 * 1024 * 1024);
        }
        if scenario.initial_connection_window_size > 0 {
            local.initial_connection_window_size = scenario
                .initial_connection_window_size
                .clamp(DEFAULT_INITIAL_WINDOW_SIZE, 5 * 1024 * 1024);
        }

        let (conn, mut driver) = handshake_with_runtime_clock::<FuzzRuntime, _, B>(io, local);
        let control = Arc::clone(conn.control());
        let (waker, _) = counting_waker();
        let mut cx = Context::from_waker(&waker);

        let mut settings_entries = Vec::new();
        if scenario.extended_connect {
            settings_entries.push((SETTINGS_ENABLE_CONNECT_PROTOCOL, 1));
        }
        if let Some(win) = scenario.peer_initial_window_size {
            settings_entries.push((SETTINGS_INITIAL_WINDOW_SIZE, win.min(0x7fff_ffff)));
        }
        peer.push_bytes(&settings_wire(&settings_entries));
        for _ in 0..4 {
            if Pin::new(&mut driver).poll(&mut cx).is_ready() {
                break;
            }
        }

        let method = if scenario.extended_connect {
            FuzzMethod::ExtendedConnect
        } else {
            FuzzMethod::Connect
        };
        let req = build_request(
            &method,
            make_body(
                FuzzBodySpec {
                    initially_empty: true,
                    exact_hint: Some(0),
                    steps: Vec::new(),
                    payload: Vec::new(),
                    track_lease: false,
                },
                Arc::clone(&live_leases),
                Arc::clone(&body_drop_count),
            ),
        );
        let mut pending = Box::pin(conn.send_request(req));
        let _ = pending.as_mut().poll(&mut cx);
        for _ in 0..4 {
            if Pin::new(&mut driver).poll(&mut cx).is_ready() {
                break;
            }
        }

        peer.push_bytes(&response_headers_wire(1, StatusCode::OK, None, false));
        for _ in 0..4 {
            if Pin::new(&mut driver).poll(&mut cx).is_ready() {
                break;
            }
        }

        let Poll::Ready(Ok(opened)) = pending.as_mut().poll(&mut cx) else {
            // Early fault or unexpected settings prevented tunnel open.
            drop(pending);
            drop(conn);
            drop(driver);
            assert_eq!(control.admission_phase(), AdmissionPhase::DriverFinished);
            assert_eq!(live_leases.load(Ordering::SeqCst), 0);
            assert_eq!(body_drop_count.load(Ordering::SeqCst), 1);
            return;
        };
        drop(pending);

        let Some(mut tunnel) = opened.upgrade else {
            assert!(
                opened.upgrade.is_some(),
                "200 OK CONNECT response must produce H2UpgradeIo"
            );
            return;
        };
        let permit_probe = if scenario.attach_permit {
            let probe =
                attach_fuzz_h2_permit(&mut tunnel, Arc::clone(&control), scenario.permit_submitted);
            assert_eq!(probe.live(), 1);
            assert_eq!(probe.charged(), 1);
            assert!(probe.accepting());
            Some(probe)
        } else {
            None
        };

        let mut tunnel_slot = Some(tunnel);
        let mut peer_sent_bytes: Vec<u8> = Vec::new();
        let mut peer_stream_ended = false;
        let mut peer_transport_closed = false;
        let mut peer_protocol_fault = false;
        let mut tunnel_read_bytes: Vec<u8> = Vec::new();
        let mut tunnel_written_bytes: Vec<u8> = Vec::new();
        let mut saw_write_fault = false;
        let mut saw_read_eof = false;
        let mut saw_shutdown_ok = false;

        for op in scenario.ops.into_iter().take(MAX_OPS) {
            match op {
                FuzzTunnelOp::Read { cap } => {
                    if let Some(t) = tunnel_slot.as_mut() {
                        let clamped = usize::from(cap).min(512);
                        let mut buf = vec![0u8; clamped];
                        match t.poll_read(&mut cx, &mut buf) {
                            Poll::Ready(Ok(ReadStatus::Bytes(n))) => {
                                assert!(
                                    clamped > 0 && n > 0 && n <= clamped,
                                    "invalid tunnel poll_read byte count {n} for buf len {clamped}"
                                );
                                tunnel_read_bytes.extend_from_slice(&buf[..n]);
                                assert!(
                                    peer_sent_bytes.starts_with(&tunnel_read_bytes),
                                    "tunnel read bytes diverged from peer stream 1 FIFO order"
                                );
                            }
                            Poll::Ready(Ok(ReadStatus::Eof)) => {
                                assert!(
                                    clamped > 0,
                                    "zero-cap poll_read must return InvalidInput, not Eof"
                                );
                                saw_read_eof = true;
                            }
                            Poll::Ready(Err(err)) => {
                                if clamped == 0 {
                                    assert_eq!(
                                        err.kind(),
                                        io::ErrorKind::InvalidInput,
                                        "zero-cap poll_read must return InvalidInput"
                                    );
                                }
                            }
                            Poll::Pending => {
                                assert!(
                                    clamped > 0,
                                    "zero-cap poll_read must return InvalidInput, not Pending"
                                );
                            }
                        }
                    }
                }
                FuzzTunnelOp::Write { data } => {
                    if let Some(t) = tunnel_slot.as_mut() {
                        let capped = &data[..data.len().min(MAX_DATA_CHUNK)];
                        match t.poll_write(&mut cx, capped) {
                            Poll::Ready(Ok(n)) => {
                                if capped.is_empty() {
                                    assert_eq!(n, 0, "empty tunnel write must report 0 bytes");
                                } else {
                                    assert!(
                                        n > 0 && n <= capped.len(),
                                        "invalid tunnel poll_write count {n} for slice len {}",
                                        capped.len()
                                    );
                                    tunnel_written_bytes.extend_from_slice(&capped[..n]);
                                }
                            }
                            Poll::Ready(Err(_)) => saw_write_fault = true,
                            Poll::Pending => {}
                        }
                    }
                }
                FuzzTunnelOp::Flush => {
                    if let Some(t) = tunnel_slot.as_mut()
                        && matches!(t.poll_flush(&mut cx), Poll::Ready(Err(_)))
                    {
                        saw_write_fault = true;
                    }
                }
                FuzzTunnelOp::Shutdown => {
                    if let Some(t) = tunnel_slot.as_mut() {
                        match t.poll_shutdown(&mut cx) {
                            Poll::Ready(Ok(())) => saw_shutdown_ok = true,
                            Poll::Ready(Err(_)) => saw_write_fault = true,
                            Poll::Pending => {}
                        }
                    }
                }
                FuzzTunnelOp::PeerSendData {
                    payload,
                    fill_len,
                    end_stream,
                } => {
                    if peer_transport_closed {
                        continue;
                    }
                    let wire_payload = if let Some(target_len) = fill_len {
                        let len = usize::from(target_len).min(MAX_DATA_CHUNK);
                        vec![payload.first().copied().unwrap_or(b't'); len]
                    } else {
                        payload[..payload.len().min(MAX_DATA_CHUNK)].to_vec()
                    };
                    if peer_stream_ended {
                        peer_protocol_fault = true;
                    } else {
                        peer_sent_bytes.extend_from_slice(&wire_payload);
                        if end_stream {
                            peer_stream_ended = true;
                        }
                    }
                    peer.push_bytes(&data_wire(1, &wire_payload, end_stream));
                }
                FuzzTunnelOp::PeerSendWindowUpdate {
                    stream_zero,
                    increment,
                } => {
                    if peer_transport_closed {
                        continue;
                    }
                    let id = if stream_zero { 0 } else { 1 };
                    let inc = increment & 0x7fff_ffff;
                    if inc == 0 {
                        peer_protocol_fault = true;
                    }
                    peer.push_bytes(&window_update_wire(id, inc));
                }
                FuzzTunnelOp::PeerSendRstStream { reason } => {
                    if peer_transport_closed {
                        continue;
                    }
                    peer_stream_ended = true;
                    saw_write_fault = true;
                    peer.push_bytes(&rst_wire(1, reason_from_byte(reason)));
                }
                FuzzTunnelOp::PeerSendGoAway {
                    last_stream_id,
                    reason,
                } => {
                    if peer_transport_closed {
                        continue;
                    }
                    if last_stream_id == 0 {
                        saw_write_fault = true;
                    }
                    peer.push_bytes(&goaway_wire(
                        last_stream_id & 0x7fff_ffff,
                        reason_from_byte(reason),
                    ));
                }
                FuzzTunnelOp::PeerCloseEof => {
                    peer_transport_closed = true;
                    peer_stream_ended = true;
                    saw_write_fault = true;
                    peer.close_eof();
                }
                FuzzTunnelOp::PeerReadError { kind } => {
                    peer_transport_closed = true;
                    peer_stream_ended = true;
                    saw_write_fault = true;
                    peer.inject_read_error(io_error_kind_from_byte(kind));
                }
                FuzzTunnelOp::PeerWriteError { kind } => {
                    if kind.is_some() {
                        saw_write_fault = true;
                    }
                    peer.inject_write_error(kind.map(io_error_kind_from_byte));
                }
                FuzzTunnelOp::PeerFlushError { kind } => {
                    if kind.is_some() {
                        saw_write_fault = true;
                    }
                    peer.inject_flush_error(kind.map(io_error_kind_from_byte));
                }
                FuzzTunnelOp::PeerPauseWrites(paused) => peer.set_pause_writes(paused),
                FuzzTunnelOp::PeerPauseFlush(paused) => peer.set_pause_flush(paused),
                FuzzTunnelOp::StepDriver { max_polls } => {
                    for _ in 0..max_polls.clamp(1, 8) {
                        if driver.is_finished() {
                            break;
                        }
                        if Pin::new(&mut driver).poll(&mut cx).is_ready() {
                            break;
                        }
                    }
                }
                FuzzTunnelOp::DropTunnel => {
                    let _ = tunnel_slot.take();
                }
            }
        }

        let clean_drop =
            saw_read_eof && saw_shutdown_ok && !saw_write_fault && !peer_protocol_fault;
        drop(tunnel_slot.take());
        if let Some(probe) = &permit_probe {
            assert_eq!(probe.live(), 0, "tunnel drop must release live permit");
            if clean_drop {
                assert_eq!(
                    probe.charged(),
                    0,
                    "cleanly retired tunnel must refund charged slot"
                );
            }
        }

        for _ in 0..8 {
            if driver.is_finished() {
                break;
            }
            if Pin::new(&mut driver).poll(&mut cx).is_ready() {
                break;
            }
        }
        drop(conn);
        drop(driver);

        let frames = parse_client_frames(&peer.snapshot_client_bytes());
        let wire_data = collect_stream_data_payloads(&frames, 1);
        assert!(
            tunnel_written_bytes.starts_with(&wire_data),
            "wire DATA on stream 1 diverged from accepted poll_write bytes"
        );
        if saw_shutdown_ok && !saw_write_fault {
            assert_eq!(
                wire_data, tunnel_written_bytes,
                "cleanly shut down tunnel lost written DATA bytes on the wire"
            );
        }

        assert_eq!(control.admission_phase(), AdmissionPhase::DriverFinished);
        assert_eq!(control.pending_command_count(), 0);
        assert!(!control.has_driver_waker());
        assert_eq!(live_leases.load(Ordering::SeqCst), 0);
        assert_eq!(body_drop_count.load(Ordering::SeqCst), 1);
        let _ = clock.active_timer_count();
    });
}
