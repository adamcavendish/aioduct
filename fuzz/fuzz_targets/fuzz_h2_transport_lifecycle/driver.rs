use std::cell::Cell;
use std::future::Future;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use aioduct::__fuzz::h2_proto::settings::{
    DEFAULT_INITIAL_WINDOW_SIZE, LocalSettings, PeerConnectProtocolState,
    SETTINGS_ENABLE_CONNECT_PROTOCOL, SETTINGS_INITIAL_WINDOW_SIZE,
    SETTINGS_MAX_CONCURRENT_STREAMS, SETTINGS_MAX_FRAME_SIZE,
};
use aioduct::__fuzz::h2_transport::body::H2RecvBody;
use aioduct::__fuzz::h2_transport::shim::websocket_protocol;
use aioduct::__fuzz::h2_transport::state::{AdmissionPhase, H2OpenedResponse};
use aioduct::__fuzz::h2_transport::upgrade::H2UpgradeIo;
use aioduct::__fuzz::h2_transport::{H2Connection, H2SendOutcome, handshake_with_runtime_clock};
use aioduct::error::AioductError;
use http::{Method, Request, StatusCode, Uri, Version};
use http_body::Body;
use hyper::rt::{Read, ReadBuf, Write};

use crate::io_and_clock::*;
use crate::wire_and_bodies::*;

// ── Track 2: End-to-end H2Connection + H2Driver in SendMode & LocalMode ──────

/// Method selector for fuzz requests.
#[derive(Clone, Debug)]
pub(crate) enum FuzzMethod {
    /// `GET`
    Get,
    /// `HEAD`
    Head,
    /// `POST`
    Post,
    /// Plain `CONNECT`
    Connect,
    /// Extended `CONNECT` with `:protocol = websocket`
    ExtendedConnect,
}

/// Operation executed in a live `H2Connection` + `H2Driver` fuzz scenario.
#[derive(Clone, Debug)]
pub(crate) enum FuzzDriverOp {
    /// Flush initial client preface.
    FlushInitialPreface,
    /// Submit a request via `send_request` or `try_send_request`.
    OpenRequest {
        /// Request method.
        method: FuzzMethod,
        /// Use `try_send_request` (pooled recovery) instead of `send_request`.
        try_send: bool,
        /// Request body specification.
        body: FuzzBodySpec,
    },
    /// Poll a pending response future.
    PollPending {
        /// Slot index (modulo active pending futures).
        index: usize,
        /// Number of poll calls.
        count: u8,
    },
    /// Early-drop a pending response future (Dekker cancellation path).
    DropPending {
        /// Slot index (modulo active pending futures).
        index: usize,
    },
    /// Poll an open `H2RecvBody`.
    PollBody {
        /// Slot index (modulo active bodies).
        index: usize,
        /// Number of poll calls.
        count: u8,
    },
    /// Early-drop an open `H2RecvBody`.
    DropBody {
        /// Slot index (modulo active bodies).
        index: usize,
    },
    /// Read from an open `H2UpgradeIo`.
    TunnelRead {
        /// Slot index (modulo active tunnels).
        index: usize,
        /// Read buffer capacity.
        cap: u16,
    },
    /// Write to an open `H2UpgradeIo`.
    TunnelWrite {
        /// Slot index (modulo active tunnels).
        index: usize,
        /// Bytes to write.
        data: Vec<u8>,
    },
    /// Flush an open `H2UpgradeIo`.
    TunnelFlush {
        /// Slot index (modulo active tunnels).
        index: usize,
    },
    /// Shut down write half of an open `H2UpgradeIo`.
    TunnelShutdown {
        /// Slot index (modulo active tunnels).
        index: usize,
    },
    /// Early-drop an open `H2UpgradeIo`.
    DropTunnel {
        /// Slot index (modulo active tunnels).
        index: usize,
    },
    /// Peer pushes `SETTINGS` frame.
    PeerSendSettings {
        /// Optional `SETTINGS_MAX_CONCURRENT_STREAMS`.
        max_concurrent_streams: Option<u32>,
        /// Optional `SETTINGS_ENABLE_CONNECT_PROTOCOL`.
        enable_connect_protocol: Option<u32>,
        /// Optional `SETTINGS_INITIAL_WINDOW_SIZE`.
        initial_window_size: Option<u32>,
        /// Optional `SETTINGS_MAX_FRAME_SIZE`.
        max_frame_size: Option<u32>,
    },
    /// Peer pushes response `HEADERS` frame.
    PeerSendHeaders {
        /// Target odd stream id (`1, 3, 5, ...`).
        stream_id: u8,
        /// HTTP status code (`100..=599`).
        status: u16,
        /// Optional `content-length`.
        content_length: Option<u64>,
        /// Set `END_STREAM`.
        end_stream: bool,
    },
    /// Peer pushes `DATA` frame.
    PeerSendData {
        /// Target odd stream id.
        stream_id: u8,
        /// Frame payload bytes.
        payload: Vec<u8>,
        /// Optional synthetic payload length (capped to `MAX_DATA_CHUNK`) to
        /// exercise receive flow-control exhaustion and BDP growth cheaply.
        fill_len: Option<u16>,
        /// Set `END_STREAM`.
        end_stream: bool,
    },
    /// Peer pushes trailing `HEADERS` frame.
    PeerSendTrailers {
        /// Target odd stream id.
        stream_id: u8,
        /// When true, include a forbidden response trailer field.
        forbidden: bool,
    },
    /// Peer pushes `RST_STREAM`.
    PeerSendRstStream {
        /// Target odd stream id.
        stream_id: u8,
        /// Reason selector byte.
        reason: u8,
    },
    /// Peer pushes `GOAWAY`.
    PeerSendGoAway {
        /// `last_stream_id`.
        last_stream_id: u32,
        /// Reason selector byte.
        reason: u8,
    },
    /// Peer pushes `PING`.
    PeerSendPing {
        /// ACK flag.
        ack: bool,
        /// 8-byte opaque payload.
        payload: [u8; 8],
        /// When `ack` is true, echo the latest client non-ACK `PING` payload
        /// (exercising `BdpEstimator::on_ping_ack` and keep-alive ack matching).
        ack_last_client_ping: bool,
    },
    /// Peer pushes `WINDOW_UPDATE`.
    PeerSendWindowUpdate {
        /// `0` for connection or odd stream id.
        stream_id: u8,
        /// Window increment.
        increment: u32,
    },
    /// Peer pushes arbitrary raw bytes (malformed frames/preface).
    PeerSendRaw {
        /// Raw bytes injected into duplex stream.
        bytes: Vec<u8>,
    },
    /// Peer closes with EOF.
    PeerCloseEof,
    /// Peer injects read error.
    PeerReadError {
        /// Error kind selector.
        kind: u8,
    },
    /// Peer injects/clears write error.
    PeerWriteError {
        /// `Some(kind)` to inject, `None` to clear.
        kind: Option<u8>,
    },
    /// Peer injects `Ok(0)` once on next write.
    PeerWriteZeroOnce,
    /// Peer injects flush error.
    PeerFlushError {
        /// `Some(kind)` to inject, `None` to clear.
        kind: Option<u8>,
    },
    /// Pause or resume peer reads.
    PeerPauseReads(bool),
    /// Pause or resume peer writes.
    PeerPauseWrites(bool),
    /// Pause or resume peer flushes.
    PeerPauseFlush(bool),
    /// Change max bytes returned per `poll_read`.
    PeerSetReadChunkCap(u16),
    /// Change max bytes accepted per `poll_write`.
    PeerSetWriteChunkCap(u16),
    /// Advance virtual clock.
    AdvanceClock {
        /// Milliseconds to advance.
        delta_ms: u16,
    },
    /// Poll the `H2Driver` future.
    StepDriver {
        /// Number of poll calls.
        max_polls: u8,
    },
    /// Clone or drop one `H2Connection` handle.
    ToggleExtraConnHandle {
        /// Clone if true, drop if false.
        clone: bool,
    },
    /// Drop all `H2Connection` handles (triggers graceful shutdown).
    DropAllConnHandles,
    /// Drop the `H2Driver` future explicitly (`DriverExit::Cancelled`).
    DropDriver,
    /// Poll `wait_connect_protocol`.
    PollWaitConnectProtocol,
    /// Query `is_ready`/`is_closed`/`remote_goaway`/`terminal_error`.
    InspectControl,
}

/// Complete scenario for Track 2.
#[derive(Clone, Debug)]
pub(crate) struct FuzzDriverScenario {
    /// Run with `!Send` `LocalFuzzBody` (`true`) or `SendFuzzBody` (`false`).
    pub local_mode: bool,
    /// Initial peer read chunk cap (`0` = unbounded).
    pub read_chunk_cap: u16,
    /// Initial peer write chunk cap (`0` = unbounded).
    pub write_chunk_cap: u16,
    /// Optional keep-alive interval in milliseconds.
    pub keep_alive_interval_ms: Option<u16>,
    /// Keep-alive timeout in milliseconds.
    pub keep_alive_timeout_ms: u16,
    /// Keep-alive while idle.
    pub keep_alive_while_idle: bool,
    /// Override `max_send_buf_size` (`0` uses default).
    pub max_send_buf_size: usize,
    /// Override `initial_stream_window_size` (`0` uses default).
    pub initial_stream_window_size: u32,
    /// Override `initial_connection_window_size` (`0` uses default).
    pub initial_connection_window_size: u32,
    /// Enable PING-based BDP adaptive receive window.
    pub adaptive_window: bool,
    /// Pre-seed valid empty server `SETTINGS` frame before running ops.
    pub seed_server_settings: bool,
    /// Attach lifecycle metrics observer to the driver.
    pub attach_metrics: bool,
    /// Sequence of operations.
    pub ops: Vec<FuzzDriverOp>,
}

fn odd_stream_id(raw: u8) -> u32 {
    u32::from(raw % 16) * 2 + 1
}

fn normalize_status(raw: u16) -> StatusCode {
    match raw % 9 {
        0 => StatusCode::OK,
        1 => StatusCode::CREATED,
        2 => StatusCode::NO_CONTENT,
        3 => StatusCode::NOT_FOUND,
        4 => StatusCode::INTERNAL_SERVER_ERROR,
        5 => StatusCode::CONTINUE,
        6 => StatusCode::SWITCHING_PROTOCOLS,
        7 => StatusCode::BAD_REQUEST,
        _ => StatusCode::from_u16(100 + (raw % 500)).unwrap_or(StatusCode::OK),
    }
}

pub(crate) fn build_request<B>(method: &FuzzMethod, body: B) -> Request<B> {
    match method {
        FuzzMethod::Get => Request::builder()
            .method(Method::GET)
            .uri("https://example.com/resource")
            .version(Version::HTTP_2)
            .body(body)
            .unwrap_or_else(|_| unreachable!()),
        FuzzMethod::Head => Request::builder()
            .method(Method::HEAD)
            .uri("https://example.com/resource")
            .version(Version::HTTP_2)
            .body(body)
            .unwrap_or_else(|_| unreachable!()),
        FuzzMethod::Post => Request::builder()
            .method(Method::POST)
            .uri("https://example.com/upload")
            .version(Version::HTTP_2)
            .body(body)
            .unwrap_or_else(|_| unreachable!()),
        FuzzMethod::Connect => Request::builder()
            .method(Method::CONNECT)
            .uri(Uri::from_static("target.example:443"))
            .version(Version::HTTP_2)
            .body(body)
            .unwrap_or_else(|_| unreachable!()),
        FuzzMethod::ExtendedConnect => {
            let mut req = Request::builder()
                .method(Method::CONNECT)
                .uri("https://example.com/ws")
                .version(Version::HTTP_2)
                .body(body)
                .unwrap_or_else(|_| unreachable!());
            req.extensions_mut().insert(websocket_protocol());
            req
        }
    }
}

fn build_local_settings(scenario: &FuzzDriverScenario) -> LocalSettings {
    let mut local = LocalSettings::default();
    if let Some(ms) = scenario.keep_alive_interval_ms {
        local.keep_alive_interval = Some(Duration::from_millis(u64::from(ms.max(1))));
        local.keep_alive_timeout =
            Duration::from_millis(u64::from(scenario.keep_alive_timeout_ms.max(1)));
        local.keep_alive_while_idle = scenario.keep_alive_while_idle;
    }
    if scenario.max_send_buf_size > 0 {
        local.max_send_buf_size = scenario.max_send_buf_size.min(64 * 1024);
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
    local.adaptive_window = scenario.adaptive_window;
    local
}

/// Execute an end-to-end `H2Connection` + `H2Driver` scenario in `SendMode` or
/// `LocalMode` and verify zero leaked streams, leases, wakers, or timers.
pub(crate) fn run_driver_lifecycle_sequence(scenario: FuzzDriverScenario) {
    let live_leases = Arc::new(AtomicUsize::new(0));
    let body_drop_count = Arc::new(AtomicUsize::new(0));
    if scenario.local_mode {
        let rc_counter = Rc::new(Cell::new(0usize));
        run_driver_lifecycle_generic(
            scenario,
            live_leases,
            body_drop_count,
            move |spec, ll, bd| LocalFuzzBody {
                core: CoreFuzzBody::new(spec, ll, bd),
                _not_send: Rc::clone(&rc_counter),
            },
        );
    } else {
        run_driver_lifecycle_generic(scenario, live_leases, body_drop_count, |spec, ll, bd| {
            SendFuzzBody {
                core: CoreFuzzBody::new(spec, ll, bd),
            }
        });
    }
}

fn run_driver_lifecycle_generic<B, F>(
    scenario: FuzzDriverScenario,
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
        let local = build_local_settings(&scenario);
        let (conn, mut driver) = handshake_with_runtime_clock::<FuzzRuntime, _, B>(io, local);
        let control = Arc::clone(conn.control());
        let obs = RecordingConnObserver::default();
        if scenario.attach_metrics
            && let Some(metrics) = make_metrics(&obs)
        {
            driver.set_metrics(metrics);
        }
        if scenario.seed_server_settings {
            peer.push_bytes(&settings_wire(&[]));
        }

        type PendingFut<B> =
            Pin<Box<dyn Future<Output = Result<H2OpenedResponse, H2SendOutcome<B>>>>>;
        let mut driver_slot = Some(driver);
        let mut conn_slot = Some(conn);
        let mut extra_conns: Vec<H2Connection<B>> = Vec::new();
        let mut pending: Vec<PendingFut<B>> = Vec::new();
        let mut bodies: Vec<H2RecvBody> = Vec::new();
        let mut tunnels: Vec<H2UpgradeIo> = Vec::new();
        let mut wait_connect: Option<Pin<Box<dyn Future<Output = PeerConnectProtocolState>>>> =
            None;
        let mut bodies_created = 0usize;
        let mut natural_exit = false;
        let mut opened_streams = 0usize;

        let (waker, _wake_counter) = counting_waker();
        let mut cx = Context::from_waker(&waker);

        for op in scenario.ops.into_iter().take(MAX_OPS) {
            match op {
                FuzzDriverOp::FlushInitialPreface => {
                    if let Some(drv) = driver_slot.as_mut()
                        && !drv.is_finished()
                    {
                        let mut fut = pin!(drv.flush_initial_preface());
                        for _ in 0..4 {
                            if fut.as_mut().poll(&mut cx).is_ready() {
                                break;
                            }
                        }
                    }
                }
                FuzzDriverOp::OpenRequest {
                    method,
                    try_send,
                    body,
                } => {
                    if opened_streams < MAX_STREAMS_OPEN
                        && let Some(c) = conn_slot.as_ref().or_else(|| extra_conns.first())
                    {
                        opened_streams += 1;
                        bodies_created += 1;
                        let req = build_request(
                            &method,
                            make_body(body, Arc::clone(&live_leases), Arc::clone(&body_drop_count)),
                        );
                        let fut: PendingFut<B> = if try_send {
                            Box::pin(c.try_send_request(req))
                        } else {
                            Box::pin(c.send_request(req))
                        };
                        pending.push(fut);
                    }
                }
                FuzzDriverOp::PollPending { index, count } => {
                    if !pending.is_empty() {
                        let idx = index % pending.len();
                        let mut resolved = None;
                        for _ in 0..count.clamp(1, 4) {
                            if let Poll::Ready(res) = pending[idx].as_mut().poll(&mut cx) {
                                resolved = Some(res);
                                break;
                            }
                        }
                        if let Some(res) = resolved {
                            drop(pending.swap_remove(idx));
                            if let Ok(opened) = res {
                                let _ = format!("{opened:?}");
                                if let Some(upgrade) = opened.upgrade {
                                    tunnels.push(upgrade);
                                } else {
                                    bodies.push(opened.body);
                                }
                            }
                        }
                    }
                }
                FuzzDriverOp::DropPending { index } => {
                    if !pending.is_empty() {
                        let idx = index % pending.len();
                        drop(pending.swap_remove(idx));
                    }
                }
                FuzzDriverOp::PollBody { index, count } => {
                    if !bodies.is_empty() {
                        let idx = index % bodies.len();
                        let mut done = false;
                        for _ in 0..count.clamp(1, 4) {
                            let _ = bodies[idx].size_hint();
                            let _ = bodies[idx].is_end_stream();
                            match Pin::new(&mut bodies[idx]).poll_frame(&mut cx) {
                                Poll::Pending => break,
                                Poll::Ready(Some(Ok(_))) => {}
                                Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
                                    done = true;
                                    break;
                                }
                            }
                        }
                        if done {
                            let _ = bodies.swap_remove(idx);
                        }
                    }
                }
                FuzzDriverOp::DropBody { index } => {
                    if !bodies.is_empty() {
                        let idx = index % bodies.len();
                        let _ = bodies.swap_remove(idx);
                    }
                }
                FuzzDriverOp::TunnelRead { index, cap } => {
                    if !tunnels.is_empty() {
                        let idx = index % tunnels.len();
                        let mut buf = vec![0u8; usize::from(cap).min(256)];
                        let mut rbuf = ReadBuf::new(&mut buf);
                        let _ = Pin::new(&mut tunnels[idx]).poll_read(&mut cx, rbuf.unfilled());
                    }
                }
                FuzzDriverOp::TunnelWrite { index, data } => {
                    if !tunnels.is_empty() {
                        let idx = index % tunnels.len();
                        let capped = &data[..data.len().min(MAX_DATA_CHUNK)];
                        let _ = Pin::new(&mut tunnels[idx]).poll_write(&mut cx, capped);
                    }
                }
                FuzzDriverOp::TunnelFlush { index } => {
                    if !tunnels.is_empty() {
                        let idx = index % tunnels.len();
                        let _ = Pin::new(&mut tunnels[idx]).poll_flush(&mut cx);
                    }
                }
                FuzzDriverOp::TunnelShutdown { index } => {
                    if !tunnels.is_empty() {
                        let idx = index % tunnels.len();
                        let _ = Pin::new(&mut tunnels[idx]).poll_shutdown(&mut cx);
                    }
                }
                FuzzDriverOp::DropTunnel { index } => {
                    if !tunnels.is_empty() {
                        let idx = index % tunnels.len();
                        let _ = tunnels.swap_remove(idx);
                    }
                }
                FuzzDriverOp::PeerSendSettings {
                    max_concurrent_streams,
                    enable_connect_protocol,
                    initial_window_size,
                    max_frame_size,
                } => {
                    let mut entries = Vec::new();
                    if let Some(v) = max_concurrent_streams {
                        entries.push((SETTINGS_MAX_CONCURRENT_STREAMS, v));
                    }
                    if let Some(v) = enable_connect_protocol {
                        entries.push((SETTINGS_ENABLE_CONNECT_PROTOCOL, v));
                    }
                    if let Some(v) = initial_window_size {
                        entries.push((SETTINGS_INITIAL_WINDOW_SIZE, v));
                    }
                    if let Some(v) = max_frame_size {
                        entries.push((SETTINGS_MAX_FRAME_SIZE, v));
                    }
                    peer.push_bytes(&settings_wire(&entries));
                }
                FuzzDriverOp::PeerSendHeaders {
                    stream_id,
                    status,
                    content_length,
                    end_stream,
                } => {
                    peer.push_bytes(&response_headers_wire(
                        odd_stream_id(stream_id),
                        normalize_status(status),
                        content_length,
                        end_stream,
                    ));
                }
                FuzzDriverOp::PeerSendData {
                    stream_id,
                    payload,
                    fill_len,
                    end_stream,
                } => {
                    let wire_payload = if let Some(target_len) = fill_len {
                        let len = usize::from(target_len).min(MAX_DATA_CHUNK);
                        vec![payload.first().copied().unwrap_or(b'd'); len]
                    } else {
                        payload[..payload.len().min(MAX_DATA_CHUNK)].to_vec()
                    };
                    peer.push_bytes(&data_wire(
                        odd_stream_id(stream_id),
                        &wire_payload,
                        end_stream,
                    ));
                }
                FuzzDriverOp::PeerSendTrailers {
                    stream_id,
                    forbidden,
                } => {
                    let fields: &[(&str, &str)] = if forbidden {
                        &[("content-length", "4")]
                    } else {
                        &[("x-trailer", "value")]
                    };
                    peer.push_bytes(&trailers_wire(odd_stream_id(stream_id), fields));
                }
                FuzzDriverOp::PeerSendRstStream { stream_id, reason } => {
                    peer.push_bytes(&rst_wire(
                        odd_stream_id(stream_id),
                        reason_from_byte(reason),
                    ));
                }
                FuzzDriverOp::PeerSendGoAway {
                    last_stream_id,
                    reason,
                } => {
                    peer.push_bytes(&goaway_wire(
                        last_stream_id & 0x7fff_ffff,
                        reason_from_byte(reason),
                    ));
                }
                FuzzDriverOp::PeerSendPing {
                    ack,
                    payload,
                    ack_last_client_ping,
                } => {
                    let opaque = if ack && ack_last_client_ping {
                        last_client_ping_payload(&peer.snapshot_client_bytes()).unwrap_or(payload)
                    } else {
                        payload
                    };
                    peer.push_bytes(&ping_wire(ack, opaque));
                }
                FuzzDriverOp::PeerSendWindowUpdate {
                    stream_id,
                    increment,
                } => {
                    let id = if stream_id == 0 {
                        0
                    } else {
                        odd_stream_id(stream_id - 1)
                    };
                    let inc = increment & 0x7fff_ffff;
                    peer.push_bytes(&window_update_wire(id, inc));
                }
                FuzzDriverOp::PeerSendRaw { bytes } => {
                    let capped = &bytes[..bytes.len().min(MAX_DATA_CHUNK)];
                    peer.push_bytes(capped);
                }
                FuzzDriverOp::PeerCloseEof => peer.close_eof(),
                FuzzDriverOp::PeerReadError { kind } => {
                    peer.inject_read_error(io_error_kind_from_byte(kind));
                }
                FuzzDriverOp::PeerWriteError { kind } => {
                    peer.inject_write_error(kind.map(io_error_kind_from_byte));
                }
                FuzzDriverOp::PeerWriteZeroOnce => peer.inject_write_zero_once(),
                FuzzDriverOp::PeerFlushError { kind } => {
                    peer.inject_flush_error(kind.map(io_error_kind_from_byte));
                }
                FuzzDriverOp::PeerPauseReads(paused) => peer.set_pause_reads(paused),
                FuzzDriverOp::PeerPauseWrites(paused) => peer.set_pause_writes(paused),
                FuzzDriverOp::PeerPauseFlush(paused) => peer.set_pause_flush(paused),
                FuzzDriverOp::PeerSetReadChunkCap(cap) => {
                    peer.set_read_chunk_cap(usize::from(cap));
                }
                FuzzDriverOp::PeerSetWriteChunkCap(cap) => {
                    peer.set_write_chunk_cap(usize::from(cap));
                }
                FuzzDriverOp::AdvanceClock { delta_ms } => {
                    clock.advance(Duration::from_millis(u64::from(delta_ms)));
                }
                FuzzDriverOp::StepDriver { max_polls } => {
                    if let Some(drv) = driver_slot.as_mut() {
                        for _ in 0..max_polls.clamp(1, 8) {
                            let was_finished = drv.is_finished();
                            if Pin::new(&mut *drv).poll(&mut cx).is_ready() {
                                if !was_finished {
                                    natural_exit = true;
                                }
                                assert_eq!(drv.active_stream_count(), 0);
                                assert_eq!(drv.pending_open_count(), 0);
                                assert_eq!(drv.queued_submit_count(), 0);
                                assert!(!drv.has_keep_alive_timer());
                                assert!(drv.is_finished());
                                break;
                            }
                        }
                    }
                }
                FuzzDriverOp::ToggleExtraConnHandle { clone } => {
                    if clone {
                        if extra_conns.len() < 4
                            && let Some(c) = conn_slot.as_ref()
                        {
                            extra_conns.push(c.clone());
                        }
                    } else {
                        let _ = extra_conns.pop();
                    }
                }
                FuzzDriverOp::DropAllConnHandles => {
                    conn_slot = None;
                    extra_conns.clear();
                }
                FuzzDriverOp::DropDriver => {
                    if let Some(drv) = driver_slot.take() {
                        drop(drv);
                    }
                }
                FuzzDriverOp::PollWaitConnectProtocol => {
                    if let Some(c) = conn_slot.as_ref() {
                        let fut =
                            wait_connect.get_or_insert_with(|| Box::pin(c.wait_connect_protocol()));
                        if fut.as_mut().poll(&mut cx).is_ready() {
                            wait_connect = None;
                        }
                    }
                }
                FuzzDriverOp::InspectControl => {
                    if let Some(c) = conn_slot.as_ref() {
                        let _ = c.is_ready();
                        let _ = c.is_closed();
                    }
                    let _ = control.remote_goaway();
                    let _ = control.terminal_error();
                    let _ = control.rejection_error();
                }
            }
        }

        // Teardown: verify zero leaked streams, leases, wakers, timers, and commands.
        drop(wait_connect);
        pending.clear();
        bodies.clear();
        tunnels.clear();
        drop(conn_slot);
        extra_conns.clear();
        if let Some(drv) = driver_slot.take() {
            drop(drv);
        }

        assert_eq!(control.admission_phase(), AdmissionPhase::DriverFinished);
        assert_eq!(control.pending_command_count(), 0);
        assert!(!control.has_driver_waker());
        assert!(!control.has_metrics());
        assert_eq!(
            live_leases.load(Ordering::SeqCst),
            0,
            "upload lease leaked after teardown"
        );
        assert_eq!(
            body_drop_count.load(Ordering::SeqCst),
            bodies_created,
            "request body leaked after teardown"
        );
        let closed = obs.closed_events();
        if scenario.attach_metrics && natural_exit {
            assert_eq!(closed.len(), 1, "expected exactly 1 Closed on natural exit");
        } else {
            assert_eq!(
                closed.len(),
                0,
                "expected 0 Closed when cancelled or metrics unattached"
            );
        }
        let _ = parse_client_frames(&peer.snapshot_client_bytes());
    });
}
