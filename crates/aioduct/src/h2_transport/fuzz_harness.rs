//! Deterministic fuzz harness for `h2_transport/{mod,state,driver,body,upgrade,error}.rs`.
//!
//! Exercises both `SendMode` (`SendFuzzBody`: `Send + Sync + Unpin`) and
//! `LocalMode` (`LocalFuzzBody`: `!Send + !Sync + Unpin` holding `Rc<Cell<...>>`)
//! over in-memory fault-injecting duplex I/O and a deterministic virtual clock
//! with zero OS sockets, zero wall-clock sleeps, zero TLS, and zero `unsafe`.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use hyper::rt::{Read, ReadBuf, ReadBufCursor, Write};
use parking_lot::Mutex as FastMutex;

use crate::error::{AioductError, HttpProtocolError, HttpProtocolVersion};
use crate::h2_proto::client::{ConnectionFault, PrefaceState, StreamFault};
use crate::h2_proto::frame::{
    self, CLIENT_PREFACE, FLAG_ACK, FRAME_HEADER_LEN, FrameHeader, Reason, TYPE_PING,
    TYPE_WINDOW_UPDATE,
};
use crate::h2_proto::fuzz_harness::validate_outgoing_client_frame;
use crate::h2_proto::hpack::{Encoder, Indexing};
use crate::h2_proto::settings::{
    DEFAULT_INITIAL_WINDOW_SIZE, LocalSettings, PeerConnectProtocolState,
    SETTINGS_ENABLE_CONNECT_PROTOCOL, SETTINGS_INITIAL_WINDOW_SIZE,
    SETTINGS_MAX_CONCURRENT_STREAMS, SETTINGS_MAX_FRAME_SIZE,
};
use crate::http2::Http2Config;
use crate::mode::SendMode;
use crate::observer::{
    ConnectionObservation, ConnectionObservationEvent, ConnectionObservationOwner, Interest,
    NoopRequestObservation, Observer, RequestInfo,
};
use crate::pool::connection::ConnectionMetrics;
use crate::pool::fuzz_h2_permit;
use crate::runtime::RuntimeCompletion;

use super::body::H2RecvBody;
use super::driver::H2Clock;
use super::error::{
    H2ReplayEvidence, IntoH2BodyError, aioduct_error_to_io, connection_closed_error,
    isolate_upload_error, map_connection_fault, map_io_error, map_stream_fault,
    preface_timeout_error, protocol_error, remote_goaway_error,
};
use super::state::{
    AdmissionPhase, DriverExit, H2Control, H2OpenedResponse, MetricsAttachOutcome,
    RemoteGoAwayInfo, TerminalErrorUpdate,
};
use super::upgrade::H2UpgradeIo;
use super::{H2Connection, H2SendOutcome, handshake_with_clock};

const MAX_OPS: usize = 64;
const MAX_STREAMS_OPEN: usize = 16;
const MAX_DATA_CHUNK: usize = 4_096;
const MAX_DRIVER_POLLS: usize = 16;

// ── Deterministic virtual clock & RuntimeCompletion ─────────────────────────

struct VirtualClockState {
    elapsed: Duration,
    next_id: u64,
    timers: BTreeMap<(Instant, u64), Waker>,
}

struct VirtualClock {
    origin: Instant,
    state: Mutex<VirtualClockState>,
}

fn fixed_origin() -> Instant {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *ORIGIN.get_or_init(Instant::now)
}

impl VirtualClock {
    fn new() -> Self {
        Self {
            origin: fixed_origin(),
            state: Mutex::new(VirtualClockState {
                elapsed: Duration::ZERO,
                next_id: 1,
                timers: BTreeMap::new(),
            }),
        }
    }

    fn now(&self) -> Instant {
        let elapsed = self.state.lock().unwrap_or_else(|e| e.into_inner()).elapsed;
        self.origin.checked_add(elapsed).unwrap_or(self.origin)
    }

    fn advance(&self, delta: Duration) {
        let wakers = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let next_elapsed = st.elapsed.saturating_add(delta);
            let now = match self.origin.checked_add(next_elapsed) {
                Some(t) => {
                    st.elapsed = next_elapsed;
                    t
                }
                None => self.origin.checked_add(st.elapsed).unwrap_or(self.origin),
            };
            let mut due = Vec::new();
            while let Some((&(deadline, id), _)) = st.timers.first_key_value() {
                if deadline <= now {
                    if let Some(waker) = st.timers.remove(&(deadline, id)) {
                        due.push(waker);
                    }
                } else {
                    break;
                }
            }
            due
        };
        for waker in wakers {
            waker.wake();
        }
    }

    fn active_timer_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .timers
            .len()
    }
}

thread_local! {
    static CURRENT_CLOCK: RefCell<Option<Arc<VirtualClock>>> = const { RefCell::new(None) };
}

fn with_virtual_clock<R>(f: impl FnOnce(Arc<VirtualClock>) -> R) -> R {
    let clock = Arc::new(VirtualClock::new());
    let prev = CURRENT_CLOCK.with_borrow_mut(|slot| slot.replace(Arc::clone(&clock)));
    let out = f(Arc::clone(&clock));
    CURRENT_CLOCK.with_borrow_mut(|slot| *slot = prev);
    assert_eq!(
        clock.active_timer_count(),
        0,
        "virtual clock leaked {} active timer(s) after teardown",
        clock.active_timer_count()
    );
    out
}

fn active_clock() -> Option<Arc<VirtualClock>> {
    CURRENT_CLOCK.with_borrow(Clone::clone)
}

struct VirtualSleep {
    clock: Option<Arc<VirtualClock>>,
    deadline: Instant,
    id: Option<u64>,
    done: bool,
}

impl VirtualSleep {
    fn new(deadline: Instant) -> Self {
        Self {
            clock: active_clock(),
            deadline,
            id: None,
            done: false,
        }
    }
}

impl Unpin for VirtualSleep {}

impl Future for VirtualSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(());
        }
        let Some(clock) = &this.clock else {
            this.done = true;
            return Poll::Ready(());
        };
        let mut st = clock.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = clock.origin.checked_add(st.elapsed).unwrap_or(clock.origin);
        if this.deadline <= now {
            if let Some(id) = this.id.take() {
                st.timers.remove(&(this.deadline, id));
            }
            this.done = true;
            return Poll::Ready(());
        }
        let id = match this.id {
            Some(existing) => existing,
            None => {
                let next = st.next_id;
                st.next_id = st.next_id.saturating_add(1);
                this.id = Some(next);
                next
            }
        };
        st.timers.insert((this.deadline, id), cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for VirtualSleep {
    fn drop(&mut self) {
        if let (Some(clock), Some(id)) = (&self.clock, self.id.take()) {
            clock
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .timers
                .remove(&(self.deadline, id));
        }
    }
}

#[derive(Default)]
struct FuzzH2Clock;

impl H2Clock for FuzzH2Clock {
    type Sleep = VirtualSleep;

    fn now(&self) -> Instant {
        active_clock().map_or_else(fixed_origin, |c| c.now())
    }

    fn sleep_until(&self, deadline: Instant) -> Self::Sleep {
        VirtualSleep::new(deadline)
    }
}

struct FuzzRuntime;

impl RuntimeCompletion for FuzzRuntime {
    type Mode = SendMode;
    type Sleep = VirtualSleep;

    fn sleep(duration: Duration) -> Self::Sleep {
        let now = Self::now();
        VirtualSleep::new(now.checked_add(duration).unwrap_or(now))
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        VirtualSleep::new(deadline)
    }

    fn now() -> Instant {
        FuzzH2Clock.now()
    }

    fn system_time() -> std::time::SystemTime {
        std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        let mut fut = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..MAX_DRIVER_POLLS {
            if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return Ok(out);
            }
        }
        Err(AioductError::Unsupported(
            "fuzz runtime block_on exceeded poll budget".to_owned(),
        ))
    }
}

// ── Tracking waker & observer ────────────────────────────────────────────────

#[derive(Default)]
struct CountingWake(AtomicUsize);

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting_waker() -> (Waker, Arc<CountingWake>) {
    let counter = Arc::new(CountingWake::default());
    (Waker::from(Arc::clone(&counter)), counter)
}

#[derive(Clone, Default)]
struct RecordingConnObserver {
    closed: Arc<Mutex<Vec<Option<AioductError>>>>,
}

impl RecordingConnObserver {
    fn closed_events(&self) -> Vec<Option<AioductError>> {
        self.closed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Observer for RecordingConnObserver {
    type Context = ();
    type Observation = NoopRequestObservation;
    type ConnectionObservation = Self;

    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
        (Interest::EMPTY, NoopRequestObservation)
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::CONNECTION_LIFECYCLE, self.clone())
    }
}

impl ConnectionObservation for RecordingConnObserver {
    fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
        if let ConnectionObservationEvent::Closed { error, .. } = event {
            self.closed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(error.cloned());
        }
    }
}

fn make_metrics(observer: &RecordingConnObserver) -> Option<Arc<ConnectionMetrics>> {
    let owner = ConnectionObservationOwner::new(observer)?;
    Some(Arc::new(ConnectionMetrics::new(Some(owner))))
}

// ── Fault-injecting in-memory duplex I/O ─────────────────────────────────────

struct DuplexState {
    peer_to_client: VecDeque<u8>,
    client_to_peer: Vec<u8>,
    peer_eof: bool,
    read_error: Option<io::ErrorKind>,
    write_error: Option<io::ErrorKind>,
    write_zero_once: bool,
    flush_error: Option<io::ErrorKind>,
    pause_reads: bool,
    pause_writes: bool,
    pause_flush: bool,
    read_chunk_cap: usize,
    write_chunk_cap: usize,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

#[derive(Clone)]
struct MockPeer {
    state: Arc<FastMutex<DuplexState>>,
}

struct MockClientIo {
    state: Arc<FastMutex<DuplexState>>,
}

fn mock_duplex(read_chunk_cap: usize, write_chunk_cap: usize) -> (MockClientIo, MockPeer) {
    let state = Arc::new(FastMutex::new(DuplexState {
        peer_to_client: VecDeque::new(),
        client_to_peer: Vec::new(),
        peer_eof: false,
        read_error: None,
        write_error: None,
        write_zero_once: false,
        flush_error: None,
        pause_reads: false,
        pause_writes: false,
        pause_flush: false,
        read_chunk_cap,
        write_chunk_cap,
        read_waker: None,
        write_waker: None,
    }));
    (
        MockClientIo {
            state: Arc::clone(&state),
        },
        MockPeer { state },
    )
}

impl MockPeer {
    fn push_bytes(&self, bytes: &[u8]) {
        let waker = {
            let mut st = self.state.lock();
            st.peer_to_client.extend(bytes);
            st.read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn close_eof(&self) {
        let waker = {
            let mut st = self.state.lock();
            st.peer_eof = true;
            st.read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn inject_read_error(&self, kind: io::ErrorKind) {
        let waker = {
            let mut st = self.state.lock();
            st.read_error = Some(kind);
            st.read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn inject_write_error(&self, kind: Option<io::ErrorKind>) {
        let waker = {
            let mut st = self.state.lock();
            st.write_error = kind;
            st.write_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn inject_write_zero_once(&self) {
        let waker = {
            let mut st = self.state.lock();
            st.write_zero_once = true;
            st.write_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn inject_flush_error(&self, kind: Option<io::ErrorKind>) {
        let waker = {
            let mut st = self.state.lock();
            st.flush_error = kind;
            st.write_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn set_pause_reads(&self, paused: bool) {
        let waker = {
            let mut st = self.state.lock();
            st.pause_reads = paused;
            if !paused { st.read_waker.take() } else { None }
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn set_pause_writes(&self, paused: bool) {
        let waker = {
            let mut st = self.state.lock();
            st.pause_writes = paused;
            if !paused { st.write_waker.take() } else { None }
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn set_pause_flush(&self, paused: bool) {
        let waker = {
            let mut st = self.state.lock();
            st.pause_flush = paused;
            if !paused { st.write_waker.take() } else { None }
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn set_read_chunk_cap(&self, cap: usize) {
        self.state.lock().read_chunk_cap = cap;
    }

    fn set_write_chunk_cap(&self, cap: usize) {
        self.state.lock().write_chunk_cap = cap;
    }

    fn snapshot_client_bytes(&self) -> Vec<u8> {
        self.state.lock().client_to_peer.clone()
    }
}

impl Read for MockClientIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut st = self.state.lock();
        if st.pause_reads {
            st.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if !st.peer_to_client.is_empty() {
            let cap = if st.read_chunk_cap == 0 {
                buf.remaining()
            } else {
                st.read_chunk_cap.min(buf.remaining())
            };
            let n = st.peer_to_client.len().min(cap);
            let mut tmp = vec![0u8; n];
            for slot in &mut tmp {
                if let Some(b) = st.peer_to_client.pop_front() {
                    *slot = b;
                }
            }
            buf.put_slice(&tmp);
            return Poll::Ready(Ok(()));
        }
        if let Some(kind) = st.read_error.take() {
            return Poll::Ready(Err(io::Error::new(kind, "injected read failure")));
        }
        if st.peer_eof {
            return Poll::Ready(Ok(()));
        }
        st.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Write for MockClientIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut st = self.state.lock();
        if let Some(kind) = st.write_error {
            return Poll::Ready(Err(io::Error::new(kind, "injected write failure")));
        }
        if st.write_zero_once {
            st.write_zero_once = false;
            return Poll::Ready(Ok(0));
        }
        if st.pause_writes {
            st.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = if st.write_chunk_cap == 0 {
            buf.len()
        } else {
            buf.len().min(st.write_chunk_cap)
        };
        st.client_to_peer.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.state.lock();
        if let Some(kind) = st.flush_error.take().or(st.write_error) {
            return Poll::Ready(Err(io::Error::new(kind, "injected flush failure")));
        }
        if st.pause_flush {
            st.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// ── Wire helpers ─────────────────────────────────────────────────────────────

fn reason_from_byte(b: u8) -> Reason {
    match b % 14 {
        0 => Reason::NoError,
        1 => Reason::ProtocolError,
        2 => Reason::InternalError,
        3 => Reason::FlowControlError,
        4 => Reason::SettingsTimeout,
        5 => Reason::StreamClosed,
        6 => Reason::FrameSizeError,
        7 => Reason::RefusedStream,
        8 => Reason::Cancel,
        9 => Reason::CompressionError,
        10 => Reason::ConnectError,
        11 => Reason::EnhanceYourCalm,
        12 => Reason::InadequateSecurity,
        _ => Reason::Http11Required,
    }
}

fn io_error_kind_from_byte(b: u8) -> io::ErrorKind {
    match b % 7 {
        0 => io::ErrorKind::ConnectionReset,
        1 => io::ErrorKind::BrokenPipe,
        2 => io::ErrorKind::UnexpectedEof,
        3 => io::ErrorKind::TimedOut,
        4 => io::ErrorKind::ConnectionAborted,
        5 => io::ErrorKind::WriteZero,
        _ => io::ErrorKind::Other,
    }
}

fn settings_wire(entries: &[(u16, u32)]) -> Vec<u8> {
    let mut buf = BytesMut::new();
    frame::encode_settings(entries, &mut buf);
    buf.to_vec()
}

fn response_headers_wire(
    stream_id: u32,
    status: StatusCode,
    content_length: Option<u64>,
    end_stream: bool,
) -> Vec<u8> {
    let mut enc = Encoder::default();
    let mut block = Vec::new();
    enc.begin_block(&mut block);
    enc.encode_field(
        b":status",
        status.as_str().as_bytes(),
        Indexing::Without,
        &mut block,
    );
    if let Some(len) = content_length {
        enc.encode_field(
            b"content-length",
            len.to_string().as_bytes(),
            Indexing::Without,
            &mut block,
        );
    }
    let mut out = BytesMut::new();
    frame::encode_headers_block(stream_id, &block, end_stream, 16_384, &mut out);
    out.to_vec()
}

fn trailers_wire(stream_id: u32, trailers: &[(&str, &str)]) -> Vec<u8> {
    let mut enc = Encoder::default();
    let mut block = Vec::new();
    enc.begin_block(&mut block);
    for (name, value) in trailers {
        enc.encode_field(
            name.as_bytes(),
            value.as_bytes(),
            Indexing::Without,
            &mut block,
        );
    }
    let mut out = BytesMut::new();
    frame::encode_headers_block(stream_id, &block, true, 16_384, &mut out);
    out.to_vec()
}

fn data_wire(stream_id: u32, payload: &[u8], end_stream: bool) -> Vec<u8> {
    let mut out = BytesMut::new();
    frame::encode_data(stream_id, payload, end_stream, &mut out);
    out.to_vec()
}

fn goaway_wire(last_stream_id: u32, reason: Reason) -> Vec<u8> {
    let mut out = BytesMut::new();
    frame::encode_goaway(last_stream_id, reason, &mut out);
    out.to_vec()
}

fn rst_wire(stream_id: u32, reason: Reason) -> Vec<u8> {
    let mut out = BytesMut::new();
    frame::encode_rst_stream(stream_id, reason, &mut out);
    out.to_vec()
}

fn ping_wire(ack: bool, payload: [u8; 8]) -> Vec<u8> {
    let mut out = BytesMut::new();
    frame::encode_ping(ack, payload, &mut out);
    out.to_vec()
}

fn window_update_wire(stream_id: u32, increment: u32) -> Vec<u8> {
    let mut out = BytesMut::with_capacity(FRAME_HEADER_LEN + 4);
    FrameHeader {
        length: 4,
        frame_type: TYPE_WINDOW_UPDATE,
        flags: 0,
        stream_id: stream_id & 0x7fff_ffff,
    }
    .encode(&mut out);
    out.put_u32(increment & 0x7fff_ffff);
    out.to_vec()
}

fn parse_client_frames(wire: &[u8]) -> Vec<(FrameHeader, Vec<u8>)> {
    if wire.is_empty() {
        return Vec::new();
    }
    let preface_check_len = wire.len().min(CLIENT_PREFACE.len());
    assert_eq!(
        &wire[..preface_check_len],
        &CLIENT_PREFACE[..preface_check_len],
        "client wire stream began with invalid HTTP/2 preface bytes"
    );
    if wire.len() < CLIENT_PREFACE.len() {
        return Vec::new();
    }
    let mut rest = &wire[CLIENT_PREFACE.len()..];
    let mut out = Vec::new();
    let mut open_header_stream: Option<u32> = None;
    while rest.len() >= FRAME_HEADER_LEN {
        let mut raw = [0u8; FRAME_HEADER_LEN];
        raw.copy_from_slice(&rest[..FRAME_HEADER_LEN]);
        assert_eq!(
            raw[5] & 0x80,
            0,
            "client set reserved bit on outgoing frame stream_id"
        );
        let hdr = FrameHeader::parse(&raw);
        assert!(
            hdr.length <= Http2Config::MAX_MAX_FRAME_SIZE,
            "client emitted frame exceeding protocol max length: {}",
            hdr.length
        );
        let len = hdr.length as usize;
        if rest.len() < FRAME_HEADER_LEN + len {
            break;
        }
        let payload = rest[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len].to_vec();
        rest = &rest[FRAME_HEADER_LEN + len..];
        validate_outgoing_client_frame(hdr, &payload, &mut open_header_stream);
        out.push((hdr, payload));
    }
    out
}

fn last_client_ping_payload(wire: &[u8]) -> Option<[u8; 8]> {
    parse_client_frames(wire)
        .into_iter()
        .rev()
        .find_map(|(hdr, payload)| {
            if hdr.frame_type == TYPE_PING && (hdr.flags & FLAG_ACK) == 0 && payload.len() == 8 {
                let mut opaque = [0u8; 8];
                opaque.copy_from_slice(&payload);
                Some(opaque)
            } else {
                None
            }
        })
}

// ── Upload lease tokens & Send/Local request bodies ──────────────────────────

struct LeaseToken {
    live: Arc<AtomicUsize>,
}

impl LeaseToken {
    fn acquire(live: &Arc<AtomicUsize>) -> Self {
        live.fetch_add(1, Ordering::SeqCst);
        Self {
            live: Arc::clone(live),
        }
    }
}

impl Drop for LeaseToken {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

struct LeasedBytes {
    bytes: Bytes,
    _lease: Option<Arc<LeaseToken>>,
}

impl Buf for LeasedBytes {
    fn remaining(&self) -> usize {
        self.bytes.remaining()
    }

    fn chunk(&self) -> &[u8] {
        self.bytes.chunk()
    }

    fn advance(&mut self, cnt: usize) {
        self.bytes.advance(cnt);
    }
}

#[derive(Clone, Debug)]
enum BodyStep {
    Data {
        bytes: Vec<u8>,
        set_end_stream_on_last: bool,
    },
    Pending,
    Trailers {
        forbidden: bool,
    },
    Error,
}

/// Fuzz request body specification.
#[derive(Clone, Debug)]
pub struct FuzzBodySpec {
    /// Whether `is_end_stream()` reports `true` initially (empty body).
    pub initially_empty: bool,
    /// Optional exact `size_hint`.
    pub exact_hint: Option<u64>,
    /// Sequence of body frames/faults yielded by `poll_frame`.
    pub steps: Vec<u8>,
    /// Payload bytes sliced across data steps.
    pub payload: Vec<u8>,
    /// Attach a `LeaseToken` to yielded data chunks to check socket-flush retention.
    pub track_lease: bool,
}

impl FuzzBodySpec {
    fn data_step_len(raw: u8, rem: usize) -> usize {
        if rem == 0 {
            0
        } else {
            (usize::from(raw) % rem.min(64)).max(1)
        }
    }

    fn into_steps(self) -> (bool, Option<u64>, VecDeque<BodyStep>, bool) {
        if self.initially_empty {
            return (true, Some(0), VecDeque::new(), self.track_lease);
        }
        let mut out = VecDeque::new();
        let mut offset = 0usize;
        let payload_len = self.payload.len();
        for (idx, raw) in self.steps.iter().take(8).enumerate() {
            let is_last = idx + 1 == self.steps.len().min(8);
            match raw % 6 {
                0..=2 => {
                    let take = Self::data_step_len(*raw, payload_len.saturating_sub(offset));
                    let slice = if take > 0 {
                        let s = self.payload[offset..offset + take].to_vec();
                        offset += take;
                        s
                    } else {
                        Vec::new()
                    };
                    out.push_back(BodyStep::Data {
                        bytes: slice,
                        set_end_stream_on_last: is_last && (raw & 0x08 != 0),
                    });
                }
                3 => out.push_back(BodyStep::Pending),
                4 => out.push_back(BodyStep::Trailers {
                    forbidden: raw & 0x10 != 0,
                }),
                _ => out.push_back(BodyStep::Error),
            }
        }
        (false, self.exact_hint, out, self.track_lease)
    }
}

struct CoreFuzzBody {
    empty_initial: bool,
    exact_hint: Option<u64>,
    steps: VecDeque<BodyStep>,
    live_leases: Arc<AtomicUsize>,
    track_lease: bool,
    ended: bool,
    waker_seen: bool,
    body_drop_count: Arc<AtomicUsize>,
}

impl CoreFuzzBody {
    fn new(
        spec: FuzzBodySpec,
        live_leases: Arc<AtomicUsize>,
        body_drop_count: Arc<AtomicUsize>,
    ) -> Self {
        let (empty_initial, exact_hint, steps, track_lease) = spec.into_steps();
        Self {
            empty_initial,
            exact_hint,
            steps,
            live_leases,
            track_lease,
            ended: empty_initial,
            waker_seen: false,
            body_drop_count,
        }
    }

    fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<LeasedBytes>, AioductError>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        while let Some(step) = self.steps.pop_front() {
            match step {
                BodyStep::Pending => {
                    if !self.waker_seen {
                        self.waker_seen = true;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                BodyStep::Data {
                    bytes,
                    set_end_stream_on_last,
                } => {
                    let lease = self
                        .track_lease
                        .then(|| Arc::new(LeaseToken::acquire(&self.live_leases)));
                    if set_end_stream_on_last && self.steps.is_empty() {
                        self.ended = true;
                    }
                    let data = LeasedBytes {
                        bytes: Bytes::from(bytes),
                        _lease: lease,
                    };
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                BodyStep::Trailers { forbidden } => {
                    self.ended = true;
                    let mut trailers = HeaderMap::new();
                    if forbidden {
                        trailers.insert(
                            HeaderName::from_static("content-length"),
                            HeaderValue::from_static("4"),
                        );
                    } else {
                        trailers.insert(
                            HeaderName::from_static("x-checksum"),
                            HeaderValue::from_static("ok"),
                        );
                    }
                    return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                }
                BodyStep::Error => {
                    self.ended = true;
                    return Poll::Ready(Some(Err(AioductError::HttpProtocol(
                        HttpProtocolError::ConnectionClosed {
                            message: "upstream body fault".to_owned(),
                        },
                    ))));
                }
            }
        }
        self.ended = true;
        Poll::Ready(None)
    }
}

impl Drop for CoreFuzzBody {
    fn drop(&mut self) {
        self.body_drop_count.fetch_add(1, Ordering::SeqCst);
    }
}

struct SendFuzzBody {
    core: CoreFuzzBody,
}

impl Body for SendFuzzBody {
    type Data = LeasedBytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.get_mut().core.poll_next(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.core.empty_initial || self.core.ended
    }

    fn size_hint(&self) -> SizeHint {
        match self.core.exact_hint {
            Some(exact) => SizeHint::with_exact(exact),
            None => SizeHint::default(),
        }
    }
}

/// `!Send + !Sync` request body exercising `LocalMode` through `H2Connection`
/// and `H2Driver`.
struct LocalFuzzBody {
    core: CoreFuzzBody,
    _not_send: Rc<Cell<usize>>,
}

impl Body for LocalFuzzBody {
    type Data = LeasedBytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        this._not_send.set(this._not_send.get().saturating_add(1));
        this.core.poll_next(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.core.empty_initial || self.core.ended
    }

    fn size_hint(&self) -> SizeHint {
        match self.core.exact_hint {
            Some(exact) => SizeHint::with_exact(exact),
            None => SizeHint::default(),
        }
    }
}

impl IntoH2BodyError for &'static str {
    fn into_h2_body_error(self) -> AioductError {
        AioductError::BodyStream {
            message: self.to_owned(),
        }
    }
}

// ── Track 0: error.rs and Debug/outcome invariants ───────────────────────────

/// Fuzz specification for `error.rs` and `H2SendOutcome` / `H2OpenedResponse`.
#[derive(Clone, Debug)]
pub struct FuzzErrorSpec {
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
pub fn run_error_and_debug_invariants(spec: FuzzErrorSpec) {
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
    let isolated = isolate_upload_error("custom stream error");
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
pub enum FuzzControlOp {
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
pub fn run_control_lifecycle_sequence(ops: Vec<FuzzControlOp>) {
    with_virtual_clock(|clock| {
        let control = Arc::new(H2Control::new(1024, 16_384));
        let obs = RecordingConnObserver::default();
        let mut metrics_emitted_closed = 0usize;
        let mut driver_finished = false;
        type WaitPrefaceFut = Pin<Box<dyn Future<Output = Result<Instant, AioductError>>>>;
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
                    let now = clock.now();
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
                        clock.now(),
                    );
                }
                FuzzControlOp::MarkTransportClosing { with_error, kind } => {
                    let err = with_error.then(|| {
                        map_io_error(&io::Error::new(io_error_kind_from_byte(kind), "io"))
                    });
                    control.mark_transport_closing(err, clock.now());
                }
                FuzzControlOp::TerminateAdmission {
                    with_error,
                    invalid_preface,
                    invalid_connect_protocol,
                } => {
                    let now = clock.now();
                    let err = if with_error {
                        TerminalErrorUpdate::Set(connection_closed_error())
                    } else {
                        TerminalErrorUpdate::Keep
                    };
                    let preface = invalid_preface.then_some(PrefaceState::Invalid {
                        reason: Reason::ProtocolError,
                        observed_at: now,
                        message: "bad preface",
                    });
                    let cp = invalid_connect_protocol.then_some(PeerConnectProtocolState::Invalid);
                    control.terminate_admission(err, now, preface, cp);
                }
                FuzzControlOp::RequestGracefulShutdown => {
                    control.request_graceful_shutdown();
                }
                FuzzControlOp::AttachMetrics => {
                    if let Some(metrics) = make_metrics(&obs) {
                        match control.attach_metrics_or_take_natural_close(Arc::clone(&metrics)) {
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
                    let (metrics, final_err) = control.finish_driver(err, clock.now(), exit);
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
        let _ = control.finish_driver(None, clock.now(), DriverExit::Cancelled);
        assert_eq!(control.pending_command_count(), 0);
        assert!(!control.has_driver_waker());
        assert!(!control.has_metrics());
        assert_eq!(obs.closed_events().len(), metrics_emitted_closed);
    });
}

// ── Track 2: End-to-end H2Connection + H2Driver in SendMode & LocalMode ──────

/// Method selector for fuzz requests.
#[derive(Clone, Debug)]
pub enum FuzzMethod {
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
pub enum FuzzDriverOp {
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
pub struct FuzzDriverScenario {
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

fn build_request<B>(method: &FuzzMethod, body: B) -> Request<B> {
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
            req.extensions_mut()
                .insert(crate::http2::Protocol::from_static("websocket"));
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
pub fn run_driver_lifecycle_sequence(scenario: FuzzDriverScenario) {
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
        let (conn, mut driver) = handshake_with_clock::<FuzzH2Clock, _, B>(io, local);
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

// ── Track 3: Focused Dekker cancellation, lease retention, and GOAWAY checks ─

/// Focused scenario verifying Dekker-ordered cancellation, socket-flushed upload
/// lease retention, `GOAWAY` replayability, and `UploadAborted` survival.
#[derive(Clone, Debug)]
pub struct FuzzInvariantSpec {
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
pub fn run_dekker_and_lease_checks(spec: FuzzInvariantSpec) {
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
            handshake_with_clock::<FuzzH2Clock, _, B>(io, LocalSettings::default());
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
            handshake_with_clock::<FuzzH2Clock, _, B>(io, LocalSettings::default());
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
                handshake_with_clock::<FuzzH2Clock, _, B>(io, LocalSettings::default());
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
                handshake_with_clock::<FuzzH2Clock, _, B>(io, LocalSettings::default());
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
            let mut f = Box::pin(conn.send_request(req));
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
pub enum FuzzTunnelOp {
    /// Call `poll_read` with the specified buffer capacity (`0` exercises the
    /// zero-remaining early return; small caps split chunks into `read_buf`).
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
pub struct FuzzTunnelScenario {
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
pub fn run_tunnel_io_sequence(scenario: FuzzTunnelScenario) {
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

        let (conn, mut driver) = handshake_with_clock::<FuzzH2Clock, _, B>(io, local);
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
            let (permit, probe) = fuzz_h2_permit(Arc::clone(&control), scenario.permit_submitted);
            assert_eq!(probe.live(), 1);
            assert_eq!(probe.charged(), 1);
            assert!(probe.accepting());
            tunnel.attach_permit(Some(permit));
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
                        let mut rbuf = ReadBuf::new(&mut buf);
                        let poll = Pin::new(t).poll_read(&mut cx, rbuf.unfilled());
                        if let Poll::Ready(Ok(())) = poll {
                            let filled = rbuf.filled();
                            if clamped == 0 {
                                assert!(filled.is_empty(), "zero-cap read must leave buffer empty");
                            } else if filled.is_empty() {
                                saw_read_eof = true;
                            } else {
                                tunnel_read_bytes.extend_from_slice(filled);
                                assert!(
                                    peer_sent_bytes.starts_with(&tunnel_read_bytes),
                                    "tunnel read bytes diverged from peer stream 1 FIFO order"
                                );
                            }
                        }
                    }
                }
                FuzzTunnelOp::Write { data } => {
                    if let Some(t) = tunnel_slot.as_mut() {
                        let capped = &data[..data.len().min(MAX_DATA_CHUNK)];
                        match Pin::new(t).poll_write(&mut cx, capped) {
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
                        && matches!(Pin::new(t).poll_flush(&mut cx), Poll::Ready(Err(_)))
                    {
                        saw_write_fault = true;
                    }
                }
                FuzzTunnelOp::Shutdown => {
                    if let Some(t) = tunnel_slot.as_mut() {
                        match Pin::new(t).poll_shutdown(&mut cx) {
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
