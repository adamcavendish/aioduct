#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use futures_channel::oneshot;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Version};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Empty, Full};
use hyper::rt::{Read, ReadBuf, ReadBufCursor, Write};
use parking_lot::Mutex as FastMutex;

use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::error::{
    AioductError, Http2ErrorScope, HttpProtocolError, HttpProtocolVersion, PeerOrigin,
};
use crate::h2_proto::client::PrefaceState;
use crate::h2_proto::frame::{self, CLIENT_PREFACE, FRAME_HEADER_LEN, FrameHeader, Reason};
use crate::h2_proto::hpack::{Encoder, Indexing};
use crate::h2_proto::settings::{
    LocalSettings, PeerConnectProtocolState, SETTINGS_ENABLE_CONNECT_PROTOCOL,
    SETTINGS_INITIAL_WINDOW_SIZE, SETTINGS_MAX_CONCURRENT_STREAMS,
};
use crate::http2::{Http2Config, Protocol};
use crate::observer::{
    ConnectionObservation, ConnectionObservationEvent, ConnectionObservationOwner, Interest,
    NoopRequestObservation, Observer, RequestInfo,
};
use crate::pool::connection::ConnectionMetrics;
use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};
use crate::runtime::time::{MAX_SLEEP_SEGMENT, SleepUntilMono};
use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};

use super::driver::{
    ErasedRuntimeH2ClockLocal, ErasedRuntimeH2ClockSend, FixedH2Clock, FnNowH2Clock, H2Clock,
    H2Driver, RuntimeH2Clock,
};
use super::error::connection_closed_error;
use super::state::{
    AdmissionPhase, ControlCommand, DriverExit, H2Control, H2SubmitQueue, MetricsAttachOutcome,
    RecvReleaseSource, RemoteGoAwayInfo, ResponseCancelOutcome, StreamChannel, StreamSubmitFailure,
    SubmittedRequest, TerminalErrorUpdate, TunnelFlushState, recv_release_batch_for_windows,
    response_channel,
};
use super::upgrade::H2UpgradeIo;
use super::{H2SendOutcome, handshake, handshake_with_clock_instance};

// ── Fault-injecting in-memory duplex ─────────────────────────────────────────

struct DuplexState {
    peer_to_client: BytesMut,
    client_to_peer: Vec<u8>,
    peer_eof: bool,
    read_error: Option<io::ErrorKind>,
    write_error: Option<io::ErrorKind>,
    pause_writes: bool,
    pause_flush: bool,
    client_read_waker: Option<Waker>,
    client_write_waker: Option<Waker>,
    peer_read_waker: Option<Waker>,
}

#[derive(Clone)]
struct MockPeer {
    state: Arc<FastMutex<DuplexState>>,
}

struct MockClientIo {
    state: Arc<FastMutex<DuplexState>>,
}

fn mock_duplex() -> (MockClientIo, MockPeer) {
    let state = Arc::new(FastMutex::new(DuplexState {
        peer_to_client: BytesMut::new(),
        client_to_peer: Vec::new(),
        peer_eof: false,
        read_error: None,
        write_error: None,
        pause_writes: false,
        pause_flush: false,
        client_read_waker: None,
        client_write_waker: None,
        peer_read_waker: None,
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
            st.peer_to_client.extend_from_slice(bytes);
            st.client_read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn close_eof(&self) {
        let waker = {
            let mut st = self.state.lock();
            st.peer_eof = true;
            st.client_read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn inject_read_error(&self, kind: io::ErrorKind) {
        let waker = {
            let mut st = self.state.lock();
            st.read_error = Some(kind);
            st.client_read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn inject_write_error(&self, kind: io::ErrorKind) {
        self.state.lock().write_error = Some(kind);
    }

    fn set_pause_writes(&self, paused: bool) {
        let waker = {
            let mut st = self.state.lock();
            st.pause_writes = paused;
            if !paused {
                st.client_write_waker.take()
            } else {
                None
            }
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn set_pause_flush(&self, paused: bool) {
        let waker = {
            let mut st = self.state.lock();
            st.pause_flush = paused;
            if !paused {
                st.client_write_waker.take()
            } else {
                None
            }
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn take_client_bytes(&self) -> Vec<u8> {
        std::mem::take(&mut self.state.lock().client_to_peer)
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
        if !st.peer_to_client.is_empty() {
            let n = st.peer_to_client.len().min(buf.remaining());
            buf.put_slice(&st.peer_to_client[..n]);
            st.peer_to_client.advance(n);
            return Poll::Ready(Ok(()));
        }
        if let Some(kind) = st.read_error.take() {
            return Poll::Ready(Err(io::Error::new(kind, "injected read failure")));
        }
        if st.peer_eof {
            return Poll::Ready(Ok(()));
        }
        st.client_read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Write for MockClientIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let waker = {
            let mut st = self.state.lock();
            if let Some(kind) = st.write_error {
                return Poll::Ready(Err(io::Error::new(kind, "injected write failure")));
            }
            if st.pause_writes {
                st.client_write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            st.client_to_peer.extend_from_slice(buf);
            st.peer_read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.state.lock();
        if let Some(kind) = st.write_error {
            return Poll::Ready(Err(io::Error::new(kind, "injected flush failure")));
        }
        if st.pause_flush {
            st.client_write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// ── Wire helpers ─────────────────────────────────────────────────────────────

fn settings_wire(entries: &[(u16, u32)]) -> Vec<u8> {
    let mut buf = BytesMut::new();
    frame::encode_settings(entries, &mut buf);
    buf.to_vec()
}

fn response_headers_wire(
    stream_id: u32,
    status: StatusCode,
    headers: &[(&str, &str)],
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
    for &(k, v) in headers {
        enc.encode_field(k.as_bytes(), v.as_bytes(), Indexing::Without, &mut block);
    }
    let mut wire = BytesMut::new();
    frame::encode_headers_block(stream_id, &block, end_stream, 16_384, &mut wire);
    wire.to_vec()
}

fn trailers_wire(stream_id: u32, trailers: &[(&str, &str)]) -> Vec<u8> {
    let mut enc = Encoder::default();
    let mut block = Vec::new();
    enc.begin_block(&mut block);
    for &(k, v) in trailers {
        enc.encode_field(k.as_bytes(), v.as_bytes(), Indexing::Without, &mut block);
    }
    let mut wire = BytesMut::new();
    frame::encode_headers_block(stream_id, &block, true, 16_384, &mut wire);
    wire.to_vec()
}

fn data_wire(stream_id: u32, payload: &[u8], end_stream: bool) -> Vec<u8> {
    let mut wire = BytesMut::new();
    frame::encode_data(stream_id, payload, end_stream, &mut wire);
    wire.to_vec()
}

fn goaway_wire(last_stream_id: u32, reason: Reason) -> Vec<u8> {
    let mut wire = BytesMut::new();
    frame::encode_goaway(last_stream_id, reason, &mut wire);
    wire.to_vec()
}

fn rst_wire(stream_id: u32, reason: Reason) -> Vec<u8> {
    let mut wire = BytesMut::new();
    frame::encode_rst_stream(stream_id, reason, &mut wire);
    wire.to_vec()
}

fn parse_client_frames(wire: &[u8]) -> Vec<(FrameHeader, Vec<u8>)> {
    let mut rest = wire.strip_prefix(CLIENT_PREFACE).unwrap_or(wire);
    let mut out = Vec::new();
    while rest.len() >= FRAME_HEADER_LEN {
        let mut raw = [0u8; FRAME_HEADER_LEN];
        raw.copy_from_slice(&rest[..FRAME_HEADER_LEN]);
        let hdr = FrameHeader::parse(&raw);
        let len = hdr.length as usize;
        if rest.len() < FRAME_HEADER_LEN + len {
            break;
        }
        let payload = rest[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len].to_vec();
        rest = &rest[FRAME_HEADER_LEN + len..];
        out.push((hdr, payload));
    }
    out
}

#[derive(Clone, Default)]
struct RecordingConnObserver {
    closed: Arc<Mutex<Vec<Option<AioductError>>>>,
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
            self.closed.lock().unwrap().push(error.cloned());
        }
    }
}

fn make_metrics(observer: &RecordingConnObserver) -> Arc<ConnectionMetrics> {
    let owner = ConnectionObservationOwner::new(observer).expect("lifecycle observation");
    Arc::new(ConnectionMetrics::new(Some(owner)))
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[test]
fn request_response_with_streaming_body_and_trailers() {
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Full<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        let req = Request::builder()
            .method(Method::POST)
            .uri("https://example.com/upload")
            .version(Version::HTTP_2)
            .body(Full::new(Bytes::from_static(b"hello server")))
            .unwrap();

        let mut send_fut = pin!(conn.send_request(req));
        assert!(rt.poll_until_stalled(send_fut.as_mut()).is_pending());

        // Server responds on stream 1 with headers, two DATA frames, and trailers.
        peer.push_bytes(&response_headers_wire(
            1,
            StatusCode::OK,
            &[("content-type", "text/plain")],
            false,
        ));
        peer.push_bytes(&data_wire(1, b"part1-", false));
        peer.push_bytes(&data_wire(1, b"part2", false));
        peer.push_bytes(&trailers_wire(1, &[("x-checksum", "deadbeef")]));

        let opened = match rt.poll_until_stalled(send_fut.as_mut()) {
            Poll::Ready(Ok(v)) => v,
            other => panic!("expected response headers, got {other:?}"),
        };
        assert_eq!(opened.response.status(), StatusCode::OK);
        assert!(opened.upgrade.is_none());

        let collected = rt.block_on(opened.body.collect()).unwrap();
        assert_eq!(
            collected.trailers().and_then(|t| t.get("x-checksum")),
            Some(&HeaderValue::from_static("deadbeef"))
        );
        assert_eq!(collected.to_bytes(), Bytes::from_static(b"part1-part2"));

        let frames = parse_client_frames(&peer.snapshot_client_bytes());
        assert!(
            frames
                .iter()
                .any(|(h, _)| h.frame_type == frame::TYPE_HEADERS && h.stream_id == 1)
        );
        assert!(frames.iter().any(|(h, p)| h.frame_type == frame::TYPE_DATA
            && h.stream_id == 1
            && p == b"hello server"));
    });
}

#[test]
fn natural_close_emits_closed_once_and_drop_does_not_synthesize_closed() {
    // 1. Clean idle FIN -> Closed(None) once.
    FakeRuntime::enter(|rt| {
        let obs = RecordingConnObserver::default();
        let (io, peer) = mock_duplex();
        let (conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        driver.set_metrics(make_metrics(&obs));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        assert!(conn.is_ready());

        peer.close_eof();
        rt.run_until_stalled();
        assert!(conn.is_closed());

        let closed = obs.closed.lock().unwrap();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0], None);
    });

    // 2. Remote GOAWAY(INTERNAL_ERROR) on idle H2 -> Closed(Some(Http2GoAway { last_stream_id: Some(0), .. })) once!
    FakeRuntime::enter(|rt| {
        let obs = RecordingConnObserver::default();
        let (io, peer) = mock_duplex();
        let (_conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        driver.set_metrics(make_metrics(&obs));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        peer.push_bytes(&goaway_wire(0, Reason::InternalError));
        rt.run_until_stalled();

        let closed = obs.closed.lock().unwrap();
        assert_eq!(closed.len(), 1);
        assert!(matches!(
            closed[0].as_ref().and_then(AioductError::http_protocol),
            Some(HttpProtocolError::Http2GoAway {
                origin: PeerOrigin::Remote,
                reason_code: 0x2,
                last_stream_id: 0,
                ..
            })
        ));
    });

    // 3. Socket read error (RST) -> Closed(Some(HttpProtocolError::Io { ConnectionReset })) once.
    FakeRuntime::enter(|rt| {
        let obs = RecordingConnObserver::default();
        let (io, peer) = mock_duplex();
        let (_conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        driver.set_metrics(make_metrics(&obs));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        peer.inject_read_error(io::ErrorKind::ConnectionReset);
        rt.run_until_stalled();

        let closed = obs.closed.lock().unwrap();
        assert_eq!(closed.len(), 1);
        assert!(matches!(
            closed[0].as_ref().and_then(AioductError::http_protocol),
            Some(HttpProtocolError::Io {
                kind: io::ErrorKind::ConnectionReset,
                ..
            })
        ));
    });

    // 4. Explicit cancellation (dropping driver before termination) -> zero synthetic Closed events.
    FakeRuntime::enter(|rt| {
        let obs = RecordingConnObserver::default();
        let (io, peer) = mock_duplex();
        let (_conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        driver.set_metrics(make_metrics(&obs));
        let mut driver = Box::pin(driver);
        peer.push_bytes(&settings_wire(&[]));
        assert!(rt.poll_until_stalled(driver.as_mut()).is_pending());
        drop(driver);

        assert!(obs.closed.lock().unwrap().is_empty());
    });
}

#[test]
fn known_write_error_rejects_subsequent_reuse_synchronously_at_pre_submit() {
    FakeRuntime::enter(|rt| {
        let obs = RecordingConnObserver::default();
        let (io, peer) = mock_duplex();
        let (conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        driver.set_metrics(make_metrics(&obs));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        assert!(conn.is_ready());

        // Inject write error and trigger a write (PING ACK triggers outgoing write).
        peer.inject_write_error(io::ErrorKind::BrokenPipe);
        let mut ping = BytesMut::new();
        frame::encode_ping(false, *b"12345678", &mut ping);
        peer.push_bytes(&ping);
        rt.run_until_stalled();

        assert!(conn.is_closed());
        let closed = obs.closed.lock().unwrap();
        assert_eq!(closed.len(), 1);
        assert!(matches!(
            closed[0].as_ref().and_then(AioductError::http_protocol),
            Some(HttpProtocolError::Io {
                kind: io::ErrorKind::BrokenPipe,
                ..
            })
        ));

        // Subsequent pooled reuse MUST fail synchronously at pre-submit with the intact request.
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://example.com/non-idempotent")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut = pin!(conn.try_send_request(req));
        let outcome = match rt.poll_until_stalled(fut.as_mut()) {
            Poll::Ready(Err(o)) => o,
            other => panic!("expected synchronous PreSubmitRejected, got {other:?}"),
        };
        match outcome {
            H2SendOutcome::PreSubmitRejected { error, request } => {
                assert_eq!(request.uri(), "https://example.com/non-idempotent");
                assert!(matches!(
                    error.http_protocol(),
                    Some(HttpProtocolError::Io {
                        kind: io::ErrorKind::BrokenPipe,
                        ..
                    })
                ));
            }
            other => panic!(
                "expected PreSubmitRejected, got {}",
                std::any::type_name_of_val(&other)
            ),
        }
    });
}

#[test]
fn goaway_last_stream_id_distinguishes_proven_unprocessed_from_surviving_stream() {
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        let mk_req = |path: &str| {
            Request::builder()
                .method(Method::POST)
                .uri(format!("https://example.com{path}"))
                .version(Version::HTTP_2)
                .body(Empty::new())
                .unwrap()
        };

        let mut f1 = pin!(conn.try_send_request(mk_req("/s1")));
        let mut f3 = pin!(conn.try_send_request(mk_req("/s3")));
        assert!(rt.poll_until_stalled(f1.as_mut()).is_pending());
        assert!(rt.poll_until_stalled(f3.as_mut()).is_pending());

        // Peer sends GOAWAY(last_stream_id = 1, NO_ERROR):
        // stream 3 (> 1) MUST fail immediately with ProvenUnprocessed + last_stream_id = Some(1);
        // stream 1 (<= 1) MUST survive and complete normally!
        peer.push_bytes(&goaway_wire(1, Reason::NoError));
        rt.run_until_stalled();

        assert!(conn.is_closed());
        match rt.poll_until_stalled(f3.as_mut()) {
            Poll::Ready(Err(H2SendOutcome::ProvenUnprocessed(err))) => {
                assert!(matches!(
                    err.http_protocol(),
                    Some(HttpProtocolError::Http2GoAway {
                        origin: PeerOrigin::Remote,
                        reason_code: 0,
                        last_stream_id: 1,
                        ..
                    })
                ));
            }
            other => panic!("expected ProvenUnprocessed for stream 3, got {other:?}"),
        }

        // Now server finishes stream 1.
        peer.push_bytes(&response_headers_wire(1, StatusCode::CREATED, &[], true));
        let resp1 = match rt.poll_until_stalled(f1.as_mut()) {
            Poll::Ready(Ok(r)) => r,
            other => panic!("expected stream 1 to succeed after GOAWAY(1), got {other:?}"),
        };
        assert_eq!(resp1.response.status(), StatusCode::CREATED);
    });
}

#[test]
fn connect_201_and_extended_connect_tunnel_bidirectional_io() {
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]));
        rt.run_until_stalled();
        assert_eq!(
            rt.block_on(conn.wait_connect_protocol()),
            PeerConnectProtocolState::Enabled
        );

        // Plain CONNECT with 201 Created (any 2xx works!) + Extended CONNECT.
        let mut ext_req = Request::builder()
            .method(Method::CONNECT)
            .uri("https://example.com/ws")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        ext_req
            .extensions_mut()
            .insert(Protocol::from_static("websocket"));

        let mut fut = pin!(conn.send_request(ext_req));
        assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());

        peer.push_bytes(&response_headers_wire(1, StatusCode::CREATED, &[], false));
        let opened = match rt.poll_until_stalled(fut.as_mut()) {
            Poll::Ready(Ok(r)) => r,
            other => panic!("expected 201 tunnel response, got {other:?}"),
        };
        assert_eq!(opened.response.status(), StatusCode::CREATED);
        assert!(opened.body.is_end_stream());
        let mut tunnel = opened.upgrade.expect("2xx CONNECT must expose H2UpgradeIo");

        // Write into tunnel and shut down write half.
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let written = match Pin::new(&mut tunnel).poll_write(&mut cx, b"ping-tunnel") {
            Poll::Ready(Ok(n)) => n,
            other => panic!("expected write ok, got {other:?}"),
        };
        assert_eq!(written, b"ping-tunnel".len());
        // poll_shutdown queues END_STREAM and waits until the driver flushes
        // both the payload and END_STREAM onto the wire.
        let mut shutdown_fut = pin!(std::future::poll_fn(|cx| {
            Pin::new(&mut tunnel).poll_shutdown(cx)
        }));
        assert!(matches!(
            rt.poll_until_stalled(shutdown_fut.as_mut()),
            Poll::Ready(Ok(()))
        ));

        // Peer sends tunnel DATA + END_STREAM back.
        peer.push_bytes(&data_wire(1, b"pong-tunnel", true));
        rt.run_until_stalled();

        let mut buf = [0u8; 32];
        let mut rbuf = ReadBuf::new(&mut buf);
        assert!(matches!(
            Pin::new(&mut tunnel).poll_read(&mut cx, rbuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rbuf.filled(), b"pong-tunnel");

        // Next read observes clean EOF.
        let mut eof_buf = [0u8; 8];
        let mut eof_rbuf = ReadBuf::new(&mut eof_buf);
        assert!(matches!(
            Pin::new(&mut tunnel).poll_read(&mut cx, eof_rbuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert!(eof_rbuf.filled().is_empty());

        let frames = parse_client_frames(&peer.take_client_bytes());
        assert!(frames.iter().any(|(h, p)| {
            h.frame_type == frame::TYPE_DATA && h.stream_id == 1 && p == b"ping-tunnel"
        }));
    });
}

#[test]
fn upload_body_error_is_isolated_to_its_stream_and_keeps_connection_healthy() {
    struct FailingUploadBody {
        failed: bool,
    }

    impl Body for FailingUploadBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
            if !self.failed {
                self.failed = true;
                // Simulate an upstream socket reset from a forwarded body!
                Poll::Ready(Some(Err(AioductError::Io(crate::error::IoError::new(
                    io::ErrorKind::ConnectionReset,
                    "upstream reset",
                )))))
            } else {
                Poll::Ready(None)
            }
        }
    }

    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, FailingUploadBody>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        let bad_req = Request::builder()
            .method(Method::POST)
            .uri("https://example.com/fail-upload")
            .version(Version::HTTP_2)
            .body(FailingUploadBody { failed: false })
            .unwrap();
        let good_req = Request::builder()
            .method(Method::GET)
            .uri("https://example.com/healthy-sibling")
            .version(Version::HTTP_2)
            .body(FailingUploadBody { failed: true })
            .unwrap();

        let mut f_bad = pin!(conn.send_request(bad_req));
        let mut f_good = pin!(conn.send_request(good_req));
        rt.run_until_stalled();

        // Stream 1 fails with isolated RequestBody error (NOT raw Io ConnectionReset!)
        // and returns StreamRejected so a healthy pooled connection retains its slot.
        match rt.poll_until_stalled(f_bad.as_mut()) {
            Poll::Ready(Err(H2SendOutcome::StreamRejected(err))) => {
                assert!(matches!(
                    err.http_protocol(),
                    Some(HttpProtocolError::RequestBody { .. })
                ));
            }
            other => panic!("expected isolated RequestBody StreamRejected error, got {other:?}"),
        }

        // Connection remains healthy and stream 3 completes cleanly!
        assert!(conn.is_ready());
        peer.push_bytes(&response_headers_wire(3, StatusCode::OK, &[], true));
        let good_resp = match rt.poll_until_stalled(f_good.as_mut()) {
            Poll::Ready(Ok(r)) => r,
            other => panic!("expected sibling stream 3 to succeed, got {other:?}"),
        };
        assert_eq!(good_resp.response.status(), StatusCode::OK);
    });
}

#[test]
fn keep_alive_ping_timeout_closes_connection_on_virtual_clock() {
    FakeRuntime::enter(|rt| {
        let obs = RecordingConnObserver::default();
        let cfg = Http2Config::new()
            .keep_alive_interval(Some(Duration::from_secs(5)))
            .keep_alive_timeout(Duration::from_secs(2))
            .keep_alive_while_idle(true);
        let (io, peer) = mock_duplex();
        let (conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, Some(&cfg));
        driver.set_metrics(make_metrics(&obs));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        // Advance 5s -> driver sends keep-alive PING.
        rt.advance_and_drive(Duration::from_secs(5));
        let frames = parse_client_frames(&peer.take_client_bytes());
        assert!(
            frames
                .iter()
                .any(|(h, _)| h.frame_type == frame::TYPE_PING && h.flags == 0),
            "expected keep-alive PING after 5s"
        );
        assert!(conn.is_ready());

        // No PING ACK for 2s -> connection closes with Timeout(Http2).
        rt.advance_and_drive(Duration::from_secs(2));
        assert!(conn.is_closed());
        let closed = obs.closed.lock().unwrap();
        assert_eq!(closed.len(), 1);
        assert!(matches!(
            closed[0].as_ref().and_then(AioductError::http_protocol),
            Some(HttpProtocolError::Timeout {
                version: Some(HttpProtocolVersion::Http2),
                ..
            })
        ));
    });
}

#[test]
fn local_runtime_non_send_body_and_refused_stream_work_identically() {
    //= references/rfc/rfc9113.txt#section-8.7
    //= type=test
    //# The REFUSED_STREAM error code can be included in a RST_STREAM
    //# frame to indicate that the stream is being closed prior to any
    //# processing having occurred.  Any request that was sent on the
    //# reset stream can be safely retried.
    struct LocalOnlyBody {
        payload: Option<Bytes>,
        _not_send: Rc<()>,
    }

    impl Body for LocalOnlyBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
            Poll::Ready(self.payload.take().map(|b| Ok(Frame::data(b))))
        }

        fn is_end_stream(&self) -> bool {
            self.payload.is_none()
        }
    }

    FakeLocalRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeLocalRuntime, _, LocalOnlyBody>(io, None);
        FakeLocalRuntime::spawn_local(driver);

        peer.push_bytes(&settings_wire(&[(SETTINGS_MAX_CONCURRENT_STREAMS, 1)]));
        rt.run_until_stalled();

        let mk_req = |path: &str, data: Option<&'static [u8]>| {
            Request::builder()
                .method(Method::POST)
                .uri(format!("https://example.com{path}"))
                .version(Version::HTTP_2)
                .body(LocalOnlyBody {
                    payload: data.map(Bytes::from_static),
                    _not_send: Rc::new(()),
                })
                .unwrap()
        };

        // Stream 1 occupies the single concurrent slot; stream 3 queues in pending_open.
        let mut f1 = pin!(conn.try_send_request(mk_req("/s1", Some(b"local-body"))));
        let mut f3 = pin!(conn.try_send_request(mk_req("/s3", None)));
        assert!(rt.poll_until_stalled(f1.as_mut()).is_pending());
        assert!(rt.poll_until_stalled(f3.as_mut()).is_pending());

        // Peer resets stream 1 with REFUSED_STREAM -> ProvenUnprocessed, and slot opens for stream 3!
        peer.push_bytes(&rst_wire(1, Reason::RefusedStream));
        rt.run_until_stalled();

        match rt.poll_until_stalled(f1.as_mut()) {
            Poll::Ready(Err(H2SendOutcome::ProvenUnprocessed(err))) => {
                assert!(matches!(
                    err.http_protocol(),
                    Some(HttpProtocolError::Http2Reset {
                        origin: PeerOrigin::Remote,
                        reason_code: 0x7,
                        ..
                    })
                ));
            }
            other => panic!("expected ProvenUnprocessed REFUSED_STREAM, got {other:?}"),
        }

        // Stream 3 automatically opens now that slot freed!
        peer.push_bytes(&response_headers_wire(3, StatusCode::OK, &[], true));
        let resp3 = match rt.poll_until_stalled(f3.as_mut()) {
            Poll::Ready(Ok(r)) => r,
            other => panic!("expected stream 3 to open and complete, got {other:?}"),
        };
        assert_eq!(resp3.response.status(), StatusCode::OK);
    });
}

#[test]
fn wait_preface_within_validates_and_rejects_non_h2_or_timeout() {
    // 1. Valid preface confirmed.
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);
        peer.push_bytes(&settings_wire(&[]));
        let observed = rt
            .block_on(
                conn.control()
                    .wait_preface_within::<FakeRuntime>(Duration::from_millis(200)),
            )
            .expect("valid SETTINGS preface");
        assert_eq!(observed, MonoTime::ZERO);
    });

    // 2. Non-HTTP/2 bytes rejected with PROTOCOL_ERROR.
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);
        peer.push_bytes(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        let err = rt
            .block_on(
                conn.control()
                    .wait_preface_within::<FakeRuntime>(Duration::from_millis(200)),
            )
            .unwrap_err();
        assert!(matches!(
            err.http_protocol(),
            Some(HttpProtocolError::Http2Protocol {
                scope: Http2ErrorScope::Connection,
                reason_code: 0x1,
                ..
            })
        ));
    });

    // 3. Silent peer times out at 200ms on virtual clock.
    FakeRuntime::enter(|rt| {
        let (io, _peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);
        let mut fut = pin!(
            conn.control()
                .wait_preface_within::<FakeRuntime>(Duration::from_millis(200)),
        );
        assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
        rt.advance(Duration::from_millis(200));
        let err = match rt.poll_until_stalled(fut.as_mut()) {
            Poll::Ready(Err(e)) => e,
            other => panic!("expected preface timeout error, got {other:?}"),
        };
        assert!(err.is_timeout(), "expected timeout, got {err:?}");
        assert!(matches!(
            err.http_protocol(),
            Some(HttpProtocolError::Timeout {
                version: Some(HttpProtocolVersion::Http2),
                ..
            })
        ));
    });
}

#[test]
fn retained_upload_data_stays_alive_until_out_buf_flushes_to_socket() {
    use bytes::Buf;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct TrackedChunk {
        bytes: Bytes,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for TrackedChunk {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    impl Buf for TrackedChunk {
        fn remaining(&self) -> usize {
            self.bytes.len()
        }
        fn chunk(&self) -> &[u8] {
            &self.bytes
        }
        fn advance(&mut self, cnt: usize) {
            self.bytes.advance(cnt);
        }
        fn copy_to_bytes(&mut self, len: usize) -> Bytes {
            self.bytes.split_to(len)
        }
    }

    struct SingleTrackedBody {
        chunk: Option<TrackedChunk>,
    }

    impl Body for SingleTrackedBody {
        type Data = TrackedChunk;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<TrackedChunk>, AioductError>>> {
            Poll::Ready(self.chunk.take().map(|c| Ok(Frame::data(c))))
        }

        fn is_end_stream(&self) -> bool {
            self.chunk.is_none()
        }
    }

    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, SingleTrackedBody>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        // Pause socket writes so the upload frame remains in proto.out_buf.
        peer.set_pause_writes(true);
        let dropped = Arc::new(AtomicBool::new(false));
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://example.com/tracked")
            .version(Version::HTTP_2)
            .body(SingleTrackedBody {
                chunk: Some(TrackedChunk {
                    bytes: Bytes::from_static(b"must-stay-alive"),
                    dropped: Arc::clone(&dropped),
                }),
            })
            .unwrap();
        let mut fut = pin!(conn.send_request(req));
        assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
        assert!(
            !dropped.load(Ordering::Acquire),
            "retained upload chunk must not drop before wire bytes flush to socket"
        );

        // Resume socket writes -> bytes hit wire -> retained upload chunk drops!
        peer.set_pause_writes(false);
        rt.run_until_stalled();
        assert!(
            dropped.load(Ordering::Acquire),
            "retained upload chunk must drop once wire bytes are written"
        );
    });
}

#[test]
fn driver_waits_for_pending_flush_before_exiting_on_local_goaway() {
    FakeRuntime::enter(|rt| {
        let obs = RecordingConnObserver::default();
        let (io, peer) = mock_duplex();
        let (_conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        driver.set_metrics(make_metrics(&obs));
        let mut driver = pin!(driver);

        peer.push_bytes(&settings_wire(&[]));
        assert!(rt.poll_until_stalled(driver.as_mut()).is_pending());

        // Block poll_flush while poll_write still succeeds, then send an invalid frame
        // (PING with length 7 -> FRAME_SIZE_ERROR -> local GOAWAY).
        peer.set_pause_flush(true);
        peer.push_bytes(&[0, 0, 7, 0x06, 0x00, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7]);
        assert!(
            rt.poll_until_stalled(driver.as_mut()).is_pending(),
            "driver must not exit before flushing queued GOAWAY through buffered writer"
        );
        assert!(obs.closed.lock().unwrap().is_empty());

        // Unblock flush -> driver flushes GOAWAY and exits cleanly.
        peer.set_pause_flush(false);
        assert!(rt.poll_until_stalled(driver.as_mut()).is_ready());
        assert_eq!(obs.closed.lock().unwrap().len(), 1);
    });
}

#[test]
fn upload_aborted_with_unread_response_chunks_survives_later_connection_close() {
    struct StalledBody;

    impl Body for StalledBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
            Poll::Pending
        }
    }

    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, StalledBody>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        let req = Request::builder()
            .method(Method::POST)
            .uri("https://example.com/early-abort")
            .version(Version::HTTP_2)
            .body(StalledBody)
            .unwrap();
        let mut fut = pin!(conn.send_request(req));
        assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());

        // Server delivers full 413 response with body + RST_STREAM(NO_ERROR)
        // BEFORE caller polls body, then immediately closes connection!
        peer.push_bytes(&response_headers_wire(
            1,
            StatusCode::PAYLOAD_TOO_LARGE,
            &[],
            false,
        ));
        peer.push_bytes(&data_wire(1, b"too large body", true));
        peer.push_bytes(&rst_wire(1, Reason::NoError));

        let opened = match rt.poll_until_stalled(fut.as_mut()) {
            Poll::Ready(Ok(v)) => v,
            other => panic!("expected 413 response, got {other:?}"),
        };
        assert_eq!(opened.response.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Close peer connection BEFORE reading the buffered response body.
        peer.push_bytes(&goaway_wire(1, Reason::NoError));
        peer.close_eof();
        rt.run_until_stalled();

        // Buffered complete response body MUST still read cleanly without ConnectionClosed!
        let collected = rt.block_on(opened.body.collect()).unwrap();
        assert_eq!(collected.to_bytes(), Bytes::from_static(b"too large body"));
    });
}

#[test]
fn head_response_with_delayed_end_stream_does_not_report_content_length_size_hint() {
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        let req = Request::builder()
            .method(Method::HEAD)
            .uri("https://example.com/head")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut = pin!(conn.send_request(req));
        assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());

        peer.push_bytes(&response_headers_wire(
            1,
            StatusCode::OK,
            &[("content-length", "5000")],
            false,
        ));
        let opened = match rt.poll_until_stalled(fut.as_mut()) {
            Poll::Ready(Ok(v)) => v,
            other => panic!("expected HEAD response, got {other:?}"),
        };
        assert_eq!(opened.body.size_hint().exact(), None);

        peer.push_bytes(&data_wire(1, b"", true));
        rt.run_until_stalled();
        let collected = rt.block_on(opened.body.collect()).unwrap();
        assert!(collected.to_bytes().is_empty());
    });
}

#[test]
fn tunnel_write_backpressure_resumes_when_out_buf_drains_without_incoming_reads() {
    FakeRuntime::enter(|rt| {
        let cfg = Http2Config::new().max_send_buf_size(16_384);
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, Some(&cfg));
        FakeRuntime::spawn_send(driver);

        // Large peer window so the ONLY bottleneck is our paused socket out_buf.
        peer.push_bytes(&settings_wire(&[(
            crate::h2_proto::settings::SETTINGS_INITIAL_WINDOW_SIZE,
            2 * 1024 * 1024,
        )]));
        let mut wu = BytesMut::new();
        frame::encode_window_update(0, 2 * 1024 * 1024 - 65_535, &mut wu);
        peer.push_bytes(&wu);
        rt.run_until_stalled();

        let req = Request::builder()
            .method(Method::CONNECT)
            .uri("tunnel.example:443")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut = pin!(conn.send_request(req));
        assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());

        peer.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], false));
        let opened = match rt.poll_until_stalled(fut.as_mut()) {
            Poll::Ready(Ok(v)) => v,
            other => panic!("expected CONNECT 200, got {other:?}"),
        };
        let mut tunnel = opened.upgrade.expect("tunnel");

        // Pause socket writes and saturate out_buf + tunnel send buffer.
        peer.set_pause_writes(true);
        let payload = vec![b't'; 16_384];
        let mut stalled = false;
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..16 {
            match Pin::new(&mut tunnel).poll_write(&mut cx, &payload) {
                Poll::Ready(Ok(_)) => {
                    rt.run_until_stalled();
                }
                Poll::Pending => {
                    stalled = true;
                    break;
                }
                Poll::Ready(Err(e)) => panic!("unexpected write err: {e}"),
            }
        }
        assert!(
            stalled,
            "tunnel write must exert backpressure on paused socket"
        );

        // Now use a real future write so it registers a waker, then resume socket writes
        // with ZERO incoming reads — the writer MUST wake and finish!
        let mut write_fut = pin!(std::future::poll_fn(|cx| {
            Pin::new(&mut tunnel).poll_write(cx, b"after-drain")
        }));
        assert!(rt.poll_until_stalled(write_fut.as_mut()).is_pending());

        peer.set_pause_writes(false);
        let written = match rt.poll_until_stalled(write_fut.as_mut()) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("tunnel writer must wake when out_buf drains, got {other:?}"),
        };
        assert_eq!(written, b"after-drain".len());
    });
}

#[test]
fn send_request_after_remote_goaway_before_open_returns_proven_unprocessed() {
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[(SETTINGS_MAX_CONCURRENT_STREAMS, 1)]));
        rt.run_until_stalled();

        let mk_req = |path: &str| {
            Request::builder()
                .method(Method::POST)
                .uri(format!("https://example.com{path}"))
                .version(Version::HTTP_2)
                .body(Empty::new())
                .unwrap()
        };

        // Stream 1 occupies the sole slot; second `send_request` stays queued in `pending_open`.
        let mut f1 = pin!(conn.send_request(mk_req("/s1")));
        let mut f2 = pin!(conn.send_request(mk_req("/queued")));
        assert!(rt.poll_until_stalled(f1.as_mut()).is_pending());
        assert!(rt.poll_until_stalled(f2.as_mut()).is_pending());

        // Remote GOAWAY(last_stream_id = 1, NO_ERROR) arrives while `/queued` has not opened yet.
        peer.push_bytes(&goaway_wire(1, Reason::NoError));
        rt.run_until_stalled();

        match rt.poll_until_stalled(f2.as_mut()) {
            Poll::Ready(Err(H2SendOutcome::ProvenUnprocessed(err))) => {
                assert!(matches!(
                    err.http_protocol(),
                    Some(HttpProtocolError::Http2GoAway {
                        origin: PeerOrigin::Remote,
                        last_stream_id: 1,
                        ..
                    })
                ));
            }
            other => {
                panic!("expected ProvenUnprocessed for queued request on GOAWAY, got {other:?}")
            }
        }

        // Subsequent `send_request` submitted after GOAWAY also reports ProvenUnprocessed.
        let mut f3 = pin!(conn.send_request(mk_req("/after-goaway")));
        match rt.poll_until_stalled(f3.as_mut()) {
            Poll::Ready(Err(H2SendOutcome::ProvenUnprocessed(err))) => {
                assert!(
                    err.http_protocol()
                        .is_some_and(HttpProtocolError::is_remote_h2_goaway)
                );
            }
            other => panic!("expected ProvenUnprocessed after GOAWAY, got {other:?}"),
        }
    });
}

#[test]
fn error_mapping_and_debug_formatters_cover_all_variants() {
    use super::error::{
        H2ReplayEvidence, aioduct_error_to_io, map_connection_fault, map_io_error, map_stream_fault,
    };
    use crate::h2_proto::client::{ConnectionFault, StreamFault};

    // map_io_error with regular IO error and (when rustls enabled) wrapped TLS error.
    let plain_io = io::Error::new(io::ErrorKind::BrokenPipe, "pipe");
    assert!(matches!(
        map_io_error(&plain_io),
        AioductError::HttpProtocol(HttpProtocolError::Io {
            kind: io::ErrorKind::BrokenPipe,
            ..
        })
    ));
    #[cfg(feature = "rustls")]
    {
        let tls_io = io::Error::other(rustls::Error::AlertReceived(
            rustls::AlertDescription::BadRecordMac,
        ));
        assert!(matches!(map_io_error(&tls_io), AioductError::Tls(_)));
    }

    // map_connection_fault RemoteGoAway with debug data.
    let goaway_err = map_connection_fault(&ConnectionFault::RemoteGoAway {
        last_stream_id: 7,
        error_code: Reason::EnhanceYourCalm.code(),
        debug_data: Bytes::from_static(b"slow down"),
    });
    assert!(goaway_err.to_string().contains("slow down"));

    // map_stream_fault variants: HeaderTooLarge, PeerEof (transport/body/head), ConnectionClosed(None).
    let (hdr_big, ev) = map_stream_fault(&StreamFault::HeaderTooLarge, None, false);
    assert_eq!(ev, H2ReplayEvidence::Ambiguous);
    assert!(matches!(
        hdr_big,
        AioductError::HttpProtocol(HttpProtocolError::HeaderTooLarge {
            version: Some(HttpProtocolVersion::Http2),
            ..
        })
    ));

    let transport = AioductError::HttpProtocol(HttpProtocolError::Io {
        kind: io::ErrorKind::ConnectionReset,
        os_code: None,
        message: "rst".to_owned(),
    });
    let (with_tr, _) = map_stream_fault(
        &StreamFault::ConnectionClosed(Some(ConnectionFault::PeerEof)),
        Some(&transport),
        true,
    );
    assert!(matches!(
        with_tr,
        AioductError::HttpProtocol(HttpProtocolError::Io {
            kind: io::ErrorKind::ConnectionReset,
            ..
        })
    ));
    let (body_eof, _) = map_stream_fault(
        &StreamFault::ConnectionClosed(Some(ConnectionFault::PeerEof)),
        None,
        true,
    );
    assert!(matches!(
        body_eof,
        AioductError::HttpProtocol(HttpProtocolError::IncompleteMessage { .. })
    ));
    let (none_default, _) = map_stream_fault(&StreamFault::ConnectionClosed(None), None, false);
    assert!(matches!(
        none_default,
        AioductError::HttpProtocol(HttpProtocolError::ConnectionClosed { .. })
    ));
    let (none_tr, _) = map_stream_fault(
        &StreamFault::ConnectionClosed(None),
        Some(&transport),
        false,
    );
    assert!(matches!(
        none_tr,
        AioductError::HttpProtocol(HttpProtocolError::Io { .. })
    ));

    // aioduct_error_to_io covers all 5 error classes.
    assert_eq!(
        aioduct_error_to_io(&transport).kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(
        aioduct_error_to_io(&body_eof).kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(
        aioduct_error_to_io(&goaway_err).kind(),
        io::ErrorKind::BrokenPipe
    );
    let raw_io_err = AioductError::from_io_ref(&io::Error::new(io::ErrorKind::TimedOut, "t"));
    assert_eq!(
        aioduct_error_to_io(&raw_io_err).kind(),
        io::ErrorKind::TimedOut
    );
    let other_err = AioductError::InvalidUrl("bad".to_owned());
    assert_eq!(aioduct_error_to_io(&other_err).kind(), io::ErrorKind::Other);

    // Debug formatting of H2SendOutcome (all 4 variants) and H2OpenedResponse.
    let req = || {
        Request::builder()
            .uri("https://example.com/")
            .body(Empty::<Bytes>::new())
            .unwrap()
    };
    let outcomes: [H2SendOutcome<Empty<Bytes>>; 5] = [
        H2SendOutcome::PreSubmitRejected {
            error: other_err.clone(),
            request: Box::new(req()),
        },
        H2SendOutcome::Recovered {
            error: other_err.clone(),
            request: Box::new(req()),
        },
        H2SendOutcome::ProvenUnprocessed(other_err.clone()),
        H2SendOutcome::StreamRejected(other_err.clone()),
        H2SendOutcome::Failed(other_err),
    ];
    for o in &outcomes {
        assert!(!format!("{o:?}").is_empty());
    }
    let opened = super::H2OpenedResponse {
        response: http::Response::new(()),
        body: super::H2RecvBody::empty(),
        upgrade: None,
    };
    assert!(format!("{opened:?}").contains("H2OpenedResponse"));
}

#[test]
fn upgrade_io_body_and_control_state_edge_cases() {
    use super::body::H2RecvBody;
    use super::state::StreamChannel;
    use super::upgrade::H2UpgradeIo;

    let mut cx = Context::from_waker(Waker::noop());

    // Empty H2RecvBody poll & size_hint.
    let mut empty_body = H2RecvBody::empty();
    assert_eq!(empty_body.size_hint().exact(), Some(0));
    assert!(Pin::new(&mut empty_body).poll_frame(&mut cx).is_ready());

    // H2Control edge transitions: release_recv_capacity(0), atomic Invalid connect protocol
    // termination, already-closed admission_closed() and already-decided wait_connect_protocol().
    let ctrl = Arc::new(H2Control::new(16_384, 16_384));
    ctrl.release_recv_capacity(1, 0, RecvReleaseSource::Consumed);
    FakeRuntime::enter(|rt| {
        ctrl.terminate_admission(
            TerminalErrorUpdate::Set(AioductError::HttpProtocol(
                HttpProtocolError::Http2Protocol {
                    scope: Http2ErrorScope::Connection,
                    reason_code: Reason::ProtocolError.code(),
                    message: "invalid connect protocol".to_owned(),
                },
            )),
            MonoTime::ZERO,
            None,
            Some(PeerConnectProtocolState::Invalid),
        );
        assert_eq!(ctrl.admission_phase(), AdmissionPhase::TransportClosing);
        rt.block_on(ctrl.admission_closed());
        assert_eq!(
            rt.block_on(ctrl.wait_connect_protocol()),
            PeerConnectProtocolState::Invalid
        );
        assert!(matches!(
            ctrl.rejection_error().http_protocol(),
            Some(HttpProtocolError::Http2Protocol {
                scope: Http2ErrorScope::Connection,
                reason_code: 1,
                ..
            })
        ));
    });

    // StreamChannel & H2UpgradeIo: partial reads into small ReadBuf, empty write,
    // double shutdown, write after shutdown, and error propagation across Read/Write/Flush/Shutdown.
    let ctrl2 = Arc::new(H2Control::new(16_384, 16_384));
    let ch = Arc::new(StreamChannel::new(1, Arc::clone(&ctrl2), None, false));
    assert!(ch.push_data(Bytes::from_static(b"0123456789"), false));
    let mut upg = H2UpgradeIo::new(Arc::clone(&ch));

    // Read 3 bytes from 10-byte chunk -> populates internal read_buf (7 left).
    let mut small = [0u8; 3];
    let mut rb = ReadBuf::new(&mut small);
    assert!(matches!(
        Pin::new(&mut upg).poll_read(&mut cx, rb.unfilled()),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb.filled(), b"012");

    // Read 3 bytes from read_buf (4 left -> advance branch).
    let mut small2 = [0u8; 3];
    let mut rb2 = ReadBuf::new(&mut small2);
    assert!(matches!(
        Pin::new(&mut upg).poll_read(&mut cx, rb2.unfilled()),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb2.filled(), b"345");

    // Read remaining 4 bytes from read_buf (drains read_buf completely).
    let mut rest = [0u8; 8];
    let mut rb3 = ReadBuf::new(&mut rest);
    assert!(matches!(
        Pin::new(&mut upg).poll_read(&mut cx, rb3.unfilled()),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb3.filled(), b"6789");

    // Empty write -> Ok(0); shutdown without driver flush -> Pending until driver flushes;
    // second shutdown after driver confirms flush -> Ok(()); write after shutdown -> BrokenPipe.
    assert!(matches!(
        Pin::new(&mut upg).poll_write(&mut cx, b""),
        Poll::Ready(Ok(0))
    ));
    assert!(Pin::new(&mut upg).poll_shutdown(&mut cx).is_pending());
    ch.on_driver_took_tunnel_write(1, 0, 0, TunnelFlushState::ShutdownFlushed);
    assert!(matches!(
        Pin::new(&mut upg).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut upg).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    match Pin::new(&mut upg).poll_write(&mut cx, b"nope") {
        Poll::Ready(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::BrokenPipe),
        other => panic!("expected BrokenPipe after shutdown, got {other:?}"),
    }

    // Fail channel -> read, write, flush, and shutdown all return Err.
    let fail_ch = Arc::new(StreamChannel::new(3, Arc::clone(&ctrl2), None, false));
    let mut fail_upg = H2UpgradeIo::new(Arc::clone(&fail_ch));
    fail_ch.fail(AioductError::HttpProtocol(
        HttpProtocolError::ConnectionClosed {
            message: "gone".to_owned(),
        },
    ));
    let mut buf = [0u8; 4];
    let mut rb4 = ReadBuf::new(&mut buf);
    assert!(matches!(
        Pin::new(&mut fail_upg).poll_read(&mut cx, rb4.unfilled()),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut fail_upg).poll_write(&mut cx, b"hi"),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut fail_upg).poll_flush(&mut cx),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut fail_upg).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));

    // Closed receiver ignores subsequent push_data / push_trailers; trailers/end wake waiting reader.
    let wake_ch = Arc::new(StreamChannel::new(5, Arc::clone(&ctrl2), None, false));
    assert!(wake_ch.poll_next_frame(&mut cx).is_pending());
    wake_ch.push_trailers(http::HeaderMap::new());
    assert!(matches!(
        wake_ch.poll_next_frame(&mut cx),
        Poll::Ready(Some(Ok(_)))
    ));
    let wake_ch2 = Arc::new(StreamChannel::new(7, Arc::clone(&ctrl2), None, false));
    assert!(wake_ch2.poll_next_frame(&mut cx).is_pending());
    wake_ch2.mark_recv_ended();
    assert!(matches!(
        wake_ch2.poll_next_frame(&mut cx),
        Poll::Ready(None)
    ));
    wake_ch2.close_recv_consumer(0);
    assert!(!wake_ch2.push_data(Bytes::from_static(b"late"), false));
    wake_ch2.push_trailers(http::HeaderMap::new());
}

#[test]
fn driver_preface_write_zero_cancel_upload_and_tunnel_close_edges() {
    use super::driver::{FixedH2Clock, FnNowH2Clock, H2Clock};
    use crate::h2_proto::settings::LocalSettings;

    // 1. FnNowH2Clock tracks the virtual clock across advances while sleep_until
    //    stays Pending; FixedH2Clock stays pinned across advances with Pending sleep.
    let mut cx = Context::from_waker(Waker::noop());
    FakeRuntime::enter(|rt| {
        let fn_clock = FnNowH2Clock::new(FakeRuntime::now);
        let pinned = MonoTime::ZERO.plus(Duration::from_secs(7));
        let fixed_clock = FixedH2Clock(pinned);
        assert_eq!(fn_clock.now(), MonoTime::ZERO);
        assert_eq!(fixed_clock.now(), pinned);

        rt.advance(Duration::from_secs(5));
        assert_eq!(fn_clock.now(), MonoTime::ZERO.plus(Duration::from_secs(5)));
        assert_eq!(fixed_clock.now(), pinned);

        let mut fn_sleep = fn_clock.sleep_until(fn_clock.now());
        assert!(Pin::new(&mut fn_sleep).poll(&mut cx).is_pending());
        let mut fixed_sleep = fixed_clock.sleep_until(pinned);
        assert!(Pin::new(&mut fixed_sleep).poll(&mut cx).is_pending());
    });

    // 2. flush_initial_preface: Pending once then Ok; WriteZero -> Err.
    struct FlakyWriteIo {
        pending_once: bool,
        return_zero: bool,
    }
    impl Read for FlakyWriteIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl Write for FlakyWriteIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.pending_once {
                self.pending_once = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if self.return_zero {
                return Poll::Ready(Ok(0));
            }
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    FakeRuntime::enter(|rt| {
        let (_conn, mut drv) = super::handshake_with_clock_instance::<_, _, Empty<Bytes>>(
            FnNowH2Clock::new(FakeRuntime::now),
            FlakyWriteIo {
                pending_once: true,
                return_zero: false,
            },
            LocalSettings::default(),
        );
        rt.block_on(drv.flush_initial_preface()).unwrap();

        let (_conn_z, mut drv_z) = super::handshake_with_clock_instance::<_, _, Empty<Bytes>>(
            FnNowH2Clock::new(FakeRuntime::now),
            FlakyWriteIo {
                pending_once: false,
                return_zero: true,
            },
            LocalSettings::default(),
        );
        let err = rt.block_on(drv_z.flush_initial_preface()).unwrap_err();
        assert!(matches!(
            err,
            AioductError::HttpProtocol(HttpProtocolError::Io {
                kind: io::ErrorKind::WriteZero,
                ..
            })
        ));
        // Polling an already-finished driver immediately returns Ready(()).
        assert!(Pin::new(&mut drv_z).poll(&mut cx).is_ready());

        // Polling a fresh WriteZero socket directly exercises `H2DriverCore::poll_write_outgoing`.
        let (conn_poll_z, mut drv_poll_z) = handshake_with_clock_instance::<_, _, Empty<Bytes>>(
            FnNowH2Clock::new(FakeRuntime::now),
            FlakyWriteIo {
                pending_once: false,
                return_zero: true,
            },
            LocalSettings::default(),
        );
        assert!(Pin::new(&mut drv_poll_z).poll(&mut cx).is_ready());
        assert!(matches!(
            conn_poll_z.control().rejection_error(),
            AioductError::HttpProtocol(HttpProtocolError::Io {
                kind: io::ErrorKind::WriteZero,
                ..
            })
        ));

        // 3. wait_preface_within: already Valid, already Invalid, and EOF before SETTINGS.
        let (io, peer) = mock_duplex();
        let (c, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);
        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        assert!(
            rt.block_on(
                c.control()
                    .wait_preface_within::<FakeRuntime>(Duration::from_secs(1))
            )
            .is_ok()
        );

        let (io_inv, peer_inv) = mock_duplex();
        let (c_inv, driver_inv) = handshake::<FakeRuntime, _, Empty<Bytes>>(io_inv, None);
        FakeRuntime::spawn_send(driver_inv);
        peer_inv.push_bytes(b"HTTP/1.1 200 OK\r\n\r\n");
        rt.run_until_stalled();
        assert!(
            rt.block_on(
                c_inv
                    .control()
                    .wait_preface_within::<FakeRuntime>(Duration::from_secs(1))
            )
            .is_err()
        );

        let (io_eof, peer_eof) = mock_duplex();
        let (c_eof, driver_eof) = handshake::<FakeRuntime, _, Empty<Bytes>>(io_eof, None);
        FakeRuntime::spawn_send(driver_eof);
        peer_eof.close_eof();
        assert!(
            rt.block_on(
                c_eof
                    .control()
                    .wait_preface_within::<FakeRuntime>(Duration::from_secs(1))
            )
            .is_err()
        );

        // 4. InvalidRequest (missing :scheme), dropped PendingH2Response before headers,
        //    dropped H2RecvBody before DATA, and driver drop waking waiting caller.
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);
        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        // Missing :scheme on HTTP/2 request -> OpenStreamRejection::InvalidRequest.
        let bad_req = Request::builder()
            .method(Method::GET)
            .uri("/no-scheme")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let res = rt.block_on(conn.send_request(bad_req));
        assert!(matches!(
            res,
            Err(H2SendOutcome::StreamRejected(AioductError::InvalidUrl(_)))
        ));

        // Drop response future after opening stream -> response headers hit !delivered branch.
        let ok_req = || {
            Request::builder()
                .method(Method::GET)
                .uri("https://example.com/ok")
                .version(Version::HTTP_2)
                .body(Empty::new())
                .unwrap()
        };
        let mut drop_fut = Box::pin(conn.send_request(ok_req()));
        assert!(rt.poll_until_stalled(drop_fut.as_mut()).is_pending());
        drop(drop_fut);
        peer.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], true));
        rt.run_until_stalled();

        // Drop H2RecvBody before server DATA arrives -> !accepted branch releases window.
        let mut fut2 = pin!(conn.send_request(ok_req()));
        assert!(rt.poll_until_stalled(fut2.as_mut()).is_pending());
        peer.push_bytes(&response_headers_wire(3, StatusCode::OK, &[], false));
        let opened2 = match rt.poll_until_stalled(fut2.as_mut()) {
            Poll::Ready(Ok(v)) => v,
            other => panic!("expected ok, got {other:?}"),
        };
        drop(opened2.body);
        peer.push_bytes(&data_wire(3, b"unread-data", true));
        rt.run_until_stalled();

        // 5. Upload body edges: empty chunk -> valid chunk -> None (no end_stream hint),
        //    invalid request trailers, and upload error AFTER response headers delivered.
        type FrameStep = Poll<Option<Result<Frame<Bytes>, AioductError>>>;
        struct ScriptedBody {
            steps: VecDeque<FrameStep>,
        }
        impl Body for ScriptedBody {
            type Data = Bytes;
            type Error = AioductError;
            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                self.steps.pop_front().unwrap_or(Poll::Pending)
            }
        }

        let (io_u, peer_u) = mock_duplex();
        let (conn_u, drv_u) = handshake::<FakeRuntime, _, ScriptedBody>(io_u, None);
        FakeRuntime::spawn_send(drv_u);
        peer_u.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        // 5a. Empty data chunk followed by None -> sends empty END_STREAM DATA.
        let b1 = ScriptedBody {
            steps: VecDeque::from([
                Poll::Ready(Some(Ok(Frame::data(Bytes::new())))),
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"hi"))))),
                Poll::Ready(None),
            ]),
        };
        let req1 = Request::builder()
            .method(Method::POST)
            .uri("https://example.com/u1")
            .version(Version::HTTP_2)
            .body(b1)
            .unwrap();
        let mut f_u1 = pin!(conn_u.send_request(req1));
        assert!(rt.poll_until_stalled(f_u1.as_mut()).is_pending());
        peer_u.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], true));
        assert!(matches!(
            rt.poll_until_stalled(f_u1.as_mut()),
            Poll::Ready(Ok(_))
        ));

        // 5b. Forbidden request trailer (`connection: close`) -> fail_stream_from_upload_error.
        let mut bad_tr = http::HeaderMap::new();
        bad_tr.insert("connection", HeaderValue::from_static("close"));
        let b2 = ScriptedBody {
            steps: VecDeque::from([Poll::Ready(Some(Ok(Frame::trailers(bad_tr))))]),
        };
        let req2 = Request::builder()
            .method(Method::POST)
            .uri("https://example.com/u2")
            .version(Version::HTTP_2)
            .body(b2)
            .unwrap();
        assert!(matches!(
            rt.block_on(conn_u.send_request(req2)),
            Err(H2SendOutcome::StreamRejected(_))
        ));

        // 5c. Upload error arriving AFTER response headers delivered -> fails response body channel.
        let trigger_err = Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct GatedErrBody {
            trigger: Arc<std::sync::atomic::AtomicBool>,
            fired: bool,
        }
        impl Body for GatedErrBody {
            type Data = Bytes;
            type Error = AioductError;
            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                if !self.fired && self.trigger.load(std::sync::atomic::Ordering::SeqCst) {
                    self.fired = true;
                    return Poll::Ready(Some(Err(AioductError::InvalidUrl(
                        "body-boom".to_owned(),
                    ))));
                }
                Poll::Pending
            }
        }

        let (io_u3, peer_u3) = mock_duplex();
        let (conn_u3, drv_u3) = handshake::<FakeRuntime, _, GatedErrBody>(io_u3, None);
        FakeRuntime::spawn_send(drv_u3);
        peer_u3.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let req3 = Request::builder()
            .method(Method::POST)
            .uri("https://example.com/u3")
            .version(Version::HTTP_2)
            .body(GatedErrBody {
                trigger: Arc::clone(&trigger_err),
                fired: false,
            })
            .unwrap();
        let mut f_u3 = pin!(conn_u3.send_request(req3));
        assert!(rt.poll_until_stalled(f_u3.as_mut()).is_pending());
        peer_u3.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], false));
        let opened3 = match rt.poll_until_stalled(f_u3.as_mut()) {
            Poll::Ready(Ok(v)) => v,
            other => panic!("expected opened3, got {other:?}"),
        };
        // Trigger the upload body error now that response headers are already delivered.
        trigger_err.store(true, std::sync::atomic::Ordering::SeqCst);
        peer_u3.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        assert!(rt.block_on(opened3.body.collect()).is_err());

        // 6. Tunnel closing both sides prunes closed tunnel cleanly.
        let (io_t, peer_t) = mock_duplex();
        let (conn_t, drv_t) = handshake::<FakeRuntime, _, Empty<Bytes>>(io_t, None);
        FakeRuntime::spawn_send(drv_t);
        peer_t.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let treq = Request::builder()
            .method(Method::CONNECT)
            .uri("t.example:443")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut tfut = pin!(conn_t.send_request(treq));
        assert!(rt.poll_until_stalled(tfut.as_mut()).is_pending());
        peer_t.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], false));
        let topened = match rt.poll_until_stalled(tfut.as_mut()) {
            Poll::Ready(Ok(v)) => v,
            other => panic!("expected tunnel, got {other:?}"),
        };
        let mut tun = topened.upgrade.unwrap();
        peer_t.push_bytes(&data_wire(1, b"", true));
        rt.run_until_stalled();
        let mut tun_shutdown = pin!(std::future::poll_fn(|cx| {
            Pin::new(&mut tun).poll_shutdown(cx)
        }));
        assert!(matches!(
            rt.poll_until_stalled(tun_shutdown.as_mut()),
            Poll::Ready(Ok(()))
        ));

        // 7. Dropping unspawned driver cancels PendingH2Response cleanly.
        let (io_d, _peer_d) = mock_duplex();
        let (conn_d, drv_d) = handshake::<FakeRuntime, _, Empty<Bytes>>(io_d, None);
        let mut pending = pin!(conn_d.send_request(ok_req()));
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        drop(drv_d);
        assert!(matches!(
            pending.as_mut().poll(&mut cx),
            Poll::Ready(Err(H2SendOutcome::Failed(_)))
        ));
    });
}

#[test]
fn control_preface_goaway_and_post_finish_metrics_edge_cases() {
    FakeRuntime::enter(|rt| {
        let clock = MonoClock::for_runtime::<FakeRuntime>();
        let now = clock.now();

        // 1. Remote GOAWAY without terminal_error produces Http2GoAway rejection_error.
        let ctrl_goaway = H2Control::with_clock(16_384, 16_384, clock);
        ctrl_goaway.mark_goaway(
            RemoteGoAwayInfo {
                last_stream_id: 3,
                error_code: Reason::NoError.code(),
            },
            now,
        );
        let err = ctrl_goaway.rejection_error();
        assert!(matches!(
            err.http_protocol(),
            Some(HttpProtocolError::Http2GoAway {
                origin: PeerOrigin::Remote,
                reason_code: 0,
                last_stream_id: 3,
                ..
            })
        ));
        assert!(
            rt.block_on(ctrl_goaway.wait_preface_for_reuse())
                .unwrap_err()
                .http_protocol()
                .is_some_and(HttpProtocolError::is_remote_h2_goaway)
        );

        // 2. PrefaceState::Invalid on still-open control rejects reuse cleanly,
        //    and already-decided control resolves wait_preface_within immediately.
        let ctrl_inv = H2Control::with_clock(16_384, 16_384, clock);
        ctrl_inv.set_preface(PrefaceState::Invalid {
            reason: Reason::ProtocolError,
            observed_at: now,
            message: "bad preface",
        });
        assert!(matches!(
            rt.block_on(ctrl_inv.wait_preface_for_reuse())
                .unwrap_err()
                .http_protocol(),
            Some(HttpProtocolError::Http2Protocol {
                scope: Http2ErrorScope::Connection,
                reason_code: 1,
                ..
            })
        ));
        assert!(matches!(
            rt.block_on(ctrl_inv.wait_preface_within::<FakeRuntime>(Duration::from_millis(200)))
                .unwrap_err()
                .http_protocol(),
            Some(HttpProtocolError::Http2Protocol {
                scope: Http2ErrorScope::Connection,
                reason_code: 1,
                ..
            })
        ));

        // 3. attach_metrics_or_take_natural_close covers every admission phase cleanly.
        let obs = RecordingConnObserver::default();
        let metrics = make_metrics(&obs);

        // Open -> attaches metrics.
        let ctrl_open = H2Control::new(16_384, 16_384);
        assert!(matches!(
            ctrl_open.attach_metrics_or_take_natural_close(Arc::clone(&metrics)),
            MetricsAttachOutcome::AttachedOpen
        ));

        // GoAway(NO_ERROR) -> EmitClosed(None).
        assert!(matches!(
            ctrl_goaway.attach_metrics_or_take_natural_close(Arc::clone(&metrics)),
            MetricsAttachOutcome::EmitClosed(None)
        ));

        // GoAway(ENHANCE_YOUR_CALM) -> EmitClosed(Some(Http2GoAway)).
        let ctrl_goaway_err = H2Control::new(16_384, 16_384);
        ctrl_goaway_err.mark_goaway(
            RemoteGoAwayInfo {
                last_stream_id: 0,
                error_code: Reason::EnhanceYourCalm.code(),
            },
            now,
        );
        assert!(matches!(
            ctrl_goaway_err.attach_metrics_or_take_natural_close(Arc::clone(&metrics)),
            MetricsAttachOutcome::EmitClosed(Some(ref e))
                if e.http_protocol().is_some_and(HttpProtocolError::is_remote_h2_goaway)
        ));

        // TransportClosing -> EmitClosed(terminal_error).
        let ctrl_closing = H2Control::new(16_384, 16_384);
        ctrl_closing.mark_transport_closing(
            Some(AioductError::HttpProtocol(HttpProtocolError::Io {
                kind: io::ErrorKind::BrokenPipe,
                os_code: None,
                message: "closing".to_owned(),
            })),
            now,
        );
        assert!(matches!(
            ctrl_closing.attach_metrics_or_take_natural_close(Arc::clone(&metrics)),
            MetricsAttachOutcome::EmitClosed(Some(ref e))
                if e.http_protocol().and_then(HttpProtocolError::io_kind)
                    == Some(io::ErrorKind::BrokenPipe)
        ));

        // LocalShutdown -> AlreadyCancelled.
        let ctrl_local = H2Control::new(16_384, 16_384);
        ctrl_local.request_graceful_shutdown();
        assert!(matches!(
            ctrl_local.attach_metrics_or_take_natural_close(Arc::clone(&metrics)),
            MetricsAttachOutcome::AlreadyCancelled
        ));

        // DriverFinished(Natural) -> emits once, then AlreadyCancelled.
        let ctrl_nat = H2Control::new(16_384, 16_384);
        assert!(
            ctrl_nat
                .finish_driver(None, now, DriverExit::Natural)
                .0
                .is_none()
        );
        assert!(matches!(
            ctrl_nat.attach_metrics_or_take_natural_close(Arc::clone(&metrics)),
            MetricsAttachOutcome::EmitClosed(None)
        ));
        assert!(matches!(
            ctrl_nat.attach_metrics_or_take_natural_close(Arc::clone(&metrics)),
            MetricsAttachOutcome::AlreadyCancelled
        ));

        // DriverFinished(Cancelled) -> AlreadyCancelled.
        let ctrl_cancel = H2Control::new(16_384, 16_384);
        assert!(
            ctrl_cancel
                .finish_driver(None, now, DriverExit::Cancelled)
                .0
                .is_none()
        );
        assert!(matches!(
            ctrl_cancel.attach_metrics_or_take_natural_close(metrics),
            MetricsAttachOutcome::AlreadyCancelled
        ));

        // 4. Write BrokenPipe followed by buffered peer GOAWAY(ENHANCE_YOUR_CALM)
        //    reports identical Http2GoAway in both attached observe_closed() and
        //    delayed attach_metrics_or_take_natural_close().
        for attach_early in [true, false] {
            let obs_pair = RecordingConnObserver::default();
            let (io, peer) = mock_duplex();
            let (conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
            if attach_early {
                driver.set_metrics(make_metrics(&obs_pair));
            }
            FakeRuntime::spawn_send(driver);
            peer.push_bytes(&settings_wire(&[]));
            rt.run_until_stalled();

            // Inject write failure on PING ACK while peer simultaneously buffers
            // PING + GOAWAY(ENHANCE_YOUR_CALM) so driver sees write error AND GOAWAY.
            peer.inject_write_error(io::ErrorKind::BrokenPipe);
            let mut frames = Vec::new();
            frames.extend_from_slice(&[0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
            frames.extend_from_slice(&goaway_wire(0, Reason::EnhanceYourCalm));
            peer.push_bytes(&frames);
            rt.run_until_stalled();

            let observed = if attach_early {
                let closed = obs_pair.closed.lock().unwrap();
                assert_eq!(closed.len(), 1);
                closed[0].clone()
            } else {
                match conn
                    .control()
                    .attach_metrics_or_take_natural_close(make_metrics(&obs_pair))
                {
                    MetricsAttachOutcome::EmitClosed(err) => err,
                    other => panic!("expected EmitClosed, got {other:?}"),
                }
            };
            assert!(
                observed
                    .as_ref()
                    .and_then(AioductError::http_protocol)
                    .is_some_and(HttpProtocolError::is_remote_h2_goaway),
                "attach_early={attach_early}: expected Http2GoAway, got {observed:?}"
            );
            drop(conn);
        }
    });
}

#[test]
fn finish_driver_cancels_keep_alive_timer_on_natural_exit() {
    FakeRuntime::enter(|rt| {
        let cfg = Http2Config::new()
            .keep_alive_interval(Some(Duration::from_secs(5)))
            .keep_alive_timeout(Duration::from_secs(2))
            .keep_alive_while_idle(true);
        let (io, peer) = mock_duplex();
        let (conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, Some(&cfg));

        peer.push_bytes(&settings_wire(&[]));
        assert!(rt.poll_until_stalled(Pin::new(&mut driver)).is_pending());
        assert_eq!(rt.pending_timers(), 1);

        peer.close_eof();
        assert!(rt.poll_until_stalled(Pin::new(&mut driver)).is_ready());
        assert_eq!(
            rt.pending_timers(),
            0,
            "keep-alive timer must be dropped immediately when driver completes naturally"
        );
        drop(conn);
        drop(driver);
    });
}

#[test]
fn tunnel_flush_and_shutdown_wait_for_socket_flush_and_avoid_cancel_race() {
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        // Open a CONNECT tunnel.
        let req = Request::builder()
            .method(Method::CONNECT)
            .uri("https://tunnel.example:443")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut send_fut = pin!(conn.send_request(req));
        assert!(rt.poll_until_stalled(send_fut.as_mut()).is_pending());
        peer.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], false));
        let opened = match rt.poll_until_stalled(send_fut.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected CONNECT 200 OK, got {other:?}"),
        };
        let mut tunnel = opened.upgrade.expect("CONNECT 200 yields upgrade io");
        let _ = peer.take_client_bytes();

        // Pause socket writes: write buffers cleanly, poll_flush stays Pending.
        peer.set_pause_writes(true);
        let written = rt
            .block_on(poll_fn(|cx| {
                Pin::new(&mut tunnel).poll_write(cx, b"hello tunnel")
            }))
            .unwrap();
        assert_eq!(written, 12);

        let mut flush_fut = Box::pin(poll_fn(|cx| Pin::new(&mut tunnel).poll_flush(cx)));
        assert!(
            rt.poll_until_stalled(flush_fut.as_mut()).is_pending(),
            "poll_flush must wait while socket writes are paused"
        );

        // Allow socket writes, but pause socket poll_flush: tunnel poll_flush must still wait.
        peer.set_pause_flush(true);
        peer.set_pause_writes(false);
        assert!(
            rt.poll_until_stalled(flush_fut.as_mut()).is_pending(),
            "poll_flush must wait until socket poll_flush succeeds"
        );

        peer.set_pause_flush(false);
        assert!(matches!(
            rt.poll_until_stalled(flush_fut.as_mut()),
            Poll::Ready(Ok(()))
        ));
        drop(flush_fut);
        let frames = parse_client_frames(&peer.take_client_bytes());
        assert!(
            frames.iter().any(|(hdr, payload)| {
                hdr.frame_type == 0x00 && hdr.stream_id == 1 && payload == b"hello tunnel"
            }),
            "flushed tunnel payload must appear on wire: {frames:?}"
        );

        // Write tail payload and pause flush; poll_shutdown must wait until END_STREAM flushes.
        let n_tail = rt
            .block_on(poll_fn(|cx| Pin::new(&mut tunnel).poll_write(cx, b"tail")))
            .unwrap();
        assert_eq!(n_tail, 4);
        peer.set_pause_flush(true);
        let mut shut_fut = Box::pin(poll_fn(|cx| Pin::new(&mut tunnel).poll_shutdown(cx)));
        assert!(
            rt.poll_until_stalled(shut_fut.as_mut()).is_pending(),
            "poll_shutdown must wait until tail DATA + END_STREAM flush"
        );
        peer.set_pause_flush(false);
        assert!(matches!(
            rt.poll_until_stalled(shut_fut.as_mut()),
            Poll::Ready(Ok(()))
        ));
        drop(shut_fut);

        // Peer finishes its half; client drains to EOF and drops tunnel -> zero RST_STREAM.
        peer.push_bytes(&data_wire(1, b"bye", true));
        let mut buf = [0u8; 16];
        let mut read_buf = ReadBuf::new(&mut buf);
        rt.block_on(poll_fn(|cx| {
            Pin::new(&mut tunnel).poll_read(cx, read_buf.unfilled())
        }))
        .unwrap();
        assert_eq!(read_buf.filled(), b"bye");
        let mut eof_buf = [0u8; 8];
        let mut eof_read = ReadBuf::new(&mut eof_buf);
        rt.block_on(poll_fn(|cx| {
            Pin::new(&mut tunnel).poll_read(cx, eof_read.unfilled())
        }))
        .unwrap();
        assert!(eof_read.filled().is_empty());
        drop(tunnel);
        rt.run_until_stalled();

        let tail_frames = parse_client_frames(&peer.take_client_bytes());
        assert!(
            tail_frames.iter().any(|(hdr, _)| hdr.frame_type == 0x00
                && hdr.stream_id == 1
                && (hdr.flags & 0x1) != 0),
            "shutdown must emit DATA(END_STREAM): {tail_frames:?}"
        );
        assert!(
            !tail_frames.iter().any(|(hdr, _)| hdr.frame_type == 0x03),
            "cleanly shut down + drained tunnel must not emit RST_STREAM(CANCEL): {tail_frames:?}"
        );

        // Error case: peer RST_STREAM wakes a pending poll_shutdown with an error instead of hanging.
        let req2 = Request::builder()
            .method(Method::CONNECT)
            .uri("https://tunnel2.example:443")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut send_fut2 = pin!(conn.send_request(req2));
        assert!(rt.poll_until_stalled(send_fut2.as_mut()).is_pending());
        peer.push_bytes(&response_headers_wire(3, StatusCode::OK, &[], false));
        let mut tunnel2 = match rt.poll_until_stalled(send_fut2.as_mut()) {
            Poll::Ready(Ok(o)) => o.upgrade.expect("CONNECT 200 yields upgrade"),
            other => panic!("expected CONNECT 200 OK, got {other:?}"),
        };
        peer.set_pause_writes(true);
        let _ = rt
            .block_on(poll_fn(|cx| Pin::new(&mut tunnel2).poll_write(cx, b"x")))
            .unwrap();
        let mut shut_fut2 = Box::pin(poll_fn(|cx| Pin::new(&mut tunnel2).poll_shutdown(cx)));
        assert!(rt.poll_until_stalled(shut_fut2.as_mut()).is_pending());
        peer.push_bytes(&rst_wire(3, Reason::Cancel));
        assert!(matches!(
            rt.poll_until_stalled(shut_fut2.as_mut()),
            Poll::Ready(Err(_))
        ));
        drop(shut_fut2);
        drop(tunnel2);
        drop(conn);
    });
}

#[test]
fn blackhole_terminal_exits_immediately_and_local_goaway_flush_is_bounded() {
    FakeRuntime::enter(|rt| {
        // 1. KeepAliveTimeout exits immediately even with paused socket writes & non-empty out_buf.
        let cfg = Http2Config::new()
            .keep_alive_interval(Some(Duration::from_secs(5)))
            .keep_alive_timeout(Duration::from_secs(2))
            .keep_alive_while_idle(true);
        let (io, peer) = mock_duplex();
        let (_conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, Some(&cfg));
        let mut driver = Box::pin(driver);
        peer.push_bytes(&settings_wire(&[]));
        assert!(rt.poll_until_stalled(driver.as_mut()).is_pending());

        peer.set_pause_writes(true);
        rt.advance(Duration::from_secs(5));
        assert!(rt.poll_until_stalled(driver.as_mut()).is_pending());
        rt.advance(Duration::from_secs(2));
        assert!(
            rt.poll_until_stalled(driver.as_mut()).is_ready(),
            "KeepAliveTimeout must exit immediately even when out_buf cannot flush"
        );
        assert_eq!(rt.pending_timers(), 0);
        drop(driver);

        // 2. PeerEof exits immediately even when outgoing request bytes are stuck in out_buf.
        let (io2, peer2) = mock_duplex();
        let (conn2, driver2) = handshake::<FakeRuntime, _, Empty<Bytes>>(io2, None);
        let mut driver2 = Box::pin(driver2);
        peer2.push_bytes(&settings_wire(&[]));
        assert!(rt.poll_until_stalled(driver2.as_mut()).is_pending());
        peer2.set_pause_writes(true);
        let req2 = Request::builder()
            .method(Method::GET)
            .uri("https://example.com/eof-blackhole")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut send2 = Box::pin(conn2.send_request(req2));
        assert!(rt.poll_until_stalled(send2.as_mut()).is_pending());
        assert!(rt.poll_until_stalled(driver2.as_mut()).is_pending());
        peer2.close_eof();
        assert!(
            rt.poll_until_stalled(driver2.as_mut()).is_ready(),
            "PeerEof must exit immediately without waiting for paused out_buf"
        );
        assert!(rt.poll_until_stalled(send2.as_mut()).is_ready());
        drop(send2);
        drop(conn2);
        drop(driver2);

        // 3. Fatal RemoteGoAway exits immediately even when socket poll_flush is paused.
        let (io3, peer3) = mock_duplex();
        let (_conn3, driver3) = handshake::<FakeRuntime, _, Empty<Bytes>>(io3, None);
        let mut driver3 = Box::pin(driver3);
        peer3.push_bytes(&settings_wire(&[]));
        assert!(rt.poll_until_stalled(driver3.as_mut()).is_pending());
        peer3.set_pause_flush(true);
        peer3.push_bytes(&goaway_wire(0, Reason::EnhanceYourCalm));
        assert!(
            rt.poll_until_stalled(driver3.as_mut()).is_ready(),
            "fatal RemoteGoAway must exit immediately despite paused flush"
        );
        drop(driver3);

        // 4. Local graceful shutdown bounds flush wait with TERMINAL_FLUSH_TIMEOUT (2s).
        let (io4, peer4) = mock_duplex();
        let (conn4, driver4) = handshake::<FakeRuntime, _, Empty<Bytes>>(io4, None);
        let mut driver4 = Box::pin(driver4);
        peer4.push_bytes(&settings_wire(&[]));
        assert!(rt.poll_until_stalled(driver4.as_mut()).is_pending());
        peer4.set_pause_writes(true);
        drop(conn4);
        assert!(
            rt.poll_until_stalled(driver4.as_mut()).is_pending(),
            "local GOAWAY flush should wait briefly before timing out"
        );
        assert_eq!(rt.pending_timers(), 1);
        rt.advance(Duration::from_secs(1));
        assert!(rt.poll_until_stalled(driver4.as_mut()).is_pending());
        rt.advance(Duration::from_secs(1));
        assert!(
            rt.poll_until_stalled(driver4.as_mut()).is_ready(),
            "local GOAWAY flush must exit after 2s terminal flush timeout"
        );
        assert_eq!(rt.pending_timers(), 0);
        drop(driver4);

        // 5. Clean idle peer EOF exits immediately despite paused socket writes,
        //    even under FnNowH2Clock where `sleep_until` never fires.
        let (io5, peer5) = mock_duplex();
        let (_conn5, driver5) = super::handshake_with_clock_instance::<_, _, Empty<Bytes>>(
            super::FnNowH2Clock::new(FakeRuntime::now),
            io5,
            crate::h2_proto::settings::LocalSettings::default(),
        );
        let mut driver5 = Box::pin(driver5);
        peer5.push_bytes(&settings_wire(&[]));
        assert!(rt.poll_until_stalled(driver5.as_mut()).is_pending());
        peer5.set_pause_writes(true);
        // Push an unsolicited PING so out_buf has an unflushed PING ACK, then clean FIN.
        peer5.push_bytes(&[0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
        peer5.close_eof();
        assert!(
            rt.poll_until_stalled(driver5.as_mut()).is_ready(),
            "clean peer EOF must exit immediately without blocking on paused out_buf"
        );
        drop(driver5);
    });
}

#[test]
fn retained_upload_data_waits_for_socket_flush_not_only_write() {
    struct TrackedChunk {
        bytes: Bytes,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for TrackedChunk {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    impl Buf for TrackedChunk {
        fn remaining(&self) -> usize {
            self.bytes.len()
        }
        fn chunk(&self) -> &[u8] {
            &self.bytes
        }
        fn advance(&mut self, cnt: usize) {
            self.bytes.advance(cnt);
        }
        fn copy_to_bytes(&mut self, len: usize) -> Bytes {
            self.bytes.split_to(len)
        }
    }

    struct SingleTrackedBody {
        chunk: Option<TrackedChunk>,
    }

    impl Body for SingleTrackedBody {
        type Data = TrackedChunk;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<TrackedChunk>, AioductError>>> {
            Poll::Ready(self.chunk.take().map(|c| Ok(Frame::data(c))))
        }

        fn is_end_stream(&self) -> bool {
            self.chunk.is_none()
        }
    }

    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, SingleTrackedBody>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        // Pause ONLY poll_flush (poll_write succeeds and empties out_buf).
        peer.set_pause_flush(true);
        let dropped = Arc::new(AtomicBool::new(false));
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://example.com/flush-retained")
            .version(Version::HTTP_2)
            .body(SingleTrackedBody {
                chunk: Some(TrackedChunk {
                    bytes: Bytes::from_static(b"wait-for-tls-flush"),
                    dropped: Arc::clone(&dropped),
                }),
            })
            .unwrap();
        let mut fut = pin!(conn.send_request(req));
        assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
        // Even after early 200 OK END_STREAM, upload data stays retained until poll_flush finishes.
        peer.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], true));
        let opened = match rt.poll_until_stalled(fut.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected early 200 OK, got {other:?}"),
        };
        assert_eq!(opened.response.status(), StatusCode::OK);
        assert!(
            !dropped.load(Ordering::Acquire),
            "retained upload chunk must stay alive while socket poll_flush is still pending"
        );

        peer.set_pause_flush(false);
        rt.run_until_stalled();
        assert!(
            dropped.load(Ordering::Acquire),
            "retained upload chunk must drop once socket poll_flush completes"
        );
    });
}

#[test]
fn poll_uploads_caps_empty_data_frames_per_pass_and_honors_small_send_buf() {
    struct EmptyFramesBody {
        remaining: usize,
        polls: Arc<AtomicUsize>,
    }

    impl Body for EmptyFramesBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
            self.polls.fetch_add(1, Ordering::AcqRel);
            if self.remaining > 0 {
                self.remaining -= 1;
                Poll::Ready(Some(Ok(Frame::data(Bytes::new()))))
            } else {
                Poll::Ready(None)
            }
        }
    }

    FakeRuntime::enter(|rt| {
        // 1. Single driver poll must not spin indefinitely on empty Frame::data chunks.
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, EmptyFramesBody>(io, None);
        let mut driver = pin!(driver);
        peer.push_bytes(&settings_wire(&[]));
        assert!(rt.poll_until_stalled(driver.as_mut()).is_pending());

        let polls = Arc::new(AtomicUsize::new(0));
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://example.com/empty-frames")
            .version(Version::HTTP_2)
            .body(EmptyFramesBody {
                remaining: 1000,
                polls: Arc::clone(&polls),
            })
            .unwrap();
        let mut send_fut = pin!(conn.send_request(req));
        let mut noop_cx = Context::from_waker(Waker::noop());
        assert!(send_fut.as_mut().poll(&mut noop_cx).is_pending());

        // One single poll of driver executes at most MAX_DRIVER_PASSES (32) *
        // MAX_UPLOAD_FRAMES_PER_PASS (16) = 512 frames and yields cleanly.
        assert!(driver.as_mut().poll(&mut noop_cx).is_pending());
        let after_one_poll = polls.load(Ordering::Acquire);
        assert!(
            after_one_poll > 0 && after_one_poll <= 512,
            "single driver poll must bound empty upload frames instead of spinning all 1000: {after_one_poll}"
        );

        // Subsequent polls drain all remaining empty frames cleanly and send END_STREAM.
        assert!(rt.poll_until_stalled(driver.as_mut()).is_pending());
        assert_eq!(polls.load(Ordering::Acquire), 1001);
        peer.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], true));
        assert!(rt.poll_until_stalled(driver.as_mut()).is_pending());
        assert!(matches!(
            rt.poll_until_stalled(send_fut.as_mut()),
            Poll::Ready(Ok(_))
        ));

        // 2. Small max_send_buf_size limits out_buf_data_high_water instead of buffering 64 KiB,
        //    and H2Control shares the exact same lower bound (>= 1) without clamping to 16 KiB.
        assert_eq!(H2Control::new(0, 0).max_send_buf_size(), 1);
        assert_eq!(H2Control::new(0, 0).recv_release_batch(), 1);
        assert_eq!(H2Control::new(1, 1).max_send_buf_size(), 1);
        assert_eq!(H2Control::new(4_096, 4_096).max_send_buf_size(), 4_096);
        let local = crate::h2_proto::settings::LocalSettings {
            max_send_buf_size: 1024,
            ..Default::default()
        };
        let mut proto = crate::h2_proto::client::ClientConnection::new(local, MonoTime::ZERO);
        assert_eq!(proto.out_buf_data_high_water(), 1024);
        proto.advance_outgoing(proto.outgoing_bytes().len());
        let req_head = http::Request::builder()
            .method(Method::POST)
            .uri("https://example.com/small-buf")
            .version(Version::HTTP_2)
            .body(())
            .unwrap();
        let sid = proto
            .open_stream(&req_head, false, None, MonoTime::ZERO)
            .unwrap();
        // Queue 4 KiB while out_buf is not drained: flush_outgoing_data must stop
        // once out_buf reaches 1024 bytes rather than draining all 4 KiB into out_buf.
        proto.send_data(sid, Bytes::from(vec![b'a'; 1024]), false);
        proto.send_data(sid, Bytes::from(vec![b'b'; 1024]), false);
        proto.send_data(sid, Bytes::from(vec![b'c'; 1024]), false);
        proto.send_data(sid, Bytes::from(vec![b'd'; 1024]), true);
        assert!(
            proto.outgoing_bytes().len() < 2048,
            "small max_send_buf_size must bound out_buf growth, got {}",
            proto.outgoing_bytes().len()
        );
    });
}

#[test]
fn completed_response_survives_upload_error_and_tunnel_read_eof_isolates_write_error() {
    struct ControllableErrorBody {
        fail: Arc<FastMutex<Option<Option<AioductError>>>>,
        waker: Arc<FastMutex<Option<Waker>>>,
    }

    impl Body for ControllableErrorBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
            if let Some(opt_err) = self.fail.lock().take() {
                return match opt_err {
                    Some(err) => Poll::Ready(Some(Err(err))),
                    None => Poll::Ready(None),
                };
            }
            *self.waker.lock() = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    FakeRuntime::enter(|rt| {
        // 1. Early complete response with unread bytes survives concurrent upload error + EOF.
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, ControllableErrorBody>(io, None);
        FakeRuntime::spawn_send(driver);
        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        let fail = Arc::new(FastMutex::new(None));
        let waker: Arc<FastMutex<Option<Waker>>> = Arc::new(FastMutex::new(None));
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://example.com/early-complete")
            .version(Version::HTTP_2)
            .body(ControllableErrorBody {
                fail: Arc::clone(&fail),
                waker: Arc::clone(&waker),
            })
            .unwrap();
        let mut send_fut = pin!(conn.send_request(req));
        assert!(rt.poll_until_stalled(send_fut.as_mut()).is_pending());

        // Peer delivers full response headers + DATA(END_STREAM) before client reads body.
        peer.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], false));
        peer.push_bytes(&data_wire(1, b"early-complete-payload", true));
        let opened = match rt.poll_until_stalled(send_fut.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected early 200 OK, got {other:?}"),
        };

        // Fail the upload body AND close the transport before caller reads any response chunk!
        *fail.lock() = Some(Some(AioductError::InvalidUrl("upload boom".to_owned())));
        if let Some(w) = waker.lock().take() {
            w.wake();
        }
        rt.run_until_stalled();
        peer.close_eof();
        rt.run_until_stalled();

        // Caller must still receive the complete unread response cleanly without any trailing error.
        let body = rt.block_on(opened.body.collect()).unwrap().to_bytes();
        assert_eq!(&body[..], b"early-complete-payload");

        // 2. Tunnel with remote END_STREAM + unread bytes preserves read half while failing write half.
        let (io2, peer2) = mock_duplex();
        let (conn2, driver2) = handshake::<FakeRuntime, _, Empty<Bytes>>(io2, None);
        FakeRuntime::spawn_send(driver2);
        peer2.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        let creq = Request::builder()
            .method(Method::CONNECT)
            .uri("https://tunnel-eof.example:443")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut csend = pin!(conn2.send_request(creq));
        assert!(rt.poll_until_stalled(csend.as_mut()).is_pending());
        peer2.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], false));
        let mut tunnel = match rt.poll_until_stalled(csend.as_mut()) {
            Poll::Ready(Ok(o)) => o.upgrade.expect("CONNECT 200 yields upgrade"),
            other => panic!("expected CONNECT 200, got {other:?}"),
        };

        // Peer sends DATA(END_STREAM) and then resets the stream before client reads.
        peer2.push_bytes(&data_wire(1, b"final-read", true));
        peer2.push_bytes(&rst_wire(1, Reason::InternalError));
        rt.run_until_stalled();

        // Read half must still deliver buffered bytes + clean EOF.
        let mut buf = [0u8; 32];
        let mut rbuf = ReadBuf::new(&mut buf);
        rt.block_on(poll_fn(|cx| {
            Pin::new(&mut tunnel).poll_read(cx, rbuf.unfilled())
        }))
        .unwrap();
        assert_eq!(rbuf.filled(), b"final-read");
        let mut eof_buf = [0u8; 8];
        let mut eof_rbuf = ReadBuf::new(&mut eof_buf);
        rt.block_on(poll_fn(|cx| {
            Pin::new(&mut tunnel).poll_read(cx, eof_rbuf.unfilled())
        }))
        .unwrap();
        assert!(eof_rbuf.filled().is_empty());

        // Write half must surface the tunnel write error instead of hanging.
        let write_err = rt.block_on(poll_fn(|cx| {
            Pin::new(&mut tunnel).poll_write(cx, b"after-rst")
        }));
        assert!(write_err.is_err(), "tunnel write after RST must fail");
    });
}

#[test]
fn stream_id_exhaustion_closes_cleanly_and_returns_proven_unprocessed() {
    FakeRuntime::enter(|rt| {
        let obs = RecordingConnObserver::default();
        let (io, peer) = mock_duplex();
        let (conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        driver.set_metrics(make_metrics(&obs));
        driver.set_next_stream_id_for_test(0x7fff_ffff);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        let req1 = Request::builder()
            .method(Method::GET)
            .uri("https://example.com/last-stream")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut1 = pin!(conn.send_request(req1));
        assert!(rt.poll_until_stalled(fut1.as_mut()).is_pending());

        // Second request after stream ID exhaustion must be rejected as ProvenUnprocessed
        // (or PreSubmitRejected if checked synchronously).
        let req2 = Request::builder()
            .method(Method::GET)
            .uri("https://example.com/after-exhaustion")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let err2 = rt.block_on(conn.send_request(req2)).unwrap_err();
        assert!(
            matches!(err2, H2SendOutcome::ProvenUnprocessed(_)),
            "stream ID exhaustion must report ProvenUnprocessed, got {err2:?}"
        );

        // Complete stream 0x7fff_ffff cleanly -> driver exits naturally with observe_closed(None).
        peer.push_bytes(&response_headers_wire(
            0x7fff_ffff,
            StatusCode::OK,
            &[],
            true,
        ));
        let opened = match rt.poll_until_stalled(fut1.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected last stream 200 OK, got {other:?}"),
        };
        let _ = rt.block_on(opened.body.collect()).unwrap();
        rt.run_until_stalled();

        let closed = obs.closed.lock().unwrap();
        assert_eq!(closed.len(), 1);
        assert!(
            closed[0].is_none(),
            "clean stream ID exhaustion must report observe_closed(None), got {:?}",
            closed[0]
        );
    });
}

#[test]
fn dropped_pending_open_request_wakes_driver_and_prunes_behind_concurrency_limit() {
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        let mut driver = Box::pin(driver);

        peer.push_bytes(&settings_wire(&[(SETTINGS_MAX_CONCURRENT_STREAMS, 1)]));
        assert!(rt.poll_until_stalled(driver.as_mut()).is_pending());

        let make_req = |path: &str| {
            Request::builder()
                .method(Method::GET)
                .uri(format!("https://example.com{path}"))
                .version(Version::HTTP_2)
                .body(Empty::new())
                .unwrap()
        };

        // Stream 1 occupies the sole concurrency slot; req2 and req3 wait in pending_open.
        let mut fut1 = pin!(conn.send_request(make_req("/s1")));
        let mut fut2 = pin!(conn.send_request(make_req("/s2")));
        let mut fut3 = Box::pin(conn.send_request(make_req("/s3")));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(fut1.as_mut().poll(&mut cx).is_pending());
        assert!(fut2.as_mut().poll(&mut cx).is_pending());
        assert!(fut3.as_mut().poll(&mut cx).is_pending());
        assert!(rt.poll_until_stalled(driver.as_mut()).is_pending());
        assert_eq!(driver.pending_open_count(), 2);

        // Drop fut3 while fut2 is still blocked behind ConcurrencyLimit: driver must wake
        // and prune fut3 immediately without waiting for stream 1 to finish.
        drop(fut3);
        assert!(rt.poll_until_stalled(driver.as_mut()).is_pending());
        assert_eq!(
            driver.pending_open_count(),
            1,
            "cancelled pending_open entry behind ConcurrencyLimit must be pruned immediately"
        );

        // Finish stream 1 -> req2 opens as stream 3 and completes cleanly.
        peer.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], true));
        assert!(rt.poll_until_stalled(driver.as_mut()).is_pending());
        let _ = match rt.poll_until_stalled(fut1.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected stream 1 200 OK, got {other:?}"),
        };
        assert_eq!(driver.pending_open_count(), 0);
        peer.push_bytes(&response_headers_wire(3, StatusCode::OK, &[], true));
        assert!(rt.poll_until_stalled(driver.as_mut()).is_pending());
        assert!(matches!(
            rt.poll_until_stalled(fut2.as_mut()),
            Poll::Ready(Ok(_))
        ));
    });
}

#[test]
fn header_too_large_returns_stream_rejected_while_remote_reset_returns_failed() {
    FakeRuntime::enter(|rt| {
        let cfg = Http2Config::new().max_header_list_size(64);
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, Some(&cfg));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        // 1. Oversized response headers -> StreamRejected, connection remains healthy.
        let req1 = Request::builder()
            .method(Method::GET)
            .uri("https://example.com/big-headers")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut1 = pin!(conn.send_request(req1));
        assert!(rt.poll_until_stalled(fut1.as_mut()).is_pending());
        peer.push_bytes(&response_headers_wire(
            1,
            StatusCode::OK,
            &[(
                "x-oversized",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )],
            true,
        ));
        match rt.poll_until_stalled(fut1.as_mut()) {
            Poll::Ready(Err(H2SendOutcome::StreamRejected(err))) => {
                assert!(matches!(
                    err.http_protocol(),
                    Some(HttpProtocolError::HeaderTooLarge { .. })
                ));
            }
            other => panic!("expected StreamRejected(HeaderTooLarge), got {other:?}"),
        }

        // 2. Peer RST_STREAM(CANCEL) -> Failed (preserves pool reset-retirement contract).
        let req2 = Request::builder()
            .method(Method::GET)
            .uri("https://example.com/reset-cancel")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut2 = pin!(conn.send_request(req2));
        assert!(rt.poll_until_stalled(fut2.as_mut()).is_pending());
        peer.push_bytes(&rst_wire(3, Reason::Cancel));
        assert!(matches!(
            rt.poll_until_stalled(fut2.as_mut()),
            Poll::Ready(Err(H2SendOutcome::Failed(_)))
        ));

        // 3. Subsequent request on the same healthy connection still succeeds.
        let req3 = Request::builder()
            .method(Method::GET)
            .uri("https://example.com/still-healthy")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut3 = pin!(conn.send_request(req3));
        assert!(rt.poll_until_stalled(fut3.as_mut()).is_pending());
        peer.push_bytes(&response_headers_wire(5, StatusCode::OK, &[], true));
        assert!(matches!(
            rt.poll_until_stalled(fut3.as_mut()),
            Poll::Ready(Ok(_))
        ));
    });
}

#[test]
fn tunnel_same_packet_end_stream_and_rst_fails_pending_shutdown_and_preserves_abandoned_lease() {
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);

        // Peer sets stream initial send window to 0 so tunnel payload + shutdown
        // remain queued inside proto's send_queue while out_buf is empty.
        peer.push_bytes(&settings_wire(&[(SETTINGS_INITIAL_WINDOW_SIZE, 0)]));
        rt.run_until_stalled();

        let req = Request::builder()
            .method(Method::CONNECT)
            .uri("https://tunnel-race.example:443")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut send_fut = pin!(conn.send_request(req));
        assert!(rt.poll_until_stalled(send_fut.as_mut()).is_pending());
        peer.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], false));
        let mut tunnel = match rt.poll_until_stalled(send_fut.as_mut()) {
            Poll::Ready(Ok(o)) => o.upgrade.expect("CONNECT 200 yields upgrade"),
            other => panic!("expected CONNECT 200 OK, got {other:?}"),
        };
        let _ = peer.take_client_bytes();

        // Queue payload + poll_shutdown behind zero send window (out_buf stays empty).
        let n = rt
            .block_on(poll_fn(|cx| {
                Pin::new(&mut tunnel).poll_write(cx, b"blocked")
            }))
            .unwrap();
        assert_eq!(n, 7);
        let mut shut_fut = Box::pin(poll_fn(|cx| Pin::new(&mut tunnel).poll_shutdown(cx)));
        assert!(
            rt.poll_until_stalled(shut_fut.as_mut()).is_pending(),
            "poll_shutdown must wait while payload + END_STREAM are blocked on flow control"
        );

        // Peer delivers DATA(END_STREAM) + RST_STREAM(CANCEL) in the SAME packet!
        let mut combined = data_wire(1, b"last-read", true);
        combined.extend_from_slice(&rst_wire(1, Reason::Cancel));
        peer.push_bytes(&combined);

        // poll_shutdown MUST fail with Err (never Ok(()))!
        assert!(
            matches!(
                rt.poll_until_stalled(shut_fut.as_mut()),
                Poll::Ready(Err(_))
            ),
            "same-packet DATA(END_STREAM) + RST_STREAM must fail pending poll_shutdown"
        );
        drop(shut_fut);

        // Unread response half is still preserved cleanly through EOF.
        let mut buf = [0u8; 32];
        let mut rbuf = ReadBuf::new(&mut buf);
        rt.block_on(poll_fn(|cx| {
            Pin::new(&mut tunnel).poll_read(cx, rbuf.unfilled())
        }))
        .unwrap();
        assert_eq!(rbuf.filled(), b"last-read");
        let mut eof = [0u8; 8];
        let mut eof_rbuf = ReadBuf::new(&mut eof);
        rt.block_on(poll_fn(|cx| {
            Pin::new(&mut tunnel).poll_read(cx, eof_rbuf.unfilled())
        }))
        .unwrap();
        assert!(eof_rbuf.filled().is_empty());

        // Channel drop must report clean=false (do NOT complete pooled lease on peer RST)
        // and must NOT emit a redundant client RST_STREAM.
        let ch = Arc::new(super::state::StreamChannel::new(
            99,
            Arc::clone(conn.control()),
            None,
            true,
        ));
        ch.fail_tunnel_write(AioductError::HttpProtocol(HttpProtocolError::Http2Reset {
            origin: PeerOrigin::Remote,
            reason_code: Reason::Cancel.code(),
            message: "peer reset".to_owned(),
        }));
        assert!(
            !ch.close_tunnel_consumer(0),
            "failed tunnel must not report clean completion for pooled H2Lease"
        );

        drop(tunnel);
        rt.run_until_stalled();
        let client_frames = parse_client_frames(&peer.take_client_bytes());
        assert!(
            !client_frames.iter().any(|(hdr, _)| hdr.frame_type == 0x03),
            "dropping already-reset tunnel must not send redundant RST_STREAM: {client_frames:?}"
        );

        // Once a tunnel's local DATA(END_STREAM) has already flushed, a sibling
        // write error in the same pass as remote DATA(END_STREAM) must NOT
        // regress `tunnel_shutdown_flushed` or poison the completed tunnel.
        let (io2, peer2) = mock_duplex();
        let (conn2, driver2) = handshake::<FakeRuntime, _, Empty<Bytes>>(io2, None);
        FakeRuntime::spawn_send(driver2);
        peer2.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();

        let treq = Request::builder()
            .method(Method::CONNECT)
            .uri("https://tunnel-clean-done.example:443")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut tsend = pin!(conn2.send_request(treq));
        assert!(rt.poll_until_stalled(tsend.as_mut()).is_pending());
        peer2.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], false));
        let mut t2 = match rt.poll_until_stalled(tsend.as_mut()) {
            Poll::Ready(Ok(o)) => o.upgrade.expect("CONNECT 200 yields upgrade"),
            other => panic!("expected CONNECT 200 OK, got {other:?}"),
        };
        rt.block_on(poll_fn(|cx| Pin::new(&mut t2).poll_shutdown(cx)))
            .unwrap();

        // Now inject a socket write failure (triggered by a PING ACK) in the same
        // incoming batch as the tunnel's remote DATA(END_STREAM).
        peer2.inject_write_error(io::ErrorKind::BrokenPipe);
        let mut finish_batch = data_wire(1, b"done", true);
        finish_batch.extend_from_slice(&[0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
        peer2.push_bytes(&finish_batch);
        rt.run_until_stalled();

        // Both halves completed cleanly: poll_shutdown stays Ok(()), read yields "done" + EOF.
        rt.block_on(poll_fn(|cx| Pin::new(&mut t2).poll_shutdown(cx)))
            .unwrap();
        let mut b2 = [0u8; 16];
        let mut rb2 = ReadBuf::new(&mut b2);
        rt.block_on(poll_fn(|cx| {
            Pin::new(&mut t2).poll_read(cx, rb2.unfilled())
        }))
        .unwrap();
        assert_eq!(rb2.filled(), b"done");
        let mut e2 = [0u8; 8];
        let mut erb2 = ReadBuf::new(&mut e2);
        rt.block_on(poll_fn(|cx| {
            Pin::new(&mut t2).poll_read(cx, erb2.unfilled())
        }))
        .unwrap();
        assert!(erb2.filled().is_empty());
        drop(t2);
        drop(conn2);
    });
}

#[test]
fn keep_alive_lazy_rearm_avoids_reset_on_activity_and_fires_after_idle() {
    struct CountingClock {
        clock: MonoClock,
        sleep_calls: Arc<AtomicUsize>,
    }

    impl H2Clock for CountingClock {
        type Sleep = Pin<Box<SleepUntilMono<FakeRuntime>>>;

        fn now(&self) -> MonoTime {
            self.clock.now()
        }

        fn sleep_until(&self, deadline: MonoTime) -> Self::Sleep {
            self.sleep_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(self.clock.sleep_until::<FakeRuntime>(deadline))
        }

        fn control_clock(&self) -> Option<MonoClock> {
            Some(self.clock)
        }
    }

    FakeRuntime::enter(|rt| {
        let sleep_calls = Arc::new(AtomicUsize::new(0));
        let cfg = Http2Config::new()
            .keep_alive_interval(Some(Duration::from_millis(100)))
            .keep_alive_timeout(Duration::from_millis(40))
            .keep_alive_while_idle(true);

        let (io, peer) = mock_duplex();
        let clock = CountingClock {
            clock: MonoClock::for_runtime::<FakeRuntime>(),
            sleep_calls: Arc::clone(&sleep_calls),
        };
        let (conn, driver) = super::handshake_with_clock_instance::<_, _, Empty<Bytes>>(
            clock,
            io,
            LocalSettings::from_config(Some(&cfg)),
        );
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        // Initial keep-alive timer armed once.
        let armed_after_handshake = sleep_calls.load(Ordering::SeqCst);
        assert_eq!(armed_after_handshake, 1);

        // Open a stream and push 10 incoming DATA chunks spaced 15 ms apart
        // (150 ms total > 100 ms initial interval). Lazy re-arm must NOT
        // allocate a new sleep on every read — at most 1 re-arm when the
        // initial 100 ms timer fires and slides forward.
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://lazy-ka.example/stream")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut send_fut = pin!(conn.send_request(req));
        assert!(rt.poll_until_stalled(send_fut.as_mut()).is_pending());
        peer.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], false));
        let opened = match rt.poll_until_stalled(send_fut.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected 200 OK, got {other:?}"),
        };

        for _ in 0..10 {
            rt.advance(Duration::from_millis(15));
            peer.push_bytes(&data_wire(1, b"chunk", false));
            rt.run_until_stalled();
        }
        let calls_after_10_reads = sleep_calls.load(Ordering::SeqCst);
        assert!(
            calls_after_10_reads <= 2,
            "lazy keep-alive should not re-arm timer on every read; saw {calls_after_10_reads} allocations for 10 reads"
        );
        // No PING should have been emitted while chunks arrived every 15 ms.
        let frames_during_activity = parse_client_frames(&peer.take_client_bytes());
        assert!(
            !frames_during_activity
                .iter()
                .any(|(hdr, _)| hdr.frame_type == 0x06),
            "keep-alive PING must not fire while traffic is active: {frames_during_activity:?}"
        );

        // Now go completely idle: 100 ms after the last read (t = 150 + 100 = 250 ms),
        // the keep-alive PING must fire, and 40 ms later (t = 290 ms) timeout closes the conn.
        rt.advance(Duration::from_millis(100));
        rt.run_until_stalled();
        let frames_after_idle = parse_client_frames(&peer.take_client_bytes());
        assert!(
            frames_after_idle
                .iter()
                .any(|(hdr, _)| hdr.frame_type == 0x06 && (hdr.flags & 0x01) == 0),
            "keep-alive PING must fire once idle interval elapses: {frames_after_idle:?}"
        );

        rt.advance(Duration::from_millis(40));
        rt.run_until_stalled();
        assert!(
            !conn.is_ready(),
            "connection must close after keep_alive_timeout with no PING ACK"
        );
        drop(opened);
        drop(conn);
    });
}

#[test]
fn reads_progress_under_stalled_and_failed_large_outgoing_writes() {
    FakeRuntime::enter(|rt| {
        // 1. Stalled writes with >16 KiB queued in `out_buf` must still read an
        //    early server response + RST_STREAM(NO_ERROR) (RFC 9113 §8.1).
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Full<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        peer.set_pause_writes(true);
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://stalled-write.example/upload")
            .version(Version::HTTP_2)
            .body(Full::new(Bytes::from(vec![b'u'; 32 * 1024])))
            .unwrap();
        let mut send_fut = pin!(conn.send_request(req));
        assert!(rt.poll_until_stalled(send_fut.as_mut()).is_pending());

        // Deliver early complete 200 OK + RST_STREAM(NO_ERROR) while writes stay paused.
        let mut early = response_headers_wire(1, StatusCode::OK, &[], true);
        early.extend_from_slice(&rst_wire(1, Reason::NoError));
        peer.push_bytes(&early);
        let opened = match rt.poll_until_stalled(send_fut.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected early 200 OK under write backpressure, got {other:?}"),
        };
        assert_eq!(opened.response.status(), StatusCode::OK);
        drop(opened);
        drop(conn);
        rt.run_until_stalled();

        // 2. Write failure with >16 KiB queued in `out_buf` must still perform
        //    the post-write read so a buffered peer GOAWAY is captured and
        //    unprocessed streams remain retryable (RFC 9113 §6.8).
        let (io2, peer2) = mock_duplex();
        let (conn2, driver2) = handshake::<FakeRuntime, _, Full<Bytes>>(io2, None);
        FakeRuntime::spawn_send(driver2);

        peer2.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer2.take_client_bytes();

        peer2.inject_write_error(io::ErrorKind::BrokenPipe);
        peer2.push_bytes(&goaway_wire(0, Reason::EnhanceYourCalm));
        let req2 = Request::builder()
            .method(Method::POST)
            .uri("https://failed-write.example/upload")
            .version(Version::HTTP_2)
            .body(Full::new(Bytes::from(vec![b'u'; 32 * 1024])))
            .unwrap();
        let outcome = match rt.poll_until_stalled(pin!(conn2.send_request(req2))) {
            Poll::Ready(res) => res,
            Poll::Pending => panic!("expected immediate resolution on write error + GOAWAY"),
        };
        match outcome {
            Err(super::H2SendOutcome::ProvenUnprocessed(err)) => {
                assert!(
                    err.http_protocol()
                        .is_some_and(HttpProtocolError::is_remote_h2_goaway),
                    "expected remote GOAWAY error, got {err:?}"
                );
            }
            other => panic!("expected ProvenUnprocessed(GOAWAY), got {other:?}"),
        }
        drop(conn2);
    });
}

#[test]
fn recv_capacity_releases_batch_and_flush_on_pending_eof_low_window_and_drop() {
    let mut cx = Context::from_waker(Waker::noop());
    let mut cmds = Vec::new();

    // 1. H2RecvBody (via StreamChannel::poll_next_frame): batches small chunks
    //    across Poll::Pending without waking the driver, flushes on batch
    //    threshold, flushes immediately when conn_window_low is set, and
    //    exposes pending credits lock-free via reap_pending_release().
    let ctrl = Arc::new(H2Control::new(64 * 1024, 16_384));
    let ch = Arc::new(StreamChannel::new(1, Arc::clone(&ctrl), None, false));
    for _ in 0..4 {
        assert!(ch.push_data(Bytes::from(vec![b'a'; 2_048]), false));
    }
    for _ in 0..4 {
        assert!(matches!(
            ch.poll_next_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
    }
    assert!(ch.poll_next_frame(&mut cx).is_pending());
    cmds.clear();
    ctrl.drain_commands(&mut cmds, cx.waker());
    assert!(
        cmds.is_empty(),
        "8 KiB < 16 KiB batch should not wake driver even on Pending when conn window is healthy"
    );
    // Driver can reap un-flushed credits lock-free if conn window drops low.
    assert_eq!(ch.reap_pending_release(), 8_192);
    assert_eq!(ch.reap_pending_release(), 0);

    // Reaching batch threshold (4 * 4 KiB = 16 KiB) emits a single coalesced release.
    for _ in 0..5 {
        assert!(ch.push_data(Bytes::from(vec![b'b'; 4_096]), false));
    }
    for _ in 0..4 {
        assert!(matches!(
            ch.poll_next_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
    }
    cmds.clear();
    ctrl.drain_commands(&mut cmds, cx.waker());
    assert_eq!(cmds.len(), 1);
    assert!(matches!(
        cmds[0],
        ControlCommand::ReleaseRecvCapacity {
            stream_id: 1,
            bytes: 16_384,
            source: RecvReleaseSource::Consumed,
        }
    ));

    // When conn_window_low is true, even a small chunk flushes immediately.
    ctrl.set_conn_window_low(true);
    assert!(matches!(
        ch.poll_next_frame(&mut cx),
        Poll::Ready(Some(Ok(_)))
    ));
    cmds.clear();
    ctrl.drain_commands(&mut cmds, cx.waker());
    assert_eq!(cmds.len(), 1);
    assert!(matches!(
        cmds[0],
        ControlCommand::ReleaseRecvCapacity {
            stream_id: 1,
            bytes: 4_096,
            source: RecvReleaseSource::Consumed,
        }
    ));

    // 2. H2UpgradeIo: 64 small 256-byte reads from a 16 KiB chunk emit only 2
    //    batched releases (at 8 KiB threshold) instead of 64, and flush on
    //    conn_window_low or EOF.
    let ctrl_t = Arc::new(H2Control::new(64 * 1024, 8_192));
    let ch_t = Arc::new(StreamChannel::new(3, Arc::clone(&ctrl_t), None, false));
    assert!(ch_t.push_data(Bytes::from(vec![b't'; 16_384]), false));
    let mut upg = H2UpgradeIo::new(Arc::clone(&ch_t));
    let mut small = [0u8; 256];
    for _ in 0..64 {
        let mut rb = ReadBuf::new(&mut small);
        assert!(matches!(
            Pin::new(&mut upg).poll_read(&mut cx, rb.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled().len(), 256);
    }
    cmds.clear();
    ctrl_t.drain_commands(&mut cmds, cx.waker());
    assert_eq!(
        cmds.len(),
        2,
        "64 x 256B tunnel reads should batch into 2 releases at 8 KiB threshold"
    );
    for cmd in &cmds {
        assert!(matches!(
            cmd,
            ControlCommand::ReleaseRecvCapacity {
                stream_id: 3,
                bytes: 8_192,
                source: RecvReleaseSource::Consumed,
            }
        ));
    }

    // Partial read stays batched until conn_window_low flips true on Pending.
    assert!(ch_t.push_data(Bytes::from(vec![b'z'; 512]), false));
    let mut buf512 = [0u8; 512];
    let mut rb = ReadBuf::new(&mut buf512);
    assert!(matches!(
        Pin::new(&mut upg).poll_read(&mut cx, rb.unfilled()),
        Poll::Ready(Ok(()))
    ));
    let mut rb2 = ReadBuf::new(&mut buf512);
    assert!(
        Pin::new(&mut upg)
            .poll_read(&mut cx, rb2.unfilled())
            .is_pending()
    );
    cmds.clear();
    ctrl_t.drain_commands(&mut cmds, cx.waker());
    assert!(cmds.is_empty());

    ctrl_t.set_conn_window_low(true);
    let mut rb3 = ReadBuf::new(&mut buf512);
    assert!(
        Pin::new(&mut upg)
            .poll_read(&mut cx, rb3.unfilled())
            .is_pending()
    );
    cmds.clear();
    ctrl_t.drain_commands(&mut cmds, cx.waker());
    assert_eq!(cmds.len(), 1);
    assert!(matches!(
        cmds[0],
        ControlCommand::ReleaseRecvCapacity {
            stream_id: 3,
            bytes: 512,
            source: RecvReleaseSource::Consumed,
        }
    ));

    // 3. End-to-end: two sleeping streams holding < batch pending_release plus
    //    a paused third stream pinning the rest of conn_recv_window must not
    //    deadlock because H2Driver reaps pending_release lock-free when low!
    FakeRuntime::enter(|rt| {
        let cfg = Http2Config::new()
            .initial_connection_window_size(65_535)
            .initial_stream_window_size(65_535);
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, Some(&cfg));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        let mk_get = |path: &str| {
            Request::builder()
                .method(Method::GET)
                .uri(format!("https://reap-low.example{path}"))
                .version(Version::HTTP_2)
                .body(Empty::new())
                .unwrap()
        };
        let mut f1 = pin!(conn.send_request(mk_get("/1")));
        let mut f2 = pin!(conn.send_request(mk_get("/2")));
        let mut f3 = pin!(conn.send_request(mk_get("/3")));
        assert!(rt.poll_until_stalled(f1.as_mut()).is_pending());
        assert!(rt.poll_until_stalled(f2.as_mut()).is_pending());
        assert!(rt.poll_until_stalled(f3.as_mut()).is_pending());

        // Deliver 15 KiB (< 16,383 batch) on stream 1 and stream 3; consumers read and go Pending.
        let mut w = response_headers_wire(1, StatusCode::OK, &[], false);
        w.extend_from_slice(&data_wire(1, &vec![b'1'; 15_000], false));
        w.extend_from_slice(&response_headers_wire(3, StatusCode::OK, &[], false));
        w.extend_from_slice(&data_wire(3, &vec![b'3'; 15_000], false));
        w.extend_from_slice(&response_headers_wire(5, StatusCode::OK, &[], false));
        peer.push_bytes(&w);

        let mut o1 = match rt.poll_until_stalled(f1.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected s1, got {other:?}"),
        };
        let mut o2 = match rt.poll_until_stalled(f2.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected s3, got {other:?}"),
        };
        let o3 = match rt.poll_until_stalled(f3.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected s5, got {other:?}"),
        };
        // Read 15,000 bytes from s1 and s3, then park both at Pending.
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut o1.body).poll_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
        assert!(Pin::new(&mut o1.body).poll_frame(&mut cx).is_pending());
        assert!(matches!(
            Pin::new(&mut o2.body).poll_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
        assert!(Pin::new(&mut o2.body).poll_frame(&mut cx).is_pending());
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        // Stream 5 now receives the remaining 35,535 bytes and PAUSES (never read!).
        // H2Driver MUST reap s1+s3's 30,000 pending_release bytes and emit ONE
        // connection WINDOW_UPDATE(0, 30_000)!
        let mut pin_s5 = Vec::new();
        for n in [16_384, 16_384, 2_767] {
            pin_s5.extend_from_slice(&data_wire(5, &vec![b'5'; n], false));
        }
        peer.push_bytes(&pin_s5);
        rt.run_until_stalled();

        let frames = parse_client_frames(&peer.take_client_bytes());
        let conn_wus: Vec<u32> = frames
            .iter()
            .filter(|(hdr, _)| hdr.frame_type == 0x08 && hdr.stream_id == 0)
            .map(|(_, body)| u32::from_be_bytes(body[..4].try_into().unwrap()) & 0x7fff_ffff)
            .collect();
        assert_eq!(
            conn_wus,
            vec![30_000],
            "H2Driver must lock-free reap s1+s3 pending credits into one WINDOW_UPDATE(0, 30_000)"
        );
        drop(o1);
        drop(o2);
        drop(o3);
        drop(conn);
        rt.run_until_stalled();

        // 4. Retiring a stream (e.g. remote END_STREAM arriving while consumer
        //    still holds < batch pending_release without polling EOF yet) MUST
        //    reap pending_release on retirement so credit is never stranded.
        let (io2, peer2) = mock_duplex();
        let (conn2, driver2) = handshake::<FakeRuntime, _, Empty<Bytes>>(io2, Some(&cfg));
        FakeRuntime::spawn_send(driver2);
        peer2.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer2.take_client_bytes();

        let mut rf1 = pin!(conn2.send_request(mk_get("/retire-1")));
        let mut rf2 = pin!(conn2.send_request(mk_get("/retire-2")));
        assert!(rt.poll_until_stalled(rf1.as_mut()).is_pending());
        assert!(rt.poll_until_stalled(rf2.as_mut()).is_pending());

        let mut rw = response_headers_wire(1, StatusCode::OK, &[], false);
        rw.extend_from_slice(&data_wire(1, &vec![b'r'; 15_000], false));
        rw.extend_from_slice(&response_headers_wire(3, StatusCode::OK, &[], false));
        peer2.push_bytes(&rw);
        let mut ro1 = match rt.poll_until_stalled(rf1.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected retire stream 1, got {other:?}"),
        };
        let ro2 = match rt.poll_until_stalled(rf2.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected retire stream 3, got {other:?}"),
        };
        // Read 15,000 bytes (< 16,383 batch) while recv_ended == false, then pause!
        assert!(matches!(
            Pin::new(&mut ro1.body).poll_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
        rt.run_until_stalled();
        let _ = peer2.take_client_bytes();

        // Server ends stream 1 (retiring it from H2Driver::streams!) and pins
        // the remaining 50,535 bytes on paused stream 3. Stream 1's 15,000
        // bytes MUST be reaped on retirement and flushed via WINDOW_UPDATE(0)!
        let mut finish_and_pin = data_wire(1, &[], true);
        for n in [16_384, 16_384, 16_384, 1_383] {
            finish_and_pin.extend_from_slice(&data_wire(3, &vec![b'p'; n], false));
        }
        peer2.push_bytes(&finish_and_pin);
        rt.run_until_stalled();

        let rframes = parse_client_frames(&peer2.take_client_bytes());
        let r_conn_wus: u32 = rframes
            .iter()
            .filter(|(hdr, _)| hdr.frame_type == 0x08 && hdr.stream_id == 0)
            .map(|(_, body)| u32::from_be_bytes(body[..4].try_into().unwrap()) & 0x7fff_ffff)
            .sum();
        assert_eq!(
            r_conn_wus, 15_000,
            "retired stream must reap buffered pending_release before leaving H2Driver::streams"
        );
        drop(ro1);
        drop(ro2);
        drop(conn2);
        rt.run_until_stalled();

        // 5. Adaptive BDP window growth dynamically raises H2Control::recv_release_batch().
        let bdp_cfg = Http2Config::new()
            .adaptive_window(true)
            .initial_connection_window_size(65_535)
            .initial_stream_window_size(65_535);
        let (io3, peer3) = mock_duplex();
        let (conn3, driver3) = handshake::<FakeRuntime, _, Empty<Bytes>>(io3, Some(&bdp_cfg));
        assert_eq!(conn3.control().recv_release_batch(), 16_383);
        FakeRuntime::spawn_send(driver3);
        peer3.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer3.take_client_bytes();

        let mut bf = pin!(conn3.send_request(mk_get("/bdp-batch")));
        assert!(rt.poll_until_stalled(bf.as_mut()).is_pending());
        let mut bh = response_headers_wire(1, StatusCode::OK, &[], false);
        bh.extend_from_slice(&data_wire(1, &[b'a'; 16_384], false));
        bh.extend_from_slice(&data_wire(1, &[b'b'; 16_384], false));
        rt.advance(Duration::from_millis(200));
        peer3.push_bytes(&bh);
        let mut bo = match rt.poll_until_stalled(bf.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected BDP response, got {other:?}"),
        };
        let mut got_initial = 0usize;
        while let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut bo.body).poll_frame(&mut cx) {
            got_initial += frame.data_ref().map_or(0, Bytes::len);
        }
        assert_eq!(got_initial, 32_768);
        rt.run_until_stalled();
        let out_bdp = parse_client_frames(&peer3.take_client_bytes());
        let ping_payload = out_bdp
            .iter()
            .find_map(|(hdr, body)| {
                (hdr.frame_type == 0x06 && hdr.flags == 0 && body.len() == 8 && body[0] == 0xBD)
                    .then(|| <[u8; 8]>::try_from(body.as_slice()).unwrap())
            })
            .expect("expected BDP probe PING");

        rt.advance(Duration::from_millis(10));
        let mut burst = Vec::new();
        for _ in 0..3 {
            burst.extend_from_slice(&data_wire(1, &[b'c'; 16_384], false));
        }
        peer3.push_bytes(&burst);
        rt.run_until_stalled();
        let mut got_burst = 0usize;
        while let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut bo.body).poll_frame(&mut cx) {
            got_burst += frame.data_ref().map_or(0, Bytes::len);
        }
        assert_eq!(got_burst, 3 * 16_384);
        rt.run_until_stalled();
        let _ = peer3.take_client_bytes();

        rt.advance(Duration::from_millis(15));
        let mut ack = BytesMut::new();
        frame::encode_ping(true, ping_payload, &mut ack);
        peer3.push_bytes(&ack);
        rt.run_until_stalled();
        assert!(
            conn3.control().recv_release_batch() > 16_383,
            "BDP growth must dynamically raise recv_release_batch (got {})",
            conn3.control().recv_release_batch()
        );
        drop(bo);
        drop(conn3);
        rt.run_until_stalled();
    });
}

#[test]
fn dropping_unread_body_or_tunnel_omits_stream_window_update_before_rst() {
    FakeRuntime::enter(|rt| {
        let cfg = Http2Config::new()
            .initial_stream_window_size(16_384)
            .initial_connection_window_size(65_535);
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, Some(&cfg));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        // 1. Ordinary response body dropped unread after 16 KiB arrives (100% of stream window).
        let req1 = Request::builder()
            .method(Method::GET)
            .uri("https://drop-order.example/body")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut1 = pin!(conn.send_request(req1));
        assert!(rt.poll_until_stalled(fut1.as_mut()).is_pending());

        let mut resp1 = response_headers_wire(1, StatusCode::OK, &[], false);
        resp1.extend_from_slice(&data_wire(1, &vec![b'd'; 16_384], false));
        peer.push_bytes(&resp1);
        let opened1 = match rt.poll_until_stalled(fut1.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected 200 OK, got {other:?}"),
        };
        let _ = peer.take_client_bytes();

        drop(opened1);
        rt.run_until_stalled();
        let frames1 = parse_client_frames(&peer.take_client_bytes());
        assert!(
            frames1
                .iter()
                .any(|(hdr, _)| hdr.frame_type == 0x03 && hdr.stream_id == 1),
            "expected RST_STREAM(1, CANCEL): {frames1:?}"
        );
        assert!(
            !frames1
                .iter()
                .any(|(hdr, _)| hdr.frame_type == 0x08 && hdr.stream_id == 1),
            "dropped body must not emit stream WINDOW_UPDATE ahead of RST_STREAM: {frames1:?}"
        );

        // 2. CONNECT tunnel dropped with unread bytes after 16 KiB arrives.
        let req2 = Request::builder()
            .method(Method::CONNECT)
            .uri("tunnel.example:443")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut2 = pin!(conn.send_request(req2));
        assert!(rt.poll_until_stalled(fut2.as_mut()).is_pending());

        let mut resp2 = response_headers_wire(3, StatusCode::OK, &[], false);
        resp2.extend_from_slice(&data_wire(3, &vec![b't'; 16_384], false));
        peer.push_bytes(&resp2);
        let opened2 = match rt.poll_until_stalled(fut2.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected 200 CONNECT, got {other:?}"),
        };
        let _ = peer.take_client_bytes();

        drop(opened2);
        rt.run_until_stalled();
        let frames2 = parse_client_frames(&peer.take_client_bytes());
        assert!(
            frames2
                .iter()
                .any(|(hdr, _)| hdr.frame_type == 0x03 && hdr.stream_id == 3),
            "expected RST_STREAM(3, CANCEL): {frames2:?}"
        );
        assert!(
            !frames2
                .iter()
                .any(|(hdr, _)| hdr.frame_type == 0x08 && hdr.stream_id == 3),
            "dropped tunnel must not emit stream WINDOW_UPDATE ahead of RST_STREAM: {frames2:?}"
        );
        // Combined 32 KiB discarded across streams 1 and 3 must still return
        // connection-level WINDOW_UPDATE(0) so the connection window stays healthy!
        assert!(
            frames2
                .iter()
                .any(|(hdr, _)| hdr.frame_type == 0x08 && hdr.stream_id == 0),
            "discarded bytes must still return connection WINDOW_UPDATE(0): {frames2:?}"
        );

        drop(conn);
        rt.run_until_stalled();
    });
}

#[test]
fn concurrent_uploads_and_tunnels_interleave_fairly_under_tight_send_window() {
    struct ChunkedBody {
        chunks_left: usize,
        chunk_size: usize,
        byte: u8,
    }

    impl Body for ChunkedBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            let this = self.get_mut();
            if this.chunks_left == 0 {
                return Poll::Ready(None);
            }
            this.chunks_left -= 1;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![
                this.byte;
                this.chunk_size
            ])))))
        }

        fn is_end_stream(&self) -> bool {
            self.chunks_left == 0
        }
    }

    FakeRuntime::enter(|rt| {
        // 1. Two concurrent multi-chunk streaming uploads under default 65,535
        //    connection send window must interleave fairly without starvation.
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, ChunkedBody>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        let mk_post = |path: &str, byte: u8| {
            Request::builder()
                .method(Method::POST)
                .uri(format!("https://fair-upload.example{path}"))
                .version(Version::HTTP_2)
                .body(ChunkedBody {
                    chunks_left: 16,
                    chunk_size: 8 * 1024,
                    byte,
                })
                .unwrap()
        };
        {
            let mut fut1 = pin!(conn.send_request(mk_post("/a", b'a')));
            let mut fut2 = pin!(conn.send_request(mk_post("/b", b'b')));
            assert!(rt.poll_until_stalled(fut1.as_mut()).is_pending());
            assert!(rt.poll_until_stalled(fut2.as_mut()).is_pending());

            let frames = parse_client_frames(&peer.take_client_bytes());
            let s1_bytes: usize = frames
                .iter()
                .filter(|(hdr, _)| hdr.frame_type == 0x00 && hdr.stream_id == 1)
                .map(|(hdr, _)| hdr.length as usize)
                .sum();
            let s3_bytes: usize = frames
                .iter()
                .filter(|(hdr, _)| hdr.frame_type == 0x00 && hdr.stream_id == 3)
                .map(|(hdr, _)| hdr.length as usize)
                .sum();
            assert!(
                s1_bytes >= 16_384 && s3_bytes >= 16_384,
                "both concurrent uploads must share conn_send_window fairly: s1={s1_bytes}, s3={s3_bytes}"
            );
        }
        drop(conn);
        rt.run_until_stalled();

        // 2. Two concurrent CONNECT tunnels writing in the same pass must also
        //    interleave DATA frames fairly across the shared connection window.
        let (io2, peer2) = mock_duplex();
        let (conn2, driver2) = handshake::<FakeRuntime, _, Empty<Bytes>>(io2, None);
        FakeRuntime::spawn_send(driver2);

        peer2.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer2.take_client_bytes();

        let mk_connect = || {
            Request::builder()
                .method(Method::CONNECT)
                .uri("fair-tunnel.example:443")
                .version(Version::HTTP_2)
                .body(Empty::new())
                .unwrap()
        };
        let mut tfut1 = pin!(conn2.send_request(mk_connect()));
        let mut tfut2 = pin!(conn2.send_request(mk_connect()));
        assert!(rt.poll_until_stalled(tfut1.as_mut()).is_pending());
        assert!(rt.poll_until_stalled(tfut2.as_mut()).is_pending());

        let mut resp = response_headers_wire(1, StatusCode::OK, &[], false);
        resp.extend_from_slice(&response_headers_wire(3, StatusCode::OK, &[], false));
        peer2.push_bytes(&resp);
        let mut t1 = match rt.poll_until_stalled(tfut1.as_mut()) {
            Poll::Ready(Ok(o)) => o.upgrade.expect("tunnel 1"),
            other => panic!("expected tunnel 1, got {other:?}"),
        };
        let mut t3 = match rt.poll_until_stalled(tfut2.as_mut()) {
            Poll::Ready(Ok(o)) => o.upgrade.expect("tunnel 3"),
            other => panic!("expected tunnel 3, got {other:?}"),
        };
        let _ = peer2.take_client_bytes();

        // Enqueue 48 KiB on each tunnel before the driver polls so both arrive in one batch.
        let mut cx = Context::from_waker(Waker::noop());
        let payload_a = vec![b'a'; 48 * 1024];
        let payload_b = vec![b'b'; 48 * 1024];
        assert!(matches!(
            Pin::new(&mut t1).poll_write(&mut cx, &payload_a),
            Poll::Ready(Ok(49_152))
        ));
        assert!(matches!(
            Pin::new(&mut t3).poll_write(&mut cx, &payload_b),
            Poll::Ready(Ok(49_152))
        ));
        rt.run_until_stalled();

        let tframes = parse_client_frames(&peer2.take_client_bytes());
        let t1_bytes: usize = tframes
            .iter()
            .filter(|(hdr, _)| hdr.frame_type == 0x00 && hdr.stream_id == 1)
            .map(|(hdr, _)| hdr.length as usize)
            .sum();
        let t3_bytes: usize = tframes
            .iter()
            .filter(|(hdr, _)| hdr.frame_type == 0x00 && hdr.stream_id == 3)
            .map(|(hdr, _)| hdr.length as usize)
            .sum();
        assert!(
            t1_bytes >= 16_384 && t3_bytes >= 16_384,
            "both concurrent tunnels must share conn_send_window fairly: t1={t1_bytes}, t3={t3_bytes}"
        );
        drop(t1);
        drop(t3);
        drop(conn2);
        rt.run_until_stalled();
    });
}

#[test]
fn bounded_write_pass_allows_reads_during_large_ready_upload() {
    struct CappedWriteIo {
        inner: MockClientIo,
        cap_per_write: usize,
        writes_count: Arc<AtomicUsize>,
        writes_before_first_read: Arc<AtomicUsize>,
        saw_read: Arc<AtomicBool>,
    }

    impl Read for CappedWriteIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            if !self.saw_read.swap(true, Ordering::SeqCst) {
                self.writes_before_first_read
                    .store(self.writes_count.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl Write for CappedWriteIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let cap = buf.len().min(self.cap_per_write);
            let res = Pin::new(&mut self.inner).poll_write(cx, &buf[..cap]);
            if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
                self.writes_count.fetch_add(1, Ordering::SeqCst);
            }
            res
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    FakeRuntime::enter(|rt| {
        let (raw_io, peer) = mock_duplex();
        let writes_count = Arc::new(AtomicUsize::new(0));
        let writes_before_first_read = Arc::new(AtomicUsize::new(0));
        let saw_read = Arc::new(AtomicBool::new(false));
        let io = CappedWriteIo {
            inner: raw_io,
            cap_per_write: 1_024,
            writes_count: Arc::clone(&writes_count),
            writes_before_first_read: Arc::clone(&writes_before_first_read),
            saw_read: Arc::clone(&saw_read),
        };
        let (conn, mut driver) = handshake::<FakeRuntime, _, Full<Bytes>>(io, None);

        // Complete preface + grant large peer windows (512 KiB).
        let mut peer_init = settings_wire(&[(SETTINGS_INITIAL_WINDOW_SIZE, 512 * 1024)]);
        let mut wu = BytesMut::new();
        frame::encode_window_update(0, 512 * 1024, &mut wu);
        peer_init.extend_from_slice(&wu);
        peer.push_bytes(&peer_init);

        let mut cx = Context::from_waker(Waker::noop());
        let _ = Pin::new(&mut driver).poll(&mut cx);
        let _ = peer.take_client_bytes();

        // Reset counters, submit a 256 KiB upload while peer immediately sends
        // a 200 OK + RST_STREAM(NO_ERROR) on the read side.
        writes_count.store(0, Ordering::SeqCst);
        writes_before_first_read.store(0, Ordering::SeqCst);
        saw_read.store(false, Ordering::SeqCst);

        let req = Request::builder()
            .method(Method::POST)
            .uri("https://bounded-write.example/upload")
            .version(Version::HTTP_2)
            .body(Full::new(Bytes::from(vec![b'u'; 256 * 1024])))
            .unwrap();
        let mut send_fut = pin!(conn.send_request(req));
        let mut early = response_headers_wire(1, StatusCode::OK, &[], true);
        early.extend_from_slice(&rst_wire(1, Reason::NoError));
        peer.push_bytes(&early);

        // One driver poll must yield writes after <= 8 write calls (8 KiB) to
        // read the incoming response instead of draining all 256 KiB first!
        let _ = Pin::new(&mut driver).poll(&mut cx);
        assert!(saw_read.load(Ordering::SeqCst));
        let writes_before = writes_before_first_read.load(Ordering::SeqCst);
        assert!(
            writes_before <= 8,
            "poll_write_outgoing should yield after <= 8 writes before reading, did {writes_before}"
        );
        assert!(matches!(
            rt.poll_until_stalled(send_fut.as_mut()),
            Poll::Ready(Ok(_))
        ));
        drop(driver);
        drop(conn);
    });
}

#[test]
fn refused_stream_after_1xx_is_classified_as_ambiguous_failed_not_proven_unprocessed() {
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        let mk_post = |path: &str| {
            Request::builder()
                .method(Method::POST)
                .uri(format!("https://retry-safety.example{path}"))
                .version(Version::HTTP_2)
                .body(Empty::new())
                .unwrap()
        };

        let mut f_unprocessed = pin!(conn.send_request(mk_post("/unprocessed")));
        let mut f_after_1xx = pin!(conn.send_request(mk_post("/after-1xx")));
        assert!(rt.poll_until_stalled(f_unprocessed.as_mut()).is_pending());
        assert!(rt.poll_until_stalled(f_after_1xx.as_mut()).is_pending());

        let mut wire = rst_wire(1, Reason::RefusedStream);
        wire.extend_from_slice(&response_headers_wire(
            3,
            StatusCode::EARLY_HINTS,
            &[],
            false,
        ));
        wire.extend_from_slice(&rst_wire(3, Reason::RefusedStream));
        peer.push_bytes(&wire);

        assert!(matches!(
            rt.poll_until_stalled(f_unprocessed.as_mut()),
            Poll::Ready(Err(H2SendOutcome::ProvenUnprocessed(err)))
                if err.http_protocol().is_some_and(|p| p.is_remote_h2_refused_stream())
        ));
        assert!(matches!(
            rt.poll_until_stalled(f_after_1xx.as_mut()),
            Poll::Ready(Err(H2SendOutcome::Failed(err)))
                if err.http_protocol().is_some_and(|p| p.is_remote_h2_refused_stream())
        ));
        drop(conn);
        rt.run_until_stalled();
    });
}

#[test]
fn streaming_upload_violating_content_length_resets_only_that_stream() {
    struct ChunkedBody {
        chunks: VecDeque<Bytes>,
    }

    impl Body for ChunkedBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.chunks.pop_front().map(|b| Ok(Frame::data(b))))
        }
    }

    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, ChunkedBody>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        // Stream 1 advertises Content-Length: 5 but produces 8 bytes -> isolated StreamRejected + RST_STREAM(CANCEL).
        let bad_req = Request::builder()
            .method(Method::POST)
            .uri("https://upload-cl.example/overflow")
            .version(Version::HTTP_2)
            .header("content-length", "5")
            .body(ChunkedBody {
                chunks: VecDeque::from([Bytes::from_static(b"123"), Bytes::from_static(b"45678")]),
            })
            .unwrap();
        let mut bad_fut = pin!(conn.send_request(bad_req));
        assert!(matches!(
            rt.poll_until_stalled(bad_fut.as_mut()),
            Poll::Ready(Err(H2SendOutcome::StreamRejected(
                AioductError::InvalidHeader(_)
            )))
        ));
        let client_frames = parse_client_frames(&peer.take_client_bytes());
        assert!(
            client_frames
                .iter()
                .any(|(hdr, _)| hdr.frame_type == 0x03 && hdr.stream_id == 1),
            "expected RST_STREAM for stream 1 after Content-Length overflow: {client_frames:?}"
        );

        // Stream 3 on the same connection advertises Content-Length: 5 and sends 5 bytes -> succeeds cleanly.
        let ok_req = Request::builder()
            .method(Method::POST)
            .uri("https://upload-cl.example/exact")
            .version(Version::HTTP_2)
            .header("content-length", "5")
            .body(ChunkedBody {
                chunks: VecDeque::from([Bytes::from_static(b"he"), Bytes::from_static(b"llo")]),
            })
            .unwrap();
        let mut ok_fut = pin!(conn.send_request(ok_req));
        assert!(rt.poll_until_stalled(ok_fut.as_mut()).is_pending());
        peer.push_bytes(&response_headers_wire(3, StatusCode::OK, &[], true));
        assert!(matches!(
            rt.poll_until_stalled(ok_fut.as_mut()),
            Poll::Ready(Ok(opened)) if opened.response.status() == StatusCode::OK
        ));
        drop(conn);
        rt.run_until_stalled();
    });
}

#[test]
fn clean_remote_goaway_with_write_error_preserves_clean_close_and_proven_unprocessed() {
    // 1. Peer sends GOAWAY(NO_ERROR) on an idle connection and closes the socket
    //    so writing our reciprocal GOAWAY(0, NO_ERROR) hits BrokenPipe.
    FakeRuntime::enter(|rt| {
        let obs = RecordingConnObserver::default();
        let (io, peer) = mock_duplex();
        let (conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        driver.set_metrics(make_metrics(&obs));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        assert!(conn.is_ready());

        peer.inject_write_error(io::ErrorKind::BrokenPipe);
        peer.push_bytes(&goaway_wire(0, Reason::NoError));
        rt.run_until_stalled();

        let closed = obs.closed.lock().unwrap().clone();
        assert_eq!(closed.len(), 1);
        assert!(
            closed[0].is_none(),
            "clean remote GOAWAY(NO_ERROR) must report observe_closed(None) even if reciprocal GOAWAY write hits BrokenPipe, got {:?}",
            closed[0]
        );
        assert!(
            conn.control()
                .rejection_error()
                .http_protocol()
                .is_some_and(HttpProtocolError::is_remote_h2_goaway),
            "control.rejection_error must preserve Http2GoAway"
        );

        let req1 = Request::builder()
            .method(Method::POST)
            .uri("https://goaway-broken-pipe.example/a")
            .version(Version::HTTP_2)
            .body(Empty::<Bytes>::new())
            .unwrap();
        let mut fut1 = pin!(conn.send_request(req1));
        assert!(matches!(
            rt.poll_until_stalled(fut1.as_mut()),
            Poll::Ready(Err(H2SendOutcome::ProvenUnprocessed(err)))
                if err.http_protocol().is_some_and(HttpProtocolError::is_remote_h2_goaway)
        ));

        let req2 = Request::builder()
            .method(Method::POST)
            .uri("https://goaway-broken-pipe.example/b")
            .version(Version::HTTP_2)
            .body(Empty::<Bytes>::new())
            .unwrap();
        let mut fut2 = pin!(conn.try_send_request(req2));
        assert!(matches!(
            rt.poll_until_stalled(fut2.as_mut()),
            Poll::Ready(Err(H2SendOutcome::PreSubmitRejected { error, .. }))
                if error.http_protocol().is_some_and(HttpProtocolError::is_remote_h2_goaway)
        ));
    });

    // 2. Write fails with BrokenPipe BEFORE the mandatory post-write read
    //    decodes a buffered peer GOAWAY(NO_ERROR) on an idle connection.
    FakeRuntime::enter(|rt| {
        let obs = RecordingConnObserver::default();
        let (io, peer) = mock_duplex();
        let (conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        driver.set_metrics(make_metrics(&obs));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        assert!(conn.is_ready());

        // Trigger a write (sending a PING ACK or queued request) while write
        // returns BrokenPipe and a clean GOAWAY(0, NO_ERROR) is buffered to read.
        peer.inject_write_error(io::ErrorKind::BrokenPipe);
        peer.push_bytes(&goaway_wire(0, Reason::NoError));
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://goaway-after-broken-pipe.example/first")
            .version(Version::HTTP_2)
            .body(Empty::<Bytes>::new())
            .unwrap();
        let mut fut = pin!(conn.send_request(req));
        // Poll the request so write_outgoing runs first (BrokenPipe), followed
        // by poll_read_incoming decoding GOAWAY(0, NO_ERROR) in the same pass.
        assert!(matches!(
            rt.poll_until_stalled(fut.as_mut()),
            Poll::Ready(Err(H2SendOutcome::ProvenUnprocessed(err)))
                if err.http_protocol().is_some_and(HttpProtocolError::is_remote_h2_goaway)
        ));

        let closed = obs.closed.lock().unwrap().clone();
        assert_eq!(closed.len(), 1);
        assert!(
            closed[0].is_none(),
            "buffered clean GOAWAY(NO_ERROR) superseding BrokenPipe must report observe_closed(None), got {:?}",
            closed[0]
        );
    });
}

#[test]
fn timerless_clocks_and_blackholed_remote_goaway_exit_without_terminal_flush_hang() {
    // 1. FnNowH2Clock and FixedH2Clock exit immediately when terminal GOAWAY
    //    cannot flush due to write Pending (must not hang on `std::future::pending()`).
    FakeRuntime::enter(|rt| {
        let (io_fn, peer_fn) = mock_duplex();
        let (conn_fn, driver_fn) = handshake_with_clock_instance::<FnNowH2Clock, _, Empty<Bytes>>(
            FnNowH2Clock::new(FakeRuntime::now),
            io_fn,
            LocalSettings::default(),
        );
        let mut driver_fn = pin!(driver_fn);
        peer_fn.push_bytes(&settings_wire(&[]));
        assert!(rt.poll_until_stalled(driver_fn.as_mut()).is_pending());
        peer_fn.set_pause_writes(true);
        drop(conn_fn);
        assert!(
            rt.poll_until_stalled(driver_fn.as_mut()).is_ready(),
            "FnNowH2Clock must not hang on Pending terminal flush"
        );

        let (io_fixed, peer_fixed) = mock_duplex();
        let (_conn_fixed, driver_fixed) =
            handshake_with_clock_instance::<FixedH2Clock, _, Empty<Bytes>>(
                FixedH2Clock(MonoTime::ZERO),
                io_fixed,
                LocalSettings::default(),
            );
        let mut driver_fixed = pin!(driver_fixed);
        peer_fixed.push_bytes(&settings_wire(&[]));
        assert!(rt.poll_until_stalled(driver_fixed.as_mut()).is_pending());
        peer_fixed.set_pause_writes(true);
        // Malformed frame triggers LocalProtocol + outgoing GOAWAY(PROTOCOL_ERROR).
        peer_fixed.push_bytes(&[0, 0, 1, 0x06, 0, 0, 0, 0, 0, 0xaa]); // invalid 1-byte PING
        assert!(
            rt.poll_until_stalled(driver_fixed.as_mut()).is_ready(),
            "FixedH2Clock must not hang on Pending LocalProtocol GOAWAY flush"
        );
    });

    // 2. RuntimeH2Clock on blackholed socket receiving clean GOAWAY(NO_ERROR)
    //    exits immediately without arming a 2s terminal-flush timer.
    FakeRuntime::enter(|rt| {
        let obs = RecordingConnObserver::default();
        let (io, peer) = mock_duplex();
        let (_conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        driver.set_metrics(make_metrics(&obs));
        let mut driver = pin!(driver);

        peer.push_bytes(&settings_wire(&[]));
        assert!(rt.poll_until_stalled(driver.as_mut()).is_pending());
        peer.set_pause_writes(true);
        peer.push_bytes(&goaway_wire(0, Reason::NoError));
        assert!(
            rt.poll_until_stalled(driver.as_mut()).is_ready(),
            "clean remote GOAWAY(NO_ERROR) on blackholed socket must exit immediately"
        );
        assert_eq!(rt.pending_timers(), 0);
        let closed = obs.closed.lock().unwrap().clone();
        assert_eq!(closed.len(), 1);
        assert!(closed[0].is_none());
    });
}

#[test]
fn send_request_followed_by_drop_conn_drains_accepted_and_queued_requests() {
    FakeRuntime::enter(|rt| {
        let obs = RecordingConnObserver::default();
        let (io, peer) = mock_duplex();
        let (conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        driver.set_metrics(make_metrics(&obs));
        let driver_done = Arc::new(AtomicBool::new(false));
        let driver_done_bg = Arc::clone(&driver_done);
        FakeRuntime::spawn_send(async move {
            driver.await;
            driver_done_bg.store(true, Ordering::SeqCst);
        });

        // Advertise MAX_CONCURRENT_STREAMS = 1 so the second submitted request
        // queues in `pending_open` behind the first.
        peer.push_bytes(&settings_wire(&[(0x03, 1)]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        // Submit two requests and immediately drop the last `H2Connection` handle
        // BEFORE `H2Driver::poll` runs again.
        let req1 = Request::builder()
            .method(Method::GET)
            .uri("https://drop-conn-race.example/one")
            .version(Version::HTTP_2)
            .body(Empty::<Bytes>::new())
            .unwrap();
        let req2 = Request::builder()
            .method(Method::GET)
            .uri("https://drop-conn-race.example/two")
            .version(Version::HTTP_2)
            .body(Empty::<Bytes>::new())
            .unwrap();
        let mut fut1 = pin!(conn.send_request(req1));
        let mut fut2 = pin!(conn.send_request(req2));
        // Drop the last `H2Connection` before `H2Driver::poll` drains
        // `submit_queue`, exercising both the `submit_queue` + `GracefulShutdown`
        // race and `pending_open` drainage behind `MAX_CONCURRENT_STREAMS = 1`.
        drop(conn);
        assert!(rt.poll_until_stalled(fut1.as_mut()).is_pending());
        assert!(rt.poll_until_stalled(fut2.as_mut()).is_pending());

        // Stream 1 is open; complete stream 1 so stream 3 opens from `pending_open`.
        peer.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], true));
        assert!(matches!(
            rt.poll_until_stalled(fut1.as_mut()),
            Poll::Ready(Ok(opened)) if opened.response.status() == StatusCode::OK
        ));
        assert!(
            !driver_done.load(Ordering::SeqCst),
            "driver must stay alive while second pre-drop request runs"
        );

        // Stream 3 opens and completes cleanly, after which local GOAWAY closes the driver.
        peer.push_bytes(&response_headers_wire(3, StatusCode::ACCEPTED, &[], true));
        assert!(matches!(
            rt.poll_until_stalled(fut2.as_mut()),
            Poll::Ready(Ok(opened)) if opened.response.status() == StatusCode::ACCEPTED
        ));
        rt.run_until_stalled();
        assert!(driver_done.load(Ordering::SeqCst));
        let frames = parse_client_frames(&peer.take_client_bytes());
        assert!(
            frames.iter().any(|(hdr, _)| hdr.frame_type == 0x07),
            "expected local GOAWAY after both pre-drop requests completed"
        );
        let closed = obs.closed.lock().unwrap().clone();
        assert_eq!(closed.len(), 1);
        assert!(closed[0].is_none());
    });
}

#[test]
fn zero_data_and_trailers_only_uploads_retain_body_until_socket_flush() {
    struct DropTrackedBody {
        trailers: Option<HeaderMap>,
        done: bool,
        live: Arc<AtomicUsize>,
    }

    impl DropTrackedBody {
        fn new(trailers: Option<HeaderMap>, live: Arc<AtomicUsize>) -> Self {
            live.fetch_add(1, Ordering::SeqCst);
            Self {
                trailers,
                done: false,
                live,
            }
        }
    }

    impl Drop for DropTrackedBody {
        fn drop(&mut self) {
            self.live.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl Body for DropTrackedBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if self.done {
                return Poll::Ready(None);
            }
            self.done = true;
            match self.trailers.take() {
                Some(t) => Poll::Ready(Some(Ok(Frame::trailers(t)))),
                None => Poll::Ready(None),
            }
        }

        fn is_end_stream(&self) -> bool {
            // Initially `false` (streaming body whose emptiness is only known
            // when polled), matching `BoxBodySend` / `StreamingBody`.
            self.done
        }
    }

    for with_trailers in [false, true] {
        FakeRuntime::enter(|rt| {
            let (io, peer) = mock_duplex();
            let (conn, driver) = handshake::<FakeRuntime, _, DropTrackedBody>(io, None);
            FakeRuntime::spawn_send(driver);

            peer.push_bytes(&settings_wire(&[]));
            rt.run_until_stalled();
            let _ = peer.take_client_bytes();

            peer.set_pause_writes(true);
            let live_bodies = Arc::new(AtomicUsize::new(0));
            let trailers = with_trailers.then(|| {
                let mut m = HeaderMap::new();
                m.insert(
                    HeaderName::from_static("x-digest"),
                    HeaderValue::from_static("sha256=ok"),
                );
                m
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri("https://zero-data-lease.example/upload")
                .version(Version::HTTP_2)
                .body(DropTrackedBody::new(trailers, Arc::clone(&live_bodies)))
                .unwrap();
            let mut fut = pin!(conn.send_request(req));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());

            // Body finished yielding `None` / `Frame::trailers`, but the
            // outgoing `END_STREAM` / trailers frame has not flushed to the
            // socket yet, so the body wrapper (`H2Body`) MUST remain live.
            assert_eq!(
                live_bodies.load(Ordering::SeqCst),
                1,
                "body (with_trailers={with_trailers}) dropped before END_STREAM flushed to socket"
            );

            peer.set_pause_writes(false);
            rt.run_until_stalled();
            assert_eq!(
                live_bodies.load(Ordering::SeqCst),
                0,
                "body (with_trailers={with_trailers}) must release once END_STREAM flushes"
            );

            peer.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], true));
            assert!(matches!(
                rt.poll_until_stalled(fut.as_mut()),
                Poll::Ready(Ok(opened)) if opened.response.status() == StatusCode::OK
            ));
            drop(conn);
            rt.run_until_stalled();
        });
    }
}

#[test]
fn submit_queue_returns_authoritative_goaway_after_earlier_write_error() {
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        assert!(conn.is_ready());

        // Inject BrokenPipe for the next write while buffering a peer
        // GOAWAY(0, ENHANCE_YOUR_CALM) that the mandatory post-write read decodes.
        peer.inject_write_error(io::ErrorKind::BrokenPipe);
        peer.push_bytes(&goaway_wire(0, Reason::EnhanceYourCalm));

        let req1 = Request::builder()
            .method(Method::POST)
            .uri("https://submit-queue-goaway.example/1")
            .version(Version::HTTP_2)
            .body(Empty::<Bytes>::new())
            .unwrap();
        let mut fut1 = pin!(conn.send_request(req1));
        assert!(matches!(
            rt.poll_until_stalled(fut1.as_mut()),
            Poll::Ready(Err(H2SendOutcome::ProvenUnprocessed(err)))
                if err.http_protocol().is_some_and(HttpProtocolError::is_remote_h2_goaway)
        ));

        // Subsequent submissions must observe the authoritative `Http2GoAway`
        // rather than a stale `BrokenPipe` cached in `H2SubmitQueue`.
        let req2 = Request::builder()
            .method(Method::POST)
            .uri("https://submit-queue-goaway.example/2")
            .version(Version::HTTP_2)
            .body(Empty::<Bytes>::new())
            .unwrap();
        let mut fut2 = pin!(conn.try_send_request(req2));
        assert!(matches!(
            rt.poll_until_stalled(fut2.as_mut()),
            Poll::Ready(Err(H2SendOutcome::PreSubmitRejected { error, .. }))
                if error.http_protocol().is_some_and(HttpProtocolError::is_remote_h2_goaway)
        ));

        let req3 = Request::builder()
            .method(Method::POST)
            .uri("https://submit-queue-goaway.example/3")
            .version(Version::HTTP_2)
            .body(Empty::<Bytes>::new())
            .unwrap();
        let mut fut3 = pin!(conn.send_request(req3));
        assert!(matches!(
            rt.poll_until_stalled(fut3.as_mut()),
            Poll::Ready(Err(H2SendOutcome::ProvenUnprocessed(error)))
                if error.http_protocol().is_some_and(HttpProtocolError::is_remote_h2_goaway)
        ));
    });
}

#[test]
fn retire_stream_samples_fresh_clock_for_bdp_probe_rtt() {
    struct ManualEndBody {
        end_rx: oneshot::Receiver<()>,
        done: bool,
    }

    impl Body for ManualEndBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if self.done {
                return Poll::Ready(None);
            }
            match Pin::new(&mut self.end_rx).poll(cx) {
                Poll::Ready(_) => {
                    self.done = true;
                    Poll::Ready(None)
                }
                Poll::Pending => Poll::Pending,
            }
        }
    }

    FakeRuntime::enter(|rt| {
        let cfg = Http2Config::new()
            .adaptive_window(true)
            .initial_stream_window_size(65_535)
            .initial_connection_window_size(131_070);
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, ManualEndBody>(io, Some(&cfg));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        // Advance past `BDP_MIN_INTERVAL` (100 ms) so a BDP probe is eligible.
        rt.advance(Duration::from_millis(200));

        // Open a streaming POST whose upload remains open while the server
        // delivers an early complete response (> 65_535/3 bytes so BDP probes
        // once the buffered sub-batch credit is reaped on stream retirement).
        let (end_tx, end_rx) = oneshot::channel();
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://bdp-retire-clock.example/upload")
            .version(Version::HTTP_2)
            .body(ManualEndBody {
                end_rx,
                done: false,
            })
            .unwrap();
        let mut fut = pin!(conn.send_request(req));
        assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());

        // Consume 16 KiB in the first read (above `recv_release_batch = 16_383`,
        // bringing `bytes_since_ping` to 16_384 < 21_845), then consume a
        // separate 8 KiB read buffered in `pending_release` so `retire_stream`
        // crosses the probe threshold once the upload finishes.
        peer.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], false));
        peer.push_bytes(&data_wire(1, &vec![b'a'; 16 * 1024], false));
        let Poll::Ready(Ok(mut opened)) = rt.poll_until_stalled(fut.as_mut()) else {
            panic!("expected early 200 response");
        };
        let mut cx = Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut opened.body).poll_frame(&mut cx).is_ready()); // 16 KiB flushed
        rt.run_until_stalled();
        peer.push_bytes(&data_wire(1, &vec![b'b'; 8 * 1024], false));
        rt.run_until_stalled();
        assert!(Pin::new(&mut opened.body).poll_frame(&mut cx).is_ready()); // 8 KiB buffered in pending_release
        // Close remote side without consuming further data so `channel.is_remote_closed()`
        // is true while 8 KiB remains buffered in `pending_release` (not yet polled to None).
        peer.push_bytes(&data_wire(1, &[], true));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        // Advance virtual clock by 10 seconds with NO incoming socket reads so
        // any cached read timestamp would be 10 seconds stale.
        rt.advance(Duration::from_secs(10));

        // Finish the upload -> `try_release_finished_upload` calls `retire_stream(1)`,
        // which reaps the 8 KiB `pending_release` (16 KiB + 8 KiB = 24 KiB >= 21_845 B)
        // and emits a BDP `PING` stamped with fresh `clock.now()` (NOT 10s stale).
        let _ = end_tx.send(());
        rt.run_until_stalled();
        let client_frames = parse_client_frames(&peer.take_client_bytes());
        let ping_payload = client_frames
            .iter()
            .find_map(|(hdr, payload)| {
                (hdr.frame_type == 0x06 && hdr.flags & 0x01 == 0 && payload.len() == 8)
                    .then(|| <[u8; 8]>::try_from(payload.as_slice()).unwrap())
            })
            .expect("retire_stream reaping pending_release must trigger BDP PING");

        // While `ping_payload` is still in flight (+10 ms), consume 48 KiB on
        // stream 3. If `ping_sent_at` had been stamped with a 10 s stale
        // read timestamp, `record_data` would abandon the probe as stale
        // (>= 5 s `BDP_STALE_PING_MIN`) and the subsequent ACK would be ignored.
        // With fresh `clock.now()`, the probe stays active, measures 48 KiB
        // across the 10 ms RTT, and grows `SETTINGS_INITIAL_WINDOW_SIZE` to 96 KiB.
        rt.advance(Duration::from_millis(10));
        let (end_tx2, end_rx2) = oneshot::channel();
        let req2 = Request::builder()
            .method(Method::POST)
            .uri("https://bdp-retire-clock.example/burst")
            .version(Version::HTTP_2)
            .body(ManualEndBody {
                end_rx: end_rx2,
                done: false,
            })
            .unwrap();
        let _ = end_tx2.send(());
        let mut fut2 = pin!(conn.send_request(req2));
        assert!(rt.poll_until_stalled(fut2.as_mut()).is_pending());
        peer.push_bytes(&response_headers_wire(3, StatusCode::OK, &[], false));
        for _ in 0..3 {
            peer.push_bytes(&data_wire(3, &vec![b'z'; 16 * 1024], false));
        }
        peer.push_bytes(&data_wire(3, &[], true));
        let Poll::Ready(Ok(mut opened2)) = rt.poll_until_stalled(fut2.as_mut()) else {
            panic!("expected second 200 response");
        };
        while Pin::new(&mut opened2.body).poll_frame(&mut cx).is_ready() {
            if opened2.body.is_end_stream() {
                break;
            }
        }
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        let mut ping_ack = BytesMut::new();
        frame::encode_ping(true, ping_payload, &mut ping_ack);
        peer.push_bytes(&ping_ack);
        rt.run_until_stalled();
        let post_ack_frames = parse_client_frames(&peer.take_client_bytes());
        assert!(
            post_ack_frames
                .iter()
                .any(|(hdr, payload)| hdr.frame_type == 0x04
                    && hdr.flags == 0
                    && payload.as_chunks::<6>().0.iter().any(|chunk| {
                        u16::from_be_bytes([chunk[0], chunk[1]]) == 0x04
                            && u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]) > 65_535
                    })),
            "BDP probe stamped with fresh clock must stay live and grow initial window on ACK (got frames: {post_ack_frames:?})"
        );

        drop(opened);
        drop(opened2);
        drop(conn);
        rt.run_until_stalled();
    });
}

#[test]
fn complete_body_fast_path_reaps_deferred_consumed_handles_drop_and_canceled_responder() {
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let cfg = Http2Config::default()
            .initial_stream_window_size(65_535)
            .initial_connection_window_size(65_535)
            .adaptive_window(false);
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, Some(&cfg));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        let take_conn_wus = |peer: &MockPeer| -> Vec<u32> {
            parse_client_frames(&peer.take_client_bytes())
                .into_iter()
                .filter_map(|(hdr, payload)| {
                    (hdr.frame_type == 0x08 && hdr.stream_id == 0 && payload.len() == 4).then(
                        || u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]),
                    )
                })
                .collect()
        };

        // 1. Complete single-read response (`HEADERS` + `DATA(END_STREAM)` in one
        //    push) takes the inline `Complete` path, yields full payload on first
        //    poll, and accumulates consumed credit in `deferred_conn_consumed`.
        //    Use 12 KiB (< `recv_release_batch = 16_383`) so it stays deferred
        //    until reaped on the next driver pass.
        let req1 = Request::builder()
            .method(Method::GET)
            .uri("https://complete-fast.example/1")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut1 = pin!(conn.send_request(req1));
        assert!(rt.poll_until_stalled(fut1.as_mut()).is_pending());

        let mut resp1 = response_headers_wire(1, StatusCode::OK, &[], false);
        resp1.extend_from_slice(&data_wire(1, &vec![b'a'; 12 * 1024], true));
        peer.push_bytes(&resp1);
        let Poll::Ready(Ok(mut opened1)) = rt.poll_until_stalled(fut1.as_mut()) else {
            panic!("expected 200 response for stream 1");
        };
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut opened1.body).poll_frame(&mut cx) else {
            panic!("expected inline data frame");
        };
        assert_eq!(frame.into_data().unwrap().len(), 12 * 1024);
        assert!(matches!(
            Pin::new(&mut opened1.body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        assert!(opened1.body.is_end_stream());
        drop(opened1);
        assert!(take_conn_wus(&peer).is_empty());

        // 2. Second complete response (12 KiB) is dropped UNREAD -> releases
        //    `Discarded` connection credit and wakes the driver, which also
        //    reaps stream 1's deferred 12 KiB (total 24 KiB < 32 KiB threshold).
        let req2 = Request::builder()
            .method(Method::GET)
            .uri("https://complete-fast.example/2")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut2 = pin!(conn.send_request(req2));
        assert!(rt.poll_until_stalled(fut2.as_mut()).is_pending());
        let mut resp2 = response_headers_wire(3, StatusCode::OK, &[], false);
        resp2.extend_from_slice(&data_wire(3, &vec![b'b'; 12 * 1024], true));
        peer.push_bytes(&resp2);
        let Poll::Ready(Ok(opened2)) = rt.poll_until_stalled(fut2.as_mut()) else {
            panic!("expected 200 response for stream 3");
        };
        drop(opened2); // dropped unread!
        rt.run_until_stalled();
        assert!(take_conn_wus(&peer).is_empty());

        // 3. Third complete response (16 KiB) drives `remaining` to 24,575
        //    (`<= unreleased = 24,576`), flushing `WINDOW_UPDATE(0, 24 KiB)`.
        //    Dropping `PendingH2Response` before polling then drops the late
        //    unread `H2RecvBody::Complete` inside `ResponseSlot`, releasing
        //    its 16 KiB as `Discarded` into `unreleased`.
        let req3 = Request::builder()
            .method(Method::GET)
            .uri("https://complete-fast.example/3")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut3 = Box::pin(conn.send_request(req3));
        assert!(rt.poll_until_stalled(fut3.as_mut()).is_pending());
        let mut resp3 = response_headers_wire(5, StatusCode::OK, &[], false);
        resp3.extend_from_slice(&data_wire(5, &vec![b'c'; 16 * 1024], true));
        peer.push_bytes(&resp3);
        rt.run_until_stalled();
        drop(fut3); // drops late unread H2RecvBody::Complete inside ResponseSlot
        rt.run_until_stalled();
        assert_eq!(take_conn_wus(&peer), vec![24 * 1024]);

        // 4. Fourth request is canceled BEFORE the peer's response arrives:
        //    `RST_STREAM(7, Cancel)` is sent and `recently_reset` reclaims the
        //    in-flight 16 KiB payload directly into the connection window,
        //    combining with step 3's 16 KiB to emit `WINDOW_UPDATE(0, 32 KiB)`.
        let req4 = Request::builder()
            .method(Method::GET)
            .uri("https://complete-fast.example/4")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut4 = Box::pin(conn.send_request(req4));
        assert!(rt.poll_until_stalled(fut4.as_mut()).is_pending());
        drop(fut4);
        let mut resp4 = response_headers_wire(7, StatusCode::OK, &[], false);
        resp4.extend_from_slice(&data_wire(7, &vec![b'd'; 16 * 1024], true));
        peer.push_bytes(&resp4);
        rt.run_until_stalled();
        assert_eq!(take_conn_wus(&peer), vec![32 * 1024]);

        // 5. Fifth complete response (16 KiB + 16 KiB = 32 KiB coalesced into
        //    one `Complete` body) consumes the payload and crosses the 50%
        //    threshold (32,768 >= 32,767), emitting `WINDOW_UPDATE(0, 32 KiB)`
        //    so 100% of all 88 KiB across all 5 streams is reclaimed.
        let req5 = Request::builder()
            .method(Method::GET)
            .uri("https://complete-fast.example/5")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut fut5 = pin!(conn.send_request(req5));
        assert!(rt.poll_until_stalled(fut5.as_mut()).is_pending());
        let mut resp5 = response_headers_wire(9, StatusCode::OK, &[], false);
        resp5.extend_from_slice(&data_wire(9, &vec![b'e'; 16 * 1024], false));
        resp5.extend_from_slice(&data_wire(9, &vec![b'f'; 16 * 1024], true));
        peer.push_bytes(&resp5);
        let Poll::Ready(Ok(mut opened5)) = rt.poll_until_stalled(fut5.as_mut()) else {
            panic!("expected 200 response for stream 9");
        };
        let Poll::Ready(Some(Ok(frame5))) = Pin::new(&mut opened5.body).poll_frame(&mut cx) else {
            panic!("expected coalesced 32 KiB inline data frame");
        };
        assert_eq!(frame5.into_data().unwrap().len(), 32 * 1024);
        drop(opened5);
        rt.run_until_stalled();
        assert_eq!(take_conn_wus(&peer), vec![32 * 1024]);

        drop(conn);
        rt.run_until_stalled();
    });
}

#[test]
fn response_slot_cancellation_delivery_and_dropped_sender_races() {
    // 1. Cancel before publish_stream_id or send -> NotOpened, sender sees canceled.
    let (tx, rx) = response_channel::<Empty<Bytes>>();
    assert!(!tx.is_canceled());
    assert_eq!(rx.cancel(), ResponseCancelOutcome::NotOpened);
    assert!(tx.is_canceled());
    assert!(
        tx.send(Err(StreamSubmitFailure::Failed(connection_closed_error())))
            .is_err()
    );

    // 2. publish_stream_id then cancel -> CancelStream(stream_id).
    let (tx, rx) = response_channel::<Empty<Bytes>>();
    tx.publish_stream_id(7);
    assert_eq!(rx.cancel(), ResponseCancelOutcome::CancelStream(7));
    assert!(tx.is_canceled());

    // 3. Delivery error succeeds before cancel -> LateErrorDropped (no redundant reset).
    let (tx, rx) = response_channel::<Empty<Bytes>>();
    tx.publish_stream_id(9);
    assert!(
        tx.send(Err(StreamSubmitFailure::Failed(connection_closed_error())))
            .is_ok()
    );
    assert_eq!(rx.cancel(), ResponseCancelOutcome::LateErrorDropped);

    // 4. Dropping sender without sending wakes receiver with `Poll::Ready(None)`.
    let (tx, rx) = response_channel::<Empty<Bytes>>();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(rx.poll_response(&mut cx).is_pending());
    drop(tx);
    assert!(matches!(rx.poll_response(&mut cx), Poll::Ready(None)));
}

#[test]
fn canceled_pending_response_resets_active_full_duplex_upload_after_late_complete_response() {
    struct PendingUploadBody {
        dropped: Arc<AtomicBool>,
    }

    impl Drop for PendingUploadBody {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    impl Body for PendingUploadBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Pending
        }
    }

    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, PendingUploadBody>(io, None);
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        // Case 1: Early complete `HEADERS(END_STREAM)` races into `ResponseSlot`
        // BEFORE `PendingH2Response` is dropped while upload body is still open.
        let upload1_dropped = Arc::new(AtomicBool::new(false));
        let req1 = Request::builder()
            .method(Method::POST)
            .uri("https://upload-cancel.example/headers-end")
            .version(Version::HTTP_2)
            .body(PendingUploadBody {
                dropped: Arc::clone(&upload1_dropped),
            })
            .unwrap();
        let mut fut1 = Box::pin(conn.send_request(req1));
        assert!(rt.poll_until_stalled(fut1.as_mut()).is_pending());
        peer.push_bytes(&response_headers_wire(1, StatusCode::CREATED, &[], true));
        rt.run_until_stalled(); // response is now sitting inside `ResponseSlot`!
        drop(fut1); // caller cancels before polling the ready response
        rt.run_until_stalled();

        assert!(
            upload1_dropped.load(Ordering::Acquire),
            "late HEADERS(END_STREAM) cancellation must drop active full-duplex upload body"
        );
        let frames1 = parse_client_frames(&peer.take_client_bytes());
        assert!(
            frames1.iter().any(|(hdr, payload)| hdr.frame_type == 0x03
                && hdr.stream_id == 1
                && payload == &Reason::Cancel.code().to_be_bytes()),
            "late HEADERS(END_STREAM) cancellation must send RST_STREAM(CANCEL) for open upload (got {frames1:?})"
        );

        // Case 2: Early `HEADERS + DATA(END_STREAM)` (inline `Complete` body)
        // races into `ResponseSlot` BEFORE `PendingH2Response` is dropped while
        // upload body is still open.
        let upload2_dropped = Arc::new(AtomicBool::new(false));
        let req2 = Request::builder()
            .method(Method::POST)
            .uri("https://upload-cancel.example/complete-end")
            .version(Version::HTTP_2)
            .body(PendingUploadBody {
                dropped: Arc::clone(&upload2_dropped),
            })
            .unwrap();
        let mut fut2 = Box::pin(conn.send_request(req2));
        assert!(rt.poll_until_stalled(fut2.as_mut()).is_pending());
        let mut resp2 = response_headers_wire(3, StatusCode::OK, &[], false);
        resp2.extend_from_slice(&data_wire(3, b"early-complete-body", true));
        peer.push_bytes(&resp2);
        rt.run_until_stalled(); // `Complete` body now sitting inside `ResponseSlot`!
        drop(fut2);
        rt.run_until_stalled();

        assert!(
            upload2_dropped.load(Ordering::Acquire),
            "late Complete-body cancellation must drop active full-duplex upload body"
        );
        let frames2 = parse_client_frames(&peer.take_client_bytes());
        assert!(
            frames2.iter().any(|(hdr, payload)| hdr.frame_type == 0x03
                && hdr.stream_id == 3
                && payload == &Reason::Cancel.code().to_be_bytes()),
            "late Complete-body cancellation must send RST_STREAM(CANCEL) for open upload (got {frames2:?})"
        );

        drop(conn);
        rt.run_until_stalled();
    });
}

#[test]
fn rejected_prepopulated_streaming_and_tunnel_delivery_resets_before_conn_window_reclaim() {
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let cfg = Http2Config::default()
            .initial_stream_window_size(65_535)
            .initial_connection_window_size(65_535)
            .adaptive_window(false);
        let local = LocalSettings::from_config(Some(&cfg));
        let control = Arc::new(H2Control::new(
            local.max_send_buf_size,
            recv_release_batch_for_windows(
                local.initial_stream_window_size,
                local.initial_connection_window_size,
            ),
        ));
        let submit_queue = Arc::new(H2SubmitQueue::<Empty<Bytes>>::new());
        let driver = H2Driver::new_with_clock(
            RuntimeH2Clock::<FakeRuntime>::default(),
            local,
            io,
            Arc::clone(&control),
            Arc::clone(&submit_queue),
        );
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        // 1. Pre-populated non-END_STREAM `Streaming` response (36 KiB DATA
        //    arriving alongside `HEADERS` in one read) racing against a
        //    canceled `ResponseSlot` BEFORE `ResetStream` reaches the driver:
        //    must emit `RST_STREAM(1, CANCEL)` with ZERO spurious stream
        //    `WINDOW_UPDATE(1)`, and synchronously reclaim 36 KiB into
        //    connection `WINDOW_UPDATE(0)`.
        let (tx1, rx1) = response_channel();
        let req1 = Request::builder()
            .method(Method::GET)
            .uri("https://reclaim.example/stream")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        assert!(
            submit_queue
                .try_submit(
                    SubmittedRequest {
                        request: req1,
                        responder: tx1,
                        recover_on_pre_submit: false,
                    },
                    &control,
                )
                .is_ok()
        );
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        // Cancel the ResponseSlot directly without enqueueing `ResetStream` to
        // reproduce the cross-thread interleaving where `tx.send(Ok(opened))`
        // fails inside `H2Driver::drain_proto_events` while stream 1 is still
        // open in `proto.streams`.
        assert_eq!(rx1.cancel(), ResponseCancelOutcome::CancelStream(1));

        let mut stream_wire = response_headers_wire(1, StatusCode::OK, &[], false);
        stream_wire.extend_from_slice(&data_wire(1, &vec![b'a'; 16 * 1024], false));
        stream_wire.extend_from_slice(&data_wire(1, &vec![b'b'; 16 * 1024], false));
        stream_wire.extend_from_slice(&data_wire(1, &vec![b'c'; 4 * 1024], false));
        peer.push_bytes(&stream_wire);
        rt.run_until_stalled();

        let frames1 = parse_client_frames(&peer.take_client_bytes());
        assert!(
            frames1.iter().any(|(hdr, payload)| hdr.frame_type == 0x03
                && hdr.stream_id == 1
                && payload == &Reason::Cancel.code().to_be_bytes()),
            "rejected pre-populated streaming delivery must emit RST_STREAM(1, CANCEL) (got {frames1:?})"
        );
        assert!(
            !frames1
                .iter()
                .any(|(hdr, _)| hdr.frame_type == 0x08 && hdr.stream_id == 1),
            "rejected pre-populated streaming delivery must never emit a spurious stream WINDOW_UPDATE(1) (got {frames1:?})"
        );
        let conn_wu1: u32 = frames1
            .iter()
            .filter(|(hdr, payload)| {
                hdr.frame_type == 0x08 && hdr.stream_id == 0 && payload.len() == 4
            })
            .map(|(_, payload)| {
                u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
            })
            .sum();
        assert_eq!(conn_wu1, 36 * 1024);

        // 2. Pre-populated `2xx CONNECT` tunnel response (36 KiB tunnel DATA
        //    arriving alongside `200 OK` in one read) racing against a
        //    canceled `ResponseSlot`: must synchronously reclaim all 36 KiB
        //    from `H2UpgradeIo` into `WINDOW_UPDATE(0)` after `RST_STREAM(3, CANCEL)`,
        //    emit zero stream `WINDOW_UPDATE(3)`, and enqueue zero follow-up commands.
        let (tx2, rx2) = response_channel();
        let req2 = Request::builder()
            .method(Method::CONNECT)
            .uri("tunnel.example:443")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        assert!(
            submit_queue
                .try_submit(
                    SubmittedRequest {
                        request: req2,
                        responder: tx2,
                        recover_on_pre_submit: false,
                    },
                    &control,
                )
                .is_ok()
        );
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        assert_eq!(rx2.cancel(), ResponseCancelOutcome::CancelStream(3));

        let mut tunnel_wire = response_headers_wire(3, StatusCode::OK, &[], false);
        tunnel_wire.extend_from_slice(&data_wire(3, &vec![b'x'; 16 * 1024], false));
        tunnel_wire.extend_from_slice(&data_wire(3, &vec![b'y'; 16 * 1024], false));
        tunnel_wire.extend_from_slice(&data_wire(3, &vec![b'z'; 4 * 1024], false));
        peer.push_bytes(&tunnel_wire);
        rt.run_until_stalled();

        let frames2 = parse_client_frames(&peer.take_client_bytes());
        assert!(
            frames2.iter().any(|(hdr, payload)| hdr.frame_type == 0x03
                && hdr.stream_id == 3
                && payload == &Reason::Cancel.code().to_be_bytes()),
            "rejected pre-populated CONNECT tunnel delivery must emit RST_STREAM(3, CANCEL) (got {frames2:?})"
        );
        assert!(
            !frames2
                .iter()
                .any(|(hdr, _)| hdr.frame_type == 0x08 && hdr.stream_id == 3),
            "rejected pre-populated CONNECT tunnel delivery must never emit a spurious stream WINDOW_UPDATE(3) (got {frames2:?})"
        );
        let conn_wu2: u32 = frames2
            .iter()
            .filter(|(hdr, payload)| {
                hdr.frame_type == 0x08 && hdr.stream_id == 0 && payload.len() == 4
            })
            .map(|(_, payload)| {
                u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
            })
            .sum();
        assert_eq!(conn_wu2, 36 * 1024);

        // Exercise `FxStreamBuildHasher` byte-slice hashing directly.
        {
            use std::hash::{BuildHasher, Hasher};
            let bh = super::driver::FxStreamBuildHasher::new();
            let mut h1 = bh.build_hasher();
            h1.write(b"stream-key");
            let mut h2 = bh.build_hasher();
            h2.write(b"stream-key");
            assert_eq!(h1.finish(), h2.finish());
        }

        control.request_graceful_shutdown();
        rt.run_until_stalled();
    });

    // Separate driver using `PendingBody` (`Body<Data = Bytes>` that stays open
    // locally) so rejected `HEADERS(END_STREAM)` and rejected `Complete`
    // (`HEADERS + DATA(END_STREAM)`) deliveries both exercise `!is_local_closed`
    // reset + `Complete::reclaim_undelivered_bytes`, plus pre-populated
    // `HEADERS + DATA + TRAILERS` and post-EOF `Streaming::size_hint()`.
    struct HoldOpenUpload;
    impl Body for HoldOpenUpload {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Pending
        }
        fn is_end_stream(&self) -> bool {
            false
        }
    }

    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let cfg = Http2Config::default()
            .initial_stream_window_size(65_535)
            .initial_connection_window_size(65_535)
            .adaptive_window(false);
        let local = LocalSettings::from_config(Some(&cfg));
        let control = Arc::new(H2Control::new(
            local.max_send_buf_size,
            recv_release_batch_for_windows(
                local.initial_stream_window_size,
                local.initial_connection_window_size,
            ),
        ));
        let submit_queue: Arc<H2SubmitQueue<HoldOpenUpload>> = Arc::new(H2SubmitQueue::new());
        let driver = H2Driver::new_with_clock(
            RuntimeH2Clock::<FakeRuntime>::default(),
            local,
            io,
            Arc::clone(&control),
            Arc::clone(&submit_queue),
        );
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        // 3a. Rejected `HEADERS(END_STREAM)` with open upload -> RST_STREAM(1, CANCEL).
        let (tx_empty, rx_empty) = response_channel();
        assert!(
            submit_queue
                .try_submit(
                    SubmittedRequest {
                        request: Request::builder()
                            .method(Method::POST)
                            .uri("https://reclaim.example/empty-end")
                            .version(Version::HTTP_2)
                            .body(HoldOpenUpload)
                            .unwrap(),
                        responder: tx_empty,
                        recover_on_pre_submit: false,
                    },
                    &control,
                )
                .is_ok()
        );
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();
        assert_eq!(rx_empty.cancel(), ResponseCancelOutcome::CancelStream(1));
        peer.push_bytes(&response_headers_wire(1, StatusCode::NO_CONTENT, &[], true));
        rt.run_until_stalled();
        let frames_empty = parse_client_frames(&peer.take_client_bytes());
        assert!(
            frames_empty
                .iter()
                .any(|(hdr, payload)| hdr.frame_type == 0x03
                    && hdr.stream_id == 1
                    && payload == &Reason::Cancel.code().to_be_bytes())
        );

        // 3b. Rejected `Complete` (`HEADERS + DATA(END_STREAM)` in one read) with
        //     open upload -> RST_STREAM(3, CANCEL) + 36 KiB `WINDOW_UPDATE(0)`.
        let (tx_complete, rx_complete) = response_channel();
        assert!(
            submit_queue
                .try_submit(
                    SubmittedRequest {
                        request: Request::builder()
                            .method(Method::POST)
                            .uri("https://reclaim.example/complete-end")
                            .version(Version::HTTP_2)
                            .body(HoldOpenUpload)
                            .unwrap(),
                        responder: tx_complete,
                        recover_on_pre_submit: false,
                    },
                    &control,
                )
                .is_ok()
        );
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();
        assert_eq!(rx_complete.cancel(), ResponseCancelOutcome::CancelStream(3));
        let mut complete_wire = response_headers_wire(3, StatusCode::OK, &[], false);
        complete_wire.extend_from_slice(&data_wire(3, &vec![b'q'; 16 * 1024], false));
        complete_wire.extend_from_slice(&data_wire(3, &vec![b'r'; 16 * 1024], false));
        complete_wire.extend_from_slice(&data_wire(3, &vec![b's'; 4 * 1024], true));
        peer.push_bytes(&complete_wire);
        rt.run_until_stalled();
        let frames_complete = parse_client_frames(&peer.take_client_bytes());
        assert!(
            frames_complete
                .iter()
                .any(|(hdr, payload)| hdr.frame_type == 0x03
                    && hdr.stream_id == 3
                    && payload == &Reason::Cancel.code().to_be_bytes())
        );
        let conn_wu_complete: u32 = frames_complete
            .iter()
            .filter(|(hdr, payload)| {
                hdr.frame_type == 0x08 && hdr.stream_id == 0 && payload.len() == 4
            })
            .map(|(_, payload)| {
                u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
            })
            .sum();
        assert_eq!(conn_wu_complete, 36 * 1024);

        // 3c. Pre-populated `HEADERS + DATA + TRAILERS` in one read and
        //     `Streaming::size_hint()` returning `exact(0)` once ended.
        let (tx_tr, rx_tr) = response_channel();
        assert!(
            submit_queue
                .try_submit(
                    SubmittedRequest {
                        request: Request::builder()
                            .method(Method::POST)
                            .uri("https://reclaim.example/prepop-trailers")
                            .version(Version::HTTP_2)
                            .body(HoldOpenUpload)
                            .unwrap(),
                        responder: tx_tr,
                        recover_on_pre_submit: false,
                    },
                    &control,
                )
                .is_ok()
        );
        rt.run_until_stalled();
        let mut tr_wire = response_headers_wire(5, StatusCode::OK, &[], false);
        tr_wire.extend_from_slice(&data_wire(5, b"prepop", false));
        {
            let mut enc = Encoder::default();
            let mut block = Vec::new();
            enc.begin_block(&mut block);
            enc.encode_field(b"x-end", b"1", Indexing::Without, &mut block);
            let mut out = BytesMut::new();
            frame::encode_headers_block(5, &block, true, 16_384, &mut out);
            tr_wire.extend_from_slice(&out);
        }
        peer.push_bytes(&tr_wire);
        rt.run_until_stalled();
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Some(Ok(mut opened))) = rx_tr.poll_response(&mut cx) else {
            unreachable!("expected pre-populated streaming response with trailers");
        };
        let Poll::Ready(Some(Ok(d))) = Pin::new(&mut opened.body).poll_frame(&mut cx) else {
            unreachable!("expected pre-populated data frame");
        };
        assert_eq!(d.into_data().unwrap().as_ref(), b"prepop");
        let Poll::Ready(Some(Ok(t))) = Pin::new(&mut opened.body).poll_frame(&mut cx) else {
            unreachable!("expected pre-populated trailers frame");
        };
        assert_eq!(t.into_trailers().unwrap()["x-end"], "1");
        assert!(opened.body.is_end_stream());
        assert_eq!(opened.body.size_hint().exact(), Some(0));

        // 3d. Pre-populated `2xx CONNECT` with `DATA(END_STREAM)` in same read
        //     sets `remote_closed = true` during pre-population.
        let (tx_ct, rx_ct) = response_channel();
        assert!(
            submit_queue
                .try_submit(
                    SubmittedRequest {
                        request: Request::builder()
                            .method(Method::CONNECT)
                            .uri("tunnel2.example:443")
                            .version(Version::HTTP_2)
                            .body(HoldOpenUpload)
                            .unwrap(),
                        responder: tx_ct,
                        recover_on_pre_submit: false,
                    },
                    &control,
                )
                .is_ok()
        );
        rt.run_until_stalled();
        let mut ct_wire = response_headers_wire(7, StatusCode::OK, &[], false);
        ct_wire.extend_from_slice(&data_wire(7, b"fin", true));
        peer.push_bytes(&ct_wire);
        rt.run_until_stalled();
        let Poll::Ready(Some(Ok(opened_ct))) = rx_ct.poll_response(&mut cx) else {
            unreachable!("expected CONNECT response");
        };
        drop(opened_ct);

        // Reset stream 5 (local upload still open) and close gracefully.
        control.reset_stream(5, Reason::Cancel);
        control.request_graceful_shutdown();
        rt.run_until_stalled();
    });
}

#[test]
fn timeline_boundary_preface_timestamps_and_far_future_keep_alive_segmentation() {
    FakeRuntime::enter(|rt| {
        // 1. Exact `PrefaceState::Valid` `MonoTime` timestamp shared between
        //    `H2Driver` and `H2Control::wait_preface_within`.
        rt.advance(Duration::from_millis(123));
        let (io, peer) = mock_duplex();
        let control = Arc::new(H2Control::new(65_535, 16_384));
        let submit_queue = Arc::new(H2SubmitQueue::<Empty<Bytes>>::new());
        let driver = H2Driver::new_with_clock(
            RuntimeH2Clock::<FakeRuntime>::default(),
            LocalSettings::default(),
            io,
            Arc::clone(&control),
            Arc::clone(&submit_queue),
        );
        rt.advance(Duration::from_millis(47));
        let expected_valid_at = MonoTime::ZERO.plus(Duration::from_millis(170));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let observed = rt
            .block_on(control.wait_preface_within::<FakeRuntime>(Duration::from_secs(1)))
            .expect("valid preface timestamp");
        assert_eq!(observed, expected_valid_at);
        control.request_graceful_shutdown();
        rt.run_until_stalled();

        // 2a. Exact `PrefaceState::Invalid` timestamp comparison: arrival
        //     strictly before `deadline` (31 ms < 50 ms) reports PROTOCOL_ERROR.
        let (io_bad, peer_bad) = mock_duplex();
        let control_bad = Arc::new(H2Control::new(65_535, 16_384));
        let submit_bad = Arc::new(H2SubmitQueue::<Empty<Bytes>>::new());
        let driver_bad = H2Driver::new_with_clock(
            RuntimeH2Clock::<FakeRuntime>::default(),
            LocalSettings::default(),
            io_bad,
            Arc::clone(&control_bad),
            submit_bad,
        );
        FakeRuntime::spawn_send(driver_bad);

        let mut wait_fut =
            pin!(control_bad.wait_preface_within::<FakeRuntime>(Duration::from_millis(50)));
        assert!(rt.poll_until_stalled(wait_fut.as_mut()).is_pending());
        rt.advance(Duration::from_millis(31));
        peer_bad.push_bytes(b"HTTP/1.1 200 OK\r\n\r\n");
        let err = match rt.poll_until_stalled(wait_fut.as_mut()) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected invalid preface error, got {other:?}"),
        };
        assert!(
            !err.is_timeout()
                && matches!(
                    err.http_protocol(),
                    Some(HttpProtocolError::Http2Protocol {
                        scope: Http2ErrorScope::Connection,
                        reason_code: 0x1,
                        ..
                    })
                ),
            "invalid preface arriving before deadline must report HTTP/2 PROTOCOL_ERROR, got {err:?}"
        );
        rt.run_until_stalled();

        // 2b. Exact boundary (`observed_at == deadline` at 50 ms): strict `< deadline`
        //     check in `MonoTime` classifies as preface timeout.
        let (io_edge, peer_edge) = mock_duplex();
        let control_edge = Arc::new(H2Control::new(65_535, 16_384));
        let submit_edge = Arc::new(H2SubmitQueue::<Empty<Bytes>>::new());
        let driver_edge = H2Driver::new_with_clock(
            RuntimeH2Clock::<FakeRuntime>::default(),
            LocalSettings::default(),
            io_edge,
            Arc::clone(&control_edge),
            submit_edge,
        );
        FakeRuntime::spawn_send(driver_edge);

        let mut wait_edge =
            pin!(control_edge.wait_preface_within::<FakeRuntime>(Duration::from_millis(50)));
        assert!(rt.poll_until_stalled(wait_edge.as_mut()).is_pending());
        rt.advance(Duration::from_millis(50));
        peer_edge.push_bytes(b"HTTP/1.1 200 OK\r\n\r\n");
        let edge_err = match rt.poll_until_stalled(wait_edge.as_mut()) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected timeout at exact deadline boundary, got {other:?}"),
        };
        assert!(
            edge_err.is_timeout(),
            "invalid preface arriving exactly at deadline must report timeout, got {edge_err:?}"
        );
        rt.run_until_stalled();

        // 3. Far-future `keep_alive_interval = Some(Duration::MAX)`:
        //    `RuntimeH2Clock` + `SleepUntilMono` segments in bounded
        //    `MAX_SLEEP_SEGMENT` chunks, never emits premature PINGs, and
        //    parks cleanly with zero timers when `FakeClock` reaches `MonoTime::MAX`.
        let cfg = Http2Config::new()
            .keep_alive_interval(Some(Duration::MAX))
            .keep_alive_timeout(Duration::from_secs(5))
            .keep_alive_while_idle(true);
        let (io_far, peer_far) = mock_duplex();
        let start_far = FakeRuntime::now();
        let (conn_far, driver_far) = handshake_with_clock_instance::<_, _, Empty<Bytes>>(
            RuntimeH2Clock::<FakeRuntime>::default(),
            io_far,
            LocalSettings::from_config(Some(&cfg)),
        );
        FakeRuntime::spawn_send(driver_far);

        peer_far.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer_far.take_client_bytes();

        assert_eq!(
            rt.clock().next_deadline(),
            Some(start_far.plus(MAX_SLEEP_SEGMENT)),
            "far-future keep-alive must arm a bounded MAX_SLEEP_SEGMENT timer"
        );

        // Advance one full 24-day segment: wakes, emits zero PINGs, re-arms next 24-day segment.
        rt.advance(MAX_SLEEP_SEGMENT);
        rt.run_until_stalled();
        let after_seg1 = parse_client_frames(&peer_far.take_client_bytes());
        assert!(
            !after_seg1
                .iter()
                .any(|(hdr, _)| hdr.frame_type == frame::TYPE_PING),
            "far-future segmented wake must not emit premature PING: {after_seg1:?}"
        );
        assert_eq!(
            rt.clock().next_deadline(),
            Some(start_far.plus(MAX_SLEEP_SEGMENT * 2)),
            "far-future keep-alive must re-arm the next bounded segment"
        );

        // Native 96-bit `MonoTime` reaches `start_far + Duration::MAX`
        // losslessly: 1 second shy of `Duration::MAX` emits zero PINGs, and
        // reaching `Duration::MAX` emits the expected keep-alive PING.
        let full_ka_deadline = start_far.plus(Duration::MAX);
        rt.advance_to(full_ka_deadline.minus(Duration::from_secs(1)));
        rt.run_until_stalled();
        let before_ka = parse_client_frames(&peer_far.take_client_bytes());
        assert!(
            !before_ka
                .iter()
                .any(|(hdr, _)| hdr.frame_type == frame::TYPE_PING),
            "keep-alive must not emit PING 1s before Duration::MAX: {before_ka:?}"
        );
        assert_eq!(rt.clock().next_deadline(), Some(full_ka_deadline));

        rt.advance(Duration::from_secs(1));
        rt.run_until_stalled();
        let at_ka = parse_client_frames(&peer_far.take_client_bytes());
        let ping_payload = at_ka
            .iter()
            .find_map(|(hdr, payload)| {
                (hdr.frame_type == frame::TYPE_PING && (hdr.flags & frame::FLAG_ACK) == 0)
                    .then(|| payload.clone())
            })
            .expect("expected keep-alive PING at exact Duration::MAX deadline");
        let ping_arr: [u8; 8] = ping_payload.try_into().expect("8-byte PING payload");
        let mut ping_ack = BytesMut::new();
        frame::encode_ping(true, ping_arr, &mut ping_ack);
        peer_far.push_bytes(&ping_ack);
        rt.run_until_stalled();

        // Advance across the second lossless `Duration::MAX` interval and ACK
        // PING #2 so the next `last_activity + Duration::MAX` overflows
        // `MonoTime::MAX` (`checked_add == None`).
        let second_ka_deadline = full_ka_deadline.plus(Duration::MAX);
        assert!(
            second_ka_deadline.checked_add(Duration::MAX).is_none(),
            "third Duration::MAX interval from MonoTime::ZERO must overflow MonoTime::MAX"
        );
        rt.advance_to(second_ka_deadline);
        rt.run_until_stalled();
        let at_ka2 = parse_client_frames(&peer_far.take_client_bytes());
        let ping2_payload = at_ka2
            .iter()
            .find_map(|(hdr, payload)| {
                (hdr.frame_type == frame::TYPE_PING && (hdr.flags & frame::FLAG_ACK) == 0)
                    .then(|| payload.clone())
            })
            .expect("expected second keep-alive PING at exact 2*Duration::MAX deadline");
        let ping2_arr: [u8; 8] = ping2_payload.try_into().expect("8-byte PING payload");
        let mut ping2_ack = BytesMut::new();
        frame::encode_ping(true, ping2_arr, &mut ping2_ack);
        peer_far.push_bytes(&ping2_ack);
        rt.run_until_stalled();

        // After ACK at `second_ka_deadline`, the next `Duration::MAX` deadline
        // overflows `MonoTime::MAX` (`checked_add == None`), so advancing to
        // `MonoTime::MAX` parks cleanly with zero timers and zero premature PINGs.
        rt.advance_to(MonoTime::MAX);
        rt.run_until_stalled();
        let after_max = parse_client_frames(&peer_far.take_client_bytes());
        assert!(
            !after_max
                .iter()
                .any(|(hdr, _)| hdr.frame_type == frame::TYPE_PING),
            "overflowing MonoTime::MAX wake must not emit premature PING: {after_max:?}"
        );
        assert_eq!(rt.pending_timers(), 0);

        // Connection remains healthy and serves a normal GET while parked.
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://far-ka.example/ok")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut req_fut = pin!(conn_far.send_request(req));
        assert!(rt.poll_until_stalled(req_fut.as_mut()).is_pending());
        peer_far.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], true));
        let opened = match rt.poll_until_stalled(req_fut.as_mut()) {
            Poll::Ready(Ok(o)) => o,
            other => panic!("expected 200 OK while keep-alive parked, got {other:?}"),
        };
        assert_eq!(opened.response.status(), StatusCode::OK);

        // 4. Terminal flush at `MonoTime::MAX` does NOT prematurely fire
        //    on `checked_add` overflow; the driver stays alive waiting to
        //    flush, and once writes unpause, the reciprocal GOAWAY flushes and
        //    the driver exits cleanly.
        peer_far.set_pause_writes(true);
        drop(conn_far);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(
            rt.pending_tasks(),
            1,
            "terminal flush at MonoTime::MAX must stay pending until flush completes"
        );
        peer_far.set_pause_writes(false);
        rt.run_until_stalled();
        assert_eq!(rt.pending_tasks(), 0);
        let flush_frames = parse_client_frames(&peer_far.take_client_bytes());
        assert!(
            flush_frames
                .iter()
                .any(|(hdr, _)| hdr.frame_type == frame::TYPE_GOAWAY),
            "expected reciprocal GOAWAY once writes unpaused, got {flush_frames:?}"
        );

        // 5. `wait_preface_within` at `MonoTime::MAX` does NOT prematurely
        //    time out on `checked_add` overflow; it parks cleanly with zero
        //    timers and resolves when peer SETTINGS arrives.
        let (io_max, peer_max) = mock_duplex();
        let (conn_max, driver_max) = handshake::<FakeRuntime, _, Empty<Bytes>>(io_max, None);
        FakeRuntime::spawn_send(driver_max);
        {
            let mut wait_max = pin!(
                conn_max
                    .control()
                    .wait_preface_within::<FakeRuntime>(Duration::from_secs(5))
            );
            assert!(rt.poll_until_stalled(wait_max.as_mut()).is_pending());
            assert_eq!(rt.pending_timers(), 0);
            peer_max.push_bytes(&settings_wire(&[]));
            let observed_max = match rt.poll_until_stalled(wait_max.as_mut()) {
                Poll::Ready(Ok(ts)) => ts,
                other => panic!("expected valid SETTINGS at MonoTime::MAX, got {other:?}"),
            };
            assert_eq!(observed_max, MonoTime::MAX);
        }
        drop(conn_max);
        rt.run_until_stalled();
        assert_eq!(rt.pending_tasks(), 0);
    });

    // 6. `wait_preface_within(Duration::MAX)` segments cleanly at
    //    `MAX_SLEEP_SEGMENT` without premature timeout and still resolves on
    //    SETTINGS arrival after advancing a segment.
    FakeRuntime::enter(|rt| {
        let start = FakeRuntime::now();
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);
        {
            let mut wait_fut = pin!(
                conn.control()
                    .wait_preface_within::<FakeRuntime>(Duration::MAX)
            );
            assert!(rt.poll_until_stalled(wait_fut.as_mut()).is_pending());
            assert_eq!(
                rt.clock().next_deadline(),
                Some(start.plus(MAX_SLEEP_SEGMENT))
            );

            rt.advance(MAX_SLEEP_SEGMENT);
            assert!(rt.poll_until_stalled(wait_fut.as_mut()).is_pending());
            assert_eq!(
                rt.clock().next_deadline(),
                Some(start.plus(MAX_SLEEP_SEGMENT * 2))
            );

            peer.push_bytes(&settings_wire(&[]));
            let observed = match rt.poll_until_stalled(wait_fut.as_mut()) {
                Poll::Ready(Ok(ts)) => ts,
                other => panic!("expected SETTINGS after segmented wait, got {other:?}"),
            };
            assert_eq!(observed, MonoTime::ZERO.plus(MAX_SLEEP_SEGMENT));
        }
        drop(conn);
        rt.run_until_stalled();
        assert_eq!(rt.pending_tasks(), 0);
    });
}

#[cfg(feature = "__fuzz")]
#[test]
fn tunnel_io_fuzz_harness_covers_split_reads_backpressure_permit_and_zero_eof() {
    use super::fuzz_harness::{FuzzTunnelOp, FuzzTunnelScenario, run_tunnel_io_sequence};

    // Clean CONNECT tunnel with 0-cap read, split read_buf drain, empty write,
    // send-buffer backpressure, flush, shutdown, and submitted H2 permit.
    run_tunnel_io_sequence(FuzzTunnelScenario {
        local_mode: false,
        extended_connect: false,
        attach_permit: true,
        permit_submitted: true,
        read_chunk_cap: 7,
        write_chunk_cap: 5,
        max_send_buf_size: 4,
        initial_stream_window_size: 1_024,
        initial_connection_window_size: 65_535,
        peer_initial_window_size: Some(64),
        ops: vec![
            FuzzTunnelOp::PeerSendData {
                payload: b"hello-tunnel!".to_vec(),
                fill_len: None,
                end_stream: false,
            },
            FuzzTunnelOp::StepDriver { max_polls: 4 },
            FuzzTunnelOp::Read { cap: 0 },
            FuzzTunnelOp::Read { cap: 4 },
            FuzzTunnelOp::Read { cap: 4 },
            FuzzTunnelOp::Read { cap: 16 },
            FuzzTunnelOp::PeerSendData {
                payload: Vec::new(),
                fill_len: Some(0),
                end_stream: true,
            },
            FuzzTunnelOp::StepDriver { max_polls: 4 },
            FuzzTunnelOp::Read { cap: 16 },
            FuzzTunnelOp::Read { cap: 16 },
            FuzzTunnelOp::Write { data: Vec::new() },
            FuzzTunnelOp::Write {
                data: b"abcdef".to_vec(),
            },
            FuzzTunnelOp::Write {
                data: b"xy".to_vec(),
            },
            FuzzTunnelOp::Flush,
            FuzzTunnelOp::StepDriver { max_polls: 6 },
            FuzzTunnelOp::Write {
                data: b"ef".to_vec(),
            },
            FuzzTunnelOp::Flush,
            FuzzTunnelOp::StepDriver { max_polls: 6 },
            FuzzTunnelOp::Shutdown,
            FuzzTunnelOp::StepDriver { max_polls: 6 },
            FuzzTunnelOp::Shutdown,
        ],
    });

    // Extended CONNECT tunnel dropped with unread buffered bytes and unsubmitted
    // vs submitted permit paths under LocalMode.
    run_tunnel_io_sequence(FuzzTunnelScenario {
        local_mode: true,
        extended_connect: true,
        attach_permit: true,
        permit_submitted: true,
        read_chunk_cap: 0,
        write_chunk_cap: 0,
        max_send_buf_size: 16,
        initial_stream_window_size: 1_024,
        initial_connection_window_size: 65_535,
        peer_initial_window_size: Some(0),
        ops: vec![
            FuzzTunnelOp::PeerSendData {
                payload: b"unread-tail".to_vec(),
                fill_len: None,
                end_stream: false,
            },
            FuzzTunnelOp::StepDriver { max_polls: 4 },
            FuzzTunnelOp::Read { cap: 3 },
            FuzzTunnelOp::Write {
                data: b"blocked".to_vec(),
            },
            FuzzTunnelOp::PeerWriteError { kind: Some(0) },
            FuzzTunnelOp::StepDriver { max_polls: 4 },
            FuzzTunnelOp::Write {
                data: b"after-err".to_vec(),
            },
            FuzzTunnelOp::Flush,
            FuzzTunnelOp::Shutdown,
            FuzzTunnelOp::DropTunnel,
        ],
    });
}

#[test]
fn driver_keep_alive_idle_reuse_avoids_zero_ms_ping_and_preface_uses_fresh_close_timestamp() {
    // 1. Driver with `keep_alive_while_idle == false` sits idle longer than
    //    `keep_alive_interval`, then opens a request: no immediate 0 ms PING is
    //    written on the wire; the first keep-alive PING fires after a full
    //    `keep_alive_interval` from stream open, and times out after
    //    `keep_alive_timeout`.
    FakeRuntime::enter(|rt| {
        let cfg = Http2Config::new()
            .keep_alive_interval(Some(Duration::from_secs(10)))
            .keep_alive_timeout(Duration::from_secs(5))
            .keep_alive_while_idle(false);
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, Some(&cfg));
        FakeRuntime::spawn_send(driver);

        peer.push_bytes(&settings_wire(&[]));
        rt.run_until_stalled();
        let _ = peer.take_client_bytes();

        // Sit idle well past keep_alive_interval without any PING or timer.
        rt.advance_and_drive(Duration::from_secs(25));
        assert!(peer.take_client_bytes().is_empty());

        let req = Request::builder()
            .method(Method::GET)
            .uri("https://example.com/idle-reuse")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        let mut resp_fut = pin!(conn.send_request(req));
        assert!(rt.poll_until_stalled(resp_fut.as_mut()).is_pending());

        // Inspect all frames sent on stream open: only HEADERS, zero PING.
        let sent_on_open = peer.take_client_bytes();
        let mut slice = sent_on_open.as_slice();
        let mut saw_headers = false;
        let mut saw_ping = false;
        while slice.len() >= 9 {
            let hdr = FrameHeader::parse(slice[..9].try_into().unwrap());
            match hdr.frame_type {
                frame::TYPE_HEADERS => saw_headers = true,
                frame::TYPE_PING => saw_ping = true,
                _ => {}
            }
            slice = &slice[9 + hdr.length as usize..];
        }
        assert!(saw_headers, "expected HEADERS frame on open");
        assert!(
            !saw_ping,
            "opening a stream after long idle must not immediately emit a 0 ms PING"
        );

        // At +9s: still no keep-alive PING.
        rt.advance_and_drive(Duration::from_secs(9));
        assert!(peer.take_client_bytes().is_empty());

        // At +10s: keep-alive PING fires on the wire.
        rt.advance_and_drive(Duration::from_secs(1));
        let ping_bytes = peer.take_client_bytes();
        assert!(
            ping_bytes.len() >= 17 && ping_bytes[3] == frame::TYPE_PING && ping_bytes[4] == 0,
            "expected keep-alive PING frame at +10s, got {ping_bytes:?}"
        );

        // At +15s (5s timeout with no PING ACK): request fails with timeout.
        rt.advance_and_drive(Duration::from_secs(5));
        let err = match rt.poll_until_stalled(resp_fut.as_mut()) {
            Poll::Ready(Err(H2SendOutcome::Failed(err))) => err,
            other => panic!("expected keep-alive timeout error, got {other:?}"),
        };
        assert!(err.is_timeout(), "expected timeout, got {err:?}");
        drop(conn);
    });

    // 2. Partial preface read at t0 followed by silent stall past probe
    //    deadline and later local shutdown (with no new read) must NOT stamp
    //    the stale t0 read timestamp onto driver termination.
    FakeRuntime::enter(|rt| {
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        let control = Arc::clone(conn.control());
        FakeRuntime::spawn_send(driver);

        // Peer sends 1 byte of an incomplete frame header at t0, then goes silent.
        peer.push_bytes(&[0]);
        rt.run_until_stalled();

        let mut preface_fut =
            pin!(control.wait_preface_within::<FakeRuntime>(Duration::from_millis(200)));
        assert!(rt.poll_until_stalled(preface_fut.as_mut()).is_pending());

        // Advance past the 200 ms probe deadline before closing locally without
        // polling `preface_fut`, so driver termination runs at t0 + 300 ms.
        rt.advance(Duration::from_millis(300));
        control.request_graceful_shutdown();
        drop(conn);
        rt.run_until_stalled();

        let err = match rt.poll_until_stalled(preface_fut.as_mut()) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected preface timeout error, got {other:?}"),
        };
        assert!(
            err.is_timeout(),
            "stale read timestamp must not classify post-deadline shutdown as pre-deadline close: {err:?}"
        );
        assert!(matches!(
            err.http_protocol(),
            Some(HttpProtocolError::Timeout {
                version: Some(HttpProtocolVersion::Http2),
                ..
            })
        ));
    });

    // 3. Post-deadline `request_graceful_shutdown()` waking `wait_preface_within`
    //    BEFORE `H2Driver` runs (`terminal_error_at == None`) must still return
    //    preface timeout rather than `Http2Closed`, while pre-deadline shutdown
    //    still classifies as `Http2Closed`.
    FakeRuntime::enter(|rt| {
        let (io, _peer) = mock_duplex();
        let (conn, _driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        let control = Arc::clone(conn.control());
        // Intentionally do not spawn `_driver`, leaving `terminal_error_at == None`.
        let mut preface_fut =
            pin!(control.wait_preface_within::<FakeRuntime>(Duration::from_millis(200)));
        assert!(rt.poll_until_stalled(preface_fut.as_mut()).is_pending());

        rt.advance(Duration::from_millis(250));
        control.request_graceful_shutdown();
        let err = match rt.poll_until_stalled(preface_fut.as_mut()) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected preface timeout error, got {other:?}"),
        };
        assert!(
            err.is_timeout(),
            "post-deadline LocalShutdown with terminal_error_at == None must report timeout, got {err:?}"
        );
        drop(conn);

        let (io2, _peer2) = mock_duplex();
        let (conn2, _driver2) = handshake::<FakeRuntime, _, Empty<Bytes>>(io2, None);
        let control2 = Arc::clone(conn2.control());
        let mut preface_fut2 =
            pin!(control2.wait_preface_within::<FakeRuntime>(Duration::from_millis(200)));
        assert!(rt.poll_until_stalled(preface_fut2.as_mut()).is_pending());

        rt.advance(Duration::from_millis(50));
        control2.request_graceful_shutdown();
        let err2 = match rt.poll_until_stalled(preface_fut2.as_mut()) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected ConnectionClosed error, got {other:?}"),
        };
        assert!(
            !err2.is_timeout()
                && matches!(
                    err2.http_protocol(),
                    Some(HttpProtocolError::ConnectionClosed { .. })
                ),
            "pre-deadline LocalShutdown must report ConnectionClosed, got {err2:?}"
        );
        drop(conn2);
    });
}

#[test]
fn erased_runtime_h2_clocks_drive_virtual_deadlines_for_send_and_local_modes() {
    fn assert_send_clock<T: Send + Sync + Copy + 'static>(_: T) {}
    fn assert_send_driver<T: Future<Output = ()> + Send + Unpin>(_: &T) {}
    fn assert_send_future<F: Future + Send>(_: &F) {}

    FakeRuntime::enter(|rt| {
        let mc = MonoClock::for_runtime::<FakeRuntime>();
        let clock = ErasedRuntimeH2ClockSend::new::<FakeRuntime>(mc);
        assert_send_clock(clock);
        assert!(clock.control_clock().is_some());

        // 1. Timeout path under `wait_preface_with_clock` (exact boundary: 99ms pending, 100ms timeout).
        let (io, _peer) = mock_duplex();
        let (conn, driver) = handshake_with_clock_instance::<_, _, Empty<Bytes>>(
            clock,
            io,
            LocalSettings::default(),
        );
        assert_send_driver(&driver);
        let control = Arc::clone(conn.control());
        let mut fut = pin!(control.wait_preface_with_clock(&clock, Duration::from_millis(100)));
        assert_send_future(&fut);
        assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
        rt.advance(Duration::from_millis(99));
        assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
        rt.advance(Duration::from_millis(1));
        let err = match rt.poll_until_stalled(fut.as_mut()) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected timeout, got {other:?}"),
        };
        assert!(err.is_timeout());
        drop(driver);
        drop(conn);

        // 2. Active `H2Driver` polling: preface SETTINGS timestamp + keep-alive PING timer.
        let (io, peer) = mock_duplex();
        let local = LocalSettings {
            keep_alive_interval: Some(Duration::from_secs(5)),
            keep_alive_timeout: Duration::from_secs(2),
            keep_alive_while_idle: true,
            ..Default::default()
        };
        let (conn, driver) = handshake_with_clock_instance::<_, _, Empty<Bytes>>(clock, io, local);
        FakeRuntime::spawn_send(driver);
        let control = Arc::clone(conn.control());
        let mut preface_fut =
            pin!(control.wait_preface_with_clock(&clock, Duration::from_millis(100)));
        assert!(rt.poll_until_stalled(preface_fut.as_mut()).is_pending());

        rt.advance(Duration::from_millis(40));
        let expected_at = clock.now();
        peer.push_bytes(&settings_wire(&[]));
        let observed_at = match rt.poll_until_stalled(preface_fut.as_mut()) {
            Poll::Ready(Ok(at)) => at,
            other => panic!("expected preface Ok, got {other:?}"),
        };
        assert_eq!(observed_at, expected_at);

        // Fast-path: already-valid preface resolves immediately without arming a timer.
        let before_timers = rt.pending_timers();
        let fast_at = rt
            .block_on(control.wait_preface_with_clock(&clock, Duration::from_millis(100)))
            .expect("already-valid preface must resolve on fast path");
        assert_eq!(fast_at, expected_at);
        assert_eq!(rt.pending_timers(), before_timers);

        // Keep-alive PING fires through `H2Timers<ErasedRuntimeH2ClockSend>` after 5s.
        let _ = peer.take_client_bytes();
        rt.advance(Duration::from_secs(5));
        rt.run_until_stalled();
        let ping_frames = parse_client_frames(&peer.take_client_bytes());
        assert!(
            ping_frames.iter().any(|(hdr, _)| hdr.frame_type == 0x6),
            "expected keep-alive PING frame from erased Send clock, got {ping_frames:?}"
        );
        // 3. Stalled socket during local GOAWAY flush exits cleanly at TERMINAL_FLUSH_TIMEOUT (2s).
        let (io, peer) = mock_duplex();
        let (conn, driver) = handshake_with_clock_instance::<_, _, Empty<Bytes>>(
            clock,
            io,
            LocalSettings::default(),
        );
        let mut drv = pin!(driver);
        assert!(rt.poll_until_stalled(drv.as_mut()).is_pending());
        peer.push_bytes(&settings_wire(&[]));
        assert!(rt.poll_until_stalled(drv.as_mut()).is_pending());
        peer.set_pause_writes(true);
        conn.control().request_graceful_shutdown();
        assert!(rt.poll_until_stalled(drv.as_mut()).is_pending());
        rt.advance(Duration::from_millis(1999));
        assert!(rt.poll_until_stalled(drv.as_mut()).is_pending());
        rt.advance(Duration::from_millis(1));
        assert!(rt.poll_until_stalled(drv.as_mut()).is_ready());
        drop(conn);
    });

    FakeLocalRuntime::enter(|rt| {
        let mc = MonoClock::for_runtime::<FakeLocalRuntime>();
        let clock = ErasedRuntimeH2ClockLocal::new::<FakeLocalRuntime>(mc);
        assert!(clock.control_clock().is_some());

        // 1. Timeout boundary parity (99ms pending, 100ms timeout).
        let (io, _peer) = mock_duplex();
        let (conn, driver) = handshake_with_clock_instance::<_, _, Empty<Bytes>>(
            clock,
            io,
            LocalSettings::default(),
        );
        let control = Arc::clone(conn.control());
        let mut fut = pin!(control.wait_preface_with_clock(&clock, Duration::from_millis(100)));
        assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
        rt.advance(Duration::from_millis(99));
        assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
        rt.advance(Duration::from_millis(1));
        let err = match rt.poll_until_stalled(fut.as_mut()) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected timeout, got {other:?}"),
        };
        assert!(err.is_timeout());
        drop(driver);
        drop(conn);

        // 2. Active `H2Driver` polling under `LocalMode`: preface SETTINGS + keep-alive PING.
        let (io, peer) = mock_duplex();
        let local = LocalSettings {
            keep_alive_interval: Some(Duration::from_secs(5)),
            keep_alive_timeout: Duration::from_secs(2),
            keep_alive_while_idle: true,
            ..Default::default()
        };
        let (conn, driver) = handshake_with_clock_instance::<_, _, Empty<Bytes>>(clock, io, local);
        FakeLocalRuntime::spawn_local(driver);
        let control = Arc::clone(conn.control());
        let mut preface_fut =
            pin!(control.wait_preface_with_clock(&clock, Duration::from_millis(100)));
        assert!(rt.poll_until_stalled(preface_fut.as_mut()).is_pending());

        rt.advance(Duration::from_millis(35));
        let expected_at = clock.now();
        peer.push_bytes(&settings_wire(&[]));
        let observed_at = match rt.poll_until_stalled(preface_fut.as_mut()) {
            Poll::Ready(Ok(at)) => at,
            other => panic!("expected local preface Ok, got {other:?}"),
        };
        assert_eq!(observed_at, expected_at);

        let _ = peer.take_client_bytes();
        rt.advance(Duration::from_secs(5));
        rt.run_until_stalled();
        let ping_frames = parse_client_frames(&peer.take_client_bytes());
        assert!(
            ping_frames.iter().any(|(hdr, _)| hdr.frame_type == 0x6),
            "expected keep-alive PING frame from erased Local clock, got {ping_frames:?}"
        );
        drop(conn);
        rt.run_until_stalled();
    });
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "MonoClock")]
fn erased_runtime_h2_clock_send_rejects_mismatched_runtime() {
    let _ = ErasedRuntimeH2ClockSend::new::<FakeRuntime>(MonoClock::system());
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "MonoClock")]
fn erased_runtime_h2_clock_local_rejects_mismatched_runtime() {
    let _ = ErasedRuntimeH2ClockLocal::new::<FakeLocalRuntime>(MonoClock::system());
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "MonoClock")]
fn wait_preface_with_clock_rejects_mismatched_timeline() {
    FakeRuntime::enter(|rt| {
        let mc_driver = MonoClock::for_runtime::<FakeRuntime>();
        let clock_driver = ErasedRuntimeH2ClockSend::new::<FakeRuntime>(mc_driver);
        let (io, _peer) = mock_duplex();
        let (conn, _driver) = handshake_with_clock_instance::<_, _, Empty<Bytes>>(
            clock_driver,
            io,
            LocalSettings::default(),
        );
        rt.advance(Duration::from_millis(10));
        let mc_other = MonoClock::for_runtime::<FakeLocalRuntime>();
        let clock_other = ErasedRuntimeH2ClockLocal::new::<FakeLocalRuntime>(mc_other);
        let mut fut = pin!(
            conn.control()
                .wait_preface_with_clock(&clock_other, Duration::from_millis(50))
        );
        let _ = rt.poll_until_stalled(fut.as_mut());
    });
}

#[test]
fn wait_preface_clock_binding_covers_unbound_custom_and_zero_timeout() {
    struct CustomTimerClock(MonoClock);

    impl H2Clock for CustomTimerClock {
        type Sleep = Pin<Box<SleepUntilMono<FakeRuntime>>>;

        fn now(&self) -> MonoTime {
            self.0.now()
        }

        fn sleep_until(&self, deadline: MonoTime) -> Self::Sleep {
            Box::pin(self.0.sleep_until::<FakeRuntime>(deadline))
        }
    }

    FakeRuntime::enter(|rt| {
        // 1. Standalone unbound `H2Control::new` binds on `wait_preface_within`.
        let unbound = H2Control::new(16 * 1024, 1024);
        let err = rt
            .block_on(unbound.wait_preface_within::<FakeRuntime>(Duration::ZERO))
            .unwrap_err();
        assert!(err.is_timeout());

        // 2. Custom `control_clock() == None` clock with `HAS_TIMER == true` binds cleanly
        //    on both driver construction and `wait_preface_with_clock` (including Duration::ZERO).
        let custom = CustomTimerClock(MonoClock::for_runtime::<FakeRuntime>());
        let (io, _peer) = mock_duplex();
        let (conn, _driver) = handshake_with_clock_instance::<_, _, Empty<Bytes>>(
            custom,
            io,
            LocalSettings::default(),
        );
        let err = rt
            .block_on(conn.control().wait_preface_with_clock(
                &CustomTimerClock(MonoClock::for_runtime::<FakeRuntime>()),
                Duration::ZERO,
            ))
            .unwrap_err();
        assert!(err.is_timeout());
        assert_eq!(rt.pending_timers(), 0);
    });
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "clock timeline mismatch")]
fn h2_driver_new_with_clock_rejects_custom_clock_on_mono_bound_control() {
    FakeRuntime::enter(|_rt| {
        let control = Arc::new(H2Control::with_clock(
            16 * 1024,
            1024,
            MonoClock::for_runtime::<FakeRuntime>(),
        ));
        let submit_queue = Arc::new(H2SubmitQueue::<Empty<Bytes>>::new());
        let (io, _peer) = mock_duplex();
        let _driver = H2Driver::new_with_clock(
            FixedH2Clock(MonoTime::ZERO),
            LocalSettings::default(),
            io,
            control,
            submit_queue,
        );
    });
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "clock timeline mismatch")]
fn wait_preface_within_rejects_custom_clock_driver_control() {
    FakeRuntime::enter(|rt| {
        let (io, _peer) = mock_duplex();
        let (conn, _driver) = handshake_with_clock_instance::<_, _, Empty<Bytes>>(
            FixedH2Clock(MonoTime::ZERO),
            io,
            LocalSettings::default(),
        );
        let mut fut = pin!(
            conn.control()
                .wait_preface_within::<FakeRuntime>(Duration::from_millis(10))
        );
        let _ = rt.poll_until_stalled(fut.as_mut());
    });
}

#[test]
fn h2_driver_resamples_clock_fresh_across_distinct_events_in_single_poll() {
    #[derive(Clone)]
    struct CountingClock {
        samples: Arc<AtomicUsize>,
    }

    impl H2Clock for CountingClock {
        type Sleep = std::future::Pending<()>;
        const HAS_TIMER: bool = true;

        fn now(&self) -> MonoTime {
            let n = self.samples.fetch_add(1, Ordering::SeqCst) + 1;
            MonoTime::ZERO.saturating_add(Duration::from_millis(n as u64))
        }

        fn sleep_until(&self, _deadline: MonoTime) -> Self::Sleep {
            std::future::pending()
        }
    }

    let samples = Arc::new(AtomicUsize::new(0));
    let clock = CountingClock {
        samples: Arc::clone(&samples),
    };
    let (io, peer) = mock_duplex();
    let (conn, mut driver) = handshake_with_clock_instance::<_, _, Empty<Bytes>>(
        clock.clone(),
        io,
        LocalSettings::default(),
    );
    // Handshake samples once when initializing `ClientConnection`.
    assert_eq!(samples.load(Ordering::SeqCst), 1);

    // Queue three independent events before polling the driver once:
    // 1. A control command (`process_commands`),
    // 2. A newly submitted request (`open_submitted_requests`),
    // 3. Peer server SETTINGS bytes (`poll_read_incoming`).
    conn.control().reset_stream(99, Reason::Cancel);
    let _req_fut = conn.send_request(
        Request::builder()
            .method(Method::GET)
            .uri("https://example.com/fresh-clock")
            .version(Version::HTTP_2)
            .body(Empty::new())
            .unwrap(),
    );
    peer.push_bytes(&settings_wire(&[]));

    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());

    // Distinct events must not share a cached timestamp across steps:
    // sample #1 (handshake) + #2 (`process_commands`) + #3 (`open_submitted_requests`)
    // + #4 (`poll_read_incoming`).
    assert_eq!(samples.load(Ordering::SeqCst), 4);
    let mut wait = pin!(
        conn.control()
            .wait_preface_with_clock(&clock, Duration::from_secs(1))
    );
    match wait.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(observed_at)) => {
            assert_eq!(
                observed_at,
                MonoTime::ZERO.saturating_add(Duration::from_millis(4))
            );
        }
        other => panic!("expected immediate valid preface timestamp, got {other:?}"),
    }
}
