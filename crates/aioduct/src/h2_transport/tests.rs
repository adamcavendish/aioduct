#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{HeaderValue, Method, Request, StatusCode, Version};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Empty, Full};
use hyper::rt::{Read, ReadBuf, ReadBufCursor, Write};
use parking_lot::Mutex as FastMutex;

use crate::error::{AioductError, Http2Initiator, HttpProtocolError, HttpProtocolVersion};
use crate::h2_proto::client::PrefaceState;
use crate::h2_proto::frame::{self, CLIENT_PREFACE, FRAME_HEADER_LEN, FrameHeader, Reason};
use crate::h2_proto::hpack::{Encoder, Indexing};
use crate::h2_proto::settings::{
    PeerConnectProtocolState, SETTINGS_ENABLE_CONNECT_PROTOCOL, SETTINGS_MAX_CONCURRENT_STREAMS,
};
use crate::http2::{Http2Config, Protocol};
use crate::observer::{
    ConnectionObservation, ConnectionObservationEvent, ConnectionObservationOwner, Interest,
    NoopRequestObservation, Observer, RequestInfo,
};
use crate::pool::connection::ConnectionMetrics;
use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};
use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};

use super::state::{AdmissionPhase, DriverExit, H2Control, MetricsAttachOutcome, RemoteGoAwayInfo};
use super::{H2SendOutcome, handshake};

// ── Fault-injecting in-memory duplex ─────────────────────────────────────────

struct DuplexState {
    peer_to_client: VecDeque<u8>,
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
        peer_to_client: VecDeque::new(),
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
            st.peer_to_client.extend(bytes);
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

        let mut send_fut = Box::pin(conn.send_request(req));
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
                initiator: Http2Initiator::Remote,
                reason_code: Some(0x2),
                last_stream_id: Some(0),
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
        let mut fut = Box::pin(conn.try_send_request(req));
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

        let mut f1 = Box::pin(conn.try_send_request(mk_req("/s1")));
        let mut f3 = Box::pin(conn.try_send_request(mk_req("/s3")));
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
                        initiator: Http2Initiator::Remote,
                        reason_code: Some(0),
                        last_stream_id: Some(1),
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

        let mut fut = Box::pin(conn.send_request(ext_req));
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
        assert!(matches!(
            Pin::new(&mut tunnel).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        rt.run_until_stalled();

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

        let mut f_bad = Box::pin(conn.send_request(bad_req));
        let mut f_good = Box::pin(conn.send_request(good_req));
        rt.run_until_stalled();

        // Stream 1 fails with isolated RequestBody error (NOT raw Io ConnectionReset!).
        match rt.poll_until_stalled(f_bad.as_mut()) {
            Poll::Ready(Err(H2SendOutcome::Failed(err))) => {
                assert!(matches!(
                    err.http_protocol(),
                    Some(HttpProtocolError::RequestBody { .. })
                ));
            }
            other => panic!("expected isolated RequestBody error, got {other:?}"),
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
            .keep_alive_interval(Duration::from_secs(5))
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
        let mut f1 = Box::pin(conn.try_send_request(mk_req("/s1", Some(b"local-body"))));
        let mut f3 = Box::pin(conn.try_send_request(mk_req("/s3", None)));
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
                        initiator: Http2Initiator::Remote,
                        reason_code: Some(0x7),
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
        assert_eq!(observed, rt.now());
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
                reason_code: Some(0x1),
                ..
            })
        ));
    });

    // 3. Silent peer times out at 200ms on virtual clock.
    FakeRuntime::enter(|rt| {
        let (io, _peer) = mock_duplex();
        let (conn, driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
        FakeRuntime::spawn_send(driver);
        let mut fut = Box::pin(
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
        let mut fut = Box::pin(conn.send_request(req));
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
        let mut driver = Box::pin(driver);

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
        let mut fut = Box::pin(conn.send_request(req));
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
        let mut fut = Box::pin(conn.send_request(req));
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
        let mut fut = Box::pin(conn.send_request(req));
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
        let mut write_fut = Box::pin(std::future::poll_fn(|cx| {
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
        let mut f1 = Box::pin(conn.send_request(mk_req("/s1")));
        let mut f2 = Box::pin(conn.send_request(mk_req("/queued")));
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
                        initiator: Http2Initiator::Remote,
                        last_stream_id: Some(1),
                        ..
                    })
                ));
            }
            other => {
                panic!("expected ProvenUnprocessed for queued request on GOAWAY, got {other:?}")
            }
        }

        // Subsequent `send_request` submitted after GOAWAY also reports ProvenUnprocessed.
        let mut f3 = Box::pin(conn.send_request(mk_req("/after-goaway")));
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
    let outcomes: [H2SendOutcome<Empty<Bytes>>; 4] = [
        H2SendOutcome::PreSubmitRejected {
            error: other_err.clone(),
            request: Box::new(req()),
        },
        H2SendOutcome::Recovered {
            error: other_err.clone(),
            request: Box::new(req()),
        },
        H2SendOutcome::ProvenUnprocessed(other_err.clone()),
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
    let ctrl = Arc::new(H2Control::new(16_384));
    ctrl.release_recv_capacity(1, 0);
    FakeRuntime::enter(|rt| {
        ctrl.terminate_admission(
            Some(AioductError::HttpProtocol(
                HttpProtocolError::Http2Protocol {
                    reason_code: Some(Reason::ProtocolError.code()),
                    message: "invalid connect protocol".to_owned(),
                },
            )),
            FakeRuntime::now(),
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
                reason_code: Some(1),
                ..
            })
        ));
    });

    // StreamChannel & H2UpgradeIo: partial reads into small ReadBuf, empty write,
    // double shutdown, write after shutdown, and error propagation across Read/Write/Flush/Shutdown.
    let ctrl2 = Arc::new(H2Control::new(16_384));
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

    // Empty write -> Ok(0); shutdown twice -> Ok(()); write after shutdown -> BrokenPipe.
    assert!(matches!(
        Pin::new(&mut upg).poll_write(&mut cx, b""),
        Poll::Ready(Ok(0))
    ));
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
    wake_ch2.close_recv_consumer(0, false);
    assert!(!wake_ch2.push_data(Bytes::from_static(b"late"), false));
    wake_ch2.push_trailers(http::HeaderMap::new());
}

#[test]
fn driver_preface_write_zero_cancel_upload_and_tunnel_close_edges() {
    use super::driver::{H2Clock, WallH2Clock};
    use crate::h2_proto::settings::LocalSettings;

    // 1. WallH2Clock::sleep_until returns Poll::Pending.
    let mut cx = Context::from_waker(Waker::noop());
    let mut sleep = WallH2Clock::sleep_until(WallH2Clock::now());
    assert!(Pin::new(&mut sleep).poll(&mut cx).is_pending());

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
        let (_conn, mut drv) = super::handshake_with_clock::<WallH2Clock, _, Empty<Bytes>>(
            FlakyWriteIo {
                pending_once: true,
                return_zero: false,
            },
            LocalSettings::default(),
        );
        rt.block_on(drv.flush_initial_preface()).unwrap();

        let (_conn_z, mut drv_z) = super::handshake_with_clock::<WallH2Clock, _, Empty<Bytes>>(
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
            Err(H2SendOutcome::Failed(AioductError::InvalidUrl(_)))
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
        let mut fut2 = Box::pin(conn.send_request(ok_req()));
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
        let mut f_u1 = Box::pin(conn_u.send_request(req1));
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
            Err(H2SendOutcome::Failed(_))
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
        let mut f_u3 = Box::pin(conn_u3.send_request(req3));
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
        let mut tfut = Box::pin(conn_t.send_request(treq));
        assert!(rt.poll_until_stalled(tfut.as_mut()).is_pending());
        peer_t.push_bytes(&response_headers_wire(1, StatusCode::OK, &[], false));
        let topened = match rt.poll_until_stalled(tfut.as_mut()) {
            Poll::Ready(Ok(v)) => v,
            other => panic!("expected tunnel, got {other:?}"),
        };
        let mut tun = topened.upgrade.unwrap();
        peer_t.push_bytes(&data_wire(1, b"", true));
        rt.run_until_stalled();
        assert!(matches!(
            Pin::new(&mut tun).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        rt.run_until_stalled();

        // 7. Dropping unspawned driver cancels PendingH2Response cleanly.
        let (io_d, _peer_d) = mock_duplex();
        let (conn_d, drv_d) = handshake::<FakeRuntime, _, Empty<Bytes>>(io_d, None);
        let mut pending = Box::pin(conn_d.send_request(ok_req()));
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
        let now = FakeRuntime::now();

        // 1. Remote GOAWAY without terminal_error produces Http2GoAway rejection_error.
        let ctrl_goaway = H2Control::new(16_384);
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
                initiator: Http2Initiator::Remote,
                reason_code: Some(0),
                last_stream_id: Some(3),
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
        let ctrl_inv = H2Control::new(16_384);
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
                reason_code: Some(1),
                ..
            })
        ));
        assert!(matches!(
            rt.block_on(ctrl_inv.wait_preface_within::<FakeRuntime>(Duration::from_millis(200)))
                .unwrap_err()
                .http_protocol(),
            Some(HttpProtocolError::Http2Protocol {
                reason_code: Some(1),
                ..
            })
        ));

        // 3. attach_metrics_or_take_natural_close covers every admission phase cleanly.
        let obs = RecordingConnObserver::default();
        let metrics = make_metrics(&obs);

        // Open -> attaches metrics.
        let ctrl_open = H2Control::new(16_384);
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
        let ctrl_goaway_err = H2Control::new(16_384);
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
        let ctrl_closing = H2Control::new(16_384);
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
        let ctrl_local = H2Control::new(16_384);
        ctrl_local.request_graceful_shutdown();
        assert!(matches!(
            ctrl_local.attach_metrics_or_take_natural_close(Arc::clone(&metrics)),
            MetricsAttachOutcome::AlreadyCancelled
        ));

        // DriverFinished(Natural) -> emits once, then AlreadyCancelled.
        let ctrl_nat = H2Control::new(16_384);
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
        let ctrl_cancel = H2Control::new(16_384);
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
            .keep_alive_interval(Duration::from_secs(5))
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
