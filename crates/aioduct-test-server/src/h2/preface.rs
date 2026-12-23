//! Wire peers for testing HTTP/2 setup and connection lifecycle.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use tokio::net::TcpListener as AsyncListener;
use tokio::sync::oneshot;
use tokio::time::timeout;

use crate::h1::echo;
use crate::{TokioIo, peer_runtime};

const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub(crate) const SETTINGS: &[u8; 9] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
const DATA: u8 = 0;
const HEADERS: u8 = 1;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const LIMIT: Duration = Duration::from_secs(5);

pub(crate) fn read_preface(socket: &mut impl Read) {
    let mut preface = [0; CLIENT_PREFACE.len()];
    socket.read_exact(&mut preface).unwrap();
    assert_eq!(&preface, CLIENT_PREFACE);
}

fn read_frame(socket: &mut impl Read) -> (u8, u32, Vec<u8>) {
    let mut header = [0; 9];
    socket.read_exact(&mut header).unwrap();
    let len = u32::from_be_bytes([0, header[0], header[1], header[2]]);
    let stream = u32::from_be_bytes(header[5..].try_into().unwrap()) & 0x7fff_ffff;
    let mut payload = vec![0; len as usize];
    socket.read_exact(&mut payload).unwrap();
    (header[3], stream, payload)
}

pub(crate) fn expect_headers(socket: &mut impl Read, expected: u32) {
    loop {
        let (kind, stream, _) = read_frame(socket);
        if stream != 0 {
            assert_eq!((kind, stream), (HEADERS, expected));
            return;
        }
    }
}

pub(crate) fn send_ok(socket: &mut impl Write, stream: u8) {
    // END_HEADERS | END_STREAM, HPACK indexed :status 200.
    socket
        .write_all(&[0, 0, 1, HEADERS, 5, 0, 0, 0, stream, 0x88])
        .unwrap();
}

/// Pause a wire peer at a known frame boundary.
pub struct PrefaceGate {
    /// The peer has read the client preface and reached its pause point.
    pub ready: oneshot::Receiver<()>,
    /// Allow the peer to send its next frame.
    pub release: mpsc::Sender<()>,
}

fn spawn<T: Send + 'static>(
    serve: impl FnOnce(TcpListener, oneshot::Sender<()>, mpsc::Receiver<()>) -> T + Send + 'static,
) -> (SocketAddr, PrefaceGate, JoinHandle<T>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (started, ready) = oneshot::channel();
    let (release, resume) = mpsc::channel();
    let peer = thread::spawn(move || serve(listener, started, resume));
    (addr, PrefaceGate { ready, release }, peer)
}

fn accept_preface(listener: &TcpListener) -> TcpStream {
    let (mut socket, _) = listener.accept().unwrap();
    socket.set_nodelay(true).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    read_preface(&mut socket);
    socket
}

/// Ping the connection after the caller has consumed stream 1. Keep our
/// write side open so EOF cannot mask a client-side failure writing the ACK.
pub fn idle_ping_peer() -> (SocketAddr, PrefaceGate, JoinHandle<()>) {
    spawn(|listener, ready, release| {
        let mut socket = accept_preface(&listener);
        socket.write_all(SETTINGS).unwrap();
        expect_request(&mut socket, 1, None);
        ready.send(()).unwrap();
        release.recv_timeout(LIMIT).unwrap();
        socket
            .write_all(&[0, 0, 8, PING, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8])
            .unwrap();
        expect_close_without_request(&mut socket);
    })
}

/// Keep stream 1 live while a second caller waits for the last SETTINGS byte.
/// No request frames may precede that byte, even after the fresh probe window.
/// Reply to stream 3 after HEADERS alone or after its expected DATA frame.
pub fn delayed_settings_peer(
    expected_body: Option<&'static [u8]>,
) -> (SocketAddr, PrefaceGate, JoinHandle<()>) {
    spawn(move |listener, ready, release| {
        let mut socket = accept_preface(&listener);
        expect_headers(&mut socket, 1);
        socket
            .write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0])
            .unwrap();
        ready.send(()).unwrap();
        release.recv_timeout(LIMIT).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(320)))
            .unwrap();
        loop {
            match socket.peek(&mut [0; 1]) {
                Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    break;
                }
                Ok(1) => assert_eq!(read_frame(&mut socket).1, 0, "premature request frame"),
                other => panic!("client disconnected before SETTINGS: {other:?}"),
            }
        }
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        socket.write_all(&[16]).unwrap();
        expect_request(&mut socket, 3, expected_body);
        send_ok(&mut socket, 1);
    })
}

fn expect_request(socket: &mut TcpStream, id: u8, expected_body: Option<&[u8]>) {
    expect_headers(socket, u32::from(id));
    if let Some(expected) = expected_body {
        loop {
            let (kind, stream, payload) = read_frame(socket);
            if stream != 0 {
                assert_eq!((kind, stream), (DATA, u32::from(id)));
                assert_eq!(payload, expected);
                break;
            }
        }
    }
    send_ok(socket, id);
}

// Drain connection-level frames through socket closure and report whether
// the client sent GOAWAY. Any stream frame would indicate early submission.
fn expect_close_without_request(socket: &mut TcpStream) -> bool {
    let mut saw_goaway = false;
    loop {
        match socket.peek(&mut [0; 1]) {
            Ok(0) => break,
            Ok(_) => {
                let (kind, stream, _) = read_frame(socket);
                assert_eq!(stream, 0, "unexpected request frame");
                saw_goaway |= kind == GOAWAY;
            }
            Err(error) if error.kind() == ErrorKind::ConnectionReset => break,
            Err(error) => panic!("expected the client to close the connection: {error}"),
        }
    }
    saw_goaway
}

/// How the probe connection ends after a valid SETTINGS preface.
pub enum ProbeClose {
    /// The peer half-closes the socket.
    Fin,
    /// The peer sends a GOAWAY with ENHANCE_YOUR_CALM, then half-closes.
    GoAway,
    /// An invalid PING makes the client send GOAWAY and close the socket.
    InvalidPing,
}

/// End a valid probe while the request is paused. Only the new
/// HTTP/1.1 connection may receive the one-shot upload.
pub fn closed_after_settings_peer(
    trigger: ProbeClose,
    closed: oneshot::Sender<()>,
) -> (SocketAddr, PrefaceGate, JoinHandle<()>) {
    spawn(move |listener, ready, release| {
        let mut probe = accept_preface(&listener);
        ready.send(()).unwrap();
        release.recv_timeout(LIMIT).unwrap();
        match trigger {
            ProbeClose::Fin | ProbeClose::GoAway => {
                let mut frames = SETTINGS.to_vec();
                if matches!(trigger, ProbeClose::GoAway) {
                    frames.extend([0, 0, 8, GOAWAY, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 11]);
                }
                probe.write_all(&frames).unwrap();
                probe.shutdown(Shutdown::Write).unwrap();
                expect_close_without_request(&mut probe);
            }
            ProbeClose::InvalidPing => {
                // Send both frames in one write. A PING must have eight payload bytes
                // (RFC 9113 §6.7). Keep our write side open: there is no peer EOF.
                let ping = [0, 0, 0, PING, 0, 0, 0, 0, 0];
                probe
                    .write_all(&[SETTINGS.as_slice(), &ping].concat())
                    .unwrap();
                assert!(
                    expect_close_without_request(&mut probe),
                    "missing client GOAWAY"
                );
            }
        }
        closed.send(()).unwrap();
        serve_fallback(listener);
    })
}

fn serve_fallback(listener: TcpListener) {
    listener.set_nonblocking(true).unwrap();
    peer_runtime().block_on(async {
        timeout(LIMIT, async {
            let listener = AsyncListener::from_std(listener).unwrap();
            let (fallback, _) = listener.accept().await.unwrap();
            fallback.set_nodelay(true).unwrap();
            http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(fallback), service_fn(echo))
                .await
                .unwrap();
        })
        .await
        .unwrap();
    });
}

/// An invalid server setting and a plausible response in the same read must
/// not let a prior-knowledge sender serve either request. Keep the socket open
/// so only the client can retire it and free the single physical slot.
pub fn invalid_settings_peer() -> (SocketAddr, PrefaceGate, JoinHandle<TcpStream>) {
    spawn(|listener, ready, release| {
        let mut prior = accept_preface(&listener);
        expect_headers(&mut prior, 1);
        ready.send(()).unwrap();
        release.recv_timeout(LIMIT).unwrap();
        let mut wire = vec![0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1]; // ENABLE_PUSH=1
        send_ok(&mut wire, 1);
        prior.write_all(&wire).unwrap();
        expect_close_without_request(&mut prior);
        let mut replacement = accept_preface(&listener);
        replacement.write_all(SETTINGS).unwrap();
        expect_request(&mut replacement, 1, Some(b"once"));
        replacement
    })
}

/// How an idle HTTP/2 server closes a quiescent connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdlePeerClose {
    /// Clean TCP FIN.
    Fin,
    /// Abrupt TCP RST (`SO_LINGER` with timeout 0).
    Rst,
}

/// Serve stream 1 on an HTTP/2 prior-knowledge connection, pause once idle,
/// and then close the TCP socket with FIN or RST while the client stays alive.
pub fn idle_close_peer(mode: IdlePeerClose) -> (SocketAddr, PrefaceGate, JoinHandle<()>) {
    spawn(move |listener, ready, release| {
        let mut socket = accept_preface(&listener);
        socket.write_all(SETTINGS).unwrap();
        expect_request(&mut socket, 1, None);
        ready.send(()).unwrap();
        release.recv_timeout(LIMIT).unwrap();
        match mode {
            IdlePeerClose::Fin => {
                let _ = socket.shutdown(Shutdown::Both);
                drop(socket);
            }
            IdlePeerClose::Rst => {
                socket2::SockRef::from(&socket)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                drop(socket);
            }
        }
    })
}

/// Whether `settings_ack_failure_reuse_peer` should accept and serve a
/// replacement connection after the initial connection closes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReuseFallback {
    /// Accept connection #2 and serve the replacement POST upload.
    ExpectReplacement,
    /// Do not expect a replacement connection (tight deadline aborts first).
    NoReplacement,
}

/// How `connect_protocol_downgrade_peer` frames the `1 -> 0` downgrade.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettingsFraming {
    /// Both `ENABLE_CONNECT_PROTOCOL` entries inside one `SETTINGS` frame.
    SingleFrame,
    /// Separate consecutive `SETTINGS` frames (`1` then `0`).
    TwoFrames,
}

/// Thread-safe counter of completed uploads observed by a test peer.
#[derive(Clone, Debug, Default)]
pub struct UploadCounter(Arc<AtomicUsize>);

impl UploadCounter {
    fn increment(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    /// Number of completed uploads observed so far.
    pub fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// Hold server SETTINGS after stream 1 arrives, then send a valid SETTINGS
/// frame on release (expecting the client's injected SETTINGS ACK write error
/// to close connection #1 without sending stream 3). Under
/// [`ReuseFallback::ExpectReplacement`], serve the replacement adaptive h2c
/// POST (`b"once"`) on connection #2; under [`ReuseFallback::NoReplacement`],
/// verify no upload arrives before shutdown.
pub fn settings_ack_failure_reuse_peer(
    fallback: ReuseFallback,
) -> (SocketAddr, PrefaceGate, UploadCounter, JoinHandle<()>) {
    let uploads = UploadCounter::default();
    let uploads_peer = uploads.clone();
    let (addr, gate, handle) = spawn(move |listener, ready, release| {
        let mut prior = accept_preface(&listener);
        expect_headers(&mut prior, 1);
        ready.send(()).unwrap();
        release.recv_timeout(LIMIT).unwrap();
        prior.write_all(SETTINGS).unwrap();
        expect_close_without_request(&mut prior);
        if fallback == ReuseFallback::ExpectReplacement {
            let mut replacement = accept_preface(&listener);
            replacement.write_all(SETTINGS).unwrap();
            expect_request(&mut replacement, 1, Some(b"once"));
            uploads_peer.increment();
        }
    });
    (addr, gate, uploads, handle)
}

/// Send `SETTINGS_ENABLE_CONNECT_PROTOCOL` `1 -> 0` using the requested
/// [`SettingsFraming`] during an adaptive h2c probe, then serve the HTTP/1.1
/// fallback request on the next connection.
pub fn connect_protocol_downgrade_peer(framing: SettingsFraming) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let mut probe = accept_preface(&listener);
        match framing {
            SettingsFraming::TwoFrames => {
                let wire = [
                    0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 1, // ENABLE=1
                    0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, // ENABLE=0
                ];
                probe.write_all(&wire).unwrap();
            }
            SettingsFraming::SingleFrame => {
                let wire = [
                    0, 0, 12, 4, 0, 0, 0, 0, 0, // single SETTINGS frame
                    0, 8, 0, 0, 0, 1, // ENABLE=1
                    0, 8, 0, 0, 0, 0, // ENABLE=0
                ];
                probe.write_all(&wire).unwrap();
            }
        }
        expect_close_without_request(&mut probe);
        serve_fallback(listener);
    });
    (addr, handle)
}
