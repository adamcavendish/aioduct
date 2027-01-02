use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll};
use std::thread;

use aioduct::body::StreamingBody;
use aioduct::io::{PollRead, PollWrite, ReadStatus};
use aioduct::observer::Instant;
use aioduct::{
    AioductError, ConnectionEstablishmentPhase, ConnectionObservation, ConnectionObservationEvent,
    HttpProtocolError, RuntimeCompletion,
};
use aioduct_test_server::upgrade::{hyper_read_exact, hyper_write_all};
use aioduct_test_server::{ConnectionCounter, TokioExec, TokioIo};
use bytes::Bytes;
use futures_channel::oneshot as futures_oneshot;
use http::header::{CONNECTION, HeaderValue, UPGRADE};
use http::{Request, Response, StatusCode, Version};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
use hyper::service::service_fn;
use tokio::net::TcpListener;
use tokio::sync::{Barrier, Mutex, Notify, oneshot};

async fn hyper_shutdown<T>(io: &mut T) -> Result<(), String>
where
    T: hyper::rt::Write + Unpin,
{
    std::future::poll_fn(|cx| hyper::rt::Write::poll_shutdown(Pin::new(&mut *io), cx))
        .await
        .map_err(|error| format!("tunnel shutdown failed: {error}"))
}

async fn poll_read_exact<T: PollRead>(io: &mut T, bytes: &mut [u8]) -> Result<(), String> {
    let mut filled = 0;
    while filled < bytes.len() {
        match std::future::poll_fn(|cx| io.poll_read(cx, &mut bytes[filled..]))
            .await
            .map_err(|error| format!("tunnel read failed: {error}"))?
        {
            ReadStatus::Bytes(read) => filled += read,
            ReadStatus::Eof => {
                return Err("tunnel closed before the expected bytes arrived".to_owned());
            }
        }
    }
    Ok(())
}

async fn poll_write_all<T: PollWrite>(io: &mut T, bytes: &[u8]) -> Result<(), String> {
    let mut written = 0;
    while written < bytes.len() {
        let count = std::future::poll_fn(|cx| io.poll_write(cx, &bytes[written..]))
            .await
            .map_err(|error| format!("tunnel write failed: {error}"))?;
        if count == 0 {
            return Err("tunnel write returned zero".to_owned());
        }
        written += count;
    }
    std::future::poll_fn(|cx| io.poll_flush(cx))
        .await
        .map_err(|error| format!("tunnel flush failed: {error}"))
}

async fn poll_shutdown<T: PollWrite>(io: &mut T) -> Result<(), String> {
    std::future::poll_fn(|cx| io.poll_shutdown(cx))
        .await
        .map_err(|error| format!("tunnel shutdown failed: {error}"))
}

async fn handle_h1_upgrade_request(
    mut req: Request<hyper::body::Incoming>,
    counter: ConnectionCounter,
    expected_payload_len: usize,
) -> Result<Response<Full<Bytes>>, Infallible> {
    counter.inc_requests();
    match req.uri().path() {
        "/ws"
            if req
                .headers()
                .get(UPGRADE)
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket")) =>
        {
            tokio::spawn(async move {
                if let Ok(mut upgraded) = hyper::upgrade::on(&mut req).await {
                    let mut payload = vec![0u8; expected_payload_len];
                    if hyper_read_exact(&mut upgraded, &mut payload).await.is_ok() {
                        let mut reply = Vec::with_capacity(5 + payload.len());
                        reply.extend_from_slice(b"echo:");
                        reply.extend_from_slice(&payload);
                        let _ = hyper_write_all(&mut upgraded, &reply).await;
                        let _ = hyper_shutdown(&mut upgraded).await;
                    }
                }
            });

            Ok(Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header(CONNECTION, "Upgrade")
                .header(UPGRADE, "websocket")
                .body(Full::new(Bytes::new()))
                .unwrap())
        }
        "/reject-426" => Ok(Response::builder()
            .status(StatusCode::UPGRADE_REQUIRED)
            .header(UPGRADE, "websocket")
            .body(Full::new(Bytes::from_static(b"upgrade-required")))
            .unwrap()),
        "/reject-200" => Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"plain-200")))
            .unwrap()),
        _ => Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"healthy-after-reject")))
            .unwrap()),
    }
}

/// Loopback HTTP/1.1 peer supporting `101 Switching Protocols` upgrades,
/// non-101 upgrade rejections, and normal requests on an isolated Tokio thread.
struct H1UpgradeServer {
    addr: SocketAddr,
    counter: ConnectionCounter,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl H1UpgradeServer {
    fn spawn(expected_payload_len: usize) -> Self {
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let counter = ConnectionCounter::new();
        let server_counter = counter.clone();

        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    ready.send(addr).unwrap();

                    tokio::spawn(async move {
                        loop {
                            let Ok((stream, _)) = listener.accept().await else {
                                break;
                            };
                            stream.set_nodelay(true).unwrap();
                            server_counter.inc_connections();
                            let counter = server_counter.clone();

                            tokio::spawn(async move {
                                let io = TokioIo::new(stream);
                                let conn = server_http1::Builder::new()
                                    .serve_connection(
                                        io,
                                        service_fn(move |req| {
                                            handle_h1_upgrade_request(
                                                req,
                                                counter.clone(),
                                                expected_payload_len,
                                            )
                                        }),
                                    )
                                    .with_upgrades();
                                let _ = conn.await;
                            });
                        }
                    });

                    let _ = stopped.await;
                });
        });

        let addr = started.recv().unwrap();
        Self {
            addr,
            counter,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for H1UpgradeServer {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Loopback prior-knowledge HTTP/2 server that holds concurrent `/mux/*` streams
/// at a barrier until `mux_width` streams are active simultaneously.
struct H2MuxServer {
    addr: SocketAddr,
    counter: ConnectionCounter,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl H2MuxServer {
    fn spawn(mux_width: usize) -> Self {
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let counter = ConnectionCounter::new();
        let server_counter = counter.clone();

        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    ready.send(addr).unwrap();

                    let barrier = Arc::new(Barrier::new(mux_width));
                    tokio::spawn(async move {
                        loop {
                            let Ok((stream, _)) = listener.accept().await else {
                                break;
                            };
                            stream.set_nodelay(true).unwrap();
                            server_counter.inc_connections();
                            let counter = server_counter.clone();
                            let barrier = Arc::clone(&barrier);

                            tokio::spawn(async move {
                                let io = TokioIo::new(stream);
                                let _ = server_http2::Builder::new(TokioExec)
                                    .serve_connection(
                                        io,
                                        service_fn(move |req: Request<hyper::body::Incoming>| {
                                            let counter = counter.clone();
                                            let barrier = Arc::clone(&barrier);
                                            async move {
                                                counter.inc_requests();
                                                let path = req.uri().path().to_owned();
                                                if path.starts_with("/mux/") {
                                                    barrier.wait().await;
                                                }
                                                let body = if path == "/warm" {
                                                    Bytes::from_static(b"warm")
                                                } else {
                                                    Bytes::from(path)
                                                };
                                                Ok::<_, Infallible>(Response::new(Full::new(body)))
                                            }
                                        }),
                                    )
                                    .await;
                            });
                        }
                    });

                    let _ = stopped.await;
                });
        });

        let addr = started.recv().unwrap();
        Self {
            addr,
            counter,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for H2MuxServer {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

enum CancelBody {
    Immediate(Option<Bytes>),
    OpenStream {
        first_chunk: Option<Bytes>,
        hold: oneshot::Receiver<()>,
        on_drop: Option<futures_oneshot::Sender<()>>,
        release_sibling: Arc<Notify>,
    },
}

impl Drop for CancelBody {
    fn drop(&mut self) {
        if let Self::OpenStream {
            on_drop,
            release_sibling,
            ..
        } = self
        {
            release_sibling.notify_waiters();
            if let Some(tx) = on_drop.take() {
                let _ = tx.send(());
            }
        }
    }
}

impl Body for CancelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Immediate(data) => Poll::Ready(data.take().map(|bytes| Ok(Frame::data(bytes)))),
            Self::OpenStream {
                first_chunk, hold, ..
            } => {
                if let Some(chunk) = first_chunk.take() {
                    return Poll::Ready(Some(Ok(Frame::data(chunk))));
                }
                match Pin::new(hold).poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(_) => Poll::Ready(None),
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Immediate(None))
    }
}

/// Loopback prior-knowledge HTTP/2 server where:
/// - `/stream-cancel` emits one chunk and stays open until cancelled by the
///   client, signalling `cancelled_rx` and releasing `/sibling` on drop.
/// - `/sibling` notifies `sibling_arrived_rx` as soon as the server receives it
///   and waits until `/stream-cancel` is cancelled before replying `"sibling-ok"`.
/// - Any other path returns `"still-healthy"` immediately.
struct H2CancelServer {
    addr: SocketAddr,
    counter: ConnectionCounter,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl H2CancelServer {
    fn spawn() -> (
        Self,
        futures_oneshot::Receiver<()>,
        futures_oneshot::Receiver<()>,
    ) {
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let (cancelled_tx, cancelled_rx) = futures_oneshot::channel();
        let (sibling_arrived_tx, sibling_arrived_rx) = futures_oneshot::channel();
        let counter = ConnectionCounter::new();
        let server_counter = counter.clone();

        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    ready.send(addr).unwrap();

                    let cancelled_tx = Arc::new(Mutex::new(Some(cancelled_tx)));
                    let sibling_arrived_tx = Arc::new(Mutex::new(Some(sibling_arrived_tx)));
                    let release_sibling = Arc::new(Notify::new());
                    let hold_senders = Arc::new(Mutex::new(Vec::<oneshot::Sender<()>>::new()));

                    tokio::spawn(async move {
                        loop {
                            let Ok((stream, _)) = listener.accept().await else {
                                break;
                            };
                            stream.set_nodelay(true).unwrap();
                            server_counter.inc_connections();
                            let counter = server_counter.clone();
                            let cancelled_tx = Arc::clone(&cancelled_tx);
                            let sibling_arrived_tx = Arc::clone(&sibling_arrived_tx);
                            let release_sibling = Arc::clone(&release_sibling);
                            let hold_senders = Arc::clone(&hold_senders);

                            tokio::spawn(async move {
                                let io = TokioIo::new(stream);
                                let _ = server_http2::Builder::new(TokioExec)
                                    .serve_connection(
                                        io,
                                        service_fn(move |req: Request<hyper::body::Incoming>| {
                                            let counter = counter.clone();
                                            let cancelled_tx = Arc::clone(&cancelled_tx);
                                            let sibling_arrived_tx =
                                                Arc::clone(&sibling_arrived_tx);
                                            let release_sibling = Arc::clone(&release_sibling);
                                            let hold_senders = Arc::clone(&hold_senders);
                                            async move {
                                                counter.inc_requests();
                                                match req.uri().path() {
                                                    "/stream-cancel" => {
                                                        let (hold_tx, hold_rx) = oneshot::channel();
                                                        hold_senders.lock().await.push(hold_tx);
                                                        let on_drop =
                                                            cancelled_tx.lock().await.take();
                                                        Ok::<_, Infallible>(Response::new(
                                                            CancelBody::OpenStream {
                                                                first_chunk: Some(
                                                                    Bytes::from_static(
                                                                        b"first-chunk",
                                                                    ),
                                                                ),
                                                                hold: hold_rx,
                                                                on_drop,
                                                                release_sibling,
                                                            },
                                                        ))
                                                    }
                                                    "/sibling" => {
                                                        // Register before notifying client so a fast
                                                        // cancellation cannot be missed.
                                                        let released = release_sibling.notified();
                                                        tokio::pin!(released);
                                                        released.as_mut().enable();
                                                        if let Some(tx) =
                                                            sibling_arrived_tx.lock().await.take()
                                                        {
                                                            let _ = tx.send(());
                                                        }
                                                        released.await;
                                                        Ok(Response::new(CancelBody::Immediate(
                                                            Some(Bytes::from_static(b"sibling-ok")),
                                                        )))
                                                    }
                                                    _ => Ok(Response::new(CancelBody::Immediate(
                                                        Some(Bytes::from_static(b"still-healthy")),
                                                    ))),
                                                }
                                            }
                                        }),
                                    )
                                    .await;
                            });
                        }
                    });

                    let _ = stopped.await;
                });
        });

        let addr = started.recv().unwrap();
        (
            Self {
                addr,
                counter,
                stop: Some(stop),
                thread: Some(thread),
            },
            cancelled_rx,
            sibling_arrived_rx,
        )
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for H2CancelServer {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Loopback prior-knowledge HTTP/2 upstream server verifying forwarded method,
/// version, headers, path/query, and body.
struct H2ForwardServer {
    addr: SocketAddr,
    counter: ConnectionCounter,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl H2ForwardServer {
    fn spawn() -> Self {
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let counter = ConnectionCounter::new();
        let server_counter = counter.clone();

        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    ready.send(addr).unwrap();

                    tokio::spawn(async move {
                        loop {
                            let Ok((stream, _)) = listener.accept().await else {
                                break;
                            };
                            stream.set_nodelay(true).unwrap();
                            server_counter.inc_connections();
                            let counter = server_counter.clone();

                            tokio::spawn(async move {
                                let io = TokioIo::new(stream);
                                let _ = server_http2::Builder::new(TokioExec)
                                    .serve_connection(
                                        io,
                                        service_fn(move |req: Request<hyper::body::Incoming>| {
                                            let counter = counter.clone();
                                            async move {
                                                counter.inc_requests();
                                                assert_eq!(req.version(), Version::HTTP_2);
                                                let trace = req
                                                    .headers()
                                                    .get("x-trace-id")
                                                    .and_then(|v| v.to_str().ok())
                                                    .unwrap_or_default()
                                                    .to_owned();
                                                let path_and_query = req
                                                    .uri()
                                                    .path_and_query()
                                                    .map(|pq| pq.as_str().to_owned())
                                                    .unwrap_or_default();
                                                let version = format!("{:?}", req.version());
                                                let body = req
                                                    .into_body()
                                                    .collect()
                                                    .await
                                                    .unwrap()
                                                    .to_bytes();
                                                let response_body = format!(
                                                    "forwarded:{}",
                                                    String::from_utf8_lossy(&body)
                                                );
                                                Ok::<_, Infallible>(
                                                    Response::builder()
                                                        .status(StatusCode::CREATED)
                                                        .header(
                                                            "x-upstream-version",
                                                            HeaderValue::from_str(&version)
                                                                .unwrap(),
                                                        )
                                                        .header(
                                                            "x-echo-trace",
                                                            HeaderValue::from_str(&trace).unwrap(),
                                                        )
                                                        .header(
                                                            "x-upstream-path",
                                                            HeaderValue::from_str(&path_and_query)
                                                                .unwrap(),
                                                        )
                                                        .body(Full::new(Bytes::from(response_body)))
                                                        .unwrap(),
                                                )
                                            }
                                        }),
                                    )
                                    .await;
                            });
                        }
                    });

                    let _ = stopped.await;
                });
        });

        let addr = started.recv().unwrap();
        Self {
            addr,
            counter,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn upstream_uri(&self) -> http::Uri {
        format!("http://{}", self.addr).parse().unwrap()
    }
}

impl Drop for H2ForwardServer {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Loopback prior-knowledge HTTP/2 server that drains the full request body and
/// responds with its byte length.
struct H2BodyLenServer {
    addr: SocketAddr,
    counter: ConnectionCounter,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl H2BodyLenServer {
    fn spawn() -> Self {
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let counter = ConnectionCounter::new();
        let server_counter = counter.clone();

        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    ready.send(addr).unwrap();

                    tokio::spawn(async move {
                        loop {
                            let Ok((stream, _)) = listener.accept().await else {
                                break;
                            };
                            stream.set_nodelay(true).unwrap();
                            server_counter.inc_connections();
                            let counter = server_counter.clone();

                            tokio::spawn(async move {
                                let io = TokioIo::new(stream);
                                let _ = server_http2::Builder::new(TokioExec)
                                    .serve_connection(
                                        io,
                                        service_fn(move |req: Request<hyper::body::Incoming>| {
                                            let counter = counter.clone();
                                            async move {
                                                counter.inc_requests();
                                                let body = req
                                                    .into_body()
                                                    .collect()
                                                    .await
                                                    .unwrap()
                                                    .to_bytes();
                                                Ok::<_, Infallible>(Response::new(Full::new(
                                                    Bytes::from(body.len().to_string()),
                                                )))
                                            }
                                        }),
                                    )
                                    .await;
                            });
                        }
                    });

                    let _ = stopped.await;
                });
        });

        let addr = started.recv().unwrap();
        Self {
            addr,
            counter,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for H2BodyLenServer {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn one_shot_body() -> StreamingBody {
    StreamingBody::new(Full::new(Bytes::from_static(b"once")))
}

#[derive(Clone)]
struct PrefaceObserver {
    dials: mpsc::Sender<Instant>,
    closed: mpsc::Sender<(Instant, Option<HttpProtocolError>)>,
}

aioduct_test_support::impl_connection_observer!(PrefaceObserver);

impl ConnectionObservation for PrefaceObserver {
    fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
        if let ConnectionObservationEvent::PhaseStarted {
            phase: ConnectionEstablishmentPhase::TcpConnect,
            at,
        } = *event
        {
            let _ = self.dials.send(at);
        } else if let ConnectionObservationEvent::Closed { error, at } = *event {
            let error = error.and_then(AioductError::http_protocol).cloned();
            let _ = self.closed.send((at, error));
        } else if let ConnectionObservationEvent::EstablishmentFailed { error, at } = *event {
            let _ = self.closed.send((at, error.http_protocol().cloned()));
        }
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! protocol_semantics_contract {
    ($name:ident, $runtime:ident, $client:ident, $blocking:ident) => {
        mod $name {
            mod core {
                use std::pin::pin;
                use std::sync::mpsc;
                use std::time::Duration;

                use aioduct::runtime::$runtime;
                use aioduct::{
                    $client as Client, AioductError, HttpProtocolError, Observer, PeerOrigin,
                    RetryConfig,
                };
                use aioduct_test_server::h1::{H1Server, echo};
                use aioduct_test_server::h2::preface::{
                    PrefaceGate, ProbeClose, closed_after_settings_peer, delayed_settings_peer,
                    invalid_settings_peer,
                };
                use bytes::Bytes;
                use futures_channel::oneshot as futures_oneshot;
                use futures_util::future::{Either, join, join3, select};
                use futures_util::poll;
                use http::header::{HOST, HeaderValue};
                use http::{Method, Request, StatusCode, Version};
                use http_body_util::Full;
                use tokio::sync::oneshot;

                use super::super::super::{
                    H1UpgradeServer, H2BodyLenServer, H2CancelServer, H2ForwardServer, H2MuxServer,
                    PrefaceObserver, RuntimeCompletion, one_shot_body, poll_read_exact,
                    poll_shutdown, poll_write_all,
                };

                //= references/rfc/rfc9110.txt#section-15.2.2
                //# The 101 (Switching Protocols) status code indicates that the server
                //# understands and is willing to comply with the client's request, via
                //# the Upgrade header field (Section 7.8), for a change in the
                //# application protocol being used on this connection.  The server MUST
                //# generate an Upgrade header field in the response that indicates which
                //# protocol(s) will be in effect after this response.
                #[test]
                fn h1_upgrade_101_bidirectional_payload_exchange() {
                    let payload = b"hello-upgrade-contract";
                    let server = H1UpgradeServer::spawn(payload.len());
                    let ws_url = server.url("/ws");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&ws_url)
                            .unwrap()
                            .upgrade()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
                        assert_eq!(response.version(), Version::HTTP_11);

                        let mut upgraded = response.upgrade().await.unwrap();
                        poll_write_all(&mut upgraded, payload).await.unwrap();

                        let mut reply = vec![0u8; 5 + payload.len()];
                        poll_read_exact(&mut upgraded, &mut reply).await.unwrap();
                        assert_eq!(&reply, b"echo:hello-upgrade-contract");

                        poll_shutdown(&mut upgraded).await.unwrap();
                        drop(upgraded);
                    })
                    .unwrap();

                    assert_eq!(server.counter.connections(), 1);
                    assert_eq!(server.counter.requests(), 1);
                }

                //= references/rfc/rfc9110.txt#section-7.8
                //# A client MAY send a list of protocol names in the Upgrade header
                //# field of a request to invite the server to switch to one or more of
                //# the named protocols, in order of descending preference, before
                //# sending the final response.  A server MAY ignore a received Upgrade
                //# header field if it wishes to continue using the current protocol on
                //# that connection.  Upgrade cannot be used to insist on a protocol
                //# change.
                //
                //= references/rfc/rfc9110.txt#section-15.5.22
                //# The 426 (Upgrade Required) status code indicates that the server
                //# refuses to perform the request using the current protocol but might
                //# be willing to do so after the client upgrades to a different
                //# protocol.  The server MUST send an Upgrade header field in a 426
                //# response to indicate the required protocol(s) (Section 7.8).
                #[test]
                fn h1_upgrade_non_101_response_preserves_client_health() {
                    let server = H1UpgradeServer::spawn(0);
                    let reject_426_url = server.url("/reject-426");
                    let reject_200_url = server.url("/reject-200");
                    let ok_url = server.url("/ok");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let rejected_426 = client
                            .get(&reject_426_url)
                            .unwrap()
                            .upgrade()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(rejected_426.status(), StatusCode::UPGRADE_REQUIRED);
                        assert_eq!(rejected_426.version(), Version::HTTP_11);
                        assert_eq!(rejected_426.text().await.unwrap(), "upgrade-required");

                        let rejected_200 = client
                            .get(&reject_200_url)
                            .unwrap()
                            .upgrade()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(rejected_200.status(), StatusCode::OK);
                        assert_eq!(rejected_200.version(), Version::HTTP_11);
                        assert_eq!(rejected_200.text().await.unwrap(), "plain-200");

                        let followup = client.get(&ok_url).unwrap().send().await.unwrap();
                        assert_eq!(followup.status(), StatusCode::OK);
                        assert_eq!(followup.version(), Version::HTTP_11);
                        assert_eq!(followup.text().await.unwrap(), "healthy-after-reject");
                    })
                    .unwrap();

                    assert_eq!(server.counter.requests(), 3);
                }

                #[test]
                fn adaptive_h2c_ttl_does_not_opt_in_or_relax_prior_knowledge() {
                    let server = H1Server::spawn(echo);
                    let url = format!("http://{}/", server.addr);
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .h2c_probe_ttl(Duration::from_secs(10))
                            .no_connection_reuse()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let get = || client.get(&url).unwrap();
                        assert_eq!(get().send().await.unwrap().version(), Version::HTTP_11);
                        assert_eq!(server.counter.connections(), 1);
                        for enabled in [false, true] {
                            for request in [
                                get().adaptive_h2c(enabled).h2c_prior_knowledge(),
                                get().h2c_prior_knowledge().adaptive_h2c(enabled),
                            ] {
                                let error = request.send().await.unwrap_err();
                                assert!(!error.is_timeout(), "{error:?}");
                            }
                        }
                    })
                    .unwrap();
                    assert_eq!((server.counter.connections(), server.counter.requests()), (5, 1));
                }

                #[test]
                fn adaptive_h2c_client_and_request_reach_h2_without_replaying_uploads() {
                    let server = H2BodyLenServer::spawn();
                    let url = server.url("/upload");
                    $runtime::block_on(async {
                        for enabled in [false, true] {
                            let client = Client::builder()
                                .adaptive_h2c(enabled)
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap();
                            let post = || client.post(&url).unwrap().body("payload");
                            let first = if enabled {
                                post()
                            } else {
                                post().adaptive_h2c(true).try_clone().unwrap()
                            };
                            let second = post().adaptive_h2c(true).retry(RetryConfig::default());
                            for req in [first, second] {
                                let response = req.send().await.unwrap();
                                assert_eq!(response.version(), Version::HTTP_2);
                                assert_eq!(response.text().await.unwrap(), "7");
                            }
                        }
                    })
                    .unwrap();
                    assert_eq!((server.counter.connections(), server.counter.requests()), (2, 4));
                }

                #[test]
                fn adaptive_h2c_opt_out_skips_probe_and_fallback_preserves_one_shot_body() {
                    let server = H1Server::spawn(echo);
                    let url = format!("http://{}/upload", server.addr);
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .adaptive_h2c(true)
                            .no_connection_reuse()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let post = || client.post(&url).unwrap().body_stream(one_shot_body());
                        for (req, connections) in [
                            (post().adaptive_h2c(false), 1),
                            (post().version(Version::HTTP_11), 2),
                            (post(), 4), // Probe then redial before sending the one-shot body.
                            (post().adaptive_h2c(true), 5), // Cached HTTP/1.1.
                        ] {
                            let response = req.send().await.unwrap();
                            assert_eq!(response.version(), Version::HTTP_11);
                            assert!(response.text().await.unwrap().ends_with("body=once"));
                            assert_eq!(server.counter.connections(), connections);
                        }
                    })
                    .unwrap();
                    assert_eq!(server.counter.requests(), 4);
                }

                // Return the prior GET's outcome. Whether that connection survives
                // or is replaced, the adaptive upload must arrive intact exactly once.
                async fn post_on_unconfirmed_sender(
                    client: &Client<impl Observer>,
                    url: &str,
                    gate: PrefaceGate,
                ) -> Result<StatusCode, AioductError> {
                    let prior = client.get(url).unwrap().h2c_prior_knowledge().send();
                    let adaptive = async {
                        gate.ready.await.unwrap();
                        let mut post = pin!(client
                            .post(url)
                            .unwrap()
                            .adaptive_h2c(true)
                            .body_stream(one_shot_body())
                            .send());
                        assert!(poll!(&mut post).is_pending());
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                        gate.release.send(()).unwrap();
                        post.await.unwrap()
                    };
                    let (prior, response) = join(prior, adaptive).await;
                    assert_eq!(response.version(), Version::HTTP_2);
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(client.pool_stats().waiters, 0);
                    prior.map(|response| response.status())
                }

                #[test]
                fn adaptive_h2c_late_settings_allow_reuse_at_the_physical_limit() {
                    for balanced in [false, true] {
                        let (addr, gate, peer) = delayed_settings_peer(Some(b"once"));
                        let url = format!("http://jobs.test:{}/", addr.port());
                        $runtime::block_on(async {
                            let mut builder = Client::builder()
                                .resolve("jobs.test", addr)
                                .pool_max_connections_per_key(1)
                                .pool_max_in_flight_requests_per_connection(3)
                                .pool_connection_wait_timeout(Duration::from_millis(600))
                                .connect_timeout(Duration::from_secs(2))
                                .timeout(Duration::from_secs(3));
                            if balanced {
                                builder = builder.client_side_load_balancing(Default::default());
                            }
                            let client = builder.build().unwrap();
                            let prior = post_on_unconfirmed_sender(&client, &url, gate).await;
                            assert_eq!(prior.unwrap(), StatusCode::OK);
                        })
                        .unwrap();
                        peer.join().unwrap();
                    }
                }

                #[test]
                fn adaptive_h2c_replaces_an_invalid_sender_without_replaying_the_upload() {
                    let (addr, gate, peer) = invalid_settings_peer();
                    let url = format!("http://{addr}/");
                    let (dials, attempts) = mpsc::channel();
                    let (closed, failures) = mpsc::channel();
                    let err = $runtime::block_on(async {
                        let client = Client::builder()
                            .observer(PrefaceObserver { dials, closed })
                            .pool_max_connections_per_key(1)
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();
                        post_on_unconfirmed_sender(&client, &url, gate).await.unwrap_err()
                    })
                    .unwrap();
                    drop(peer.join().unwrap());
                    assert!(
                        matches!(
                            err.http_protocol(),
                            Some(HttpProtocolError::Http2Protocol {
                                reason_code: HttpProtocolError::H2_PROTOCOL_ERROR, ..
                            })
                        ),
                        "{err:?}"
                    );
                    // Use event timestamps, not callback order or the arrival of TCP
                    // packets on different sockets, to check the single-slot limit.
                    let (ended, cause) = failures.recv_timeout(Duration::from_secs(1)).unwrap();
                    assert_eq!(cause.as_ref(), err.http_protocol());
                    let dials = attempts.try_iter().collect::<Vec<_>>();
                    assert_eq!(dials.len(), 2);
                    assert!(ended <= dials[1], "replacement dialed before driver closure");
                }

                fn assert_fallback_after_settings(trigger: ProbeClose) {
                    let remote_goaway = matches!(trigger, ProbeClose::GoAway);
                    let (closed, retired) = oneshot::channel();
                    let (addr, gate, peer) = closed_after_settings_peer(trigger, closed);
                    let url = format!("http://{addr}/");
                    let (dials, attempts) = mpsc::channel();
                    let (closed, failures) = mpsc::channel();
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .observer(PrefaceObserver { dials, closed })
                            .pool_max_connections_per_key(1)
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();
                        let mut post = pin!(client
                            .post(&url)
                            .unwrap()
                            .adaptive_h2c(true)
                            .body_stream(one_shot_body())
                            .send());
                        match select(gate.ready, &mut post).await {
                            Either::Left((started, _)) => started.unwrap(),
                            Either::Right(_) => panic!("request finished before peer SETTINGS"),
                        }
                        // The driver must close the probe before we poll the POST again.
                        gate.release.send(()).unwrap();
                        retired.await.unwrap();
                        let response = post.await.unwrap();
                        assert_eq!(response.version(), Version::HTTP_11);
                        assert_eq!(response.status(), StatusCode::OK);
                        let echo = response.text().await.unwrap();
                        assert!(echo.starts_with("method=POST\n"), "{echo}");
                        assert!(echo.ends_with("\nbody=once"), "{echo}");
                    })
                    .unwrap();
                    peer.join().unwrap();
                    assert_eq!(attempts.try_iter().count(), 2);
                    if remote_goaway {
                        let (_, cause) = failures.recv_timeout(Duration::from_secs(1)).unwrap();
                        assert!(matches!(cause, Some(HttpProtocolError::Http2GoAway {
                            origin: PeerOrigin::Remote,
                            reason_code: HttpProtocolError::H2_ENHANCE_YOUR_CALM, ..
                        })), "{cause:?}");
                    }
                }

                #[test]
                fn adaptive_h2c_goaway_after_settings_falls_back_before_upload() {
                    assert_fallback_after_settings(ProbeClose::GoAway);
                }

                #[test]
                fn adaptive_h2c_eof_after_settings_falls_back_before_upload() {
                    assert_fallback_after_settings(ProbeClose::Fin);
                }

                #[test]
                fn adaptive_h2c_invalid_ping_after_settings_falls_back_before_upload() {
                    assert_fallback_after_settings(ProbeClose::InvalidPing);
                }

                #[test]
                fn h2c_prior_knowledge_multiplexes_on_single_connection() {
                    let server = H2MuxServer::spawn(3);
                    let warm_url = server.url("/warm");
                    let mux_1 = server.url("/mux/1");
                    let mux_2 = server.url("/mux/2");
                    let mux_3 = server.url("/mux/3");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let warm = client
                            .get(&warm_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(warm.status(), StatusCode::OK);
                        assert_eq!(warm.version(), Version::HTTP_2);
                        assert_eq!(warm.text().await.unwrap(), "warm");

                        let client_ref = &client;
                        let send_one = |url: String| async move {
                            let response = client_ref
                                .get(&url)
                                .unwrap()
                                .h2c_prior_knowledge()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(response.status(), StatusCode::OK);
                            assert_eq!(response.version(), Version::HTTP_2);
                            response.text().await.unwrap()
                        };

                        let (b1, b2, b3) =
                            join3(send_one(mux_1), send_one(mux_2), send_one(mux_3)).await;
                        assert_eq!(b1, "/mux/1");
                        assert_eq!(b2, "/mux/2");
                        assert_eq!(b3, "/mux/3");

                        assert_eq!(
                            server.counter.connections(),
                            1,
                            "concurrent prior-knowledge HTTP/2 requests must multiplex over 1 TCP connection"
                        );
                        assert_eq!(server.counter.requests(), 4);
                        assert_eq!(client.pool_stats().checkout_hits, 3);
                    })
                    .unwrap();
                }

                #[test]
                fn h2c_dropped_inflight_stream_cancels_cleanly_without_breaking_connection() {
                    let (server, cancelled_rx, sibling_arrived_rx) = H2CancelServer::spawn();
                    let cancel_url = server.url("/stream-cancel");
                    let sibling_url = server.url("/sibling");
                    let after_url = server.url("/after-cancel");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let (start_sibling_tx, start_sibling_rx) = futures_oneshot::channel();
                        let client_ref = &client;

                        let cancel_branch = async {
                            let inflight = client_ref
                                .get(&cancel_url)
                                .unwrap()
                                .h2c_prior_knowledge()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(inflight.status(), StatusCode::OK);
                            assert_eq!(inflight.version(), Version::HTTP_2);
                            let mut stream = inflight.into_bytes_stream();
                            let first = stream
                                .next()
                                .await
                                .expect("stream must yield first chunk")
                                .expect("first chunk must succeed");
                            assert_eq!(first, Bytes::from_static(b"first-chunk"));

                            // Start a sibling stream on the same H2 connection and wait
                            // until the server observes it before cancelling this stream.
                            start_sibling_tx.send(()).unwrap();
                            sibling_arrived_rx
                                .await
                                .expect("sibling stream must reach the server on the shared connection");

                            drop(stream);
                            cancelled_rx.await.expect(
                                "dropping an in-flight HTTP/2 response stream must cancel that stream on the peer",
                            );
                        };

                        let sibling_branch = async {
                            start_sibling_rx.await.unwrap();
                            let sibling = client_ref
                                .get(&sibling_url)
                                .unwrap()
                                .h2c_prior_knowledge()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(sibling.status(), StatusCode::OK);
                            assert_eq!(sibling.version(), Version::HTTP_2);
                            assert_eq!(sibling.text().await.unwrap(), "sibling-ok");
                        };

                        join(cancel_branch, sibling_branch).await;

                        assert_eq!(
                            server.counter.connections(),
                            1,
                            "cancelling one HTTP/2 stream must not disrupt a live sibling on the shared connection"
                        );
                        assert_eq!(server.counter.requests(), 2);
                        assert_eq!(client.pool_stats().checkout_hits, 1);

                        // After the abandoned connection retires at idle, subsequent
                        // requests on the same client must continue succeeding cleanly.
                        let followup = client
                            .get(&after_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(followup.status(), StatusCode::OK);
                        assert_eq!(followup.version(), Version::HTTP_2);
                        assert_eq!(followup.text().await.unwrap(), "still-healthy");
                        assert_eq!(server.counter.requests(), 3);
                    })
                    .unwrap();
                }

                #[test]
                fn forward_h2c_preserves_status_headers_and_body() {
                    let server = H2ForwardServer::spawn();
                    let upstream_uri = server.upstream_uri();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let incoming = Request::builder()
                            .method(Method::POST)
                            .uri("/v1/items?page=2")
                            .header(HOST, "downstream.test")
                            .header("x-trace-id", "trace-42")
                            .body(Full::new(Bytes::from_static(b"payload-h2c")))
                            .unwrap();

                        let response = client
                            .forward(incoming)
                            .upstream(upstream_uri)
                            .h2c()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.status(), StatusCode::CREATED);
                        // Forwarding translates response version back to the downstream
                        // ingress version (HTTP/1.1) while speaking HTTP/2 to the upstream.
                        assert_eq!(response.version(), Version::HTTP_11);
                        assert_eq!(
                            response.headers().get("x-upstream-version"),
                            Some(&HeaderValue::from_static("HTTP/2.0"))
                        );
                        assert_eq!(
                            response.headers().get("x-echo-trace"),
                            Some(&HeaderValue::from_static("trace-42"))
                        );
                        assert_eq!(
                            response.headers().get("x-upstream-path"),
                            Some(&HeaderValue::from_static("/v1/items?page=2"))
                        );
                        assert_eq!(response.text().await.unwrap(), "forwarded:payload-h2c");
                    })
                    .unwrap();

                    assert_eq!(server.counter.connections(), 1);
                    assert_eq!(server.counter.requests(), 1);
                }

                #[test]
                fn h2c_prior_knowledge_large_request_body() {
                    let server = H2BodyLenServer::spawn();
                    let url = server.url("/large");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let payload = "x".repeat(1024 * 1024);
                        let response = client
                            .post(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .body(payload)
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.version(), Version::HTTP_2);
                        assert_eq!(response.text().await.unwrap(), "1048576");
                    })
                    .unwrap();

                    assert_eq!(server.counter.connections(), 1);
                    assert_eq!(server.counter.requests(), 1);
                }
            }

            #[cfg(feature = "blocking")]
            mod blocking {
                use std::time::Duration;

                use aioduct::{$blocking, $client};
                use aioduct_test_server::h1::{H1Server, hello};

                #[test]
                fn adaptive_h2c_blocking_request_overrides_client_default() {
                    let server = H1Server::spawn(hello);
                    let url = format!("http://{}/", server.addr);
                    let client = $client::builder()
                        .adaptive_h2c(true)
                        .no_connection_reuse()
                        .timeout(Duration::from_secs(5))
                        .build()
                        .unwrap();
                    let client = $blocking::new(client).unwrap();
                    let get = || client.get(&url).unwrap();
                    for (req, connections) in [(get().adaptive_h2c(false), 1), (get(), 3)] {
                        assert_eq!(req.send().unwrap().text().unwrap(), "hello aioduct");
                        assert_eq!(server.counter.connections(), connections);
                    }
                    assert_eq!(server.counter.requests(), 2);
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    protocol_semantics_contract!(tokio, TokioRuntime, TokioClient, BlockingTokioClient);

    #[cfg(feature = "smol")]
    protocol_semantics_contract!(smol, SmolRuntime, SmolClient, BlockingSmolClient);

    #[cfg(feature = "compio")]
    protocol_semantics_contract!(compio, CompioRuntime, CompioClient, BlockingCompioClient);
}
