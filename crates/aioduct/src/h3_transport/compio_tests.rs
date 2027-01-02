#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use aioduct_test_server::h3::{Code, ServerConnection, TransportConfig, VarInt, server_endpoint};
use aioduct_test_server::peer_runtime;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body::{Body, Frame};
use http_body_util::BodyExt as _;

use super::endpoint::{LocalExclusiveEndpoint, connect_local_endpoint};
use super::{
    DialTarget, Endpoints, H3Acquisition, H3Connection, H3ReplayEvidence, H3SendOutcome,
    LocalEndpoints, UdpBindOptions, connect_h3_addrs_local, connect_h3_local, finish_connect,
    quic_client_config, replay_evidence, send_on_h3_local, send_request_local,
    send_request_pooled_local,
};
use crate::body::{BoxBodyLocal, BoxBodySend};
use crate::client::DispatchDeadline;
use crate::error::AioductError;
use crate::pool::{ConnectionPool, HttpConnection, PoolKey};
use crate::quic::{H3UdpSocket, H3UdpSocketFactory, LocalQuicRuntime, RuntimeLocalQuic};
use crate::runtime::CompioRuntime;

/// `!Send` streaming body backed by `Rc<Cell<...>>` / `Rc<RefCell<...>>` to
/// prove `LocalMode` HTTP/3 uploads, trailers, recovery, and revocation work
/// natively without any `+ Send` bound.
struct LocalScriptBody {
    frames: VecDeque<Frame<Bytes>>,
    polls: Rc<Cell<usize>>,
    dropped: Rc<Cell<bool>>,
}

impl LocalScriptBody {
    fn boxed(
        frames: Vec<Frame<Bytes>>,
        polls: Rc<Cell<usize>>,
        dropped: Rc<Cell<bool>>,
    ) -> BoxBodyLocal {
        Box::pin(Self {
            frames: VecDeque::from(frames),
            polls,
            dropped,
        })
    }
}

impl Body for LocalScriptBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.polls.set(self.polls.get() + 1);
        Poll::Ready(self.frames.pop_front().map(Ok))
    }
}

impl Drop for LocalScriptBody {
    fn drop(&mut self) {
        self.dropped.set(true);
    }
}

/// `!Send` pending body that never yields a frame and records drop via `Rc<Cell<bool>>`.
struct LocalPendingBody(Rc<Cell<bool>>);

impl Body for LocalPendingBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Pending
    }
}

impl Drop for LocalPendingBody {
    fn drop(&mut self) {
        self.0.set(true);
    }
}

fn danger_tls_config() -> Arc<rustls::ClientConfig> {
    aioduct_test_server::tls::install_crypto_provider();
    crate::tls::RustlsConnector::danger_accept_invalid_certs()
        .config()
        .clone()
}

fn loopback_transport(bidi: u32, idle_timeout: Option<Duration>) -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(bidi));
    transport.max_concurrent_uni_streams(VarInt::from_u32(16));
    if let Some(timeout) = idle_timeout {
        transport.max_idle_timeout(Some(timeout.try_into().unwrap()));
    }
    Arc::new(transport)
}

fn spawn_peer_endpoint(
    bidi: u32,
    idle_timeout: Option<Duration>,
) -> (aioduct_test_server::h3::Endpoint, SocketAddr) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let endpoint = peer_runtime().block_on(async move {
        let (ep, _) = server_endpoint(sock, loopback_transport(bidi, idle_timeout));
        ep
    });
    (endpoint, addr)
}

async fn within_compio<F: Future>(future: F) -> F::Output {
    crate::timeout::race_deadline(
        future,
        <CompioRuntime as crate::runtime::RuntimeCompletion>::sleep(Duration::from_secs(10)),
    )
    .await
    .expect("compio HTTP/3 transport test timed out")
}

#[test]
fn send_mode_h3_transport_types_remain_send_and_sync() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    assert_send::<H3Connection<BoxBodySend>>();
    assert_sync::<H3Connection<BoxBodySend>>();
    assert_send::<Endpoints>();
    assert_sync::<Endpoints>();
    assert_send::<H3Acquisition<BoxBodySend>>();
    assert_send::<H3SendOutcome<BoxBodySend>>();
}

#[test]
fn compio_shared_endpoints_bind_eagerly_and_attach_lazily_without_ambient_runtime() {
    assert!(
        compio_runtime::Runtime::try_with_current(|_| ()).is_err(),
        "test must start outside any compio runtime"
    );
    #[cfg(feature = "tokio")]
    assert!(
        tokio::runtime::Handle::try_current().is_err(),
        "test must start outside any Tokio runtime"
    );

    let tls = danger_tls_config();

    // Eager OS bind succeeds outside `compio_runtime::Runtime`.
    let endpoints = LocalEndpoints::new::<CompioRuntime>(
        Arc::clone(&tls),
        Some(Ipv4Addr::LOCALHOST.into()),
        false,
    )
    .expect("shared LocalEndpoints must bind OS UDP sockets outside compio runtime");
    assert_eq!(endpoints.families(), (true, false));

    let LocalEndpoints::Shared(shared) = &endpoints else {
        panic!("expected shared LocalEndpoints");
    };
    assert!(
        !shared.is_attached(true),
        "build must not eagerly attach compio socket or spawn_local"
    );

    // Dialing outside an active compio runtime fails cleanly with Unsupported
    // WITHOUT discarding the eagerly bound UDP socket.
    let target: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let err = shared
        .for_addr(target)
        .expect_err("attaching outside compio runtime must return Unsupported");
    assert!(
        matches!(
            err,
            AioductError::Io(ref io_err) if io_err.kind() == io::ErrorKind::Unsupported
        ),
        "expected Io(Unsupported) outside compio runtime, got {err:?}"
    );
    assert!(
        !shared.is_attached(true),
        "failed out-of-runtime attach must preserve pending socket"
    );

    // Invalid local address fails eagerly at build time.
    #[cfg(target_os = "linux")]
    {
        let invalid_if = LocalEndpoints::new_with::<CompioRuntime>(
            crate::clock::LazyMonoClock::for_runtime::<CompioRuntime>(),
            Arc::clone(&tls),
            UdpBindOptions::from_local(Some(Ipv4Addr::LOCALHOST.into())).with_interface(Some("")),
            false,
            None,
            None,
            false,
        );
        assert!(matches!(
            invalid_if,
            Err(AioductError::InvalidConfig { .. })
        ));
    }

    // Entering `compio_runtime::Runtime::block_on` lazily attaches the preserved
    // socket and reuses the same endpoint on subsequent lookups.
    let rt = compio_runtime::Runtime::new().unwrap();
    rt.block_on(async move {
        let ep1 = shared
            .for_addr(target)
            .expect("preserved socket must attach once inside compio runtime");
        assert!(shared.is_attached(true));
        let local1 = ep1.local_addr().unwrap();
        assert_eq!(local1.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(local1.port(), 0);

        let ep2 = shared.for_addr(target).unwrap();
        assert_eq!(ep2.local_addr().unwrap(), local1);

        // Incompatible family fails with AddrNotAvailable.
        let v6_err = shared
            .for_addr("[::1]:443".parse().unwrap())
            .expect_err("IPv4-only shared endpoint must reject IPv6");
        assert!(matches!(
            v6_err,
            AioductError::Io(ref io_err) if io_err.kind() == io::ErrorKind::AddrNotAvailable
        ));
    });
}

#[test]
fn compio_h3_multiplexed_get_and_non_send_streaming_post_with_trailers() {
    let (server_ep, server_addr) = spawn_peer_endpoint(16, None);

    // Build shared LocalEndpoints BEFORE entering the compio runtime.
    let endpoints = LocalEndpoints::new::<CompioRuntime>(
        danger_tls_config(),
        Some(Ipv4Addr::LOCALHOST.into()),
        false,
    )
    .unwrap();

    let server_task = peer_runtime().spawn(async move {
        let incoming = server_ep.accept().await.unwrap();
        let conn = incoming.accept().unwrap().await.unwrap();
        let mut h3 = ServerConnection::new(conn).await.unwrap();

        let mut handlers = Vec::new();
        for _ in 0..2 {
            let resolver = h3.accept().await.unwrap().unwrap();
            handlers.push(tokio::spawn(async move {
                let (req, mut stream) = resolver.resolve_request().await.unwrap();
                match req.uri().path() {
                    "/get" => {
                        assert_eq!(req.method(), Method::GET);
                        assert!(stream.recv_data().await.unwrap().is_none());
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("x-handler", "get")
                            .body(())
                            .unwrap();
                        stream.send_response(resp).await.unwrap();
                        stream
                            .send_data(Bytes::from_static(b"hello-compio-h3"))
                            .await
                            .unwrap();
                        stream.finish().await.unwrap();
                    }
                    "/post" => {
                        assert_eq!(req.method(), Method::POST);
                        let mut received = Vec::new();
                        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                            use bytes::Buf as _;
                            while chunk.has_remaining() {
                                let bytes = chunk.chunk();
                                received.extend_from_slice(bytes);
                                let len = bytes.len();
                                chunk.advance(len);
                            }
                        }
                        assert_eq!(received, b"chunk-1|chunk-2");
                        let req_trailers = stream
                            .recv_trailers()
                            .await
                            .unwrap()
                            .expect("expected request trailers");
                        assert_eq!(
                            req_trailers
                                .get("x-req-trailer")
                                .and_then(|v| v.to_str().ok()),
                            Some("local-ok")
                        );

                        let resp = Response::builder()
                            .status(StatusCode::CREATED)
                            .header("x-handler", "post")
                            .body(())
                            .unwrap();
                        stream.send_response(resp).await.unwrap();
                        stream
                            .send_data(Bytes::from_static(b"echoed"))
                            .await
                            .unwrap();
                        let mut resp_trailers = HeaderMap::new();
                        resp_trailers
                            .insert("x-resp-trailer", HeaderValue::from_static("server-ok"));
                        stream.send_trailers(resp_trailers).await.unwrap();
                        stream.finish().await.unwrap();
                    }
                    other => panic!("unexpected request path: {other}"),
                }
            }));
        }
        for h in handlers {
            h.await.unwrap();
        }
        h3
    });

    let rt = compio_runtime::Runtime::new().unwrap();
    rt.block_on(within_compio(async move {
        let pool = ConnectionPool::<BoxBodyLocal>::for_runtime::<CompioRuntime>()
            .with_tcp_wait(
                Some(Duration::from_secs(5)),
                16,
                64,
                ConnectionPool::ensure_reaper_local::<CompioRuntime>,
            )
            .unwrap();
        let key = PoolKey::new(http::uri::Scheme::HTTPS, "localhost".parse().unwrap());
        let (mut dials, mut active) = pool.shared_h3_dials(&key);
        let quic_done = Rc::new(Cell::new(false));
        let quic_done_cb = Rc::clone(&quic_done);
        let acquired = connect_h3_addrs_local::<CompioRuntime>(
            &endpoints,
            &mut dials,
            &mut active,
            DialTarget {
                addrs: &[server_addr],
                server_name: "localhost",
                is_current: || true,
                deadline: DispatchDeadline::none(),
                zero_rtt_key: None,
                allow_zero_rtt: false,
            },
            false,
            None,
            move || quic_done_cb.set(true),
        )
        .await
        .unwrap()
        .expect("expected fresh LocalMode H3 connection");
        assert!(quic_done.get());

        let H3Acquisition::Fresh(mut pooled) = acquired else {
            panic!("expected fresh acquisition");
        };
        let mut pooled_clone = pooled
            .clone_multiplex_sender(None)
            .expect("H3 connection must support multiplex cloning");
        let HttpConnection::H3(h3_a) = &mut pooled.conn else {
            unreachable!()
        };
        let HttpConnection::H3(h3_b) = &mut pooled_clone.conn else {
            unreachable!()
        };

        h3_a.wait_peer_settings().await;
        let active_streams = Arc::clone(&h3_a.active_streams);

        let get_uri: Uri = format!("https://localhost:{}/get", server_addr.port())
            .parse()
            .unwrap();
        let get_req = Request::get(get_uri.clone())
            .body(
                Box::pin(http_body_util::Empty::<Bytes>::new().map_err(AioductError::from))
                    as BoxBodyLocal,
            )
            .unwrap();

        let post_uri: Uri = format!("https://localhost:{}/post", server_addr.port())
            .parse()
            .unwrap();
        let post_polls = Rc::new(Cell::new(0usize));
        let post_dropped = Rc::new(Cell::new(false));
        let mut req_trailers = HeaderMap::new();
        req_trailers.insert("x-req-trailer", HeaderValue::from_static("local-ok"));
        let post_body = LocalScriptBody::boxed(
            vec![
                Frame::data(Bytes::from_static(b"chunk-1|")),
                Frame::data(Bytes::from_static(b"chunk-2")),
                Frame::trailers(req_trailers),
            ],
            Rc::clone(&post_polls),
            Rc::clone(&post_dropped),
        );
        let post_req = Request::post(post_uri.clone()).body(post_body).unwrap();

        let headers_sent_local = Rc::new(Cell::new(false));
        let headers_sent_cb = Rc::clone(&headers_sent_local);

        // Run GET and !Send streaming POST concurrently on one H3Connection<BoxBodyLocal>.
        let (get_resp, post_resp) = futures_util::future::join(
            send_on_h3_local::<CompioRuntime>(h3_a, get_req, get_uri, None, None),
            send_request_local::<CompioRuntime, _>(
                h3_b,
                post_req,
                post_uri,
                None,
                None,
                move || headers_sent_cb.set(true),
            ),
        )
        .await;

        let get_resp = get_resp.unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        assert_eq!(get_resp.version(), http::Version::HTTP_3);
        assert_eq!(get_resp.text().await.unwrap(), "hello-compio-h3");

        let post_resp = post_resp.unwrap();
        assert!(headers_sent_local.get());
        assert_eq!(post_resp.status(), StatusCode::CREATED);
        assert_eq!(post_resp.version(), http::Version::HTTP_3);

        let mut post_body_rx = post_resp.into_body();
        let mut resp_data = Vec::new();
        let mut resp_trailers = None;
        while let Some(frame) = post_body_rx.frame().await {
            let frame = frame.unwrap();
            match frame.into_data() {
                Ok(data) => resp_data.extend_from_slice(&data),
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        resp_trailers = Some(trailers);
                    }
                }
            }
        }
        assert_eq!(resp_data, b"echoed");
        let resp_trailers = resp_trailers.expect("expected response trailers");
        assert_eq!(
            resp_trailers
                .get("x-resp-trailer")
                .and_then(|v| v.to_str().ok()),
            Some("server-ok")
        );
        assert!(post_polls.get() >= 3);
        assert!(post_dropped.get());
        assert_eq!(active_streams.load(Ordering::SeqCst), 0);
    }));

    let _server = peer_runtime().block_on(server_task).unwrap();
}

#[test]
fn compio_h3_non_send_body_goaway_recovery_parked_revocation_and_version_fallback() {
    let (server_ep, server_addr) = spawn_peer_endpoint(16, None);

    let server_task = peer_runtime().spawn(async move {
        // Connection 1: serve stream 0, then send GOAWAY(4) + reset stream 4 + H3_NO_ERROR close.
        let conn1 = server_ep
            .accept()
            .await
            .unwrap()
            .accept()
            .unwrap()
            .await
            .unwrap();
        let mut ctrl1 = conn1.open_uni().await.unwrap();
        // Control stream (0x00) + empty SETTINGS (0x04, len 0)
        ctrl1.write_all(&[0x00, 0x04, 0x00]).await.unwrap();

        let (mut s0, mut r0) = conn1.accept_bi().await.unwrap();
        assert_eq!(u64::from(r0.id()), 0);
        let _ = r0.read_to_end(4096).await;
        // HEADERS(0x01) len=3: RIC=0, Base=0, :status 200 (0xd9) + DATA("ok")
        s0.write_all(&[0x01, 0x03, 0x00, 0x00, 0xd9, 0x00, 0x02, b'o', b'k'])
            .await
            .unwrap();
        s0.finish().unwrap();

        // Wait for stream 4, then emit GOAWAY(4) + reset stream 4 with H3_REQUEST_REJECTED (0x10b).
        let (mut s4, mut r4) = conn1.accept_bi().await.unwrap();
        assert_eq!(u64::from(r4.id()), 4);
        ctrl1.write_all(&[0x07, 0x01, 0x04]).await.unwrap();
        let rejected = VarInt::from_u32(Code::H3_REQUEST_REJECTED.value() as u32);
        r4.stop(rejected).unwrap();
        s4.reset(rejected).unwrap();
        let _ = conn1.closed().await;
        drop(ctrl1);

        // Connection 2: close with H3_VERSION_FALLBACK (0x110) once client connects.
        let conn2 = server_ep
            .accept()
            .await
            .unwrap()
            .accept()
            .unwrap()
            .await
            .unwrap();
        let mut ctrl2 = conn2.open_uni().await.unwrap();
        ctrl2.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
        // Wait for peer control stream so H3 setup finishes cleanly.
        let _peer_uni = conn2.accept_uni().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        conn2.close(
            VarInt::from_u32(crate::HttpProtocolError::H3_VERSION_FALLBACK as u32),
            b"use h2",
        );
        drop(ctrl2);
    });

    let endpoints = LocalEndpoints::new::<CompioRuntime>(
        danger_tls_config(),
        Some(Ipv4Addr::LOCALHOST.into()),
        false,
    )
    .unwrap();

    let rt = compio_runtime::Runtime::new().unwrap();
    rt.block_on(within_compio(async move {
        let LocalEndpoints::Shared(shared) = &endpoints else {
            unreachable!()
        };
        let ep = shared.for_addr(server_addr).unwrap();

        // Part A: GOAWAY(4) + H3_REQUEST_REJECTED recovers !Send POST intact.
        let conn1 = finish_connect(connect_local_endpoint(&ep, server_addr, "localhost").unwrap())
            .await
            .unwrap();
        let mut pooled1 = connect_h3_local::<CompioRuntime>(conn1, None)
            .await
            .unwrap();
        let HttpConnection::H3(h3_1) = &mut pooled1.conn else {
            unreachable!()
        };
        h3_1.wait_peer_settings().await;

        let warm_uri: Uri = format!("https://localhost:{}/warm", server_addr.port())
            .parse()
            .unwrap();
        let warm_req = Request::get(warm_uri.clone())
            .body(
                Box::pin(http_body_util::Empty::<Bytes>::new().map_err(AioductError::from))
                    as BoxBodyLocal,
            )
            .unwrap();
        let warm_resp = send_on_h3_local::<CompioRuntime>(h3_1, warm_req, warm_uri, None, None)
            .await
            .unwrap();
        assert_eq!(warm_resp.text().await.unwrap(), "ok");

        // Send a non-idempotent !Send POST on stream 4 with large headers so it
        // pauses in opening (or fails with H3_REQUEST_REJECTED) and recovers!
        let post_uri: Uri = format!("https://localhost:{}/submit", server_addr.port())
            .parse()
            .unwrap();
        let polls = Rc::new(Cell::new(0usize));
        let dropped = Rc::new(Cell::new(false));
        let mut post_req = Request::post(post_uri.clone())
            .body(LocalScriptBody::boxed(
                vec![Frame::data(Bytes::from_static(b"non-idempotent-local"))],
                Rc::clone(&polls),
                Rc::clone(&dropped),
            ))
            .unwrap();
        // Force large HEADERS so the peer can reject stream 4 during opening
        // while the body remains completely unpolled.
        post_req
            .headers_mut()
            .insert("x-pad", HeaderValue::from_str(&"p".repeat(16_384)).unwrap());
        let outcome = send_request_pooled_local::<CompioRuntime, _>(
            h3_1,
            post_req,
            post_uri.clone(),
            None,
            None,
            || {},
        )
        .await
        .expect_err("excluded/rejected stream 4 must fail");
        match outcome {
            H3SendOutcome::Recovered { error, request } => {
                assert_eq!(
                    replay_evidence(&error),
                    Some(H3ReplayEvidence::ProvenUnprocessed),
                    "expected ProvenUnprocessed, got {error:?}"
                );
                assert_eq!(request.uri(), &post_uri);
                assert_eq!(polls.get(), 0, "recovered !Send body must never be polled");
                assert!(!dropped.get(), "recovered !Send body must still be alive");
                drop(request);
                assert!(dropped.get());
            }
            H3SendOutcome::Failed(error) => {
                // If headers completed before the reset arrived, verify the
                // error STILL carries exact ProvenUnprocessed evidence.
                assert_eq!(
                    replay_evidence(&error),
                    Some(H3ReplayEvidence::ProvenUnprocessed),
                    "expected ProvenUnprocessed, got {error:?}"
                );
            }
            H3SendOutcome::ZeroRttRejected => {
                panic!("unexpected 0-RTT rejection on 1-RTT connection");
            }
        }
        drop(pooled1);

        // Part B: Parked unpolled !Send opening revocation + H3_VERSION_FALLBACK
        // + synchronous drop on late registration.
        let conn2 = finish_connect(connect_local_endpoint(&ep, server_addr, "localhost").unwrap())
            .await
            .unwrap();
        let mut pooled2 = connect_h3_local::<CompioRuntime>(conn2, None)
            .await
            .unwrap();
        let HttpConnection::H3(h3_2) = &mut pooled2.conn else {
            unreachable!()
        };
        let mut retained = h3_2.clone();
        let lifecycle = h3_2.lifecycle.clone();

        let parked_dropped = Rc::new(Cell::new(false));
        let parked_uri: Uri = format!("https://localhost:{}/parked", server_addr.port())
            .parse()
            .unwrap();
        let parked_req = Request::post(parked_uri.clone())
            .body(Box::pin(LocalPendingBody(Rc::clone(&parked_dropped))) as BoxBodyLocal)
            .unwrap();
        let parked_send =
            send_on_h3_local::<CompioRuntime>(h3_2, parked_req, parked_uri.clone(), None, None);
        assert_eq!(lifecycle.active_requests(), 2, "raw sender + opening");
        assert!(!parked_dropped.get());

        // Do NOT poll `parked_send` — wait for peer's H3_VERSION_FALLBACK close
        // to tear down the H3 driver and revoke the unpolled !Send opening.
        lifecycle.core.tasks.drained().await;
        assert!(
            parked_dropped.get(),
            "revoking parked !Send opening must drop body without polling caller"
        );
        assert_eq!(lifecycle.active_requests(), 0);

        let err = parked_send.await.expect_err("closed connection must error");
        assert_eq!(
            replay_evidence(&err),
            Some(H3ReplayEvidence::VersionFallback),
            "expected H3_VERSION_FALLBACK evidence, got {err:?}"
        );

        // Late registration on the closed LocalMode connection must drop the
        // !Send body synchronously BEFORE first poll.
        let late_dropped = Rc::new(Cell::new(false));
        let late_req = Request::post(parked_uri.clone())
            .body(Box::pin(LocalPendingBody(Rc::clone(&late_dropped))) as BoxBodyLocal)
            .unwrap();
        let late_send =
            send_on_h3_local::<CompioRuntime>(&mut retained, late_req, parked_uri, None, None);
        assert!(
            late_dropped.get(),
            "late !Send opening must be dropped synchronously before first poll"
        );
        let late_err = late_send.await.expect_err("late send must fail");
        assert_eq!(
            replay_evidence(&late_err),
            Some(H3ReplayEvidence::VersionFallback)
        );
    }));

    peer_runtime().block_on(server_task).unwrap();
}

#[test]
fn compio_exclusive_endpoint_deterministic_port_release_and_exclusive_dial() {
    let rt = compio_runtime::Runtime::new().unwrap();
    rt.block_on(within_compio(async move {
        let tls = danger_tls_config();
        let mut config = quic_client_config(Arc::clone(&tls)).unwrap();
        let mut transport = quinn_proto::TransportConfig::default();
        transport.initial_rtt(Duration::from_millis(10));
        config.transport_config(Arc::new(transport));

        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = sink.local_addr().unwrap();
        let runtime: Rc<dyn LocalQuicRuntime> = Rc::new(RuntimeLocalQuic::<CompioRuntime>::new());
        let exclusive = LocalExclusiveEndpoint::bind(
            runtime,
            &config,
            Some(Ipv4Addr::LOCALHOST.into()),
            remote,
        )
        .unwrap();
        let local = exclusive.endpoint.local_addr().unwrap();
        let endpoint_driver = exclusive.endpoint.driver().clone();
        let connecting = connect_local_endpoint(&exclusive.endpoint, remote, "localhost").unwrap();
        let conn_driver = connecting.driver().clone();

        // Disposal waits for retained `LocalQuicConnecting` handle AND closes
        // the underlying `compio_net::UdpSocket` deterministically via
        // `CompioUdpCloseHandle::close().await`.
        let mut disposed = std::pin::pin!(exclusive.dispose(Some(&conn_driver)));
        assert!(
            disposed
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        conn_driver.disposed().await;
        endpoint_driver.disposed().await;
        assert!(
            disposed
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(
            UdpSocket::bind(local).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(connecting);
        disposed
            .await
            .expect("exclusive compio endpoint must dispose cleanly");
        UdpSocket::bind(local)
            .expect("OS UDP port must be immediately rebindable after CompioUdpCloseHandle::close");
    }));

    // Also verify end-to-end exclusive `LocalEndpoints` dial + request.
    let (server_ep, server_addr) = spawn_peer_endpoint(16, None);
    let server_task = peer_runtime().spawn(async move {
        let conn = server_ep
            .accept()
            .await
            .unwrap()
            .accept()
            .unwrap()
            .await
            .unwrap();
        let mut h3 = ServerConnection::new(conn).await.unwrap();
        let (_, mut stream) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        assert!(stream.recv_data().await.unwrap().is_none());
        stream.send_response(Response::new(())).await.unwrap();
        stream
            .send_data(Bytes::from_static(b"exclusive-ok"))
            .await
            .unwrap();
        stream.finish().await.unwrap();
        h3
    });

    let exclusive_endpoints = LocalEndpoints::new::<CompioRuntime>(
        danger_tls_config(),
        Some(Ipv4Addr::LOCALHOST.into()),
        true,
    )
    .unwrap();
    assert!(matches!(exclusive_endpoints, LocalEndpoints::Exclusive(_)));

    let rt2 = compio_runtime::Runtime::new().unwrap();
    rt2.block_on(within_compio(async move {
        let pool = ConnectionPool::<BoxBodyLocal>::for_runtime::<CompioRuntime>()
            .with_tcp_wait(
                Some(Duration::from_secs(5)),
                16,
                64,
                ConnectionPool::ensure_reaper_local::<CompioRuntime>,
            )
            .unwrap();
        let key = PoolKey::new(http::uri::Scheme::HTTPS, "localhost".parse().unwrap());
        let (mut dials, mut active) = pool.shared_h3_dials(&key);
        let acquired = connect_h3_addrs_local::<CompioRuntime>(
            &exclusive_endpoints,
            &mut dials,
            &mut active,
            DialTarget {
                addrs: &[server_addr],
                server_name: "localhost",
                is_current: || true,
                deadline: DispatchDeadline::none(),
                zero_rtt_key: None,
                allow_zero_rtt: false,
            },
            false,
            None,
            || {},
        )
        .await
        .unwrap()
        .expect("expected exclusive H3 acquisition");
        let H3Acquisition::Fresh(mut pooled) = acquired else {
            panic!("expected fresh exclusive acquisition");
        };
        let HttpConnection::H3(h3) = &mut pooled.conn else {
            unreachable!()
        };
        let uri: Uri = format!("https://localhost:{}/exc", server_addr.port())
            .parse()
            .unwrap();
        let req = Request::get(uri.clone())
            .body(
                Box::pin(http_body_util::Empty::<Bytes>::new().map_err(AioductError::from))
                    as BoxBodyLocal,
            )
            .unwrap();
        let resp = send_on_h3_local::<CompioRuntime>(h3, req, uri, None, None)
            .await
            .unwrap();
        assert_eq!(resp.text().await.unwrap(), "exclusive-ok");
    }));

    let _server = peer_runtime().block_on(server_task).unwrap();
}

#[test]
fn compio_custom_udp_socket_factory_supports_shared_and_exclusive_endpoints() {
    struct CountingAsyncIoFactory {
        shared_binds: AtomicUsize,
        exclusive_binds: AtomicUsize,
        last_exclusive_local: parking_lot::Mutex<Option<SocketAddr>>,
    }

    impl H3UdpSocketFactory for CountingAsyncIoFactory {
        fn bind_shared(&self, local: SocketAddr) -> io::Result<Arc<dyn H3UdpSocket>> {
            self.shared_binds.fetch_add(1, Ordering::SeqCst);
            let std_sock = UdpSocket::bind(local)?;
            Ok(Arc::from(crate::quic::wrap_async_io_udp_socket(std_sock)?))
        }

        fn bind_exclusive(
            &self,
            ip: IpAddr,
            _remote: SocketAddr,
        ) -> io::Result<Box<dyn H3UdpSocket>> {
            self.exclusive_binds.fetch_add(1, Ordering::SeqCst);
            let std_sock = UdpSocket::bind(SocketAddr::new(ip, 0))?;
            *self.last_exclusive_local.lock() = Some(std_sock.local_addr()?);
            crate::quic::wrap_async_io_udp_socket(std_sock)
        }
    }

    let factory = Arc::new(CountingAsyncIoFactory {
        shared_binds: AtomicUsize::new(0),
        exclusive_binds: AtomicUsize::new(0),
        last_exclusive_local: parking_lot::Mutex::new(None),
    });

    #[cfg(target_os = "linux")]
    {
        let rejected = LocalEndpoints::new_with::<CompioRuntime>(
            crate::clock::LazyMonoClock::for_runtime::<CompioRuntime>(),
            danger_tls_config(),
            UdpBindOptions::from_local(Some(Ipv4Addr::LOCALHOST.into())).with_interface(Some("lo")),
            false,
            None,
            Some(Arc::clone(&factory) as Arc<dyn H3UdpSocketFactory>),
            false,
        );
        assert!(matches!(rejected, Err(AioductError::Unsupported(_))));
    }

    let (server_ep, server_addr) = spawn_peer_endpoint(16, None);
    let server_task = peer_runtime().spawn(async move {
        let mut servers = Vec::new();
        for expected in ["shared-factory", "exclusive-factory"] {
            let conn = server_ep
                .accept()
                .await
                .unwrap()
                .accept()
                .unwrap()
                .await
                .unwrap();
            let mut h3 = ServerConnection::new(conn).await.unwrap();
            let (_, mut stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            assert!(stream.recv_data().await.unwrap().is_none());
            stream.send_response(Response::new(())).await.unwrap();
            stream
                .send_data(Bytes::from_static(expected.as_bytes()))
                .await
                .unwrap();
            stream.finish().await.unwrap();
            servers.push(h3);
        }
        servers
    });

    // Shared factory endpoint binds eagerly outside compio runtime.
    let shared_ep = LocalEndpoints::new_with::<CompioRuntime>(
        crate::clock::LazyMonoClock::for_runtime::<CompioRuntime>(),
        danger_tls_config(),
        UdpBindOptions::from_local(Some(Ipv4Addr::LOCALHOST.into())),
        false,
        None,
        Some(Arc::clone(&factory) as Arc<dyn H3UdpSocketFactory>),
        false,
    )
    .unwrap();
    assert_eq!(factory.shared_binds.load(Ordering::SeqCst), 1);

    let exclusive_ep = LocalEndpoints::new_with::<CompioRuntime>(
        crate::clock::LazyMonoClock::for_runtime::<CompioRuntime>(),
        danger_tls_config(),
        UdpBindOptions::from_local(Some(Ipv4Addr::LOCALHOST.into())),
        true,
        None,
        Some(Arc::clone(&factory) as Arc<dyn H3UdpSocketFactory>),
        false,
    )
    .unwrap();
    assert_eq!(factory.exclusive_binds.load(Ordering::SeqCst), 0);

    let rt = compio_runtime::Runtime::new().unwrap();
    rt.block_on(within_compio(async move {
        let pool = ConnectionPool::<BoxBodyLocal>::for_runtime::<CompioRuntime>()
            .with_tcp_wait(
                Some(Duration::from_secs(5)),
                16,
                64,
                ConnectionPool::ensure_reaper_local::<CompioRuntime>,
            )
            .unwrap();
        let key = PoolKey::new(http::uri::Scheme::HTTPS, "localhost".parse().unwrap());

        for (endpoints, expected) in [
            (&shared_ep, "shared-factory"),
            (&exclusive_ep, "exclusive-factory"),
        ] {
            let (mut dials, mut active) = pool.shared_h3_dials(&key);
            let acquired = connect_h3_addrs_local::<CompioRuntime>(
                endpoints,
                &mut dials,
                &mut active,
                DialTarget {
                    addrs: &[server_addr],
                    server_name: "localhost",
                    is_current: || true,
                    deadline: DispatchDeadline::none(),
                    zero_rtt_key: None,
                    allow_zero_rtt: false,
                },
                false,
                None,
                || {},
            )
            .await
            .unwrap()
            .expect("factory H3 dial must succeed");
            let H3Acquisition::Fresh(mut pooled) = acquired else {
                panic!("expected fresh factory acquisition");
            };
            let HttpConnection::H3(h3) = &mut pooled.conn else {
                unreachable!()
            };
            let uri: Uri = format!("https://localhost:{}/factory", server_addr.port())
                .parse()
                .unwrap();
            let req = Request::get(uri.clone())
                .body(
                    Box::pin(http_body_util::Empty::<Bytes>::new().map_err(AioductError::from))
                        as BoxBodyLocal,
                )
                .unwrap();
            let resp = send_on_h3_local::<CompioRuntime>(h3, req, uri, None, None)
                .await
                .unwrap();
            assert_eq!(resp.text().await.unwrap(), expected);
        }
        assert_eq!(factory.exclusive_binds.load(Ordering::SeqCst), 1);
    }));

    let _servers = peer_runtime().block_on(server_task).unwrap();
}

#[test]
fn compio_h3_opening_write_timeout_discards_non_send_request_without_recovery() {
    let (server_ep, server_addr) = spawn_peer_endpoint(16, None);
    let server_task = peer_runtime().spawn(async move {
        let conn = server_ep
            .accept()
            .await
            .unwrap()
            .accept()
            .unwrap()
            .await
            .unwrap();
        let mut ctrl = conn.open_uni().await.unwrap();
        ctrl.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
        // Hold the connection open without reading the client's blocked stream.
        let _ = conn.closed().await;
        drop(ctrl);
    });

    let endpoints = LocalEndpoints::new::<CompioRuntime>(
        danger_tls_config(),
        Some(Ipv4Addr::LOCALHOST.into()),
        false,
    )
    .unwrap();

    let rt = compio_runtime::Runtime::new().unwrap();
    rt.block_on(within_compio(async move {
        let LocalEndpoints::Shared(shared) = &endpoints else {
            unreachable!()
        };
        let ep = shared.for_addr(server_addr).unwrap();
        let conn = finish_connect(connect_local_endpoint(&ep, server_addr, "localhost").unwrap())
            .await
            .unwrap();
        let probe = conn.clone();
        let mut pooled = connect_h3_local::<CompioRuntime>(conn, None).await.unwrap();
        let HttpConnection::H3(h3) = &mut pooled.conn else {
            unreachable!()
        };
        h3.wait_peer_settings().await;

        // Zero the QUIC connection send window so writing the HEADERS frame
        // parks in `write_request_headers_frame` until `write_timeout` fires.
        probe.set_send_window(0);

        let uri: Uri = format!("https://localhost:{}/timeout", server_addr.port())
            .parse()
            .unwrap();
        let polls = Rc::new(Cell::new(0usize));
        let dropped = Rc::new(Cell::new(false));
        let req = Request::post(uri.clone())
            .body(LocalScriptBody::boxed(
                vec![Frame::data(Bytes::from_static(b"never-recovered"))],
                Rc::clone(&polls),
                Rc::clone(&dropped),
            ))
            .unwrap();
        let outcome = send_request_pooled_local::<CompioRuntime, _>(
            h3,
            req,
            uri,
            Some(Duration::from_millis(60)),
            None,
            || panic!("headers_sent must not fire on write timeout"),
        )
        .await
        .expect_err("blocked HEADERS write must hit write_timeout");
        assert!(
            matches!(outcome, H3SendOutcome::Failed(AioductError::WriteTimeout)),
            "WriteTimeout must fail without recovering the request, got {outcome:?}"
        );
        assert_eq!(polls.get(), 0);
        assert!(dropped.get(), "WriteTimeout must discard the !Send body");
        assert_eq!(h3.lifecycle.active_requests(), 1, "only raw sender remains");
        let driver = probe.driver().clone();
        drop(pooled);
        drop(probe);
        // Drive the Compio proactor until the connection driver submits and
        // completes CONNECTION_CLOSE; `compio_runtime::Runtime::block_on`
        // returns after `self.run()` without polling `io_uring`, which would
        // leave the close SQE unsubmitted while `server_task` waits on close.
        driver.disposed().await;
    }));

    peer_runtime().block_on(server_task).unwrap();
}

#[test]
fn compio_managed_member_dial_uses_race_quic_local_and_serves_request() {
    let (server_ep, server_addr) = spawn_peer_endpoint(16, None);
    let server_task = peer_runtime().spawn(async move {
        let conn = server_ep
            .accept()
            .await
            .unwrap()
            .accept()
            .unwrap()
            .await
            .unwrap();
        let mut h3 = ServerConnection::new(conn).await.unwrap();
        let (_, mut stream) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        assert!(stream.recv_data().await.unwrap().is_none());
        stream.send_response(Response::new(())).await.unwrap();
        stream
            .send_data(Bytes::from_static(b"managed-local-ok"))
            .await
            .unwrap();
        stream.finish().await.unwrap();
        h3
    });

    let endpoints = LocalEndpoints::new::<CompioRuntime>(
        danger_tls_config(),
        Some(Ipv4Addr::LOCALHOST.into()),
        false,
    )
    .unwrap();

    let rt = compio_runtime::Runtime::new().unwrap();
    rt.block_on(within_compio(async move {
        let pool = ConnectionPool::<BoxBodyLocal>::for_runtime::<CompioRuntime>()
            .with_tcp_wait(
                Some(Duration::from_secs(5)),
                16,
                64,
                ConnectionPool::ensure_reaper_local::<CompioRuntime>,
            )
            .unwrap();
        let authority: http::uri::Authority =
            format!("localhost:{}", server_addr.port()).parse().unwrap();
        let mut key = PoolKey::new(http::uri::Scheme::HTTPS, authority.clone());
        key.select_h3_endpoint(&authority, None);

        // Seed managed membership so `acquire_tcp` hands back a `DialCandidates`
        // with `member_address().is_some()`, exercising `DialCandidates::race_quic_local`.
        let mut sources = crate::endpoint_discovery::evidence::FamilyCoverage::default();
        sources.record(crate::runtime::EndpointFamilies::Ipv4);
        pool.publish_members(
            &key.origin,
            &[crate::endpoint_discovery::membership::Member {
                address: server_addr,
                generation: 1,
                sources,
            }],
        );

        let mut deadline = crate::client::AttemptTimeouts::with_clock(
            pool.clock(),
            Some(Duration::from_secs(5)),
            None,
        )
        .start_connection();
        let admitted = pool
            .acquire_tcp::<CompioRuntime>(
                &key,
                crate::pool::TcpReuse::Balanced {
                    recovery_peers: crate::pool::RecoveryPeers::default(),
                    failover: None,
                    family: crate::AddressFamily::Any,
                    reuse: true,
                    auto_h1: None,
                },
                &mut deadline,
                None,
            )
            .await
            .unwrap();
        let crate::pool::TcpAdmission::Dial(mut dials, mut active) = admitted else {
            panic!("expected fresh managed QUIC dial");
        };
        assert_eq!(dials.member_address(), Some(server_addr));

        let acquired = connect_h3_addrs_local::<CompioRuntime>(
            &endpoints,
            &mut dials,
            &mut active,
            DialTarget {
                addrs: &[server_addr],
                server_name: "localhost",
                is_current: || true,
                deadline: DispatchDeadline::none(),
                zero_rtt_key: None,
                allow_zero_rtt: false,
            },
            false,
            None,
            || {},
        )
        .await
        .unwrap()
        .expect("managed race_quic_local dial must succeed");

        let H3Acquisition::Fresh(mut pooled) = acquired else {
            panic!("expected fresh managed acquisition");
        };
        let HttpConnection::H3(h3) = &mut pooled.conn else {
            unreachable!()
        };
        let uri: Uri = format!("https://localhost:{}/managed", server_addr.port())
            .parse()
            .unwrap();
        let req = Request::get(uri.clone())
            .body(
                Box::pin(http_body_util::Empty::<Bytes>::new().map_err(AioductError::from))
                    as BoxBodyLocal,
            )
            .unwrap();
        let resp = send_on_h3_local::<CompioRuntime>(h3, req, uri, None, None)
            .await
            .unwrap();
        assert_eq!(resp.text().await.unwrap(), "managed-local-ok");
    }));

    let _server = peer_runtime().block_on(server_task).unwrap();
}
