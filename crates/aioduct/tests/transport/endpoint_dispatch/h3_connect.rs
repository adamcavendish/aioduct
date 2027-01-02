//! Multi-runtime HTTP/3 plain `CONNECT` (RFC 9114 §4.4) and Extended
//! `CONNECT` (RFC 9220 §3) contract tests across `tokio`, `smol`, and `compio`.

use std::future::poll_fn;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::tls::RustlsConnector;
use aioduct::{
    AioductError, Certificate, ChannelHandoffMode, ChannelIoEvent, ConnectionAssociation,
    EngineMode, Http3Config, HttpEngine, HttpProtocolError, Interest, LocalMode,
    NoopConnectionObservation, NoopObserver, Observer, Protocol, RequestInfo, RequestObservation,
    Response as AioductResponse, ResponseBody, ResponseChannelHandoffEvent, RuntimeCompletion,
    RuntimeLocal, RuntimePoll, SendMode,
};
use aioduct_test_server::h3::{
    Code, Endpoint, H3RequestStream, SETTINGS_ENABLE_CONNECT_PROTOCOL, ServerConnection,
    StreamError, TransportConfig, encode_settings_pairs, server_endpoint,
};
use aioduct_test_server::tls::install_crypto_provider;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::Full;
use hyper::rt::{Read as HyperRead, ReadBuf, Write as HyperWrite};
use tokio::net::TcpListener;

use super::peers;

mod contract {
    macro_rules! h3_connect {
        ($name:ident, $runtime:ident, $module:ident, $mode:ident) => {
            mod $name {
                mod http3 {
                    use aioduct::runtime::{$module, $runtime};
                    use aioduct::$mode;

                    #[test]
                    fn extended_and_plain_connect_bidirectional_and_pool_reuse() {
                        super::super::super::check_extended_and_plain_connect::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn extended_connect_settings_gating() {
                        super::super::super::check_settings_gating::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn connect_protocol_enforcement_and_cancellation() {
                        super::super::super::check_protocol_enforcement_and_cancellation::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn connect_lifecycle_coalesced_goaway_client_drop_and_backpressure() {
                        super::super::super::check_lifecycle_and_backpressure::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn connect_observer_forwarding_and_h2_protocol_parity() {
                        super::super::super::check_observer_forwarding_and_h2_parity::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }
                }
            }
        };
    }

    #[cfg(feature = "tokio")]
    h3_connect!(tokio, TokioRuntime, tokio_rt, SendMode);
    #[cfg(feature = "smol")]
    h3_connect!(smol, SmolRuntime, smol_rt, SendMode);
    #[cfg(feature = "compio")]
    h3_connect!(compio, CompioRuntime, compio_rt, LocalMode);
}

// ── Runtime-neutral hyper::rt::{Read, Write} async helpers ──────────────────

async fn rt_write_all<W: HyperWrite + Unpin>(io: &mut W, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *io).poll_write(cx, data)).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        data = &data[n..];
    }
    poll_fn(|cx| Pin::new(&mut *io).poll_flush(cx)).await
}

async fn rt_shutdown<W: HyperWrite + Unpin>(io: &mut W) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *io).poll_shutdown(cx)).await
}

async fn rt_read_chunk<R: HyperRead + Unpin>(io: &mut R, cap: usize) -> io::Result<Vec<u8>> {
    let mut storage = vec![0u8; cap];
    let n = poll_fn(|cx| {
        let mut buf = ReadBuf::new(&mut storage);
        match Pin::new(&mut *io).poll_read(cx, buf.unfilled()) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(buf.filled().len())),
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
        }
    })
    .await?;
    storage.truncate(n);
    Ok(storage)
}

async fn rt_read_to_end<R: HyperRead + Unpin>(io: &mut R) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let chunk = rt_read_chunk(io, 8192).await?;
        if chunk.is_empty() {
            return Ok(out);
        }
        out.extend_from_slice(&chunk);
    }
}

fn loopback_server_transport() -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    Arc::new(transport)
}

fn loopback_client_h3_config() -> Http3Config {
    Http3Config::new().initial_rtt(Duration::from_millis(10))
}

fn spawn_endpoint(transport: Arc<TransportConfig>) -> (Endpoint, SocketAddr, Vec<u8>) {
    install_crypto_provider();
    peers().block_on(async {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (ep, cert) = server_endpoint(socket, transport);
        let addr = ep.local_addr().unwrap();
        (ep, addr, cert.to_vec())
    })
}

fn build_h3_client<R, C, O, M>(
    cert_der: &[u8],
    addr: SocketAddr,
    observer: O,
    max_conns: Option<usize>,
) -> HttpEngine<R, C, O, M>
where
    R: RuntimeCompletion,
    C: Default,
    O: Observer,
    M: EngineMode<R, C, O>,
{
    let mut builder = HttpEngine::<R, C, NoopObserver, M>::builder()
        .observer(observer)
        .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
            cert_der.to_vec(),
        )]))
        .resolve("localhost", addr)
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(loopback_client_h3_config())
        .timeout(Duration::from_secs(10));
    if let Some(cap) = max_conns {
        builder = builder
            .pool_max_connections_per_key(cap)
            .pool_connection_wait_timeout(Duration::from_secs(3));
    }
    builder.build().unwrap()
}

#[derive(Clone, Default)]
struct CloseCodeRecorder {
    code: Arc<Mutex<Option<u64>>>,
    closed: Arc<AtomicBool>,
}

impl CloseCodeRecorder {
    fn record(&self, err: aioduct_test_server::h3::quic::ConnectionError) {
        if let aioduct_test_server::h3::quic::ConnectionError::ApplicationClosed(close) = err {
            *self.code.lock().unwrap() = Some(close.error_code.into_inner());
        }
        self.closed.store(true, Ordering::Release);
    }

    async fn wait_for_close<R: RuntimeCompletion>(&self) {
        for _ in 0..200 {
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            R::sleep(Duration::from_millis(5)).await;
        }
    }

    fn code(&self) -> Option<u64> {
        *self.code.lock().unwrap()
    }
}

async fn accept_connect_h3(
    endpoint: &Endpoint,
) -> (aioduct_test_server::h3::Connection, ServerConnection) {
    let conn = endpoint.accept().await.unwrap().await.unwrap();
    let payload = encode_settings_pairs(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]);
    let h3 = ServerConnection::new_with_settings(conn.clone(), &payload)
        .await
        .unwrap();
    (conn, h3)
}

async fn echo_tunnel(
    mut stream: H3RequestStream,
    status: StatusCode,
    extra_headers: &[(&str, &str)],
) {
    let mut builder = Response::builder().status(status);
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    if stream
        .send_response(builder.body(()).unwrap())
        .await
        .is_err()
    {
        return;
    }
    while let Ok(Some(chunk)) = stream.recv_data().await {
        if stream.send_data(chunk).await.is_err() {
            return;
        }
    }
    let _ = stream.finish().await;
}

fn peel_context(mut err: &AioductError) -> &AioductError {
    while let Some(inner) = err.inner() {
        err = inner;
    }
    err
}

// ── Mode-polymorphic forward helper ─────────────────────────────────────────

trait ForwardSendMode<R: RuntimeCompletion, C>: EngineMode<R, C, NoopObserver> {
    async fn forward_to(
        client: &HttpEngine<R, C, NoopObserver, Self>,
        req: Request<Full<Bytes>>,
        upstream: Uri,
    ) -> Result<AioductResponse<ResponseBody<Self>>, AioductError>;
}

impl<R: RuntimePoll, C: aioduct::runtime::ConnectorSend> ForwardSendMode<R, C> for SendMode {
    async fn forward_to(
        client: &HttpEngine<R, C, NoopObserver, Self>,
        req: Request<Full<Bytes>>,
        upstream: Uri,
    ) -> Result<AioductResponse<ResponseBody<Self>>, AioductError> {
        client.forward(req).upstream(upstream).send().await
    }
}

impl<R: RuntimeLocal, C: aioduct::runtime::ConnectorLocal + Clone> ForwardSendMode<R, C>
    for LocalMode
{
    async fn forward_to(
        client: &HttpEngine<R, C, NoopObserver, Self>,
        req: Request<Full<Bytes>>,
        upstream: Uri,
    ) -> Result<AioductResponse<ResponseBody<Self>>, AioductError> {
        client.forward(req).upstream(upstream).send().await
    }
}

// ── Test 1: Extended CONNECT + plain CONNECT + non-2xx + pool reuse ─────────

//= references/rfc/rfc9220.txt#section-3
//= type=test
//# The HTTP/3 stream closure is also analogous to the TCP connection
//# closure of [RFC6455].  Orderly TCP-level closures are represented as
//# a FIN bit on the stream (Section 4.4 of [HTTP/3]).  RST exceptions
//# are represented with a stream error (Section 8 of [HTTP/3]) of type
//# H3_REQUEST_CANCELLED (Section 8.1 of [HTTP/3]).
fn check_extended_and_plain_connect<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let (endpoint, addr, cert_der) = spawn_endpoint(loopback_server_transport());
    let connections = Arc::new(AtomicUsize::new(0));
    let server_conns = Arc::clone(&connections);
    let expected_port = addr.port();

    let server_task = peers().spawn(async move {
        let incoming = endpoint.accept().await.unwrap();
        let conn = incoming.await.unwrap();
        server_conns.fetch_add(1, Ordering::SeqCst);
        let settings = encode_settings_pairs(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]);
        let mut h3 = ServerConnection::new_with_settings(conn, &settings)
            .await
            .unwrap();

        // 1. Extended CONNECT (websocket) -> 200 OK echo
        // 2. Extended CONNECT (websocket) -> 201 Created echo
        // 3. Plain CONNECT -> 200 OK echo
        // 4. Plain CONNECT -> 403 Forbidden with error body (no tunnel)
        // 5. Extended CONNECT (unknown proto) -> 501 Not Implemented with body (RFC 9220 §3)
        // 6. Regular GET -> 200 OK proving clean pool reuse on the same connection
        for idx in 0..6 {
            let resolver = h3.accept().await.unwrap().unwrap();
            let (req, mut stream) = resolver.resolve_request().await.unwrap();
            let proto = req
                .extensions()
                .get::<hyper::ext::Protocol>()
                .map(|p| p.as_str().to_owned());
            match idx {
                0 => {
                    assert_eq!(req.method(), Method::CONNECT);
                    assert_eq!(proto.as_deref(), Some("websocket"));
                    assert_eq!(req.uri().scheme_str(), Some("https"));
                    assert_eq!(req.uri().path(), "/ws");
                    tokio::spawn(echo_tunnel(stream, StatusCode::OK, &[]));
                }
                1 => {
                    assert_eq!(req.method(), Method::CONNECT);
                    assert_eq!(proto.as_deref(), Some("websocket"));
                    assert_eq!(req.uri().path(), "/ws-201");
                    tokio::spawn(echo_tunnel(stream, StatusCode::CREATED, &[]));
                }
                2 => {
                    assert_eq!(req.method(), Method::CONNECT);
                    assert_eq!(proto, None);
                    assert_eq!(req.uri().scheme(), None);
                    assert_eq!(req.uri().path_and_query(), None);
                    assert_eq!(
                        req.uri().authority().map(|a| a.as_str()),
                        Some(format!("localhost:{expected_port}").as_str())
                    );
                    tokio::spawn(echo_tunnel(stream, StatusCode::OK, &[]));
                }
                3 => {
                    assert_eq!(req.method(), Method::CONNECT);
                    assert_eq!(proto, None);
                    stream
                        .send_response(
                            Response::builder()
                                .status(StatusCode::FORBIDDEN)
                                .body(())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    stream
                        .send_data(Bytes::from_static(b"proxy-denied"))
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                    while stream.recv_data().await.unwrap_or(None).is_some() {}
                }
                4 => {
                    assert_eq!(req.method(), Method::CONNECT);
                    assert_eq!(proto.as_deref(), Some("unknown-proto"));
                    stream
                        .send_response(
                            Response::builder()
                                .status(StatusCode::NOT_IMPLEMENTED)
                                .body(())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    stream
                        .send_data(Bytes::from_static(b"unsupported-protocol"))
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                    while stream.recv_data().await.unwrap_or(None).is_some() {}
                }
                5 => {
                    assert_eq!(req.method(), Method::GET);
                    assert_eq!(req.uri().path(), "/after-connect");
                    while stream.recv_data().await.unwrap_or(None).is_some() {}
                    stream.send_response(Response::new(())).await.unwrap();
                    stream
                        .send_data(Bytes::from_static(b"reused-h3-conn"))
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                }
                _ => unreachable!(),
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(h3);
    });

    R::block_on(async {
        let client = build_h3_client::<R, C, NoopObserver, M>(&cert_der, addr, NoopObserver, None);
        let base = format!("https://localhost:{}", addr.port());

        // 1. Extended CONNECT 200 OK
        let r1 = client
            .request(Method::CONNECT, &format!("{base}/ws"))
            .unwrap()
            .protocol("websocket")
            .version(Version::HTTP_3)
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(r1.version(), Version::HTTP_3);
        let mut io1 = r1.upgrade().await.unwrap();
        rt_write_all(&mut io1, b"hello-rfc9220").await.unwrap();
        rt_shutdown(&mut io1).await.unwrap();
        assert_eq!(rt_read_to_end(&mut io1).await.unwrap(), b"hello-rfc9220");
        drop(io1);

        // 2. Extended CONNECT 201 Created
        let r2 = client
            .request(Method::CONNECT, &format!("{base}/ws-201"))
            .unwrap()
            .protocol("websocket")
            .version(Version::HTTP_3)
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::CREATED);
        let mut io2 = r2.upgrade().await.unwrap();
        rt_write_all(&mut io2, b"created-201").await.unwrap();
        rt_shutdown(&mut io2).await.unwrap();
        assert_eq!(rt_read_to_end(&mut io2).await.unwrap(), b"created-201");
        drop(io2);

        // 3. Plain CONNECT 200 OK
        let r3 = client
            .request(Method::CONNECT, &base)
            .unwrap()
            .version(Version::HTTP_3)
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        assert_eq!(r3.version(), Version::HTTP_3);
        let mut io3 = r3.upgrade().await.unwrap();
        rt_write_all(&mut io3, b"plain-connect-tunnel")
            .await
            .unwrap();
        rt_shutdown(&mut io3).await.unwrap();
        assert_eq!(
            rt_read_to_end(&mut io3).await.unwrap(),
            b"plain-connect-tunnel"
        );
        drop(io3);

        // 4. Plain CONNECT 403 Forbidden (non-2xx returns body cleanly)
        let r4 = client
            .request(Method::CONNECT, &base)
            .unwrap()
            .version(Version::HTTP_3)
            .send()
            .await
            .unwrap();
        assert_eq!(r4.status(), StatusCode::FORBIDDEN);
        assert_eq!(r4.text().await.unwrap(), "proxy-denied");

        // 5. Extended CONNECT 501 Not Implemented (RFC 9220 §3)
        let r5 = client
            .request(Method::CONNECT, &format!("{base}/unknown"))
            .unwrap()
            .protocol("unknown-proto")
            .version(Version::HTTP_3)
            .send()
            .await
            .unwrap();
        assert_eq!(r5.status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(r5.text().await.unwrap(), "unsupported-protocol");

        // 6. Subsequent GET reuses the exact same pooled H3 connection!
        let r6 = client
            .get(&format!("{base}/after-connect"))
            .unwrap()
            .version(Version::HTTP_3)
            .send()
            .await
            .unwrap();
        assert_eq!(r6.status(), StatusCode::OK);
        assert_eq!(r6.text().await.unwrap(), "reused-h3-conn");
    })
    .unwrap();

    peers().block_on(server_task).unwrap();
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "all 6 exchanges must share one pooled H3 connection"
    );
}

// ── Test 2: SETTINGS_ENABLE_CONNECT_PROTOCOL gating ─────────────────────────

fn check_settings_gating<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    // Subcase A & B: omitted setting and explicit 0 -> Unsupported before opening stream,
    // pooled connection remains reusable for GET!
    for settings_pairs in [
        Vec::<(u64, u64)>::new(),
        vec![(SETTINGS_ENABLE_CONNECT_PROTOCOL, 0)],
    ] {
        let (endpoint, addr, cert_der) = spawn_endpoint(loopback_server_transport());
        let connect_streams = Arc::new(AtomicUsize::new(0));
        let connections = Arc::new(AtomicUsize::new(0));
        let srv_connects = Arc::clone(&connect_streams);
        let srv_conns = Arc::clone(&connections);

        let server_task = peers().spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            srv_conns.fetch_add(1, Ordering::SeqCst);
            let payload = encode_settings_pairs(&settings_pairs);
            let mut h3 = ServerConnection::new_with_settings(conn, &payload)
                .await
                .unwrap();
            // Request 1: plain CONNECT (must NOT be gated on SETTINGS_ENABLE_CONNECT_PROTOCOL)
            let (req1, stream1) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            assert_eq!(req1.method(), Method::CONNECT);
            assert!(req1.extensions().get::<hyper::ext::Protocol>().is_none());
            srv_connects.fetch_add(1, Ordering::SeqCst);
            echo_tunnel(stream1, StatusCode::OK, &[]).await;

            // Request 2: GET on same healthy connection
            let (req2, mut stream2) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            assert_eq!(req2.method(), Method::GET);
            while stream2.recv_data().await.unwrap_or(None).is_some() {}
            stream2.send_response(Response::new(())).await.unwrap();
            stream2
                .send_data(Bytes::from_static(b"still-healthy"))
                .await
                .unwrap();
            stream2.finish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(h3);
        });

        R::block_on(async {
            let client =
                build_h3_client::<R, C, NoopObserver, M>(&cert_der, addr, NoopObserver, None);
            let base = format!("https://localhost:{}", addr.port());
            let err = client
                .request(Method::CONNECT, &format!("{base}/ws"))
                .unwrap()
                .protocol("websocket")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap_err();
            assert!(
                matches!(peel_context(&err), AioductError::Unsupported(_)),
                "expected Unsupported when peer omits/disables SETTINGS_ENABLE_CONNECT_PROTOCOL, got {err:?}"
            );
            // Plain CONNECT is NOT gated on SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9114 §4.4).
            let plain = client
                .request(Method::CONNECT, &base)
                .unwrap()
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            assert_eq!(plain.status(), StatusCode::OK);
            let mut plain_io = plain.upgrade().await.unwrap();
            rt_write_all(&mut plain_io, b"plain-ok").await.unwrap();
            rt_shutdown(&mut plain_io).await.unwrap();
            assert_eq!(rt_read_to_end(&mut plain_io).await.unwrap(), b"plain-ok");
            drop(plain_io);

            // Same pooled H3 connection remains healthy and reusable for GET!
            let ok = client
                .get(&format!("{base}/ok"))
                .unwrap()
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            assert_eq!(ok.status(), StatusCode::OK);
            assert_eq!(ok.text().await.unwrap(), "still-healthy");
        })
        .unwrap();

        peers().block_on(server_task).unwrap();
        assert_eq!(
            connect_streams.load(Ordering::SeqCst),
            1,
            "only plain CONNECT should open a stream; Extended CONNECT must fail before opening"
        );
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    // Subcase C: invalid SETTINGS_ENABLE_CONNECT_PROTOCOL = 2 -> H3_SETTINGS_ERROR!
    {
        let (endpoint, addr, cert_der) = spawn_endpoint(loopback_server_transport());
        let close_recorder = CloseCodeRecorder::default();
        let srv_close = close_recorder.clone();
        let server_task = peers().spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let payload = encode_settings_pairs(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 2)]);
            let _h3 = ServerConnection::new_with_settings(conn.clone(), &payload)
                .await
                .unwrap();
            srv_close.record(conn.closed().await);
        });

        R::block_on(async {
            let client =
                build_h3_client::<R, C, NoopObserver, M>(&cert_der, addr, NoopObserver, None);
            let err = client
                .request(
                    Method::CONNECT,
                    &format!("https://localhost:{}/ws", addr.port()),
                )
                .unwrap()
                .protocol("websocket")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap_err();
            assert_eq!(
                err.http_protocol()
                    .and_then(HttpProtocolError::h3_error_code),
                Some(HttpProtocolError::H3_SETTINGS_ERROR),
                "expected H3_SETTINGS_ERROR for SETTINGS_ENABLE_CONNECT_PROTOCOL=2, got {err:?}"
            );
            close_recorder.wait_for_close::<R>().await;
        })
        .unwrap();

        peers().block_on(server_task).unwrap();
        assert_eq!(
            close_recorder.code(),
            Some(HttpProtocolError::H3_SETTINGS_ERROR)
        );
    }

    // Subcase D: delayed SETTINGS_ENABLE_CONNECT_PROTOCOL = 1 -> client waits and succeeds!
    {
        let (endpoint, addr, cert_der) = spawn_endpoint(loopback_server_transport());
        let server_task = peers().spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            let payload = encode_settings_pairs(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]);
            let mut h3 = ServerConnection::new_with_settings(conn, &payload)
                .await
                .unwrap();
            let (req, stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            assert_eq!(req.method(), Method::CONNECT);
            echo_tunnel(stream, StatusCode::OK, &[]).await;
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(h3);
        });

        R::block_on(async {
            let client =
                build_h3_client::<R, C, NoopObserver, M>(&cert_der, addr, NoopObserver, None);
            let resp = client
                .request(
                    Method::CONNECT,
                    &format!("https://localhost:{}/delayed", addr.port()),
                )
                .unwrap()
                .protocol("websocket")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let mut io = resp.upgrade().await.unwrap();
            rt_write_all(&mut io, b"after-delayed-settings")
                .await
                .unwrap();
            rt_shutdown(&mut io).await.unwrap();
            assert_eq!(
                rt_read_to_end(&mut io).await.unwrap(),
                b"after-delayed-settings"
            );
        })
        .unwrap();

        peers().block_on(server_task).unwrap();
    }
}

// ── Test 3: Protocol enforcement, H3_CONNECT_ERROR, Content-Length, early drop

fn check_protocol_enforcement_and_cancellation<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    // Subcase A: 200 CONNECT ignores Content-Length (RFC 9110 §9.3.6);
    //            concurrent H3_CONNECT_ERROR maps to ConnectionReset (and persists
    //            across subsequent reads) while live sibling GET completes.
    {
        let (endpoint, addr, cert_der) = spawn_endpoint(loopback_server_transport());

        let server_task = peers().spawn(async move {
            let (_conn, mut h3) = accept_connect_h3(&endpoint).await;

            // Stream 1: 200 OK with bogus Content-Length: 999 -> streams "short" + FIN cleanly.
            let (_, stream1) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            echo_tunnel(stream1, StatusCode::OK, &[("content-length", "999")]).await;

            // Stream 2: 200 OK, waits for client byte AND accepts concurrent Stream 3 GET
            // BEFORE resetting Stream 2 with H3_CONNECT_ERROR.
            let (_, mut stream2) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            stream2.send_response(Response::new(())).await.unwrap();
            let ping = stream2.recv_data().await.unwrap().unwrap();
            assert_eq!(&ping[..], b"ping");

            // Stream 3: Live sibling GET running concurrently on the exact same QUIC connection!
            let (req3, mut stream3) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            assert_eq!(req3.method(), Method::GET);

            // Reset Stream 2 with H3_CONNECT_ERROR while Stream 3 is still in flight.
            stream2.stop_stream(Code::H3_CONNECT_ERROR);
            stream2.stop_sending(Code::H3_CONNECT_ERROR);

            while stream3.recv_data().await.unwrap_or(None).is_some() {}
            stream3.send_response(Response::new(())).await.unwrap();
            stream3
                .send_data(Bytes::from_static(b"sibling-alive"))
                .await
                .unwrap();
            stream3.finish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(h3);
        });

        R::block_on(async {
            let client =
                build_h3_client::<R, C, NoopObserver, M>(&cert_der, addr, NoopObserver, None);
            let base = format!("https://localhost:{}", addr.port());

            // 1. 200 CONNECT ignores Content-Length: 999
            let r1 = client
                .request(Method::CONNECT, &format!("{base}/cl"))
                .unwrap()
                .protocol("websocket")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            assert_eq!(r1.status(), StatusCode::OK);
            assert!(r1.headers().get(http::header::CONTENT_LENGTH).is_none());
            let mut io1 = r1.upgrade().await.unwrap();
            rt_write_all(&mut io1, b"short").await.unwrap();
            rt_shutdown(&mut io1).await.unwrap();
            assert_eq!(rt_read_to_end(&mut io1).await.unwrap(), b"short");
            drop(io1);

            // 2. Establish Stream 2 tunnel and prove client received 200 OK before peer resets
            let r2 = client
                .request(Method::CONNECT, &format!("{base}/reset"))
                .unwrap()
                .protocol("websocket")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            assert_eq!(r2.status(), StatusCode::OK);
            let mut io2 = r2.upgrade().await.unwrap();
            rt_write_all(&mut io2, b"ping").await.unwrap();

            // 3. Run concurrent sibling GET on the same connection while Stream 2 receives H3_CONNECT_ERROR
            let read_reset = async {
                let first_err = rt_read_to_end(&mut io2).await.unwrap_err();
                let persisted_err = rt_read_chunk(&mut io2, 16).await.unwrap_err();
                (first_err, persisted_err)
            };
            let sibling_get = async {
                let r3 = client
                    .get(&format!("{base}/sibling"))
                    .unwrap()
                    .version(Version::HTTP_3)
                    .send()
                    .await
                    .unwrap();
                r3.text().await.unwrap()
            };
            let ((err, persisted), sibling_body) =
                futures_util::future::join(read_reset, sibling_get).await;
            assert_eq!(
                err.kind(),
                io::ErrorKind::ConnectionReset,
                "H3_CONNECT_ERROR must map to ConnectionReset, got {err:?}"
            );
            assert_eq!(
                persisted.kind(),
                io::ErrorKind::ConnectionReset,
                "poll_read after H3_CONNECT_ERROR must persist error instead of returning clean EOF, got {persisted:?}"
            );
            assert_eq!(sibling_body, "sibling-alive");
            drop(io2);
        })
        .unwrap();

        peers().block_on(server_task).unwrap();
    }

    // Subcase A2: Early client tunnel drop without shutdown signals H3_REQUEST_CANCELLED
    {
        let (endpoint, addr, cert_der) = spawn_endpoint(loopback_server_transport());
        let observed_cancel = Arc::new(AtomicUsize::new(0));
        let srv_cancel = Arc::clone(&observed_cancel);
        let (cancel_done_tx, cancel_done_rx) = tokio::sync::oneshot::channel::<()>();

        let server_task = peers().spawn(async move {
            let (_conn, mut h3) = accept_connect_h3(&endpoint).await;
            let (_, mut stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            stream.send_response(Response::new(())).await.unwrap();
            let recv_err = stream.recv_data().await;
            let stop_res = stream.stopped().await;
            if matches!(
                recv_err,
                Err(StreamError::RemoteTerminate {
                    code: Code::H3_REQUEST_CANCELLED
                })
            ) || matches!(stop_res, Ok(Some(Code::H3_REQUEST_CANCELLED)))
            {
                srv_cancel.fetch_add(1, Ordering::SeqCst);
            }
            let _ = cancel_done_tx.send(());
            drop(h3);
        });

        R::block_on(async {
            let client =
                build_h3_client::<R, C, NoopObserver, M>(&cert_der, addr, NoopObserver, None);
            let r = client
                .request(
                    Method::CONNECT,
                    &format!("https://localhost:{}/drop-early", addr.port()),
                )
                .unwrap()
                .protocol("websocket")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            let io = r.upgrade().await.unwrap();
            drop(io);
            // Keep `client` alive until the server observes the stream
            // cancellation; dropping `client` after a fixed sleep can transmit
            // `CONNECTION_CLOSE(H3_NO_ERROR)` first under slow coverage/CI load.
            let wait = std::pin::pin!(cancel_done_rx);
            let deadline = std::pin::pin!(R::sleep(Duration::from_secs(5)));
            match futures_util::future::select(wait, deadline).await {
                futures_util::future::Either::Left((res, _)) => {
                    res.expect("server task exited before reporting cancellation");
                }
                futures_util::future::Either::Right(((), _)) => {
                    panic!("timed out waiting for server to observe H3_REQUEST_CANCELLED");
                }
            }
            drop(client);
        })
        .unwrap();

        peers().block_on(server_task).unwrap();
        assert_eq!(
            observed_cancel.load(Ordering::SeqCst),
            1,
            "early tunnel drop must signal H3_REQUEST_CANCELLED to server"
        );
    }

    // Subcase B: Server sends HEADERS (trailers) after 200 CONNECT -> H3_FRAME_UNEXPECTED!
    {
        let (endpoint, addr, cert_der) = spawn_endpoint(loopback_server_transport());
        let close_recorder = CloseCodeRecorder::default();
        let srv_close = close_recorder.clone();

        let server_task = peers().spawn(async move {
            let (conn, mut h3) = accept_connect_h3(&endpoint).await;
            let (_, mut stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            stream.send_response(Response::new(())).await.unwrap();
            let mut trailers = HeaderMap::new();
            trailers.insert("x-illegal", HeaderValue::from_static("trailer"));
            let _ = stream.send_trailers(trailers).await;
            srv_close.record(conn.closed().await);
            drop(h3);
        });

        R::block_on(async {
            let client =
                build_h3_client::<R, C, NoopObserver, M>(&cert_der, addr, NoopObserver, None);
            let resp = client
                .request(
                    Method::CONNECT,
                    &format!("https://localhost:{}/bad-trailers", addr.port()),
                )
                .unwrap()
                .protocol("websocket")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            let mut io = resp.upgrade().await.unwrap();
            let err = rt_read_to_end(&mut io).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            // Keep the client runtime alive briefly so ConnectionDriver transmits
            // the queued CONNECTION_CLOSE(H3_FRAME_UNEXPECTED) datagram.
            close_recorder.wait_for_close::<R>().await;
        })
        .unwrap();

        peers().block_on(server_task).unwrap();
        assert_eq!(
            close_recorder.code(),
            Some(HttpProtocolError::H3_FRAME_UNEXPECTED),
            "HEADERS frame on active CONNECT tunnel must close QUIC with H3_FRAME_UNEXPECTED"
        );
    }
}

// ── Test 4: Coalesced FIN+CLOSE, GOAWAY, Client::drop, exclusive cap, backpressure

fn check_lifecycle_and_backpressure<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    // Subcase A: Coalesced 200 + DATA + FIN + CONNECTION_CLOSE(H3_NO_ERROR) delivers all data + EOF
    {
        let (endpoint, addr, cert_der) = spawn_endpoint(loopback_server_transport());
        let server_task = peers().spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let payload = encode_settings_pairs(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]);
            let mut h3 = ServerConnection::new_with_settings(conn.clone(), &payload)
                .await
                .unwrap();
            let (_, mut stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            stream.send_response(Response::new(())).await.unwrap();
            stream
                .send_data(Bytes::from_static(b"coalesced-tunnel-bytes"))
                .await
                .unwrap();
            stream.finish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            conn.close(Code::H3_NO_ERROR.into(), b"done");
            drop(h3);
        });

        R::block_on(async {
            let client =
                build_h3_client::<R, C, NoopObserver, M>(&cert_der, addr, NoopObserver, None);
            let resp = client
                .request(
                    Method::CONNECT,
                    &format!("https://localhost:{}/coalesced", addr.port()),
                )
                .unwrap()
                .protocol("websocket")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            // Let CONNECTION_CLOSE arrive before claiming and reading the tunnel.
            R::sleep(Duration::from_millis(60)).await;
            let mut io = resp.upgrade().await.unwrap();
            assert_eq!(
                rt_read_to_end(&mut io).await.unwrap(),
                b"coalesced-tunnel-bytes"
            );
        })
        .unwrap();

        peers().block_on(server_task).unwrap();
    }

    // Subcase A2: Coalesced non-2xx (403) + error body + FIN + CONNECTION_CLOSE preserves full body
    {
        let (endpoint, addr, cert_der) = spawn_endpoint(loopback_server_transport());
        let server_task = peers().spawn(async move {
            let (conn, mut h3) = accept_connect_h3(&endpoint).await;
            let (_, mut stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            stream
                .send_response(
                    Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream
                .send_data(Bytes::from_static(b"coalesced-403-body"))
                .await
                .unwrap();
            stream.finish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            conn.close(Code::H3_NO_ERROR.into(), b"rejected");
            drop(h3);
        });

        R::block_on(async {
            let client =
                build_h3_client::<R, C, NoopObserver, M>(&cert_der, addr, NoopObserver, None);
            let resp = client
                .request(
                    Method::CONNECT,
                    &format!("https://localhost:{}/coalesced-403", addr.port()),
                )
                .unwrap()
                .protocol("websocket")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            R::sleep(Duration::from_millis(60)).await;
            assert_eq!(resp.text().await.unwrap(), "coalesced-403-body");
        })
        .unwrap();

        peers().block_on(server_task).unwrap();
    }

    // Subcase B: Peer GOAWAY + Client::drop during active tunnel keeps tunnel alive!
    {
        let (endpoint, addr, cert_der) = spawn_endpoint(loopback_server_transport());
        let server_task = peers().spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let payload = encode_settings_pairs(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]);
            let mut h3 = ServerConnection::new_with_settings(conn, &payload)
                .await
                .unwrap();
            let (_, mut stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            stream.send_response(Response::new(())).await.unwrap();
            h3.shutdown(0).await.unwrap();
            while let Ok(Some(chunk)) = stream.recv_data().await {
                stream.send_data(chunk).await.unwrap();
            }
            stream.finish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(h3);
        });

        R::block_on(async {
            let client =
                build_h3_client::<R, C, NoopObserver, M>(&cert_der, addr, NoopObserver, None);
            let resp = client
                .request(
                    Method::CONNECT,
                    &format!("https://localhost:{}/goaway-live", addr.port()),
                )
                .unwrap()
                .protocol("websocket")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            let mut io = resp.upgrade().await.unwrap();
            // Drop the client AND wait for GOAWAY while tunnel is active!
            drop(client);
            R::sleep(Duration::from_millis(40)).await;
            rt_write_all(&mut io, b"alive-across-goaway-and-drop")
                .await
                .unwrap();
            rt_shutdown(&mut io).await.unwrap();
            assert_eq!(
                rt_read_to_end(&mut io).await.unwrap(),
                b"alive-across-goaway-and-drop"
            );
        })
        .unwrap();

        peers().block_on(server_task).unwrap();
    }

    // Subcase C: Finite-cap exclusive UDP socket disposal after dropping unclaimed 2xx CONNECT
    {
        let (endpoint, addr, cert_der) = spawn_endpoint(loopback_server_transport());
        let server_task = peers().spawn(async move {
            for idx in 0..2 {
                let conn = endpoint.accept().await.unwrap().await.unwrap();
                let payload = encode_settings_pairs(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]);
                let mut h3 = ServerConnection::new_with_settings(conn.clone(), &payload)
                    .await
                    .unwrap();
                let (req, mut stream) = h3
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                if idx == 0 {
                    assert_eq!(req.method(), Method::CONNECT);
                    stream.send_response(Response::new(())).await.unwrap();
                    let _ = conn.closed().await;
                } else {
                    assert_eq!(req.method(), Method::GET);
                    while stream.recv_data().await.unwrap_or(None).is_some() {}
                    stream.send_response(Response::new(())).await.unwrap();
                    stream
                        .send_data(Bytes::from_static(b"cap-slot-freed"))
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
                drop(h3);
            }
        });

        R::block_on(async {
            let client =
                build_h3_client::<R, C, NoopObserver, M>(&cert_der, addr, NoopObserver, Some(1));
            let base = format!("https://localhost:{}", addr.port());
            let unclaimed = client
                .request(Method::CONNECT, &format!("{base}/unclaimed"))
                .unwrap()
                .protocol("websocket")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            assert_eq!(unclaimed.status(), StatusCode::OK);
            drop(unclaimed);

            let follow_up = client
                .get(&format!("{base}/after-drop"))
                .unwrap()
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            assert_eq!(follow_up.text().await.unwrap(), "cap-slot-freed");
        })
        .unwrap();

        peers().block_on(server_task).unwrap();
    }

    // Subcase D: Large 192 KiB payload over constrained 4 KiB QUIC stream window
    //            (exercises partial-frame PendingWriteFrame backpressure)
    {
        let mut constrained = TransportConfig::default();
        constrained.initial_rtt(Duration::from_millis(10));
        constrained.stream_receive_window(4096u32.into());
        constrained.receive_window(8192u32.into());
        let (endpoint, addr, cert_der) = spawn_endpoint(Arc::new(constrained));

        let server_task = peers().spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let payload = encode_settings_pairs(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]);
            let mut h3 = ServerConnection::new_with_settings(conn, &payload)
                .await
                .unwrap();
            let (_, stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            echo_tunnel(stream, StatusCode::OK, &[]).await;
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(h3);
        });

        let payload: Vec<u8> = (0..(192 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        R::block_on(async {
            let client =
                build_h3_client::<R, C, NoopObserver, M>(&cert_der, addr, NoopObserver, None);
            let resp = client
                .request(
                    Method::CONNECT,
                    &format!("https://localhost:{}/big", addr.port()),
                )
                .unwrap()
                .protocol("websocket")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            let mut io = resp.upgrade().await.unwrap();
            // Concurrent read+write over small stream window so neither peer deadlocks on flow control!
            let mut received = Vec::with_capacity(expected.len());
            let mut offset = 0usize;
            let mut shutdown_sent = false;
            let mut read_done = false;
            let mut read_buf = vec![0u8; 8192];

            while !read_done || !shutdown_sent {
                let mut progress = false;
                poll_fn(|cx| {
                    if !shutdown_sent {
                        if offset < payload.len() {
                            match Pin::new(&mut io).poll_write(cx, &payload[offset..]) {
                                std::task::Poll::Ready(Ok(n)) => {
                                    offset += n;
                                    progress = true;
                                }
                                std::task::Poll::Ready(Err(e)) => {
                                    return std::task::Poll::Ready(Err(e));
                                }
                                std::task::Poll::Pending => {}
                            }
                        } else {
                            match Pin::new(&mut io).poll_shutdown(cx) {
                                std::task::Poll::Ready(Ok(())) => {
                                    shutdown_sent = true;
                                    progress = true;
                                }
                                std::task::Poll::Ready(Err(e)) => {
                                    return std::task::Poll::Ready(Err(e));
                                }
                                std::task::Poll::Pending => {}
                            }
                        }
                    }
                    if !read_done {
                        let mut rb = ReadBuf::new(&mut read_buf);
                        match Pin::new(&mut io).poll_read(cx, rb.unfilled()) {
                            std::task::Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    read_done = true;
                                } else {
                                    received.extend_from_slice(&read_buf[..n]);
                                }
                                progress = true;
                            }
                            std::task::Poll::Ready(Err(e)) => {
                                return std::task::Poll::Ready(Err(e));
                            }
                            std::task::Poll::Pending => {}
                        }
                    }
                    if progress {
                        std::task::Poll::Ready(Ok(()))
                    } else {
                        std::task::Poll::Pending
                    }
                })
                .await
                .unwrap();
            }
            assert_eq!(received.len(), expected.len());
            assert_eq!(received, expected);
        })
        .unwrap();

        peers().block_on(server_task).unwrap();
    }
}

// ── Test 5: Observer handoff modes, cross-version H2<->H3 forwarding, H2 .protocol() parity

type RecordedHandoff = (ChannelHandoffMode, Option<String>, ConnectionAssociation);

#[derive(Clone, Default)]
struct HandoffRecorder {
    handoffs: Arc<Mutex<Vec<RecordedHandoff>>>,
    io_events: Arc<Mutex<Vec<String>>>,
}

impl HandoffRecorder {
    fn handoffs(&self) -> Vec<RecordedHandoff> {
        self.handoffs.lock().unwrap().clone()
    }

    fn io_events(&self) -> Vec<String> {
        self.io_events.lock().unwrap().clone()
    }
}

struct HandoffObs {
    handoffs: Arc<Mutex<Vec<RecordedHandoff>>>,
    io_events: Arc<Mutex<Vec<String>>>,
}

impl RequestObservation for HandoffObs {
    fn on_response_channel_handoff(&self, event: &ResponseChannelHandoffEvent<'_>) {
        if let ResponseChannelHandoffEvent::ResponseChannelHandoff {
            info, connection, ..
        } = event
        {
            self.handoffs.lock().unwrap().push((
                info.mode,
                info.protocol.map(str::to_owned),
                *connection,
            ));
        }
    }

    fn on_channel_io(&self, event: &ChannelIoEvent<'_>) {
        let tag = match event {
            ChannelIoEvent::ReadEof { read_bytes_so_far } => {
                format!("read_eof:{read_bytes_so_far:?}")
            }
            ChannelIoEvent::WriteShutdown { write_bytes_so_far } => {
                format!("write_shutdown:{write_bytes_so_far:?}")
            }
            ChannelIoEvent::Detached { .. } => "detached".to_owned(),
            ChannelIoEvent::IoError { .. } => "error".to_owned(),
            _ => "other".to_owned(),
        };
        self.io_events.lock().unwrap().push(tag);
    }
}

impl Observer for HandoffRecorder {
    type Context = ();
    type Observation = HandoffObs;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(
        &self,
        _info: RequestInfo<'_>,
        _context: Option<Self::Context>,
    ) -> (Interest, Self::Observation) {
        (
            Interest::RESPONSE_CHANNEL_HANDOFF
                | Interest::CHANNEL_LIFECYCLE
                | Interest::CHANNEL_BYTES,
            HandoffObs {
                handoffs: Arc::clone(&self.handoffs),
                io_events: Arc::clone(&self.io_events),
            },
        )
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

fn check_observer_forwarding_and_h2_parity<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: ForwardSendMode<R, C> + EngineMode<R, C, HandoffRecorder>,
{
    // Subcase A: Observer ChannelHandoffMode::{Http3Connect, Http3ExtendedConnect} + ChannelIoEvent
    {
        let (endpoint, addr, cert_der) = spawn_endpoint(loopback_server_transport());
        let server_task = peers().spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let payload = encode_settings_pairs(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]);
            let mut h3 = ServerConnection::new_with_settings(conn, &payload)
                .await
                .unwrap();
            for _ in 0..2 {
                let (_, stream) = h3
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                tokio::spawn(echo_tunnel(stream, StatusCode::OK, &[]));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(h3);
        });

        let recorder = HandoffRecorder::default();
        R::block_on(async {
            let client = build_h3_client::<R, C, HandoffRecorder, M>(
                &cert_der,
                addr,
                recorder.clone(),
                None,
            );
            let base = format!("https://localhost:{}", addr.port());

            let r_plain = client
                .request(Method::CONNECT, &base)
                .unwrap()
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            let mut io_plain = r_plain.upgrade().await.unwrap();
            rt_write_all(&mut io_plain, b"obs-plain").await.unwrap();
            rt_shutdown(&mut io_plain).await.unwrap();
            assert_eq!(rt_read_to_end(&mut io_plain).await.unwrap(), b"obs-plain");
            drop(io_plain);

            let r_ext = client
                .request(Method::CONNECT, &format!("{base}/obs"))
                .unwrap()
                .protocol("websocket")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            let mut io_ext = r_ext.upgrade().await.unwrap();
            rt_write_all(&mut io_ext, b"obs-ext").await.unwrap();
            rt_shutdown(&mut io_ext).await.unwrap();
            assert_eq!(rt_read_to_end(&mut io_ext).await.unwrap(), b"obs-ext");
            drop(io_ext);
        })
        .unwrap();

        peers().block_on(server_task).unwrap();
        let handoffs = recorder.handoffs();
        assert_eq!(handoffs.len(), 2);
        assert_eq!(handoffs[0].0, ChannelHandoffMode::Http3Connect);
        assert_eq!(handoffs[0].1, None);
        assert_eq!(handoffs[1].0, ChannelHandoffMode::Http3ExtendedConnect);
        assert_eq!(handoffs[1].1.as_deref(), Some("websocket"));
        assert_eq!(
            handoffs[0].2, handoffs[1].2,
            "both tunnels reused the same QUIC connection"
        );
        let events = recorder.io_events();
        assert!(
            events.iter().any(|e| e == "write_shutdown:Some(9)"),
            "expected plain CONNECT write_shutdown with 9 bytes, got {events:?}"
        );
        assert!(
            events.iter().any(|e| e == "read_eof:Some(9)"),
            "expected plain CONNECT read_eof with 9 bytes, got {events:?}"
        );
        assert!(
            events.iter().any(|e| e == "write_shutdown:Some(7)"),
            "expected extended CONNECT write_shutdown with 7 bytes, got {events:?}"
        );
        assert!(
            events.iter().any(|e| e == "read_eof:Some(7)"),
            "expected extended CONNECT read_eof with 7 bytes, got {events:?}"
        );
    }

    // Subcase B: ForwardBuilder cross-version H2->H3, H3->H3 Extended CONNECT, and plain H3 CONNECT
    {
        let (endpoint, addr, cert_der) = spawn_endpoint(loopback_server_transport());
        let server_task = peers().spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let payload = encode_settings_pairs(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]);
            let mut h3 = ServerConnection::new_with_settings(conn, &payload)
                .await
                .unwrap();
            for idx in 0..3 {
                let (req, stream) = h3
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                assert_eq!(req.method(), Method::CONNECT);
                let proto = req
                    .extensions()
                    .get::<hyper::ext::Protocol>()
                    .map(|p| p.as_str().to_owned());
                if idx < 2 {
                    assert_eq!(proto.as_deref(), Some("websocket"));
                } else {
                    assert_eq!(proto, None);
                    assert_eq!(
                        req.uri().authority().map(|a| a.as_str()),
                        Some("tunnel.internal:443")
                    );
                }
                tokio::spawn(echo_tunnel(stream, StatusCode::OK, &[]));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(h3);
        });

        R::block_on(async {
            let client =
                build_h3_client::<R, C, NoopObserver, M>(&cert_der, addr, NoopObserver, None);
            let upstream: Uri = format!("https://localhost:{}", addr.port())
                .parse()
                .unwrap();

            // 1. Downstream H2 Extended CONNECT -> Upstream H3 (client prefers H3)
            let mut h2_to_h3 = Request::builder()
                .method(Method::CONNECT)
                .uri("https://downstream.test/ws-h2")
                .version(Version::HTTP_2)
                .body(Full::new(Bytes::new()))
                .unwrap();
            h2_to_h3
                .extensions_mut()
                .insert(Protocol::from_static("websocket"));
            let r1 = M::forward_to(&client, h2_to_h3, upstream.clone())
                .await
                .unwrap();
            assert_eq!(r1.status(), StatusCode::OK);
            let mut io1 = r1.upgrade().await.unwrap();
            rt_write_all(&mut io1, b"fwd-h2-to-h3").await.unwrap();
            rt_shutdown(&mut io1).await.unwrap();
            assert_eq!(rt_read_to_end(&mut io1).await.unwrap(), b"fwd-h2-to-h3");
            drop(io1);

            // 2. Downstream H3 Extended CONNECT -> Upstream H3
            let mut h3_to_h3 = Request::builder()
                .method(Method::CONNECT)
                .uri("https://downstream.test/ws-h3")
                .version(Version::HTTP_3)
                .body(Full::new(Bytes::new()))
                .unwrap();
            h3_to_h3
                .extensions_mut()
                .insert(Protocol::from_static("websocket"));
            let r2 = M::forward_to(&client, h3_to_h3, upstream.clone())
                .await
                .unwrap();
            assert_eq!(r2.status(), StatusCode::OK);
            let mut io2 = r2.upgrade().await.unwrap();
            rt_write_all(&mut io2, b"fwd-h3-to-h3").await.unwrap();
            rt_shutdown(&mut io2).await.unwrap();
            assert_eq!(rt_read_to_end(&mut io2).await.unwrap(), b"fwd-h3-to-h3");
            drop(io2);

            // 3. Plain CONNECT forwarded over H3
            let plain_h3 = Request::builder()
                .method(Method::CONNECT)
                .uri("tunnel.internal:443")
                .version(Version::HTTP_2)
                .body(Full::new(Bytes::new()))
                .unwrap();
            let r3 = M::forward_to(&client, plain_h3, upstream).await.unwrap();
            assert_eq!(r3.status(), StatusCode::OK);
            let mut io3 = r3.upgrade().await.unwrap();
            rt_write_all(&mut io3, b"fwd-plain-h3").await.unwrap();
            rt_shutdown(&mut io3).await.unwrap();
            assert_eq!(rt_read_to_end(&mut io3).await.unwrap(), b"fwd-plain-h3");
            drop(io3);
        })
        .unwrap();

        peers().block_on(server_task).unwrap();
    }

    // Subcase C: RequestBuilder::protocol("websocket") parity over HTTP/2 (RFC 8441)
    {
        let h2_addr = peers().block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let mut conn = h2::server::Builder::new()
                    .enable_connect_protocol()
                    .handshake::<_, Bytes>(stream)
                    .await
                    .unwrap();
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    assert_eq!(req.method(), Method::CONNECT);
                    assert_eq!(
                        req.extensions()
                            .get::<h2::ext::Protocol>()
                            .map(h2::ext::Protocol::as_str),
                        Some("websocket")
                    );
                    tokio::spawn(async move {
                        let mut send = respond.send_response(Response::new(()), false).unwrap();
                        let mut recv = req.into_body();
                        while let Some(Ok(chunk)) = recv.data().await {
                            let _ = recv.flow_control().release_capacity(chunk.len());
                            if send.send_data(chunk, false).is_err() {
                                break;
                            }
                        }
                        let _ = send.send_data(Bytes::new(), true);
                    });
                }
            });
            addr
        });

        R::block_on(async {
            let client = HttpEngine::<R, C, NoopObserver, M>::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let resp = client
                .request(Method::CONNECT, &format!("http://{h2_addr}/ws"))
                .unwrap()
                .protocol("websocket")
                .h2c_prior_knowledge()
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.version(), Version::HTTP_2);
            let mut io = resp.upgrade().await.unwrap();
            rt_write_all(&mut io, b"h2-builder-protocol").await.unwrap();
            rt_shutdown(&mut io).await.unwrap();
            assert_eq!(
                rt_read_to_end(&mut io).await.unwrap(),
                b"h2-builder-protocol"
            );
        })
        .unwrap();
    }
}
