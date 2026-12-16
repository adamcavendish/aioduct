//! End-to-end integration tests for `DpdkWorker`, `DpdkTcpConnector`, and `HybridTcpConnector`.

use std::convert::Infallible;
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aioduct::runtime::compio_rt::TcpConnector as CompioTcpConnector;
use aioduct::runtime::smol_rt::TcpConnector as SmolTcpConnector;
use aioduct::runtime::tokio_rt::{TcpConnector as TokioTcpConnector, TokioRuntime};
use aioduct::runtime::{CompioRuntime, SmolRuntime};
use aioduct::tls::{Certificate, RustlsConnector, TlsVersion};
use aioduct::{
    ClientSideLoadBalancingConfig, ConnectorSend, Http3Config, HttpEngine, LocalMode, NoopObserver,
    RuntimeCompletion, TokioClient, TransportLifetime,
};
use aioduct_dpdk::{
    AioductDpdkError, DpdkH3ServerEndpoint, DpdkTcpConnector, DpdkTcpListener, DpdkTcpStream,
    DpdkWorker, FlowHook, HybridH3SocketFactory, HybridTcpConnector, Ipv4Cidr, NoopFlowHook,
    PollMode,
};
use aioduct_dpdk_net::{
    LinkProfile, MacAddr, NetConfig, OffloadCaps, PacketDevice, RxPacket, SimNetwork,
    SimPacketDevice, TcpTuple, TxPacket,
};
use atomic_waker::AtomicWaker;
use bytes::{Buf, Bytes};
use http::header::{self, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::rt::{Read as HyperRead, ReadBuf as HyperReadBuf, ReadBufCursor, Write as HyperWrite};
use hyper::service::service_fn;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf as TokioReadBuf};

const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 1);
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 2);
const CLIENT_MAC: MacAddr = MacAddr([0x02, 0x78, 0x00, 0x00, 0x00, 0x01]);
const SERVER_MAC: MacAddr = MacAddr([0x02, 0x78, 0x00, 0x00, 0x00, 0x02]);

#[derive(Default)]
struct TrackingFlowHook {
    udp_bound: Mutex<Vec<u16>>,
    udp_released: Mutex<Vec<u16>>,
    tcp_listeners_bound: Mutex<Vec<u16>>,
    tcp_listeners_released: Mutex<Vec<u16>>,
    tcp_conns_bound: Mutex<Vec<TcpTuple>>,
    tcp_conns_released: Mutex<Vec<TcpTuple>>,
}

impl TrackingFlowHook {
    fn assert_balanced(&self) {
        let mut udp_b = self.udp_bound.lock().clone();
        let mut udp_r = self.udp_released.lock().clone();
        udp_b.sort_unstable();
        udp_r.sort_unstable();
        assert_eq!(udp_b, udp_r, "UDP flow bind/release mismatch");

        let mut lis_b = self.tcp_listeners_bound.lock().clone();
        let mut lis_r = self.tcp_listeners_released.lock().clone();
        lis_b.sort_unstable();
        lis_r.sort_unstable();
        assert_eq!(lis_b, lis_r, "TCP listener flow bind/release mismatch");

        let mut conn_b: Vec<_> = self
            .tcp_conns_bound
            .lock()
            .iter()
            .map(|t| (t.local_port, t.remote))
            .collect();
        let mut conn_r: Vec<_> = self
            .tcp_conns_released
            .lock()
            .iter()
            .map(|t| (t.local_port, t.remote))
            .collect();
        conn_b.sort_unstable();
        conn_r.sort_unstable();
        assert_eq!(conn_b, conn_r, "TCP 4-tuple flow bind/release mismatch");
    }

    fn tcp_conns_bound_count(&self) -> usize {
        self.tcp_conns_bound.lock().len()
    }

    fn tcp_conns_released_count(&self) -> usize {
        self.tcp_conns_released.lock().len()
    }
}

impl FlowHook for TrackingFlowHook {
    fn on_bind_udp(&self, port: u16) -> Result<(), AioductDpdkError> {
        self.udp_bound.lock().push(port);
        Ok(())
    }

    fn on_release_udp(&self, port: u16) {
        self.udp_released.lock().push(port);
    }

    fn on_bind_tcp_listener(&self, port: u16) -> Result<(), AioductDpdkError> {
        self.tcp_listeners_bound.lock().push(port);
        Ok(())
    }

    fn on_release_tcp_listener(&self, port: u16) {
        self.tcp_listeners_released.lock().push(port);
    }

    fn on_bind_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
        self.tcp_conns_bound.lock().push(tuple);
        Ok(())
    }

    fn on_release_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
        self.tcp_conns_released.lock().push(tuple);
        Ok(())
    }
}

fn tso_offloads() -> OffloadCaps {
    let mut caps = OffloadCaps::default();
    caps.rx_ipv4_cksum = true;
    caps.tx_ipv4_cksum = true;
    caps.rx_tcp_cksum = true;
    caps.tx_tcp_cksum = true;
    caps.tx_tcp_tso = true;
    caps.max_tso_payload = 32 * 1024;
    caps
}

fn fast_adaptive() -> PollMode {
    PollMode::Adaptive {
        idle_spins: 32,
        idle_sleep: Duration::from_micros(100),
    }
}

fn spawn_sim_pair(
    offloads: OffloadCaps,
    client_hook: Arc<dyn FlowHook>,
    server_hook: Arc<dyn FlowHook>,
) -> (SimNetwork, DpdkWorker, DpdkWorker) {
    let sim = SimNetwork::new(LinkProfile::default().with_offloads(offloads));
    let client_dev = sim.attach_port(CLIENT_MAC, Arc::new(AtomicWaker::new()));
    let server_dev = sim.attach_port(SERVER_MAC, Arc::new(AtomicWaker::new()));

    let client_worker = DpdkWorker::spawn(
        "dpdk-tcp-sim-client".to_owned(),
        client_dev,
        NetConfig::new(CLIENT_IP, 24, CLIENT_IP),
        client_hook,
        fast_adaptive(),
        None,
    )
    .unwrap();
    let server_worker = DpdkWorker::spawn(
        "dpdk-tcp-sim-server".to_owned(),
        server_dev,
        NetConfig::new(SERVER_IP, 24, CLIENT_IP),
        server_hook,
        fast_adaptive(),
        None,
    )
    .unwrap();
    (sim, client_worker, server_worker)
}

struct TokioIoAdapter(DpdkTcpStream);

impl AsyncRead for TokioIoAdapter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut TokioReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut scratch = [0u8; 16 * 1024];
        let cap = buf.remaining().min(scratch.len());
        let mut hbuf = HyperReadBuf::new(&mut scratch[..cap]);
        match Pin::new(&mut self.0).poll_read(cx, hbuf.unfilled()) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(hbuf.filled());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for TokioIoAdapter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct HyperIoAdapter<T>(T);

impl<T: AsyncRead + Unpin> HyperRead for HyperIoAdapter<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut scratch = [0u8; 16 * 1024];
        let cap = buf.remaining().min(scratch.len());
        let mut tbuf = TokioReadBuf::new(&mut scratch[..cap]);
        match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(tbuf.filled());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> HyperWrite for HyperIoAdapter<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy)]
struct TokioHyperExecutor;

impl<F> hyper::rt::Executor<F> for TokioHyperExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(fut);
    }
}

fn make_self_signed_tls(alpn: Vec<Vec<u8>>) -> (tokio_rustls::TlsAcceptor, Certificate) {
    aioduct_test_server::tls::install_crypto_provider();
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), SERVER_IP.to_string()])
            .unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let mut server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    server_cfg.alpn_protocols = alpn;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let client_cert = Certificate::from_der(cert_der.to_vec());
    (acceptor, client_cert)
}

fn make_dpdk_h3_server_tls() -> quinn::ServerConfig {
    aioduct_test_server::tls::install_crypto_provider();
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), SERVER_IP.to_string()])
            .unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
    let mut transport = quinn::TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(1));
    cfg.transport_config(Arc::new(transport));
    cfg
}

async fn echo_dpdk_service(
    req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let body = req.into_body().collect().await?.to_bytes();
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("x-path", "dpdk")
        .body(Full::new(body))
        .unwrap())
}

fn spawn_dpdk_h1_echo_server(listener: DpdkTcpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(stream, service_fn(echo_dpdk_service))
                    .await;
            });
        }
    })
}

fn spawn_dpdk_h3_echo_server(endpoint: DpdkH3ServerEndpoint) -> tokio::task::JoinHandle<()> {
    let ep = endpoint.into_inner();
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let Ok(mut h3_conn) = h3::server::builder()
                    .build(h3_quinn::Connection::new(conn))
                    .await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    tokio::spawn(async move {
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let mut body = Vec::new();
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            while chunk.has_remaining() {
                                let s = chunk.chunk();
                                body.extend_from_slice(s);
                                let n = s.len();
                                chunk.advance(n);
                            }
                        }
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("x-path", "dpdk-h3")
                            .body(())
                            .unwrap();
                        if stream.send_response(resp).await.is_ok() {
                            if !body.is_empty() {
                                let _ = stream.send_data(Bytes::from(body)).await;
                            }
                            let _ = stream.finish().await;
                        }
                    });
                }
            });
        }
    })
}

async fn hyper_read_exact<T: HyperRead + Unpin>(io: &mut T, len: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    let mut scratch = [0u8; 4096];
    while out.len() < len {
        let want = (len - out.len()).min(scratch.len());
        let n = poll_fn(|cx| {
            let mut rbuf = HyperReadBuf::new(&mut scratch[..want]);
            match Pin::new(&mut *io).poll_read(cx, rbuf.unfilled()) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(rbuf.filled().len())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF",
            ));
        }
        out.extend_from_slice(&scratch[..n]);
    }
    Ok(out)
}

async fn hyper_read_to_eof<T: HyperRead + Unpin>(io: &mut T) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut scratch = [0u8; 4096];
    loop {
        let n = poll_fn(|cx| {
            let mut rbuf = HyperReadBuf::new(&mut scratch);
            match Pin::new(&mut *io).poll_read(cx, rbuf.unfilled()) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(rbuf.filled().len())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&scratch[..n]);
    }
}

async fn hyper_write_all<T: HyperWrite + Unpin>(io: &mut T, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *io).poll_write(cx, data)).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero"));
        }
        data = &data[n..];
    }
    poll_fn(|cx| Pin::new(&mut *io).poll_flush(cx)).await
}

async fn hyper_shutdown<T: HyperWrite + Unpin>(io: &mut T) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *io).poll_shutdown(cx)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_tcp_http1_and_kernel_fallback() {
    // 1. Real OS kernel HTTP/1.1 loopback server (127.0.0.1 — outside DPDK CIDR).
    let (kernel_addr, kernel_counter) = aioduct_test_server::h1::h1_server_with(|_req| async {
        Ok::<_, Infallible>(
            Response::builder()
                .status(StatusCode::OK)
                .header("x-path", "kernel")
                .body(Full::new(Bytes::from_static(b"kernel-ok")))
                .unwrap(),
        )
    })
    .await;

    // 2. Simulated DPDK TCP server (10.78.0.2:8080 — inside DPDK CIDR, with TSO offloads).
    let client_hook = Arc::new(TrackingFlowHook::default());
    let server_hook = Arc::new(TrackingFlowHook::default());
    let (_sim, client_worker, server_worker) = spawn_sim_pair(
        tso_offloads(),
        Arc::clone(&client_hook) as Arc<dyn FlowHook>,
        Arc::clone(&server_hook) as Arc<dyn FlowHook>,
    );

    let dpdk_listener = server_worker.handle().listen_tcp(Some(8080)).unwrap();
    let dpdk_server_task = spawn_dpdk_h1_echo_server(dpdk_listener);

    // 3. Build ONE HttpEngine using HybridTcpConnector<TokioTcpConnector>.
    let dpdk_cidr: Ipv4Cidr = "10.78.0.0/24".parse().unwrap();
    let connector =
        HybridTcpConnector::new(client_worker.handle(), TokioTcpConnector, vec![dpdk_cidr]);
    let client = HttpEngine::<TokioRuntime, _>::builder_with_connector(connector.clone())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // 4a. Large POST to 10.78.0.2:8080 -> MUST traverse DPDK TCP + TSO.
    let payload: Bytes = (0..(512 * 1024))
        .map(|i| ((i * 31) ^ 0x5A) as u8)
        .collect::<Vec<_>>()
        .into();
    let dpdk_resp = client
        .post(&format!("http://{SERVER_IP}:8080/dpdk"))
        .unwrap()
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(dpdk_resp.status(), StatusCode::OK);
    assert_eq!(dpdk_resp.version(), Version::HTTP_11);
    assert_eq!(
        dpdk_resp
            .headers()
            .get("x-path")
            .and_then(|v| v.to_str().ok()),
        Some("dpdk")
    );
    assert_eq!(dpdk_resp.bytes().await.unwrap(), payload);

    // 4b. GET to 127.0.0.1:<port> from the SAME client -> MUST fall back to OS kernel TCP.
    let kernel_resp = client
        .get(&format!("http://127.0.0.1:{}/kernel", kernel_addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(kernel_resp.status(), StatusCode::OK);
    assert_eq!(kernel_resp.version(), Version::HTTP_11);
    assert_eq!(
        kernel_resp
            .headers()
            .get("x-path")
            .and_then(|v| v.to_str().ok()),
        Some("kernel")
    );
    assert_eq!(kernel_resp.bytes().await.unwrap().as_ref(), b"kernel-ok");
    assert_eq!(kernel_counter.requests(), 1);
    assert_eq!(connector.dpdk_connects(), 1);
    assert_eq!(connector.kernel_connects(), 1);

    drop(client);
    dpdk_server_task.abort();
    client_worker.shutdown();
    server_worker.shutdown();

    client_hook.assert_balanced();
    server_hook.assert_balanced();
    assert_eq!(client_hook.tcp_conns_bound_count(), 1);
    assert_eq!(server_hook.tcp_conns_bound_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dpdk_tcp_https_tls13_and_http2_multiplexed() {
    let client_hook = Arc::new(TrackingFlowHook::default());
    let server_hook = Arc::new(TrackingFlowHook::default());
    let (_sim, client_worker, server_worker) = spawn_sim_pair(
        tso_offloads(),
        Arc::clone(&client_hook) as Arc<dyn FlowHook>,
        Arc::clone(&server_hook) as Arc<dyn FlowHook>,
    );

    let (acceptor, root_cert) = make_self_signed_tls(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let listener = server_worker.handle().listen_tcp(Some(8443)).unwrap();
    let server_task = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(TokioIoAdapter(stream)).await else {
                    return;
                };
                let _ = hyper::server::conn::http2::Builder::new(TokioHyperExecutor)
                    .serve_connection(HyperIoAdapter(tls_stream), service_fn(echo_dpdk_service))
                    .await;
            });
        }
    });

    let connector = DpdkTcpConnector::new(client_worker.handle());
    let client = HttpEngine::<TokioRuntime, _>::builder_with_connector(connector)
        .add_root_certificates(&[root_cert])
        .min_tls_version(TlsVersion::Tls1_3)
        .tcp_keepalive(Duration::from_secs(30))
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // First request establishes the multiplexed H2 connection; next 7 run concurrently over it.
    let warmup = client
        .post(&format!("https://{SERVER_IP}:8443/warmup"))
        .unwrap()
        .body(Bytes::from_static(b"hello-h2"))
        .send()
        .await
        .unwrap();
    assert_eq!(warmup.status(), StatusCode::OK);
    assert_eq!(warmup.version(), Version::HTTP_2);
    assert_eq!(warmup.bytes().await.unwrap().as_ref(), b"hello-h2");

    let mut handles = Vec::with_capacity(8);
    for idx in 0u8..8 {
        let client = client.clone();
        handles.push(tokio::spawn(async move {
            let body: Bytes = (0..(64 * 1024))
                .map(|i| ((i as u8).wrapping_add(idx)) ^ 0xA5)
                .collect::<Vec<_>>()
                .into();
            let resp = client
                .post(&format!("https://{SERVER_IP}:8443/stream/{idx}"))
                .unwrap()
                .body(body.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.version(), Version::HTTP_2);
            assert_eq!(resp.bytes().await.unwrap(), body);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // All 9 HTTPS/H2 requests multiplexed onto ONE DPDK TCP 4-tuple connection.
    assert_eq!(client_hook.tcp_conns_bound_count(), 1);

    drop(client);
    server_task.abort();
    client_worker.shutdown();
    server_worker.shutdown();
    client_hook.assert_balanced();
    server_hook.assert_balanced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dpdk_tcp_websocket_upgrade_and_half_close() {
    let client_hook = Arc::new(TrackingFlowHook::default());
    let server_hook = Arc::new(TrackingFlowHook::default());
    let (_sim, client_worker, server_worker) = spawn_sim_pair(
        OffloadCaps::default(),
        Arc::clone(&client_hook) as Arc<dyn FlowHook>,
        Arc::clone(&server_hook) as Arc<dyn FlowHook>,
    );

    let listener = server_worker.handle().listen_tcp(Some(8081)).unwrap();
    let server_task = tokio::spawn(async move {
        let (stream, _peer) = listener.accept().await.unwrap();
        let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
            tokio::spawn(async move {
                let mut upgraded = hyper::upgrade::on(req).await.unwrap();
                let first = hyper_read_exact(&mut upgraded, 16 * 1024).await.unwrap();
                hyper_write_all(&mut upgraded, &first).await.unwrap();
                let tail = hyper_read_to_eof(&mut upgraded).await.unwrap();
                assert!(tail.is_empty());
                hyper_write_all(&mut upgraded, b"dpdk-ws-bye")
                    .await
                    .unwrap();
                hyper_shutdown(&mut upgraded).await.unwrap();
            });
            Ok::<_, Infallible>(
                Response::builder()
                    .status(StatusCode::SWITCHING_PROTOCOLS)
                    .header(header::CONNECTION, "Upgrade")
                    .header(header::UPGRADE, "websocket")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(stream, svc)
            .with_upgrades()
            .await;
    });

    let client = HttpEngine::<TokioRuntime, _>::builder_with_connector(DpdkTcpConnector::new(
        client_worker.handle(),
    ))
    .timeout(Duration::from_secs(10))
    .build()
    .unwrap();

    let resp = client
        .get(&format!("http://{SERVER_IP}:8081/ws"))
        .unwrap()
        .header(
            HeaderName::from_static("connection"),
            HeaderValue::from_static("Upgrade"),
        )
        .header(
            HeaderName::from_static("upgrade"),
            HeaderValue::from_static("websocket"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    let mut upgraded = resp.upgrade().await.unwrap();
    let payload: Vec<u8> = (0..(16 * 1024)).map(|i| (i % 251) as u8).collect();
    hyper_write_all(&mut upgraded, &payload).await.unwrap();
    let echoed = hyper_read_exact(&mut upgraded, payload.len())
        .await
        .unwrap();
    assert_eq!(echoed, payload);

    // Half-close write side; server detects FIN, replies with trailer, and closes cleanly.
    hyper_shutdown(&mut upgraded).await.unwrap();
    let trailer = hyper_read_to_eof(&mut upgraded).await.unwrap();
    assert_eq!(trailer, b"dpdk-ws-bye");

    drop(upgraded);
    drop(client);
    let _ = server_task.await;
    client_worker.shutdown();
    server_worker.shutdown();
    client_hook.assert_balanced();
    server_hook.assert_balanced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dpdk_worker_dual_exit_udp_h3_and_tcp_http1_on_same_queue() {
    // Prove ONE DpdkWorker per side simultaneously serves HTTP/3 (UDP) and HTTP/1.1 (TCP)
    // concurrently on the exact same queue with zero interference.
    let client_hook = Arc::new(TrackingFlowHook::default());
    let server_hook = Arc::new(TrackingFlowHook::default());
    let (_sim, client_worker, server_worker) = spawn_sim_pair(
        tso_offloads(),
        Arc::clone(&client_hook) as Arc<dyn FlowHook>,
        Arc::clone(&server_hook) as Arc<dyn FlowHook>,
    );

    // Bind BOTH UDP (HTTP/3) and TCP (HTTP/1.1) on the SAME server DpdkWorker.
    let h3_sock = server_worker.handle().bind_udp(Some(4433)).unwrap();
    let h3_ep = DpdkH3ServerEndpoint::new(h3_sock, make_dpdk_h3_server_tls()).unwrap();
    let h3_server_task = spawn_dpdk_h3_echo_server(h3_ep);

    let tcp_listener = server_worker.handle().listen_tcp(Some(8080)).unwrap();
    let h1_server_task = spawn_dpdk_h1_echo_server(tcp_listener);

    let dpdk_cidr: Ipv4Cidr = "10.78.0.0/24".parse().unwrap();

    // Client 1: HTTP/3 client bound to `client_worker` via UDP exit.
    let h3_factory = Arc::new(HybridH3SocketFactory::new(
        client_worker.handle(),
        vec![dpdk_cidr],
    ));
    let h3_client = TokioClient::builder()
        .tls(RustlsConnector::danger_accept_invalid_certs())
        .http3(true)
        .unwrap()
        .http3_config(
            Http3Config::new()
                .stream_receive_window(4 * 1024 * 1024)
                .receive_window(8 * 1024 * 1024)
                .send_window(8 * 1024 * 1024)
                .initial_rtt(Duration::from_millis(1)),
        )
        .h3_udp_socket_factory(h3_factory)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // Client 2: HTTP/1.1 client bound to the EXACT SAME `client_worker` via TCP exit.
    let tcp_client = HttpEngine::<TokioRuntime, _>::builder_with_connector(
        HybridTcpConnector::new(client_worker.handle(), TokioTcpConnector, vec![dpdk_cidr]),
    )
    .timeout(Duration::from_secs(10))
    .build()
    .unwrap();

    let h3_payload = Bytes::from(vec![0x33; 128 * 1024]);
    let tcp_payload = Bytes::from(vec![0x77; 128 * 1024]);

    let h3_fut = async {
        let resp = h3_client
            .post(&format!("https://{SERVER_IP}:4433/h3"))
            .unwrap()
            .body(h3_payload.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_3);
        assert_eq!(resp.bytes().await.unwrap(), h3_payload);
    };
    let tcp_fut = async {
        let resp = tcp_client
            .post(&format!("http://{SERVER_IP}:8080/tcp"))
            .unwrap()
            .body(tcp_payload.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_11);
        assert_eq!(resp.bytes().await.unwrap(), tcp_payload);
    };

    tokio::join!(h3_fut, tcp_fut);

    drop(h3_client);
    drop(tcp_client);
    h3_server_task.abort();
    h1_server_task.abort();
    client_worker.shutdown();
    server_worker.shutdown();

    client_hook.assert_balanced();
    server_hook.assert_balanced();
    assert!(!client_hook.udp_bound.lock().is_empty());
    assert_eq!(client_hook.tcp_conns_bound_count(), 1);
    assert_eq!(*server_hook.udp_bound.lock(), vec![4433]);
    assert_eq!(*server_hook.tcp_listeners_bound.lock(), vec![8080]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dpdk_tcp_refused_and_timeout_cancellation_release_flows_without_pool_leak() {
    let client_hook = Arc::new(TrackingFlowHook::default());
    let server_hook = Arc::new(TrackingFlowHook::default());
    let (_sim, client_worker, server_worker) = spawn_sim_pair(
        OffloadCaps::default(),
        Arc::clone(&client_hook) as Arc<dyn FlowHook>,
        Arc::clone(&server_hook) as Arc<dyn FlowHook>,
    );

    let listener = server_worker.handle().listen_tcp(Some(8080)).unwrap();
    let server_task = spawn_dpdk_h1_echo_server(listener);

    let client = HttpEngine::<TokioRuntime, _>::builder_with_connector(DpdkTcpConnector::new(
        client_worker.handle(),
    ))
    .pool_max_connections_per_key(1)
    .pool_connection_wait_timeout(Duration::from_secs(2))
    .connect_timeout(Duration::from_millis(80))
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();

    // 1. Dial an unbound port on `SERVER_IP` -> immediate RST (ConnectionRefused) and flow release.
    let refused = client
        .get(&format!("http://{SERVER_IP}:19999/closed"))
        .unwrap()
        .send()
        .await;
    assert!(refused.is_err(), "expected refused dial, got {refused:?}");

    // 2. Dial an unreachable blackhole host -> cancelled by `connect_timeout(80ms)`.
    let timed_out = client
        .get("http://10.78.0.99:8080/blackhole")
        .unwrap()
        .send()
        .await;
    assert!(
        timed_out.is_err(),
        "expected timed out dial, got {timed_out:?}"
    );

    // Wait briefly for the worker loop to reap the cancelled SYN_SENT TCB and release its flow.
    let deadline = Instant::now() + Duration::from_secs(2);
    while client_hook.tcp_conns_released_count() < 2 {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for cancelled/refused TCP flows to release: bound={}, released={}",
            client_hook.tcp_conns_bound_count(),
            client_hook.tcp_conns_released_count(),
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // 3. Immediately send a live request to `SERVER_IP:8080` on the SAME cap-1 pool; must succeed
    //    without pool slot starvation.
    let ok_resp = client
        .post(&format!("http://{SERVER_IP}:8080/live"))
        .unwrap()
        .body(Bytes::from_static(b"after-cancel"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(ok_resp.bytes().await.unwrap().as_ref(), b"after-cancel");

    drop(client);
    server_task.abort();
    client_worker.shutdown();
    server_worker.shutdown();

    client_hook.assert_balanced();
    server_hook.assert_balanced();
    assert_eq!(client_hook.tcp_conns_bound_count(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dpdk_tcp_connector_rejects_mismatched_local_addr_and_ipv6() {
    let client_hook = Arc::new(TrackingFlowHook::default());
    let sim = SimNetwork::new(LinkProfile::default());
    let client_dev = sim.attach_port(CLIENT_MAC, Arc::new(AtomicWaker::new()));
    let client_worker = DpdkWorker::spawn(
        "dpdk-tcp-err-client".to_owned(),
        client_dev,
        NetConfig::new(CLIENT_IP, 24, CLIENT_IP),
        Arc::clone(&client_hook) as Arc<dyn FlowHook>,
        fast_adaptive(),
        None,
    )
    .unwrap();

    // Non-matching explicit local_address must fail fast with no leaked flow.
    let client = HttpEngine::<TokioRuntime, _>::builder_with_connector(DpdkTcpConnector::new(
        client_worker.handle(),
    ))
    .local_address(IpAddr::V4(Ipv4Addr::LOCALHOST))
    .timeout(Duration::from_secs(2))
    .build()
    .unwrap();
    let err = client
        .get(&format!("http://{SERVER_IP}:8080/"))
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("local address")
            || format!("{err:?}").contains("AddrNotAvailable"),
        "unexpected error: {err:?}"
    );

    // Pure IPv6 destination must also fail fast on `DpdkTcpConnector`.
    let v6_client = HttpEngine::<TokioRuntime, _>::builder_with_connector(DpdkTcpConnector::new(
        client_worker.handle(),
    ))
    .timeout(Duration::from_secs(2))
    .build()
    .unwrap();
    let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080);
    let err = v6_client
        .get(&format!("http://{v6_addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("IPv4") || format!("{err:?}").contains("AddrNotAvailable"),
        "unexpected IPv6 error: {err:?}"
    );

    drop(client);
    drop(v6_client);
    client_worker.shutdown();
    assert_eq!(client_hook.tcp_conns_bound_count(), 0);
    client_hook.assert_balanced();
}

#[test]
fn dpdk_tcp_connect_returns_broken_pipe_after_worker_shutdown() {
    let sim = SimNetwork::new(LinkProfile::default());
    let client_dev = sim.attach_port(CLIENT_MAC, Arc::new(AtomicWaker::new()));
    let client_worker = DpdkWorker::spawn(
        "dpdk-tcp-shutdown".to_owned(),
        client_dev,
        NetConfig::new(CLIENT_IP, 24, CLIENT_IP),
        Arc::new(NoopFlowHook),
        fast_adaptive(),
        None,
    )
    .unwrap();
    let handle = client_worker.handle();
    client_worker.shutdown();

    let listen_err = handle.listen_tcp(Some(8080)).unwrap_err();
    assert_eq!(listen_err.kind(), io::ErrorKind::BrokenPipe);
    let connect_err = handle
        .connect_tcp(SocketAddrV4::new(SERVER_IP, 8080), None)
        .unwrap_err();
    assert_eq!(connect_err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_tcp_connector_works_across_smol_and_compio_local_runtimes() {
    let client_hook = Arc::new(TrackingFlowHook::default());
    let server_hook = Arc::new(TrackingFlowHook::default());
    let (_sim, client_worker, server_worker) = spawn_sim_pair(
        tso_offloads(),
        Arc::clone(&client_hook) as Arc<dyn FlowHook>,
        Arc::clone(&server_hook) as Arc<dyn FlowHook>,
    );

    let listener = server_worker.handle().listen_tcp(Some(8082)).unwrap();
    let server_task = spawn_dpdk_h1_echo_server(listener);
    let (kernel_addr, kernel_counter) = aioduct_test_server::h1::h1_server_with(|_req| async {
        Ok::<_, Infallible>(
            Response::builder()
                .status(StatusCode::OK)
                .header("x-path", "kernel")
                .body(Full::new(Bytes::from_static(b"kernel-ok")))
                .unwrap(),
        )
    })
    .await;

    let smol_handle = client_worker.handle();
    let compio_handle = client_worker.handle();

    // 1. Run HybridTcpConnector (CIDR routing) on SmolRuntime (Send mode via ConnectorSend) on
    //    a plain OS thread with ZERO ambient Tokio runtime context, verifying BOTH DPDK and OS
    //    kernel loopback fallback on the same HttpEngine.
    let (smol_done_tx, smol_done_rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "Smol test must run without ambient Tokio runtime context"
        );
        SmolRuntime::block_on(async move {
            let connector = HybridTcpConnector::new(
                smol_handle,
                SmolTcpConnector,
                vec![Ipv4Cidr::new(Ipv4Addr::new(10, 78, 0, 0), 24).unwrap()],
            );
            let client =
                HttpEngine::<SmolRuntime, HybridTcpConnector<SmolTcpConnector>>::builder_with_connector(
                    connector.clone(),
                )
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap();

            let payload = Bytes::from(vec![0x5E; 64 * 1024]);
            let resp = client
                .post(&format!("http://{SERVER_IP}:8082/smol"))
                .unwrap()
                .body(payload.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.bytes().await.unwrap(), payload);

            let kresp = client
                .get(&format!("http://{kernel_addr}/smol-kernel"))
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(kresp.status(), StatusCode::OK);
            assert_eq!(kresp.bytes().await.unwrap().as_ref(), b"kernel-ok");
            assert_eq!(connector.dpdk_connects(), 1);
            assert_eq!(connector.kernel_connects(), 1);
        })
        .unwrap();
        let _ = smol_done_tx.send(());
    });
    smol_done_rx.await.unwrap();

    // 2. Run HybridTcpConnector (per-endpoint predicate routing) on CompioRuntime (LocalMode via
    //    ConnectorLocal) on a plain OS thread with ZERO ambient Tokio runtime context.
    let (compio_done_tx, compio_done_rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "Compio test must run without ambient Tokio runtime context"
        );
        CompioRuntime::block_on(async move {
            let dpdk_target = SocketAddr::V4(SocketAddrV4::new(SERVER_IP, 8082));
            let connector = HybridTcpConnector::with_predicate(
                compio_handle,
                CompioTcpConnector,
                move |addr| addr == dpdk_target,
            );
            let client = HttpEngine::<
                CompioRuntime,
                HybridTcpConnector<CompioTcpConnector>,
                NoopObserver,
                LocalMode,
            >::builder_with_connector(connector.clone())
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();

            let payload = Bytes::from(vec![0x6C; 64 * 1024]);
            let resp = client
                .post(&format!("http://{SERVER_IP}:8082/compio"))
                .unwrap()
                .body(payload.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.bytes().await.unwrap(), payload);

            let kresp = client
                .get(&format!("http://{kernel_addr}/compio-kernel"))
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(kresp.status(), StatusCode::OK);
            assert_eq!(kresp.bytes().await.unwrap().as_ref(), b"kernel-ok");
            assert_eq!(connector.dpdk_connects(), 1);
            assert_eq!(connector.kernel_connects(), 1);
        })
        .unwrap();
        let _ = compio_done_tx.send(());
    });
    compio_done_rx.await.unwrap();

    assert_eq!(kernel_counter.requests(), 2);
    server_task.abort();
    client_worker.shutdown();
    server_worker.shutdown();
    client_hook.assert_balanced();
    server_hook.assert_balanced();
    assert_eq!(client_hook.tcp_conns_bound_count(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dpdk_tcp_flow_hook_bind_failure_surfaces_error_and_recovers() {
    struct FailOnceFlowHook {
        fail_next: AtomicBool,
        inner: TrackingFlowHook,
    }

    impl FlowHook for FailOnceFlowHook {
        fn on_bind_udp(&self, port: u16) -> Result<(), AioductDpdkError> {
            self.inner.on_bind_udp(port)
        }

        fn on_release_udp(&self, port: u16) {
            self.inner.on_release_udp(port);
        }

        fn on_bind_tcp_listener(&self, port: u16) -> Result<(), AioductDpdkError> {
            self.inner.on_bind_tcp_listener(port)
        }

        fn on_release_tcp_listener(&self, port: u16) {
            self.inner.on_release_tcp_listener(port);
        }

        fn on_bind_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
            if self.fail_next.swap(false, Ordering::AcqRel) {
                return Err(AioductDpdkError::Ffi {
                    op: "rte_flow_create_tcp",
                    code: -28,
                });
            }
            self.inner.on_bind_tcp_conn(tuple)
        }

        fn on_release_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
            self.inner.on_release_tcp_conn(tuple)
        }
    }

    let client_hook = Arc::new(FailOnceFlowHook {
        fail_next: AtomicBool::new(true),
        inner: TrackingFlowHook::default(),
    });
    let server_hook = Arc::new(TrackingFlowHook::default());
    let (_sim, client_worker, server_worker) = spawn_sim_pair(
        OffloadCaps::default(),
        Arc::clone(&client_hook) as Arc<dyn FlowHook>,
        Arc::clone(&server_hook) as Arc<dyn FlowHook>,
    );

    let listener = server_worker.handle().listen_tcp(Some(8083)).unwrap();
    let server_task = spawn_dpdk_h1_echo_server(listener);

    let client = HttpEngine::<TokioRuntime, _>::builder_with_connector(DpdkTcpConnector::new(
        client_worker.handle(),
    ))
    .pool_max_connections_per_key(1)
    .pool_connection_wait_timeout(Duration::from_secs(2))
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();

    // First dial fails inside `on_bind_tcp_conn` and must release its pool slot immediately.
    let first = client
        .get(&format!("http://{SERVER_IP}:8083/first"))
        .unwrap()
        .send()
        .await;
    assert!(first.is_err(), "expected flow-rule failure, got {first:?}");

    // Second dial succeeds on the same cap-1 pool.
    let second = client
        .post(&format!("http://{SERVER_IP}:8083/second"))
        .unwrap()
        .body(Bytes::from_static(b"recovered"))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(second.bytes().await.unwrap().as_ref(), b"recovered");

    drop(client);
    server_task.abort();
    client_worker.shutdown();
    server_worker.shutdown();
    client_hook.inner.assert_balanced();
    server_hook.assert_balanced();
    assert_eq!(client_hook.inner.tcp_conns_bound_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dpdk_tcp_transport_disposal_waits_for_flow_release() {
    struct OrderedFlowHook {
        events: Mutex<Vec<&'static str>>,
        releases: AtomicUsize,
    }

    impl FlowHook for OrderedFlowHook {
        fn on_bind_udp(&self, _port: u16) -> Result<(), AioductDpdkError> {
            Ok(())
        }

        fn on_release_udp(&self, _port: u16) {}

        fn on_bind_tcp_conn(&self, _tuple: TcpTuple) -> Result<(), AioductDpdkError> {
            self.events.lock().push("bind");
            Ok(())
        }

        fn on_release_tcp_conn(&self, _tuple: TcpTuple) -> Result<(), AioductDpdkError> {
            // Deliberately delay flow teardown to verify `TransportLifetime::finish` does NOT
            // fire prematurely before `on_release_tcp_conn` returns.
            if self.releases.fetch_add(1, Ordering::AcqRel) == 0 {
                std::thread::sleep(Duration::from_millis(40));
            }
            self.events.lock().push("release");
            Ok(())
        }
    }

    let client_hook = Arc::new(OrderedFlowHook {
        events: Mutex::new(Vec::new()),
        releases: AtomicUsize::new(0),
    });
    let (_sim, client_worker, server_worker) = spawn_sim_pair(
        OffloadCaps::default(),
        Arc::clone(&client_hook) as Arc<dyn FlowHook>,
        Arc::new(NoopFlowHook),
    );

    let listener = server_worker.handle().listen_tcp(Some(8084)).unwrap();
    let server_task = spawn_dpdk_h1_echo_server(listener);

    let client = HttpEngine::<TokioRuntime, _>::builder_with_connector(DpdkTcpConnector::new(
        client_worker.handle(),
    ))
    .no_connection_reuse()
    .pool_max_connections_per_key(1)
    .pool_connection_wait_timeout(Duration::from_secs(2))
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();

    let t0 = Instant::now();
    for i in 0..2 {
        let resp = client
            .post(&format!("http://{SERVER_IP}:8084/seq/{i}"))
            .unwrap()
            .body(Bytes::from_static(b"ordered"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.bytes().await.unwrap().as_ref(), b"ordered");
    }
    assert!(
        t0.elapsed() >= Duration::from_millis(35),
        "second dial did not wait for on_release_tcp_conn delay"
    );

    drop(client);
    server_task.abort();
    client_worker.shutdown();
    server_worker.shutdown();

    // Because cap=1 + no_connection_reuse waits for TransportLifetime::finish before dialing
    // connection #2, the exact event sequence MUST be strictly bind -> release -> bind -> release.
    assert_eq!(
        *client_hook.events.lock(),
        vec!["bind", "release", "bind", "release"]
    );
}

struct IsolatedSimDevice(SimPacketDevice);

impl PacketDevice for IsolatedSimDevice {
    fn mac_addr(&self) -> MacAddr {
        self.0.mac_addr()
    }

    fn mtu(&self) -> u16 {
        self.0.mtu()
    }

    fn offloads(&self) -> OffloadCaps {
        self.0.offloads()
    }

    fn receives_arp(&self) -> bool {
        false
    }

    fn rx_burst(&mut self, out: &mut Vec<RxPacket>, max: usize) -> usize {
        self.0.rx_burst(out, max)
    }

    fn tx_burst(&mut self, frames: &mut Vec<TxPacket>) -> usize {
        self.0.tx_burst(frames)
    }

    fn alloc_tx_buf(&mut self, min_cap: usize) -> Vec<u8> {
        self.0.alloc_tx_buf(min_cap)
    }

    fn recycle_rx_buf(&mut self, buf: Vec<u8>) {
        self.0.recycle_rx_buf(buf);
    }
}

#[derive(Clone)]
struct RecordingDpdkConnector {
    inner: DpdkTcpConnector,
    failures: Arc<Mutex<Vec<(SocketAddr, io::ErrorKind)>>>,
}

impl ConnectorSend for RecordingDpdkConnector {
    type Stream = <DpdkTcpConnector as ConnectorSend>::Stream;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let inner = self.inner.clone();
        let failures = Arc::clone(&self.failures);
        async move {
            let res = ConnectorSend::connect(&inner, addr, lifetime).await;
            if let Err(err) = &res {
                failures.lock().push((addr, err.kind()));
            }
            res
        }
    }

    fn connect_bound(
        &self,
        addr: SocketAddr,
        local: IpAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let inner = self.inner.clone();
        let failures = Arc::clone(&self.failures);
        async move {
            let res = ConnectorSend::connect_bound(&inner, addr, local, lifetime).await;
            if let Err(err) = &res {
                failures.lock().push((addr, err.kind()));
            }
            res
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dpdk_tcp_isolated_neighbor_unreachable_fails_over_to_healthy_endpoint() {
    let client_hook = Arc::new(TrackingFlowHook::default());
    let server_hook = Arc::new(TrackingFlowHook::default());
    let sim = SimNetwork::new(LinkProfile::default().with_offloads(tso_offloads()));
    let client_dev = IsolatedSimDevice(sim.attach_port(CLIENT_MAC, Arc::new(AtomicWaker::new())));
    let server_dev = sim.attach_port(SERVER_MAC, Arc::new(AtomicWaker::new()));

    let client_worker = DpdkWorker::spawn(
        "dpdk-tcp-isolated-client".to_owned(),
        client_dev,
        NetConfig::new(CLIENT_IP, 24, CLIENT_IP),
        Arc::clone(&client_hook) as Arc<dyn FlowHook>,
        fast_adaptive(),
        None,
    )
    .unwrap();
    let server_worker = DpdkWorker::spawn(
        "dpdk-tcp-isolated-server".to_owned(),
        server_dev,
        NetConfig::new(SERVER_IP, 24, CLIENT_IP),
        Arc::clone(&server_hook) as Arc<dyn FlowHook>,
        fast_adaptive(),
        None,
    )
    .unwrap();

    // Pin ONLY `SERVER_IP` on the isolated client port so `10.78.0.99` fails synchronously with
    // `AioductDpdkError::NeighborUnreachable` -> `io::ErrorKind::HostUnreachable`.
    client_worker
        .handle()
        .insert_static_neighbor(SERVER_IP, SERVER_MAC);

    let listener = server_worker.handle().listen_tcp(Some(8085)).unwrap();
    let server_task = spawn_dpdk_h1_echo_server(listener);

    let unconfigured = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 78, 0, 99), 8085));
    let healthy = SocketAddr::V4(SocketAddrV4::new(SERVER_IP, 8085));
    let failures = Arc::new(Mutex::new(Vec::new()));
    let connector = RecordingDpdkConnector {
        inner: DpdkTcpConnector::new(client_worker.handle()),
        failures: Arc::clone(&failures),
    };

    let client = HttpEngine::<TokioRuntime, _>::builder_with_connector(connector)
        .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
        .resolve_to_addrs("dpdk.svc", &[unconfigured, healthy])
        .no_connection_reuse()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Send 4 requests so client-side load balancing exercises the unconfigured peer and fails
    // over to `SERVER_IP:8085` on `ErrorKind::HostUnreachable`.
    for i in 0..4 {
        let body = Bytes::from(format!("failover-{i}"));
        let resp = client
            .post("http://dpdk.svc:8085/failover")
            .unwrap()
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.bytes().await.unwrap(), body);
    }

    let recorded = failures.lock().clone();
    assert!(
        recorded
            .iter()
            .any(|&(addr, kind)| addr == unconfigured && kind == io::ErrorKind::HostUnreachable),
        "expected at least one HostUnreachable failover from {unconfigured}, got {recorded:?}"
    );

    drop(client);
    server_task.abort();
    client_worker.shutdown();
    server_worker.shutdown();
    client_hook.assert_balanced();
    server_hook.assert_balanced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dpdk_tcp_happy_eyeballs_races_blackhole_and_cancels_loser_cleanly() {
    let client_hook = Arc::new(TrackingFlowHook::default());
    let server_hook = Arc::new(TrackingFlowHook::default());
    let (_sim, client_worker, server_worker) = spawn_sim_pair(
        tso_offloads(),
        Arc::clone(&client_hook) as Arc<dyn FlowHook>,
        Arc::clone(&server_hook) as Arc<dyn FlowHook>,
    );

    let listener = server_worker.handle().listen_tcp(Some(8086)).unwrap();
    let server_task = spawn_dpdk_h1_echo_server(listener);

    let blackhole = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 78, 0, 99), 8086));
    let healthy = SocketAddr::V4(SocketAddrV4::new(SERVER_IP, 8086));
    let failures = Arc::new(Mutex::new(Vec::new()));
    let connector = RecordingDpdkConnector {
        inner: DpdkTcpConnector::new(client_worker.handle()),
        failures: Arc::clone(&failures),
    };

    // Standard multi-endpoint Happy Eyeballs v2: `blackhole` is dialed first, stalls in SYN_SENT,
    // `healthy` wins the race after the connection attempt delay, and the losing candidate is
    // cancelled cleanly via `TransportLifetime::close_requested()`.
    let client = HttpEngine::<TokioRuntime, _>::builder_with_connector(connector)
        .resolve_to_addrs("race.dpdk.local", &[blackhole, healthy])
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let payload = Bytes::from_static(b"happy-eyeballs-dpdk");
    let resp = client
        .post("http://race.dpdk.local:8086/race")
        .unwrap()
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap(), payload);

    // Wait for the losing blackhole SYN_SENT candidate's flow to be reaped cleanly.
    let deadline = Instant::now() + Duration::from_secs(2);
    while client_hook.tcp_conns_released_count() < 1 {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for cancelled Happy Eyeballs loser flow release: bound={}, released={}",
            client_hook.tcp_conns_bound_count(),
            client_hook.tcp_conns_released_count(),
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    assert_eq!(client_hook.tcp_conns_bound_count(), 2);
    let recorded = failures.lock().clone();
    assert!(
        recorded
            .iter()
            .any(|&(addr, kind)| addr == blackhole && kind == io::ErrorKind::Interrupted),
        "expected losing blackhole candidate to be interrupted via close_requested(), got {recorded:?}"
    );

    drop(client);
    server_task.abort();
    client_worker.shutdown();
    server_worker.shutdown();
    client_hook.assert_balanced();
    server_hook.assert_balanced();
}
