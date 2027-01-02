//! End-to-end integration tests for `DpdkWorker`, `DpdkTcpConnector`, and `HybridTcpConnector`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aioduct::io::{PollRead, PollWrite, ReadStatus};
use aioduct::runtime::compio_rt::TcpConnector as CompioTcpConnector;
use aioduct::runtime::smol_rt::TcpConnector as SmolTcpConnector;
use aioduct::runtime::tokio_rt::{TcpConnector as TokioTcpConnector, TokioRuntime};
use aioduct::runtime::{CompioRuntime, SmolRuntime};
use aioduct::tls::{Certificate, RustlsConnector, TlsVersion};
use aioduct::{
    AioductError, ChunkSink, ClientSideLoadBalancingConfig, ConnectorSend, EndpointPlan,
    EndpointQuery, Http3Config, HttpClient, HttpEngine, LocalMode, NoopObserver, RequestBuilderExt,
    Resolve, ResolvePlan, ResolveRequest, RetryConfig, RuntimeCompletion, StaticResolver,
    TokioClient, TransportLifetime,
};
use aioduct_dpdk::{
    AioductDpdkError, DpdkClient, DpdkClientBuilder, DpdkTcpConnector, DpdkTcpListener,
    DpdkTcpStream, DpdkWorker, EcmpRehashConfig, FlowHook, HybridH3SocketFactory,
    HybridTcpConnector, Ipv4Cidr, NoopFlowHook, PollMode, TokioDpdkClient, WorkStealingError,
    WorkStealingRetry, balanced_port_spread, lacp_xor_fold_port, split_bytes_chunks,
    split_port_range,
};

mod common;
use aioduct_dpdk_net::{
    LinkProfile, MacAddr, NetConfig, OffloadCaps, PacketDevice, RxPacket, SimNetwork,
    SimPacketDevice, TcpTuple, TxPacket,
};
use atomic_waker::AtomicWaker;
use bytes::{Buf, Bytes};
use common::h3_server::DpdkH3ServerEndpoint;
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::rt::{Read as HyperRead, ReadBuf as HyperReadBuf, ReadBufCursor, Write as HyperWrite};
use hyper::service::service_fn;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf as TokioReadBuf};
use tokio::task::JoinHandle;

const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 1);
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 2);
const CLIENT_MAC: MacAddr = MacAddr([0x02, 0x78, 0x00, 0x00, 0x00, 0x01]);
const SERVER_MAC: MacAddr = MacAddr([0x02, 0x78, 0x00, 0x00, 0x00, 0x02]);

#[derive(Default)]
struct TestBufSink(Mutex<Vec<u8>>);

impl ChunkSink for TestBufSink {
    fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
        let mut buf = self.0.lock();
        buf.clear();
        if let Some(len) = total_size {
            buf.resize(len as usize, 0);
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
        let mut buf = self.0.lock();
        let start = offset as usize;
        let end = start + data.len();
        if end > buf.len() {
            buf.resize(end, 0);
        }
        buf[start..end].copy_from_slice(&data);
        Ok(())
    }
}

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
    client_hook: Box<dyn FlowHook>,
    server_hook: Box<dyn FlowHook>,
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
        let cap = buf.remaining();
        if cap == 0 {
            return Poll::Ready(Ok(()));
        }
        match self.0.poll_read(cx, buf.initialize_unfilled()) {
            Poll::Ready(Ok(ReadStatus::Bytes(n))) => {
                if n == 0 || n > cap {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "PollRead returned an out-of-range byte count",
                    )));
                }
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(ReadStatus::Eof)) => Poll::Ready(Ok(())),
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
        self.0.poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_write_vectored(cx, bufs)
    }
}

struct PollHyperIo<T>(T);

impl<T: PollRead + Unpin> HyperRead for PollHyperIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut scratch = [0u8; 16 * 1024];
        let cap = buf.remaining().min(scratch.len());
        match self.0.poll_read(cx, &mut scratch[..cap]) {
            Poll::Ready(Ok(ReadStatus::Bytes(n))) => {
                if n == 0 || n > cap {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "PollRead returned an out-of-range byte count",
                    )));
                }
                buf.put_slice(&scratch[..n]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(ReadStatus::Eof)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: PollWrite + Unpin> HyperWrite for PollHyperIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.0.poll_write(cx, buf) {
            Poll::Ready(Ok(0)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "PollWrite accepted zero bytes for a non-empty buffer",
            ))),
            Poll::Ready(Ok(n)) if n > buf.len() => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PollWrite reported more bytes written than offered",
            ))),
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let offered = bufs
            .iter()
            .fold(0usize, |acc, s| acc.saturating_add(s.len()));
        if offered == 0 {
            return Poll::Ready(Ok(0));
        }
        match self.0.poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(0)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "PollWrite accepted zero bytes for a non-empty buffer",
            ))),
            Poll::Ready(Ok(n)) if n > offered => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PollWrite reported more bytes written than offered",
            ))),
            other => other,
        }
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

    let mut server_cfg =
        rustls::ServerConfig::builder_with_provider(aioduct_test_server::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
    server_cfg.alpn_protocols = alpn;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let client_cert = Certificate::from_der(cert_der.to_vec());
    (acceptor, client_cert)
}

fn make_dpdk_h3_server_tls() -> aioduct_test_server::h3::ServerConfig {
    aioduct_test_server::tls::install_crypto_provider();
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), SERVER_IP.to_string()])
            .unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let mut server_tls =
        rustls::ServerConfig::builder_with_provider(aioduct_test_server::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server = aioduct_test_server::h3::QuicServerConfig::try_from(server_tls).unwrap();
    let mut cfg = aioduct_test_server::h3::ServerConfig::with_crypto(Arc::new(quic_server));
    let mut transport = aioduct_test_server::h3::TransportConfig::default();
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
                    .serve_connection(PollHyperIo(stream), service_fn(echo_dpdk_service))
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
                let Ok(mut h3_conn) = aioduct_test_server::h3::ServerConnection::new(conn).await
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

async fn poll_read_exact<T: PollRead>(io: &mut T, len: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    let mut scratch = [0u8; 4096];
    while out.len() < len {
        let want = (len - out.len()).min(scratch.len());
        match poll_fn(|cx| io.poll_read(cx, &mut scratch[..want])).await? {
            ReadStatus::Bytes(n) => out.extend_from_slice(&scratch[..n]),
            ReadStatus::Eof => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF",
                ));
            }
        }
    }
    Ok(out)
}

async fn poll_read_to_eof<T: PollRead>(io: &mut T) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut scratch = [0u8; 4096];
    loop {
        match poll_fn(|cx| io.poll_read(cx, &mut scratch)).await? {
            ReadStatus::Bytes(n) => out.extend_from_slice(&scratch[..n]),
            ReadStatus::Eof => return Ok(out),
        }
    }
}

async fn poll_write_all<T: PollWrite>(io: &mut T, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = poll_fn(|cx| io.poll_write(cx, data)).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "write zero on upgraded stream",
            ));
        }
        data = &data[n..];
    }
    poll_fn(|cx| io.poll_flush(cx)).await
}

async fn poll_shutdown<T: PollWrite>(io: &mut T) -> io::Result<()> {
    poll_fn(|cx| io.poll_shutdown(cx)).await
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
        Box::new(Arc::clone(&client_hook)),
        Box::new(Arc::clone(&server_hook)),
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
        Box::new(Arc::clone(&client_hook)),
        Box::new(Arc::clone(&server_hook)),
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
        Box::new(Arc::clone(&client_hook)),
        Box::new(Arc::clone(&server_hook)),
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
            .serve_connection(PollHyperIo(stream), svc)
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
    poll_write_all(&mut upgraded, &payload).await.unwrap();
    let echoed = poll_read_exact(&mut upgraded, payload.len()).await.unwrap();
    assert_eq!(echoed, payload);

    // Half-close write side; server detects FIN, replies with trailer, and closes cleanly.
    poll_shutdown(&mut upgraded).await.unwrap();
    let trailer = poll_read_to_eof(&mut upgraded).await.unwrap();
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
        Box::new(Arc::clone(&client_hook)),
        Box::new(Arc::clone(&server_hook)),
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
        .http3(aioduct::Http3Mode::Strict)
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
        Box::new(Arc::clone(&client_hook)),
        Box::new(Arc::clone(&server_hook)),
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
        Box::new(Arc::clone(&client_hook)),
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
        Box::new(NoopFlowHook),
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
        Box::new(Arc::clone(&client_hook)),
        Box::new(Arc::clone(&server_hook)),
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
        Box::new(Arc::clone(&client_hook)),
        Box::new(Arc::clone(&server_hook)),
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
        Box::new(Arc::clone(&client_hook)),
        Box::new(NoopFlowHook),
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
        Box::new(Arc::clone(&client_hook)),
        fast_adaptive(),
        None,
    )
    .unwrap();
    let server_worker = DpdkWorker::spawn(
        "dpdk-tcp-isolated-server".to_owned(),
        server_dev,
        NetConfig::new(SERVER_IP, 24, CLIENT_IP),
        Box::new(Arc::clone(&server_hook)),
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
        Box::new(Arc::clone(&client_hook)),
        Box::new(Arc::clone(&server_hook)),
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

/// Wrapper device injecting a controllable wall-clock delay on transmitted frames so tests can
/// deterministically simulate a congested ECMP path on one shard without modifying `SimNetwork`.
struct ControlledDelayDevice {
    inner: SimPacketDevice,
    delay_ms: Arc<AtomicUsize>,
    pending: VecDeque<(Instant, TxPacket)>,
}

impl ControlledDelayDevice {
    fn new(inner: SimPacketDevice, delay_ms: Arc<AtomicUsize>) -> Self {
        Self {
            inner,
            delay_ms,
            pending: VecDeque::new(),
        }
    }

    fn flush_due(&mut self) {
        let now = Instant::now();
        let mut ready = Vec::new();
        while self
            .pending
            .front()
            .is_some_and(|(deadline, _)| *deadline <= now)
        {
            if let Some((_, pkt)) = self.pending.pop_front() {
                ready.push(pkt);
            }
        }
        if !ready.is_empty() {
            let _ = self.inner.tx_burst(&mut ready);
        }
    }
}

impl PacketDevice for ControlledDelayDevice {
    fn mac_addr(&self) -> MacAddr {
        self.inner.mac_addr()
    }

    fn mtu(&self) -> u16 {
        self.inner.mtu()
    }

    fn offloads(&self) -> OffloadCaps {
        self.inner.offloads()
    }

    fn rx_burst(&mut self, out: &mut Vec<RxPacket>, max: usize) -> usize {
        self.flush_due();
        self.inner.rx_burst(out, max)
    }

    fn tx_burst(&mut self, packets: &mut Vec<TxPacket>) -> usize {
        self.flush_due();
        let delay = self.delay_ms.load(Ordering::Relaxed);
        if delay == 0 && self.pending.is_empty() {
            return self.inner.tx_burst(packets);
        }
        let deadline = Instant::now() + Duration::from_millis(delay as u64);
        let count = packets.len();
        for pkt in packets.drain(..) {
            self.pending.push_back((deadline, pkt));
        }
        self.flush_due();
        count
    }
}

/// Swappable `Resolve` backed by `StaticResolver` for dynamic service-discovery rolling-drain tests.
#[derive(Clone)]
struct SwappableResolver {
    inner: Arc<Mutex<Arc<StaticResolver>>>,
}

impl SwappableResolver {
    fn new(host: &str, addrs: Vec<SocketAddr>) -> Self {
        let mut resolver = StaticResolver::new(None);
        resolver.add(host.to_owned(), addrs);
        Self {
            inner: Arc::new(Mutex::new(Arc::new(resolver))),
        }
    }

    fn set(&self, host: &str, addrs: Vec<SocketAddr>) {
        let mut resolver = StaticResolver::new(None);
        resolver.add(host.to_owned(), addrs);
        *self.inner.lock() = Arc::new(resolver);
    }
}

impl Resolve for SwappableResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        let current = Arc::clone(&self.inner.lock());
        current.resolve(request)
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        let current = Arc::clone(&self.inner.lock());
        current.resolve_endpoints(query)
    }
}

fn spawn_spread_client_workers(
    sim: &SimNetwork,
    name_prefix: &str,
    port_range: RangeInclusive<u16>,
    count: usize,
    base_octet: u8,
    shard0_delay_ms: Option<Arc<AtomicUsize>>,
) -> (Vec<DpdkWorker>, Vec<Arc<TrackingFlowHook>>) {
    let slices = split_port_range(port_range, count).unwrap();
    let mut workers = Vec::with_capacity(count);
    let mut hooks = Vec::with_capacity(count);
    for (idx, slice) in slices.into_iter().enumerate() {
        let octet = base_octet + idx as u8;
        let ip = Ipv4Addr::new(10, 78, 0, octet);
        let mac = MacAddr([0x02, 0x78, 0x00, 0x00, 0x00, octet]);
        let (offset, stride) = balanced_port_spread(slice.clone(), idx);
        let mut cfg = NetConfig::new(ip, 24, ip);
        cfg.ephemeral_ports = slice;
        cfg.tcp = cfg.tcp.with_ephemeral_port_spread(offset, stride);
        let hook = Arc::new(TrackingFlowHook::default());
        let base_dev = sim.attach_port(mac, Arc::new(AtomicWaker::new()));
        let worker = if idx == 0
            && let Some(delay) = shard0_delay_ms.as_ref()
        {
            let delayed_dev = ControlledDelayDevice::new(base_dev, Arc::clone(delay));
            DpdkWorker::spawn(
                format!("{name_prefix}-q{idx}"),
                delayed_dev,
                cfg,
                Box::new(Arc::clone(&hook)),
                fast_adaptive(),
                None,
            )
            .unwrap()
        } else {
            DpdkWorker::spawn(
                format!("{name_prefix}-q{idx}"),
                base_dev,
                cfg,
                Box::new(Arc::clone(&hook)),
                fast_adaptive(),
                None,
            )
            .unwrap()
        };
        workers.push(worker);
        hooks.push(hook);
    }
    (workers, hooks)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dpdk_client_multi_shard_balances_requests_spreads_ports_and_falls_back_to_kernel() {
    let sim = SimNetwork::new(LinkProfile::default().with_offloads(tso_offloads()));
    let server_hook = Arc::new(TrackingFlowHook::default());
    let server_dev = sim.attach_port(SERVER_MAC, Arc::new(AtomicWaker::new()));
    let server_worker = DpdkWorker::spawn(
        "dpdk-client-srv".to_owned(),
        server_dev,
        NetConfig::new(SERVER_IP, 24, SERVER_IP),
        Box::new(Arc::clone(&server_hook)),
        fast_adaptive(),
        None,
    )
    .unwrap();
    let listener = server_worker.handle().listen_tcp(Some(8090)).unwrap();
    let server_task = spawn_dpdk_h1_echo_server(listener);

    let (kernel_addr, kernel_counter) = aioduct_test_server::h1::h1_server_with(|_req| async {
        Ok::<_, Infallible>(
            Response::builder()
                .status(StatusCode::OK)
                .header("x-path", "kernel")
                .body(Full::new(Bytes::from_static(b"kernel-fallback")))
                .unwrap(),
        )
    })
    .await;

    let shard_count = 4usize;
    let (workers, client_hooks) =
        spawn_spread_client_workers(&sim, "dpdk-client", 61056..=61567, shard_count, 20, None);

    // Invalid `EcmpRehashConfig` must fail fast during builder validation instead of coercing.
    let invalid_res: Result<TokioDpdkClient, _> = DpdkClientBuilder::from_handles(
        workers.iter().map(DpdkWorker::handle).collect(),
        TokioTcpConnector,
    )
    .ecmp_rehash(EcmpRehashConfig::default().with_srtt_threshold(f64::NAN, 1))
    .build();
    assert!(matches!(
        invalid_res,
        Err(AioductDpdkError::InvalidConfig(_))
    ));

    let client: TokioDpdkClient = DpdkClientBuilder::from_workers(workers, TokioTcpConnector)
        .dpdk_cidrs(vec![
            Ipv4Cidr::new(Ipv4Addr::new(10, 78, 0, 0), 24).unwrap(),
        ])
        .configure_engine(|b| b.timeout(Duration::from_secs(10)))
        .build()
        .unwrap();
    assert_eq!(client.shard_count(), shard_count);

    // 1. Concurrent requests through `HttpClient` trait fan out across all 4 shards.
    let mut handles = Vec::new();
    for i in 0..8usize {
        let cli = client.clone();
        handles.push(tokio::spawn(async move {
            let payload = Bytes::from(vec![(i as u8).wrapping_add(0x40); 32 * 1024]);
            let req = HttpClient::post(&cli, &format!("http://{SERVER_IP}:8090/s{i}")).unwrap();
            let shard_idx = req.shard_index();
            let resp = req.body(payload.clone()).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.bytes().await.unwrap(), payload);
            shard_idx
        }));
    }
    let mut used_shards = HashSet::new();
    for handle in handles {
        used_shards.insert(handle.await.unwrap());
    }
    assert_eq!(
        used_shards.len(),
        shard_count,
        "all 4 shards must serve traffic under concurrent load"
    );

    // 2. `checkout()` RAII lease provides full native `HttpEngine` API + accurate in-flight count.
    {
        let lease = client.checkout().unwrap();
        let idx = lease.shard_index();
        assert_eq!(client.shard(idx).unwrap().in_flight(), 1);
        let resp = lease
            .post(&format!("http://{SERVER_IP}:8090/lease"))
            .unwrap()
            .body(Bytes::from_static(b"leased-body"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.bytes().await.unwrap(),
            Bytes::from_static(b"leased-body")
        );
    }

    // 3. Non-DPDK destination seamlessly falls back to OS kernel TCP on the same `DpdkClient`.
    let k_resp = client
        .get(&format!("http://{kernel_addr}/fallback"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(k_resp.status(), StatusCode::OK);
    assert_eq!(
        k_resp.bytes().await.unwrap(),
        Bytes::from_static(b"kernel-fallback")
    );
    assert_eq!(kernel_counter.requests(), 1);

    let stats = client.stats();
    assert_eq!(stats.total_in_flight, 0);
    assert!(stats.total_dpdk_connects >= shard_count);
    assert_eq!(stats.total_kernel_connects, 1);

    // Verify LACP/ECMP XOR-folded parity across the 4 shards' first bound TCP ports is balanced 2+2.
    let mut folded_even = 0usize;
    for hook in &client_hooks {
        let port = hook.tcp_conns_bound.lock()[0].local_port;
        if (lacp_xor_fold_port(port) & 1) == 0 {
            folded_even += 1;
        }
    }
    assert_eq!(
        folded_even, 2,
        "4 shards must split 2+2 across XOR-folded LACP parity"
    );

    let client_for_shutdown = client.clone();
    tokio::task::spawn_blocking(move || client_for_shutdown.shutdown())
        .await
        .unwrap();
    assert!(matches!(
        client.checkout(),
        Err(AioductDpdkError::WorkerStopped)
    ));
    assert!(
        client
            .get(&format!("http://{SERVER_IP}:8090/after"))
            .is_err()
    );
    drop(client);
    server_task.abort();
    tokio::task::spawn_blocking(move || server_worker.shutdown())
        .await
        .unwrap();
    for hook in &client_hooks {
        hook.assert_balanced();
    }
    server_hook.assert_balanced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dpdk_client_ecmp_rehash_escapes_slow_shard_and_rotates_source_port_gracefully() {
    let sim = SimNetwork::new(LinkProfile::default().with_offloads(tso_offloads()));
    let server_hook = Arc::new(TrackingFlowHook::default());
    let server_dev = sim.attach_port(SERVER_MAC, Arc::new(AtomicWaker::new()));
    let server_worker = DpdkWorker::spawn(
        "dpdk-rehash-srv".to_owned(),
        server_dev,
        NetConfig::new(SERVER_IP, 24, SERVER_IP),
        Box::new(Arc::clone(&server_hook)),
        fast_adaptive(),
        None,
    )
    .unwrap();
    let listener = server_worker.handle().listen_tcp(Some(8091)).unwrap();
    let server_task = spawn_dpdk_h1_echo_server(listener);

    // Use 2 shards (1 delayed, 1 healthy) to directly exercise peer-median SRTT detection.
    let shard0_delay_ms = Arc::new(AtomicUsize::new(20));
    let (workers, client_hooks) = spawn_spread_client_workers(
        &sim,
        "dpdk-rehash",
        61600..=61855,
        2,
        30,
        Some(Arc::clone(&shard0_delay_ms)),
    );

    let rehash_cfg = EcmpRehashConfig::default()
        .with_srtt_threshold(2.0, 5_000_000) // >= 5 ms & > 2x peer median
        .with_consecutive_degraded_checks(2)
        .with_eval_interval(Duration::from_secs(60)) // driven explicitly via evaluate_health()
        .with_cooldown(Duration::from_millis(50));

    let client: TokioDpdkClient = DpdkClientBuilder::from_workers(workers, TokioTcpConnector)
        .dpdk_cidrs(vec![
            Ipv4Cidr::new(Ipv4Addr::new(10, 78, 0, 0), 24).unwrap(),
        ])
        .ecmp_rehash(rehash_cfg)
        .configure_engine(|b| b.timeout(Duration::from_secs(10)))
        .build()
        .unwrap();

    // Warm one keep-alive connection on every shard so both shards publish live SRTT samples.
    for idx in 0..2usize {
        let lease = client.checkout_shard(idx).unwrap();
        let resp = lease
            .post(&format!("http://{SERVER_IP}:8091/warm-{idx}"))
            .unwrap()
            .body(Bytes::from(vec![0x33u8; 8 * 1024]))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.bytes().await.unwrap();
    }

    // Wait briefly for both workers to publish their periodic TCP health snapshots.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let st = client.stats();
        if st
            .shards
            .iter()
            .all(|s| s.tcp_stats.rtt_sampled_connections > 0)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for shard RTT snapshots"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let first_port_s0 = client_hooks[0].tcp_conns_bound.lock()[0].local_port;
    let before = client.stats();
    assert_eq!(before.shards[0].generation, 0);
    assert!(
        before.shards[0].tcp_stats.avg_srtt_ns >= 10_000_000,
        "delayed shard 0 must report inflated SRTT: {:?}",
        before.shards[0].tcp_stats
    );

    // Hold a reference to shard 0's pre-rotation engine (simulating an in-flight request)
    // while health evaluation triggers graceful ECMP re-hashing on check #2.
    let pre_rehash_lease = client.checkout_shard(0).unwrap();
    assert_eq!(
        client.evaluate_health(),
        0,
        "first degraded check must not rotate prematurely"
    );
    assert_eq!(
        client.evaluate_health(),
        1,
        "second consecutive degraded check must rotate shard 0"
    );
    let s0_snap = client.shard(0).unwrap().stats();
    assert_eq!(s0_snap.rehash_count, 1);
    assert_eq!(s0_snap.generation, 1);
    assert_eq!(client.shard(1).unwrap().stats().rehash_count, 0);

    // The in-flight lease on the pre-rotation engine still finishes cleanly with zero errors.
    let old_resp = pre_rehash_lease
        .post(&format!("http://{SERVER_IP}:8091/drain"))
        .unwrap()
        .body(Bytes::from_static(b"in-flight-ok"))
        .send()
        .await
        .unwrap();
    assert_eq!(old_resp.status(), StatusCode::OK);
    assert_eq!(
        old_resp.bytes().await.unwrap(),
        Bytes::from_static(b"in-flight-ok")
    );
    drop(pre_rehash_lease);

    // Clear the simulated ECMP congestion on the new path and send a new request through shard 0:
    // the rotated engine MUST dial a fresh connection on a parity-flipped source port.
    shard0_delay_ms.store(0, Ordering::Relaxed);
    let post_lease = client.checkout_shard(0).unwrap();
    let new_resp = post_lease
        .post(&format!("http://{SERVER_IP}:8091/escaped"))
        .unwrap()
        .body(Bytes::from_static(b"escaped-ok"))
        .send()
        .await
        .unwrap();
    assert_eq!(new_resp.status(), StatusCode::OK);
    assert_eq!(
        new_resp.bytes().await.unwrap(),
        Bytes::from_static(b"escaped-ok")
    );
    drop(post_lease);

    let bound_s0: Vec<u16> = client_hooks[0]
        .tcp_conns_bound
        .lock()
        .iter()
        .map(|t| t.local_port)
        .collect();
    assert!(
        bound_s0.len() >= 2,
        "rotated shard 0 must establish a new connection: {bound_s0:?}"
    );
    let second_port_s0 = bound_s0[1];
    assert_ne!(first_port_s0, second_port_s0);
    assert_ne!(
        first_port_s0 & 1,
        second_port_s0 & 1,
        "ECMP re-hash reconnect must flip source-port parity ({first_port_s0} -> {second_port_s0})"
    );

    // Explicit `trigger_rehash` bypasses cooldown, increments generation/rehash_count, and opens
    // yet another parity-flipped connection on the next request.
    client.trigger_rehash(0).unwrap();
    let s0_after_manual = client.shard(0).unwrap().stats();
    assert_eq!(s0_after_manual.rehash_count, 2);
    assert_eq!(s0_after_manual.generation, 2);
    let third_resp = client
        .checkout_shard(0)
        .unwrap()
        .get(&format!("http://{SERVER_IP}:8091/manual"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(third_resp.status(), StatusCode::OK);
    let _ = third_resp.bytes().await.unwrap();
    let third_port_s0 = client_hooks[0].tcp_conns_bound.lock()[2].local_port;
    assert_ne!(second_port_s0 & 1, third_port_s0 & 1);

    // Externally stopped workers supplied via `from_handles` are avoided by `checkout()` and
    // rejected cleanly by `checkout_shard()` / `checkout()` once all workers have stopped.
    let (mut ext_workers, ext_hooks) =
        spawn_spread_client_workers(&sim, "dpdk-ext", 61856..=61983, 2, 36, None);
    let ext_handles = ext_workers.iter().map(DpdkWorker::handle).collect();
    let ext_client: TokioDpdkClient =
        DpdkClientBuilder::from_handles(ext_handles, TokioTcpConnector)
            .dpdk_cidrs(vec![
                Ipv4Cidr::new(Ipv4Addr::new(10, 78, 0, 0), 24).unwrap(),
            ])
            .build()
            .unwrap();
    let w1 = ext_workers.pop().unwrap();
    let w0 = ext_workers.pop().unwrap();
    tokio::task::spawn_blocking(move || w0.shutdown())
        .await
        .unwrap();
    assert!(matches!(
        ext_client.checkout_shard(0),
        Err(AioductDpdkError::WorkerStopped)
    ));
    for _ in 0..4 {
        let lease = ext_client.checkout().unwrap();
        assert_eq!(
            lease.shard_index(),
            1,
            "checkout() must steer around externally stopped shard 0"
        );
    }
    tokio::task::spawn_blocking(move || w1.shutdown())
        .await
        .unwrap();
    assert!(matches!(
        ext_client.checkout(),
        Err(AioductDpdkError::WorkerStopped)
    ));
    drop(ext_client);
    for hook in &ext_hooks {
        hook.assert_balanced();
    }

    let client_for_shutdown = client.clone();
    tokio::task::spawn_blocking(move || client_for_shutdown.shutdown())
        .await
        .unwrap();
    drop(client);
    server_task.abort();
    tokio::task::spawn_blocking(move || server_worker.shutdown())
        .await
        .unwrap();
    for hook in &client_hooks {
        hook.assert_balanced();
    }
    server_hook.assert_balanced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dpdk_client_integrates_with_dynamic_discovery_rolling_drain_and_smol_runtime() {
    let sim = SimNetwork::new(LinkProfile::default().with_offloads(tso_offloads()));
    let pod_a_ip = Ipv4Addr::new(10, 78, 0, 50);
    let pod_b_ip = Ipv4Addr::new(10, 78, 0, 51);
    let pod_a_mac = MacAddr([0x02, 0x78, 0x00, 0x00, 0x00, 0x50]);
    let pod_b_mac = MacAddr([0x02, 0x78, 0x00, 0x00, 0x00, 0x51]);

    let hook_a = Arc::new(TrackingFlowHook::default());
    let hook_b = Arc::new(TrackingFlowHook::default());
    let worker_a = DpdkWorker::spawn(
        "dpdk-pod-a".to_owned(),
        sim.attach_port(pod_a_mac, Arc::new(AtomicWaker::new())),
        NetConfig::new(pod_a_ip, 24, pod_a_ip),
        Box::new(Arc::clone(&hook_a)),
        fast_adaptive(),
        None,
    )
    .unwrap();
    let worker_b = DpdkWorker::spawn(
        "dpdk-pod-b".to_owned(),
        sim.attach_port(pod_b_mac, Arc::new(AtomicWaker::new())),
        NetConfig::new(pod_b_ip, 24, pod_b_ip),
        Box::new(Arc::clone(&hook_b)),
        fast_adaptive(),
        None,
    )
    .unwrap();

    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let spawn_tagged_server =
        |listener: DpdkTcpListener, tag: &'static str, counter: Arc<AtomicUsize>| {
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _peer)) = listener.accept().await else {
                        break;
                    };
                    let counter = Arc::clone(&counter);
                    tokio::spawn(async move {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                PollHyperIo(stream),
                                service_fn(move |_req: Request<hyper::body::Incoming>| {
                                    let counter = Arc::clone(&counter);
                                    async move {
                                        counter.fetch_add(1, Ordering::Relaxed);
                                        Ok::<_, Infallible>(
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .body(Full::new(Bytes::from_static(tag.as_bytes())))
                                                .unwrap(),
                                        )
                                    }
                                }),
                            )
                            .await;
                    });
                }
            })
        };
    let task_a = spawn_tagged_server(
        worker_a.handle().listen_tcp(Some(8092)).unwrap(),
        "pod-a",
        Arc::clone(&hits_a),
    );
    let task_b = spawn_tagged_server(
        worker_b.handle().listen_tcp(Some(8092)).unwrap(),
        "pod-b",
        Arc::clone(&hits_b),
    );

    let resolver = SwappableResolver::new(
        "svc.dpdk.local",
        vec![SocketAddr::V4(SocketAddrV4::new(pod_a_ip, 8092))],
    );

    let (workers, client_hooks) =
        spawn_spread_client_workers(&sim, "dpdk-disc", 62000..=62255, 2, 60, None);

    let resolver_for_shards = resolver.clone();
    let lb_cfg = ClientSideLoadBalancingConfig::default()
        .refresh_interval(Duration::from_millis(25))
        .min_refresh_interval(Duration::from_millis(10));
    let client: TokioDpdkClient = DpdkClientBuilder::from_workers(workers, TokioTcpConnector)
        .dpdk_cidrs(vec![
            Ipv4Cidr::new(Ipv4Addr::new(10, 78, 0, 0), 24).unwrap(),
        ])
        .configure_engine(move |b| {
            b.resolver(resolver_for_shards.clone())
                .client_side_load_balancing(lb_cfg.clone())
                .timeout(Duration::from_secs(5))
        })
        .build()
        .unwrap();

    // Initially the service resolves exclusively to Pod A.
    for _ in 0..4 {
        let resp = client
            .get("http://svc.dpdk.local:8092/")
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.bytes().await.unwrap(), Bytes::from_static(b"pod-a"));
    }
    assert_eq!(hits_a.load(Ordering::Relaxed), 4);
    assert_eq!(hits_b.load(Ordering::Relaxed), 0);

    // Rolling update: swap DNS membership exclusively to Pod B and wait past refresh interval.
    resolver.set(
        "svc.dpdk.local",
        vec![SocketAddr::V4(SocketAddrV4::new(pod_b_ip, 8092))],
    );
    tokio::time::sleep(Duration::from_millis(60)).await;

    let mut saw_pod_b = 0usize;
    for _ in 0..6 {
        let resp = client
            .get("http://svc.dpdk.local:8092/")
            .unwrap()
            .send()
            .await
            .unwrap();
        if resp.bytes().await.unwrap() == Bytes::from_static(b"pod-b") {
            saw_pod_b += 1;
        }
    }
    assert!(
        saw_pod_b >= 4,
        "rolling DNS update must shift traffic onto Pod B (saw_pod_b={saw_pod_b})"
    );

    // Also prove `DpdkClient<SmolRuntime, SmolTcpConnector>` works on a plain OS thread with
    // zero ambient Tokio runtime context, sharing the same DPDK server peer.
    let smol_hook = Arc::new(TrackingFlowHook::default());
    let smol_ip = Ipv4Addr::new(10, 78, 0, 65);
    let smol_mac = MacAddr([0x02, 0x78, 0x00, 0x00, 0x00, 0x65]);
    let smol_worker = DpdkWorker::spawn(
        "dpdk-smol-client".to_owned(),
        sim.attach_port(smol_mac, Arc::new(AtomicWaker::new())),
        NetConfig::new(smol_ip, 24, smol_ip),
        Box::new(Arc::clone(&smol_hook)),
        fast_adaptive(),
        None,
    )
    .unwrap();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "Smol DpdkClient test must run without ambient Tokio runtime"
        );
        let smol_client: DpdkClient<SmolRuntime, SmolTcpConnector> =
            DpdkClientBuilder::from_workers(vec![smol_worker], SmolTcpConnector)
                .dpdk_cidrs(vec![
                    Ipv4Cidr::new(Ipv4Addr::new(10, 78, 0, 0), 24).unwrap(),
                ])
                .configure_engine(|b| b.timeout(Duration::from_secs(5)))
                .build()
                .unwrap();
        let client_for_async = smol_client.clone();
        SmolRuntime::block_on(async move {
            let resp = client_for_async
                .get(&format!("http://{pod_b_ip}:8092/smol"))
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.bytes().await.unwrap(), Bytes::from_static(b"pod-b"));
        })
        .unwrap();
        smol_client.shutdown();
        let _ = done_tx.send(());
    });
    done_rx.await.unwrap();
    smol_hook.assert_balanced();

    let client_for_shutdown = client.clone();
    tokio::task::spawn_blocking(move || client_for_shutdown.shutdown())
        .await
        .unwrap();
    drop(client);
    task_a.abort();
    task_b.abort();
    tokio::task::spawn_blocking(move || {
        worker_a.shutdown();
        worker_b.shutdown();
    })
    .await
    .unwrap();
    for hook in &client_hooks {
        hook.assert_balanced();
    }
    hook_a.assert_balanced();
    hook_b.assert_balanced();
}

#[derive(Default)]
struct RangeServerRecorder {
    hits_by_client_ip: Mutex<HashMap<Ipv4Addr, usize>>,
    truncated_shard_ip: Mutex<Option<Ipv4Addr>>,
    retry_ips_for_truncated: Mutex<Vec<Ipv4Addr>>,
}

impl RangeServerRecorder {
    fn record_hit(&self, ip: Ipv4Addr) {
        *self.hits_by_client_ip.lock().entry(ip).or_insert(0) += 1;
    }

    fn hits_for(&self, ip: Ipv4Addr) -> usize {
        self.hits_by_client_ip.lock().get(&ip).copied().unwrap_or(0)
    }

    fn total_hits(&self) -> usize {
        self.hits_by_client_ip.lock().values().sum()
    }

    fn snapshot_hits(&self) -> HashMap<Ipv4Addr, usize> {
        self.hits_by_client_ip.lock().clone()
    }

    fn record_truncated(&self, ip: Ipv4Addr) {
        *self.truncated_shard_ip.lock() = Some(ip);
    }

    fn record_truncated_offset_hit(&self, ip: Ipv4Addr) {
        self.retry_ips_for_truncated.lock().push(ip);
    }

    fn truncated_offset_ips(&self) -> Vec<Ipv4Addr> {
        self.retry_ips_for_truncated.lock().clone()
    }
}

struct RangeServerConfig {
    payload: Arc<Vec<u8>>,
    slow_client_ip: Option<Ipv4Addr>,
    slow_delay: Duration,
    all_clients_delay: Duration,
    truncate_first_range_offset: Option<usize>,
    recorder: Arc<RangeServerRecorder>,
}

fn spawn_range_http1_server(listener: DpdkTcpListener, cfg: RangeServerConfig) -> JoinHandle<()> {
    let truncated_once = Arc::new(AtomicBool::new(false));
    let cfg = Arc::new(cfg);
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                break;
            };
            let cfg = Arc::clone(&cfg);
            let truncated = Arc::clone(&truncated_once);
            let peer_ip = *peer.ip();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let cfg = Arc::clone(&cfg);
                    let truncated = Arc::clone(&truncated);
                    async move {
                        if req.method() == Method::HEAD {
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header(header::ACCEPT_RANGES, "bytes")
                                .header(header::CONTENT_LENGTH, cfg.payload.len().to_string())
                                .header(header::ETAG, "\"dpdk-ws-v1\"")
                                .body(Full::new(Bytes::new()))
                                .unwrap();
                            return Ok::<_, Infallible>(resp);
                        }

                        cfg.recorder.record_hit(peer_ip);

                        if !cfg.all_clients_delay.is_zero() {
                            tokio::time::sleep(cfg.all_clients_delay).await;
                        }
                        if cfg.slow_client_ip == Some(peer_ip) && !cfg.slow_delay.is_zero() {
                            tokio::time::sleep(cfg.slow_delay).await;
                        }

                        if let Some(range_hdr) = req
                            .headers()
                            .get(header::RANGE)
                            .and_then(|v| v.to_str().ok())
                            && let Some(spec) = range_hdr.strip_prefix("bytes=")
                            && let Some((s, e)) = spec.split_once('-')
                            && let (Ok(first), Ok(last)) = (s.parse::<usize>(), e.parse::<usize>())
                            && first <= last
                            && last < cfg.payload.len()
                        {
                            let slice = &cfg.payload[first..=last];
                            let expected_len = slice.len();
                            if cfg.truncate_first_range_offset == Some(first) {
                                cfg.recorder.record_truncated_offset_hit(peer_ip);
                                if !truncated.swap(true, Ordering::SeqCst) {
                                    cfg.recorder.record_truncated(peer_ip);
                                    // Advertise full Content-Length but deliver a short body so hyper
                                    // surfaces a mid-body unexpected EOF error on the client shard.
                                    let short = Bytes::copy_from_slice(&slice[..expected_len / 2]);
                                    let resp = Response::builder()
                                        .status(StatusCode::PARTIAL_CONTENT)
                                        .header(
                                            header::CONTENT_RANGE,
                                            format!("bytes {first}-{last}/{}", cfg.payload.len()),
                                        )
                                        .header(header::CONTENT_LENGTH, expected_len.to_string())
                                        .header(header::ETAG, "\"dpdk-ws-v1\"")
                                        .header(header::CONNECTION, "close")
                                        .body(Full::new(short))
                                        .unwrap();
                                    return Ok(resp);
                                }
                            }

                            let resp = Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(
                                    header::CONTENT_RANGE,
                                    format!("bytes {first}-{last}/{}", cfg.payload.len()),
                                )
                                .header(header::CONTENT_LENGTH, expected_len.to_string())
                                .header(header::ETAG, "\"dpdk-ws-v1\"")
                                .body(Full::new(Bytes::copy_from_slice(slice)))
                                .unwrap();
                            return Ok(resp);
                        }

                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, cfg.payload.len().to_string())
                            .header(header::ETAG, "\"dpdk-ws-v1\"")
                            .body(Full::new(Bytes::copy_from_slice(&cfg.payload)))
                            .unwrap();
                        Ok(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(PollHyperIo(stream), svc)
                    .await;
            });
        }
    })
}

#[derive(Default)]
struct UploadServerRecorder {
    chunks: Mutex<HashMap<usize, Vec<u8>>>,
    attempts_by_chunk: Mutex<HashMap<usize, Vec<usize>>>,
}

impl UploadServerRecorder {
    fn insert_chunk(&self, idx: usize, data: Vec<u8>) {
        self.chunks.lock().insert(idx, data);
    }

    fn record_chunk_attempt(&self, chunk_idx: usize, shard_idx: usize) {
        self.attempts_by_chunk
            .lock()
            .entry(chunk_idx)
            .or_default()
            .push(shard_idx);
    }

    fn attempts_for_chunk(&self, chunk_idx: usize) -> Vec<usize> {
        self.attempts_by_chunk
            .lock()
            .get(&chunk_idx)
            .cloned()
            .unwrap_or_default()
    }

    fn reassemble(&self, count: usize, capacity: usize) -> Vec<u8> {
        let map = self.chunks.lock();
        let mut out = Vec::with_capacity(capacity);
        for idx in 0..count {
            out.extend_from_slice(map.get(&idx).unwrap());
        }
        out
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dpdk_client_chunk_download_work_steals_around_slow_shard_and_recovers_mid_body_error() {
    let sim = SimNetwork::new(LinkProfile::default().with_offloads(tso_offloads()));
    let srv_ip = Ipv4Addr::new(10, 78, 0, 80);
    let srv_mac = MacAddr([0x02, 0x78, 0x00, 0x00, 0x00, 0x80]);
    let srv_hook = Arc::new(TrackingFlowHook::default());
    let srv_worker = DpdkWorker::spawn(
        "dpdk-ws-dl-server".to_owned(),
        sim.attach_port(srv_mac, Arc::new(AtomicWaker::new())),
        NetConfig::new(srv_ip, 24, srv_ip),
        Box::new(Arc::clone(&srv_hook)),
        fast_adaptive(),
        None,
    )
    .unwrap();

    let payload: Vec<u8> = (0usize..(512 * 1024))
        .map(|i| ((i.wrapping_mul(131) ^ (i >> 7)) & 0xFF) as u8)
        .collect();
    let payload_arc = Arc::new(payload.clone());

    let shard_ips: Vec<Ipv4Addr> = (0..4u8).map(|i| Ipv4Addr::new(10, 78, 0, 81 + i)).collect();
    let mut client_workers = Vec::with_capacity(4);
    let mut client_hooks = Vec::with_capacity(4);
    for (idx, &ip) in shard_ips.iter().enumerate() {
        let hook = Arc::new(TrackingFlowHook::default());
        let mac = MacAddr([0x02, 0x78, 0x00, 0x00, 0x00, 0x81 + idx as u8]);
        let worker = DpdkWorker::spawn(
            format!("dpdk-ws-dl-client-{idx}"),
            sim.attach_port(mac, Arc::new(AtomicWaker::new())),
            NetConfig::new(ip, 24, ip),
            Box::new(Arc::clone(&hook)),
            fast_adaptive(),
            None,
        )
        .unwrap();
        client_hooks.push(hook);
        client_workers.push(worker);
    }

    let client: TokioDpdkClient =
        DpdkClientBuilder::from_workers(client_workers, TokioTcpConnector)
            .dpdk_cidrs(vec![
                Ipv4Cidr::new(Ipv4Addr::new(10, 78, 0, 0), 24).unwrap(),
            ])
            .ecmp_rehash(EcmpRehashConfig::default().with_enabled(false))
            .configure_engine(|b| b.timeout(Duration::from_secs(10)))
            .build()
            .unwrap();

    // 1. Work-stealing around slow shard 0: 16 chunks of 32 KiB across 4 shards.
    let rec_slow = Arc::new(RangeServerRecorder::default());
    let listener_slow = srv_worker.handle().listen_tcp(Some(8101)).unwrap();
    let srv_task_slow = spawn_range_http1_server(
        listener_slow,
        RangeServerConfig {
            payload: Arc::clone(&payload_arc),
            slow_client_ip: Some(shard_ips[0]),
            slow_delay: Duration::from_millis(120),
            all_clients_delay: Duration::ZERO,
            truncate_first_range_offset: None,
            recorder: Arc::clone(&rec_slow),
        },
    );

    let dl = client
        .chunk_download(&format!("http://{srv_ip}:8101/object.bin"))
        .chunk_bytes(32 * 1024)
        .download()
        .await
        .unwrap();
    assert_eq!(dl.total_size, payload.len() as u64);
    assert_eq!(dl.data.as_ref(), payload.as_slice());

    let slow_hits = rec_slow.hits_for(shard_ips[0]);
    let fast_hits: usize = shard_ips[1..].iter().map(|&ip| rec_slow.hits_for(ip)).sum();
    assert_eq!(slow_hits + fast_hits, 16);
    assert!(
        fast_hits >= 12 && slow_hits <= 4,
        "fast shards must dynamically steal most chunks around slow shard 0 (slow={slow_hits}, fast={fast_hits}, counts={:?})",
        rec_slow.snapshot_hits()
    );
    let st = client.stats();
    assert_eq!(st.total_in_flight, 0);
    assert!(st.total_dpdk_connects >= 4);
    assert_eq!(st.total_kernel_connects, 0);

    // 2. Mid-body truncation on chunk #1 (offset 64 KiB) recovers via retry onto a healthy shard.
    let rec_retry = Arc::new(RangeServerRecorder::default());
    let listener_retry = srv_worker.handle().listen_tcp(Some(8102)).unwrap();
    let srv_task_retry = spawn_range_http1_server(
        listener_retry,
        RangeServerConfig {
            payload: Arc::clone(&payload_arc),
            slow_client_ip: None,
            slow_delay: Duration::ZERO,
            all_clients_delay: Duration::ZERO,
            truncate_first_range_offset: Some(64 * 1024),
            recorder: Arc::clone(&rec_retry),
        },
    );

    let dl_retry = client
        .chunk_download(&format!("http://{srv_ip}:8102/retry.bin"))
        .chunk_bytes(64 * 1024)
        .retry(
            RetryConfig::default()
                .max_retries(2)
                .initial_backoff(Duration::from_millis(5)),
        )
        .download()
        .await
        .unwrap();
    assert_eq!(dl_retry.total_size, payload.len() as u64);
    assert_eq!(dl_retry.data.as_ref(), payload.as_slice());
    assert_eq!(
        rec_retry.total_hits(),
        9,
        "expected 8 range chunks + 1 retry after mid-body truncation"
    );
    let truncated_attempts = rec_retry.truncated_offset_ips();
    assert_eq!(truncated_attempts.len(), 2);
    assert_eq!(client.stats().total_in_flight, 0);

    // 3. Synchronous cancellation mid-download genuinely interrupts in-flight chunks and releases
    //    every checked-out shard lease immediately.
    let rec_cancel = Arc::new(RangeServerRecorder::default());
    let listener_cancel = srv_worker.handle().listen_tcp(Some(8103)).unwrap();
    let srv_task_cancel = spawn_range_http1_server(
        listener_cancel,
        RangeServerConfig {
            payload: Arc::clone(&payload_arc),
            slow_client_ip: None,
            slow_delay: Duration::ZERO,
            all_clients_delay: Duration::from_millis(250),
            truncate_first_range_offset: None,
            recorder: Arc::clone(&rec_cancel),
        },
    );
    let cancel_fut = client
        .chunk_download(&format!("http://{srv_ip}:8103/slow.bin"))
        .chunk_bytes(32 * 1024)
        .download();
    let timed = tokio::time::timeout(Duration::from_millis(40), cancel_fut).await;
    assert!(
        timed.is_err(),
        "cancellation test must interrupt the slow download mid-flight"
    );
    assert_eq!(client.stats().total_in_flight, 0);

    // 4. Multi-core `download_chunks()` and `download_to_sink()` fan out across healthy shards,
    //    preserve ordered offsets, and release leases promptly on cancellation.
    let chunked = client
        .chunk_download(&format!("http://{srv_ip}:8101/object.bin"))
        .chunk_bytes(32 * 1024)
        .download_chunks()
        .await
        .unwrap();
    assert_eq!(chunked.total_size, payload.len() as u64);
    assert_eq!(chunked.chunks.len(), 16);
    let mut assembled_chunks = Vec::with_capacity(payload.len());
    let mut expected_off = 0u64;
    for ch in &chunked.chunks {
        assert_eq!(ch.offset, expected_off);
        expected_off += ch.data.len() as u64;
        assembled_chunks.extend_from_slice(&ch.data);
    }
    assert_eq!(assembled_chunks, payload);
    assert_eq!(client.stats().total_in_flight, 0);

    let sink = Arc::new(TestBufSink::default());
    let sink_written = client
        .chunk_download(&format!("http://{srv_ip}:8101/object.bin"))
        .chunk_bytes(32 * 1024)
        .download_to_sink(Arc::clone(&sink))
        .await
        .unwrap();
    assert_eq!(sink_written, payload.len() as u64);
    assert_eq!(*sink.0.lock(), payload);
    assert_eq!(client.stats().total_in_flight, 0);

    // Dropping a spawned `download_to_sink` future signals TaskGroup and releases all leases.
    let cancel_sink = Arc::new(TestBufSink::default());
    let cancel_sink_fut = client
        .chunk_download(&format!("http://{srv_ip}:8103/slow.bin"))
        .chunk_bytes(32 * 1024)
        .download_to_sink(cancel_sink);
    let timed_sink = tokio::time::timeout(Duration::from_millis(40), cancel_sink_fut).await;
    assert!(
        timed_sink.is_err(),
        "cancellation must interrupt spawned download_to_sink mid-flight"
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while client.stats().total_in_flight > 0 {
        assert!(
            Instant::now() < deadline,
            "spawned download_to_sink leaked shard leases after drop: {}",
            client.stats().total_in_flight
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let client_for_shutdown = client.clone();
    tokio::task::spawn_blocking(move || client_for_shutdown.shutdown())
        .await
        .unwrap();
    drop(client);
    srv_task_slow.abort();
    srv_task_retry.abort();
    srv_task_cancel.abort();
    tokio::task::spawn_blocking(move || srv_worker.shutdown())
        .await
        .unwrap();
    for hook in &client_hooks {
        hook.assert_balanced();
    }
    srv_hook.assert_balanced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dpdk_client_work_stealing_parallel_upload_with_retry_failover_and_smol_parity() {
    let sim = SimNetwork::new(LinkProfile::default().with_offloads(tso_offloads()));
    let srv_ip = Ipv4Addr::new(10, 78, 0, 90);
    let srv_mac = MacAddr([0x02, 0x78, 0x00, 0x00, 0x00, 0x90]);
    let srv_hook = Arc::new(TrackingFlowHook::default());
    let srv_worker = DpdkWorker::spawn(
        "dpdk-ws-up-server".to_owned(),
        sim.attach_port(srv_mac, Arc::new(AtomicWaker::new())),
        NetConfig::new(srv_ip, 24, srv_ip),
        Box::new(Arc::clone(&srv_hook)),
        fast_adaptive(),
        None,
    )
    .unwrap();

    let upload_rec = Arc::new(UploadServerRecorder::default());
    let failed_chunk3_once = Arc::new(AtomicBool::new(false));
    let listener = srv_worker.handle().listen_tcp(Some(8105)).unwrap();
    let srv_rec = Arc::clone(&upload_rec);
    let srv_fail3 = Arc::clone(&failed_chunk3_once);
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let rec = Arc::clone(&srv_rec);
            let fail3 = Arc::clone(&srv_fail3);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let rec = Arc::clone(&rec);
                    let fail3 = Arc::clone(&fail3);
                    async move {
                        let idx: usize = req
                            .uri()
                            .path()
                            .strip_prefix("/chunk/")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(usize::MAX);
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        if idx == 3 && !fail3.swap(true, Ordering::SeqCst) {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                    .body(Full::new(Bytes::from_static(b"retry")))
                                    .unwrap(),
                            );
                        }
                        rec.insert_chunk(idx, body.to_vec());
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(format!("chunk-{idx}-ok"))))
                            .unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(PollHyperIo(stream), svc)
                    .await;
            });
        }
    });

    // Also host a range object on port 8106 for SmolRuntime chunk_download verification.
    let smol_dl_payload: Vec<u8> = (0usize..(64 * 1024))
        .map(|i| ((i.wrapping_mul(29) ^ (i >> 4)) & 0xFF) as u8)
        .collect();
    let smol_dl_rec = Arc::new(RangeServerRecorder::default());
    let listener_smol_dl = srv_worker.handle().listen_tcp(Some(8106)).unwrap();
    let srv_task_smol_dl = spawn_range_http1_server(
        listener_smol_dl,
        RangeServerConfig {
            payload: Arc::new(smol_dl_payload.clone()),
            slow_client_ip: None,
            slow_delay: Duration::ZERO,
            all_clients_delay: Duration::ZERO,
            truncate_first_range_offset: None,
            recorder: Arc::clone(&smol_dl_rec),
        },
    );

    let mut client_workers = Vec::with_capacity(4);
    let mut client_hooks = Vec::with_capacity(4);
    for idx in 0..4u8 {
        let ip = Ipv4Addr::new(10, 78, 0, 91 + idx);
        let mac = MacAddr([0x02, 0x78, 0x00, 0x00, 0x00, 0x91 + idx]);
        let hook = Arc::new(TrackingFlowHook::default());
        let worker = DpdkWorker::spawn(
            format!("dpdk-ws-up-client-{idx}"),
            sim.attach_port(mac, Arc::new(AtomicWaker::new())),
            NetConfig::new(ip, 24, ip),
            Box::new(Arc::clone(&hook)),
            fast_adaptive(),
            None,
        )
        .unwrap();
        client_hooks.push(hook);
        client_workers.push(worker);
    }

    let client: TokioDpdkClient =
        DpdkClientBuilder::from_workers(client_workers, TokioTcpConnector)
            .dpdk_cidrs(vec![
                Ipv4Cidr::new(Ipv4Addr::new(10, 78, 0, 0), 24).unwrap(),
            ])
            .ecmp_rehash(EcmpRehashConfig::default().with_enabled(false))
            .configure_engine(|b| b.timeout(Duration::from_secs(10)))
            .build()
            .unwrap();

    let payload = Bytes::from(
        (0usize..(256 * 1024))
            .map(|i| ((i.wrapping_mul(73) ^ (i >> 3)) & 0xFF) as u8)
            .collect::<Vec<u8>>(),
    );
    let chunk_iter = split_bytes_chunks(payload.clone(), 16 * 1024).unwrap();
    assert_eq!(chunk_iter.len(), 16);

    let rec_for_op = Arc::clone(&upload_rec);
    let url_base = format!("http://{srv_ip}:8105/chunk");

    let replies = client
        .work_stealing(chunk_iter)
        .run_with_retry(
            WorkStealingRetry::default()
                .with_max_retries(2)
                .with_initial_backoff(Duration::from_millis(5)),
            |status_or_err: &String| status_or_err == "503",
            move |shard, chunk| {
                let url = format!("{url_base}/{}", chunk.index);
                let rec = Arc::clone(&rec_for_op);
                async move {
                    let shard_idx = shard.shard_index();
                    rec.record_chunk_attempt(chunk.index, shard_idx);
                    let resp = shard
                        .post(&url)
                        .map_err(|e| e.to_string())?
                        .body(chunk.data)
                        .send()
                        .await
                        .map_err(|e| e.to_string())?;
                    if resp.status() == StatusCode::SERVICE_UNAVAILABLE {
                        return Err("503".to_owned());
                    }
                    if resp.status() != StatusCode::OK {
                        return Err(format!("status {}", resp.status()));
                    }
                    let text = resp.text().await.map_err(|e| e.to_string())?;
                    Ok((chunk.index, shard_idx, text))
                }
            },
        )
        .await
        .unwrap();

    assert_eq!(replies.len(), 16);
    for (idx, (got_idx, _shard, text)) in replies.iter().enumerate() {
        assert_eq!(*got_idx, idx, "results must preserve original chunk order");
        assert_eq!(text, &format!("chunk-{idx}-ok"));
    }

    // Verify chunk 3 retried on a different shard index than the one that observed 503.
    let attempts3 = upload_rec.attempts_for_chunk(3);
    assert_eq!(attempts3.len(), 2, "chunk 3 must fail once and retry once");
    assert_ne!(
        attempts3[0], attempts3[1],
        "retry must steer away from the shard that failed (attempts={attempts3:?})"
    );

    // Verify server reassembled the entire 256 KiB payload byte-for-byte.
    let reassembled = upload_rec.reassemble(16, payload.len());
    assert_eq!(reassembled.as_slice(), payload.as_ref());
    assert_eq!(client.stats().total_in_flight, 0);

    // Verify retry backoff on item 0 does not stall concurrent completion of peer items.
    let item0_failed = Arc::new(AtomicBool::new(false));
    let peers_finished_before_retry = Arc::new(AtomicUsize::new(0));
    let peers_seen_on_retry = Arc::new(AtomicUsize::new(0));
    let backoff_out = client
        .work_stealing(0..6usize)
        .concurrency(4)
        .run_with_retry(
            WorkStealingRetry::default()
                .with_max_retries(1)
                .with_initial_backoff(Duration::from_millis(80)),
            |e: &&'static str| *e == "backoff-me",
            {
                let item0_failed = Arc::clone(&item0_failed);
                let peers_finished = Arc::clone(&peers_finished_before_retry);
                let peers_seen = Arc::clone(&peers_seen_on_retry);
                move |_shard, idx| {
                    let item0_failed = Arc::clone(&item0_failed);
                    let peers_finished = Arc::clone(&peers_finished);
                    let peers_seen = Arc::clone(&peers_seen);
                    async move {
                        if idx == 0 {
                            if !item0_failed.swap(true, Ordering::SeqCst) {
                                return Err("backoff-me");
                            }
                            peers_seen
                                .store(peers_finished.load(Ordering::SeqCst), Ordering::SeqCst);
                            return Ok(idx);
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        peers_finished.fetch_add(1, Ordering::SeqCst);
                        Ok(idx)
                    }
                }
            },
        )
        .await
        .unwrap();
    assert_eq!(backoff_out, vec![0, 1, 2, 3, 4, 5]);
    assert_eq!(
        peers_seen_on_retry.load(Ordering::SeqCst),
        5,
        "all 5 peer items must finish while item 0 sleeps in retry backoff"
    );
    assert_eq!(client.stats().total_in_flight, 0);

    // Verify fatal error cancels remaining items and releases every shard lease.
    let err = client
        .work_stealing(0..8usize)
        .run(|_shard, idx| async move {
            if idx == 1 {
                return Err("fatal-item-error");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            Ok(idx)
        })
        .await
        .unwrap_err();
    assert_eq!(err.item_index(), Some(1));
    assert_eq!(err.into_item_error(), Some("fatal-item-error"));
    assert_eq!(client.stats().total_in_flight, 0);

    // Verify dropping an in-flight work_stealing future synchronously releases all leases.
    let cancelled = tokio::time::timeout(
        Duration::from_millis(20),
        client
            .work_stealing(0..8usize)
            .run(|_shard, idx| async move {
                tokio::time::sleep(Duration::from_millis(250)).await;
                Ok::<usize, &'static str>(idx)
            }),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "future drop must cancel in-flight tasks"
    );
    assert_eq!(client.stats().total_in_flight, 0);

    // Verify zero concurrency is rejected cleanly before checkout on both `run` and `run_with_retry`.
    let zero_err = client
        .work_stealing(0..2usize)
        .concurrency(0)
        .run(|_shard, idx| async move { Ok::<usize, &'static str>(idx) })
        .await
        .unwrap_err();
    assert!(matches!(
        zero_err,
        WorkStealingError::ZeroLimit {
            field: "concurrency"
        }
    ));
    let zero_retry_err = client
        .work_stealing(0..2usize)
        .concurrency(0)
        .run_with_retry(
            WorkStealingRetry::default(),
            |_: &&'static str| true,
            |_shard, idx| async move { Ok::<usize, &'static str>(idx) },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        zero_retry_err,
        WorkStealingError::ZeroLimit {
            field: "concurrency"
        }
    ));

    // Verify empty input returns `Ok(vec![])` without checking out any shard.
    let empty_run = client
        .work_stealing(std::iter::empty::<usize>())
        .run(|_shard, idx| async move { Ok::<usize, &'static str>(idx) })
        .await
        .unwrap();
    assert!(empty_run.is_empty());
    let empty_retry = client
        .work_stealing(std::iter::empty::<usize>())
        .run_with_retry(
            WorkStealingRetry::default(),
            |_: &&'static str| true,
            |_shard, idx| async move { Ok::<usize, &'static str>(idx) },
        )
        .await
        .unwrap();
    assert!(empty_retry.is_empty());

    // Verify retry exhaustion reports `attempts == max_retries + 1` and releases all leases.
    let exhaust_err = client
        .work_stealing(0..4usize)
        .concurrency(4)
        .run_with_retry(
            WorkStealingRetry::default()
                .with_max_retries(2)
                .with_initial_backoff(Duration::from_millis(2)),
            |e: &&'static str| *e == "always-retryable",
            |_shard, idx| async move {
                if idx == 2 {
                    return Err("always-retryable");
                }
                Ok(idx)
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        exhaust_err,
        WorkStealingError::Item {
            index: 2,
            attempts: 3,
            source: "always-retryable",
        }
    ));
    assert_eq!(client.stats().total_in_flight, 0);

    // Verify non-retryable error stops at `attempts == 1` even when `max_retries > 0`.
    let non_retry_err = client
        .work_stealing(0..4usize)
        .concurrency(4)
        .run_with_retry(
            WorkStealingRetry::default()
                .with_max_retries(3)
                .with_initial_backoff(Duration::from_millis(5)),
            |e: &&'static str| *e == "transient-only",
            |_shard, idx| async move {
                if idx == 1 {
                    return Err("permanent-400");
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
                Ok(idx)
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        non_retry_err,
        WorkStealingError::Item {
            index: 1,
            attempts: 1,
            source: "permanent-400",
        }
    ));
    assert_eq!(client.stats().total_in_flight, 0);

    // Verify `WorkStealingRetry::no_retry()` executes a single attempt with no retries.
    let no_retry_err = client
        .work_stealing(0..2usize)
        .run_with_retry(
            WorkStealingRetry::no_retry(),
            |_: &&'static str| true,
            |_shard, idx| async move {
                if idx == 0 {
                    return Err("single-shot");
                }
                Ok(idx)
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        no_retry_err,
        WorkStealingError::Item {
            index: 0,
            attempts: 1,
            source: "single-shot",
        }
    ));
    assert_eq!(client.stats().total_in_flight, 0);

    // Verify zero-backoff immediate retry path (`delay.is_zero()`) succeeds without sleeping.
    let zero_backoff_failed = Arc::new(AtomicBool::new(false));
    let zero_backoff_out = client
        .work_stealing(0..4usize)
        .run_with_retry(
            WorkStealingRetry::default()
                .with_max_retries(1)
                .with_initial_backoff(Duration::ZERO),
            |e: &&'static str| *e == "retry-now",
            {
                let failed = Arc::clone(&zero_backoff_failed);
                move |_shard, idx| {
                    let failed = Arc::clone(&failed);
                    async move {
                        if idx == 3 && !failed.swap(true, Ordering::SeqCst) {
                            return Err("retry-now");
                        }
                        Ok(idx)
                    }
                }
            },
        )
        .await
        .unwrap();
    assert_eq!(zero_backoff_out, vec![0, 1, 2, 3]);
    assert_eq!(client.stats().total_in_flight, 0);

    // Verify `work_stealing` (`run_with_retry`) + `chunk_download` on `SmolRuntime` with zero
    // ambient Tokio runtime.
    let smol_hook = Arc::new(TrackingFlowHook::default());
    let smol_ip = Ipv4Addr::new(10, 78, 0, 96);
    let smol_mac = MacAddr([0x02, 0x78, 0x00, 0x00, 0x00, 0x96]);
    let smol_worker = DpdkWorker::spawn(
        "dpdk-ws-smol".to_owned(),
        sim.attach_port(smol_mac, Arc::new(AtomicWaker::new())),
        NetConfig::new(smol_ip, 24, smol_ip),
        Box::new(Arc::clone(&smol_hook)),
        fast_adaptive(),
        None,
    )
    .unwrap();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let expected_smol_dl = smol_dl_payload.clone();
    std::thread::spawn(move || {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "smol work-stealing test must run without ambient Tokio runtime"
        );
        let smol_client: DpdkClient<SmolRuntime, SmolTcpConnector> =
            DpdkClientBuilder::from_workers(vec![smol_worker], SmolTcpConnector)
                .dpdk_cidrs(vec![
                    Ipv4Cidr::new(Ipv4Addr::new(10, 78, 0, 0), 24).unwrap(),
                ])
                .configure_engine(|b| b.timeout(Duration::from_secs(5)))
                .build()
                .unwrap();
        let client_async = smol_client.clone();
        SmolRuntime::block_on(async move {
            let parts = split_bytes_chunks(Bytes::from(vec![0xABu8; 32 * 1024]), 8 * 1024).unwrap();
            let smol_fail_once = Arc::new(AtomicBool::new(false));
            let out = client_async
                .work_stealing(parts)
                .run_with_retry(
                    WorkStealingRetry::default()
                        .with_max_retries(1)
                        .with_initial_backoff(Duration::from_millis(5)),
                    |e: &String| e == "transient",
                    move |shard, chunk| {
                        let fail_once = Arc::clone(&smol_fail_once);
                        async move {
                            if chunk.index == 1 && !fail_once.swap(true, Ordering::SeqCst) {
                                return Err("transient".to_owned());
                            }
                            let resp = shard
                                .post(&format!("http://{srv_ip}:8105/chunk/{}", 100 + chunk.index))
                                .map_err(|e| e.to_string())?
                                .body(chunk.data)
                                .send()
                                .await
                                .map_err(|e| e.to_string())?;
                            assert_eq!(resp.status(), StatusCode::OK);
                            resp.text().await.map_err(|e| e.to_string())
                        }
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                out,
                vec![
                    "chunk-100-ok",
                    "chunk-101-ok",
                    "chunk-102-ok",
                    "chunk-103-ok"
                ]
            );

            let dl = client_async
                .chunk_download(&format!("http://{srv_ip}:8106/smol.bin"))
                .chunks(4)
                .download()
                .await
                .unwrap();
            assert_eq!(dl.total_size, expected_smol_dl.len() as u64);
            assert_eq!(dl.data.as_ref(), expected_smol_dl.as_slice());
            assert_eq!(client_async.stats().total_in_flight, 0);

            let dl_chunks = client_async
                .chunk_download(&format!("http://{srv_ip}:8106/smol.bin"))
                .chunks(4)
                .download_chunks()
                .await
                .unwrap();
            assert_eq!(dl_chunks.total_size, expected_smol_dl.len() as u64);
            assert_eq!(dl_chunks.chunks.len(), 4);
            let mut reassembled = Vec::with_capacity(expected_smol_dl.len());
            let mut cursor = 0u64;
            for ch in &dl_chunks.chunks {
                assert_eq!(ch.offset, cursor);
                cursor += ch.data.len() as u64;
                reassembled.extend_from_slice(&ch.data);
            }
            assert_eq!(reassembled, expected_smol_dl);
            assert_eq!(client_async.stats().total_in_flight, 0);

            let smol_sink = Arc::new(TestBufSink::default());
            let dl_sink_len = client_async
                .chunk_download(&format!("http://{srv_ip}:8106/smol.bin"))
                .chunks(4)
                .download_to_sink(Arc::clone(&smol_sink))
                .await
                .unwrap();
            assert_eq!(dl_sink_len, expected_smol_dl.len() as u64);
            assert_eq!(*smol_sink.0.lock(), expected_smol_dl);
            assert_eq!(client_async.stats().total_in_flight, 0);
        })
        .unwrap();
        smol_client.shutdown();
        let _ = done_tx.send(());
    });
    done_rx.await.unwrap();
    smol_hook.assert_balanced();

    let client_for_shutdown = client.clone();
    tokio::task::spawn_blocking(move || client_for_shutdown.shutdown())
        .await
        .unwrap();
    // Verify checkout failure after shutdown surfaces as `WorkStealingError::Checkout`.
    let shutdown_err = client
        .work_stealing(0..2usize)
        .run(|_shard, idx| async move { Ok::<usize, &'static str>(idx) })
        .await
        .unwrap_err();
    assert!(matches!(
        shutdown_err,
        WorkStealingError::Checkout(AioductDpdkError::WorkerStopped)
    ));
    drop(client);
    srv_task.abort();
    srv_task_smol_dl.abort();
    tokio::task::spawn_blocking(move || srv_worker.shutdown())
        .await
        .unwrap();
    for hook in &client_hooks {
        hook.assert_balanced();
    }
    srv_hook.assert_balanced();
}
