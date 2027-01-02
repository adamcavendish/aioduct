//! End-to-end integration tests for dynamic service discovery (`DpdkEndpointDirectory`),
//! graceful rolling-deploy connection draining, passive isolation, dual-path DPDK/kernel
//! routing across HTTP/1.1, HTTP/2, and HTTP/3, link/discovery jitter resilience, and
//! multi-runtime (`tokio`, `smol`, `compio`) isolation.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use aioduct::observer::{
    EndpointEvent, EndpointEventKind, Interest, NoopConnectionObservation, NoopObserver,
    NoopRequestObservation, Observer, RequestInfo, TransportKind,
};
use aioduct::runtime::compio_rt::TcpConnector as CompioTcpConnector;
use aioduct::runtime::smol_rt::TcpConnector as SmolTcpConnector;
use aioduct::runtime::tokio_rt::{TcpConnector as TokioTcpConnector, TokioRuntime};
use aioduct::runtime::{CompioRuntime, SmolRuntime};
use aioduct::tls::RustlsConnector;
use aioduct::{
    AddressFamily, AioductError, ClientSideLoadBalancingConfig, EndpointAnswer, EndpointFamilies,
    EndpointOutcome, EndpointPlan, EndpointQuery, EndpointScope, EndpointSelection, EndpointView,
    Http3Config, Http3Mode, HttpEngine, IoError, LocalMode, NoEndpointsReason, RequestBuilderExt,
    Resolve, ResolvePlan, ResolveRequest, RuntimeCompletion, SendMode, StaticResolver,
};
use aioduct_dpdk::{
    AioductDpdkError, DpdkClientBuilder, DpdkEndpoint, DpdkEndpointDirectory, DpdkTcpListener,
    DpdkWorker, EcmpRehashConfig, FlowHook, HybridH3SocketFactory, HybridTcpConnector, Ipv4Cidr,
    NoopFlowHook, PollMode,
};
use aioduct_dpdk_net::{LinkProfile, MacAddr, NetConfig, SimNetwork, TcpTuple};
use atomic_waker::AtomicWaker;
use bytes::{Buf, Bytes};
use futures_util::stream;
use http::{Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use parking_lot::Mutex;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

mod common;
use common::h3_server::DpdkH3ServerEndpoint;

fn root_error(mut err: &AioductError) -> &AioductError {
    while let AioductError::Context { source, .. } = err {
        err = source;
    }
    err
}

fn fast_adaptive() -> PollMode {
    PollMode::Adaptive {
        idle_spins: 32,
        idle_sleep: Duration::from_micros(100),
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

#[derive(Default)]
struct TrackingFlowHook {
    udp_bound: Mutex<Vec<u16>>,
    udp_released: Mutex<Vec<u16>>,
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

        let mut bound: Vec<_> = self
            .tcp_conns_bound
            .lock()
            .iter()
            .map(|t| (t.local_port, t.remote))
            .collect();
        let mut released: Vec<_> = self
            .tcp_conns_released
            .lock()
            .iter()
            .map(|t| (t.local_port, t.remote))
            .collect();
        bound.sort_unstable();
        released.sort_unstable();
        assert_eq!(bound, released, "TCP 4-tuple flow bind/release mismatch");
    }

    fn tcp_bound_count(&self) -> usize {
        self.tcp_conns_bound.lock().len()
    }

    fn udp_bound_count(&self) -> usize {
        self.udp_bound.lock().len()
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

    fn on_bind_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
        self.tcp_conns_bound.lock().push(tuple);
        Ok(())
    }

    fn on_release_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
        self.tcp_conns_released.lock().push(tuple);
        Ok(())
    }
}

#[derive(Clone, Default)]
struct EndpointEventRecorder {
    events: Arc<Mutex<Vec<EndpointEventKind>>>,
}

impl EndpointEventRecorder {
    fn snapshot(&self) -> Vec<EndpointEventKind> {
        self.events.lock().clone()
    }

    fn member_added_count(&self, addr: SocketAddr) -> usize {
        self.events
            .lock()
            .iter()
            .filter(|kind| matches!(kind, EndpointEventKind::MemberAdded(id) if id.address == addr))
            .count()
    }

    fn member_removed_count(&self, addr: SocketAddr) -> usize {
        self.events
            .lock()
            .iter()
            .filter(
                |kind| matches!(kind, EndpointEventKind::MemberRemoved(id) if id.address == addr),
            )
            .count()
    }

    fn has_member_added(&self, addr: SocketAddr) -> bool {
        self.member_added_count(addr) > 0
    }

    fn has_member_removed(&self, addr: SocketAddr) -> bool {
        self.member_removed_count(addr) > 0
    }

    fn has_isolated(&self, addr: SocketAddr, transport: TransportKind) -> bool {
        self.events.lock().iter().any(|kind| {
            matches!(
                kind,
                EndpointEventKind::Isolated {
                    endpoint,
                    transport: t,
                    ..
                } if endpoint.address == addr && *t == transport
            )
        })
    }

    fn has_refresh_failed(&self) -> bool {
        self.events
            .lock()
            .iter()
            .any(|kind| matches!(kind, EndpointEventKind::RefreshFailed { .. }))
    }

    fn has_refresh_recovered(&self) -> bool {
        self.events
            .lock()
            .iter()
            .any(|kind| matches!(kind, EndpointEventKind::RefreshRecovered { .. }))
    }
}

impl Observer for EndpointEventRecorder {
    type Context = ();
    type Observation = NoopRequestObservation;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
        (Interest::EMPTY, NoopRequestObservation)
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }

    fn endpoint_interest(&self) -> Interest {
        Interest::ENDPOINT_DISCOVERY
    }

    fn on_endpoint_event(&self, event: &EndpointEvent<'_>) {
        self.events.lock().push(event.kind);
    }
}

struct PodControl {
    hits: Arc<AtomicUsize>,
    slow_gate: Arc<Notify>,
    slow_entered_tx: Mutex<Option<mpsc::UnboundedSender<()>>>,
}

impl PodControl {
    fn new() -> (Arc<Self>, mpsc::UnboundedReceiver<()>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (
            Arc::new(Self {
                hits: Arc::new(AtomicUsize::new(0)),
                slow_gate: Arc::new(Notify::new()),
                slow_entered_tx: Mutex::new(Some(tx)),
            }),
            rx,
        )
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }

    fn release_slow(&self) {
        self.slow_gate.notify_waiters();
    }
}

#[derive(Clone, Copy)]
enum PodProto {
    Http1,
    H2c,
}

fn spawn_dpdk_pod(
    listener: DpdkTcpListener,
    pod_name: &'static str,
    proto: PodProto,
    control: Arc<PodControl>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let control = Arc::clone(&control);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let control = Arc::clone(&control);
                    async move {
                        let path = req.uri().path().to_owned();
                        let _ = req.into_body().collect().await;
                        control.hits.fetch_add(1, Ordering::Relaxed);
                        if path == "/slow" {
                            if let Some(tx) = control.slow_entered_tx.lock().as_ref() {
                                let _ = tx.send(());
                            }
                            control.slow_gate.notified().await;
                        }
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("x-pod", pod_name)
                            .body(Full::new(Bytes::from(format!("{pod_name}:{path}"))))
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    }
                });
                match proto {
                    PodProto::Http1 => {
                        let mut builder = hyper::server::conn::http1::Builder::new();
                        builder.keep_alive(true);
                        let _ = builder.serve_connection(PollHyperIo(stream), svc).await;
                    }
                    PodProto::H2c => {
                        let _ = hyper::server::conn::http2::Builder::new(TokioHyperExecutor)
                            .serve_connection(PollHyperIo(stream), svc)
                            .await;
                    }
                }
            });
        }
    })
}

struct PollHyperIo<T>(T);

impl<T: aioduct::io::PollRead + Unpin> hyper::rt::Read for PollHyperIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut scratch = [0u8; 16 * 1024];
        let cap = buf.remaining().min(scratch.len());
        if cap == 0 {
            return Poll::Ready(Ok(()));
        }
        match self.0.poll_read(cx, &mut scratch[..cap]) {
            Poll::Ready(Ok(aioduct::io::ReadStatus::Bytes(n))) => {
                if n == 0 || n > cap {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "PollRead returned an out-of-range byte count",
                    )));
                }
                buf.put_slice(&scratch[..n]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(aioduct::io::ReadStatus::Eof)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: aioduct::io::PollWrite + Unpin> hyper::rt::Write for PollHyperIo<T> {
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

struct TokioStreamAdapter(tokio::net::TcpStream);

impl hyper::rt::Read for TokioStreamAdapter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut scratch = [0u8; 8 * 1024];
        let cap = buf.remaining().min(scratch.len());
        let mut tbuf = tokio::io::ReadBuf::new(&mut scratch[..cap]);
        match tokio::io::AsyncRead::poll_read(Pin::new(&mut self.0), cx, &mut tbuf) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(tbuf.filled());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl hyper::rt::Write for TokioStreamAdapter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
    }
}

struct KernelHttpServer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl KernelHttpServer {
    async fn spawn(pod_name: &'static str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let hits = Arc::clone(&hits);
                        async move {
                            let path = req.uri().path().to_owned();
                            let _ = req.into_body().collect().await;
                            hits.fetch_add(1, Ordering::Relaxed);
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("x-pod", pod_name)
                                .body(Full::new(Bytes::from(format!("{pod_name}:{path}"))))
                                .unwrap();
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(TokioStreamAdapter(stream), svc)
                        .await;
                });
            }
        });
        Self { addr, hits, task }
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }
}

impl Drop for KernelHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn spawn_sim_worker(
    sim: &SimNetwork,
    name: &str,
    mac_last: u8,
    ip: Ipv4Addr,
    gw: Ipv4Addr,
    hook: Box<dyn FlowHook>,
) -> DpdkWorker {
    let dev = sim.attach_port(
        MacAddr::new([0x02, 0x80, 0x00, 0x00, 0x00, mac_last]),
        Arc::new(AtomicWaker::new()),
    );
    DpdkWorker::spawn(
        name.to_owned(),
        dev,
        NetConfig::new(ip, 24, gw),
        hook,
        fast_adaptive(),
        None,
    )
    .unwrap()
}

fn make_dpdk_h3_server_tls(hosts: Vec<String>) -> aioduct_test_server::h3::ServerConfig {
    aioduct_test_server::tls::install_crypto_provider();
    let cert = rcgen::generate_simple_self_signed(hosts).unwrap();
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

fn spawn_dpdk_h3_pod(
    endpoint: DpdkH3ServerEndpoint,
    pod_name: &'static str,
    control: Option<Arc<PodControl>>,
) -> JoinHandle<()> {
    let ep = endpoint.into_inner();
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let control = control.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let Ok(mut h3_conn) = aioduct_test_server::h3::ServerConnection::new(conn).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let control = control.clone();
                    tokio::spawn(async move {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let path = req.uri().path().to_owned();
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            while chunk.has_remaining() {
                                let n = chunk.chunk().len();
                                chunk.advance(n);
                            }
                        }
                        if let Some(ctrl) = &control {
                            ctrl.hits.fetch_add(1, Ordering::Relaxed);
                            if path == "/slow" {
                                if let Some(tx) = ctrl.slow_entered_tx.lock().as_ref() {
                                    let _ = tx.send(());
                                }
                                ctrl.slow_gate.notified().await;
                            }
                        }
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("x-pod", pod_name)
                            .body(())
                            .unwrap();
                        if stream.send_response(resp).await.is_ok() {
                            let _ = stream.send_data(Bytes::from(pod_name)).await;
                            let _ = stream.finish().await;
                        }
                    });
                }
            });
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rolling_deploy_graceful_drain_and_zero_flow_leaks_h2c() {
    let sim = SimNetwork::new(LinkProfile::default());
    let gw = Ipv4Addr::new(10, 80, 0, 1);

    let hook0 = Arc::new(TrackingFlowHook::default());
    let hook1 = Arc::new(TrackingFlowHook::default());
    let client_w0 = spawn_sim_worker(
        &sim,
        "disc-client-0",
        1,
        Ipv4Addr::new(10, 80, 0, 1),
        gw,
        Box::new(Arc::clone(&hook0)),
    );
    let client_w1 = spawn_sim_worker(
        &sim,
        "disc-client-1",
        2,
        Ipv4Addr::new(10, 80, 0, 2),
        gw,
        Box::new(Arc::clone(&hook1)),
    );
    let pod_a_worker = spawn_sim_worker(
        &sim,
        "disc-pod-a",
        10,
        Ipv4Addr::new(10, 80, 0, 10),
        gw,
        Box::new(NoopFlowHook),
    );
    let pod_b_worker = spawn_sim_worker(
        &sim,
        "disc-pod-b",
        11,
        Ipv4Addr::new(10, 80, 0, 11),
        gw,
        Box::new(NoopFlowHook),
    );

    let pod_a_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 80, 0, 10), 8080));
    let pod_b_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 80, 0, 11), 8080));

    let (pod_a_ctrl, mut pod_a_slow_rx) = PodControl::new();
    let (pod_b_ctrl, _pod_b_slow_rx) = PodControl::new();
    let pod_a_task = spawn_dpdk_pod(
        pod_a_worker.handle().listen_tcp(Some(8080)).unwrap(),
        "pod-a",
        PodProto::H2c,
        Arc::clone(&pod_a_ctrl),
    );
    let pod_b_task = spawn_dpdk_pod(
        pod_b_worker.handle().listen_tcp(Some(8080)).unwrap(),
        "pod-b",
        PodProto::H2c,
        Arc::clone(&pod_b_ctrl),
    );

    let directory = DpdkEndpointDirectory::new();
    directory
        .replace_service_with_ttl(
            "storage.default.svc",
            [DpdkEndpoint::dpdk(pod_a_addr)],
            Some(Duration::from_millis(50)),
        )
        .unwrap();

    let observer = EndpointEventRecorder::default();
    let client = DpdkClientBuilder::<TokioRuntime, _>::from_workers(
        vec![client_w0, client_w1],
        TokioTcpConnector,
    )
    .endpoint_directory(directory.clone())
    .client_side_load_balancing(
        ClientSideLoadBalancingConfig::default()
            .refresh_interval(Duration::from_millis(50))
            .min_refresh_interval(Duration::from_millis(50)),
    )
    .observer(observer.clone())
    .configure_engine(|b| b.timeout(Duration::from_secs(10)))
    .build()
    .unwrap();

    // 1. Warm up every shard explicitly against pod-a over HTTP/2 prior knowledge.
    let shard_count = client.shard_count();
    for shard_idx in 0..shard_count {
        let resp = client
            .checkout_shard(shard_idx)
            .unwrap()
            .get("http://storage.default.svc:8080/warmup")
            .unwrap()
            .version(Version::HTTP_2)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_2);
        assert_eq!(resp.bytes().await.unwrap().as_ref(), b"pod-a:/warmup");
    }
    assert_eq!(observer.member_added_count(pod_a_addr), shard_count);
    assert_eq!(pod_b_ctrl.hits(), 0);

    // 2. Start an in-flight slow request on pod-a and wait until pod-a is handling it.
    let slow_client = client.clone();
    let slow_handle = tokio::spawn(async move {
        let resp = slow_client
            .get("http://storage.default.svc:8080/slow")
            .unwrap()
            .version(Version::HTTP_2)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.bytes().await.unwrap()
    });
    tokio::time::timeout(Duration::from_secs(5), pod_a_slow_rx.recv())
        .await
        .expect("pod-a should receive /slow request")
        .expect("channel open");

    // 3. Simulate rolling deploy: replace pod-a with pod-b in the directory.
    directory
        .replace_service_with_ttl(
            "storage.default.svc",
            [DpdkEndpoint::dpdk(pod_b_addr)],
            Some(Duration::from_millis(50)),
        )
        .unwrap();

    // Wait for ALL shards to observe pod-a removal and pod-b addition so no idle shard retains a
    // stale cached view of pod-a.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while observer.member_removed_count(pod_a_addr) < shard_count
        || observer.member_added_count(pod_b_addr) < shard_count
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for all {shard_count} shards to roll: {:?}",
            observer.snapshot()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 4. While /slow is STILL in flight on pod-a, send fresh requests -> must land on pod-b.
    let pod_a_hits_before_cutover = pod_a_ctrl.hits();
    for i in 0..8 {
        let path = format!("/cutover-{i}");
        let resp = client
            .get(&format!("http://storage.default.svc:8080{path}"))
            .unwrap()
            .version(Version::HTTP_2)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.bytes().await.unwrap().as_ref(),
            format!("pod-b:{path}").as_bytes()
        );
    }
    assert_eq!(
        pod_a_ctrl.hits(),
        pod_a_hits_before_cutover,
        "withdrawn pod-a must receive zero new requests after MemberRemoved"
    );
    assert!(pod_b_ctrl.hits() >= 8);

    // 5. Release the slow in-flight request on pod-a -> must drain and finish cleanly.
    pod_a_ctrl.release_slow();
    let slow_body = tokio::time::timeout(Duration::from_secs(5), slow_handle)
        .await
        .expect("in-flight slow request should finish")
        .unwrap();
    assert_eq!(slow_body.as_ref(), b"pod-a:/slow");

    // 6. Verify single-shard ECMP re-hash rotation preserves endpoint_directory + observer + CSLB.
    client.trigger_rehash(0).unwrap();
    let post_rehash = client
        .checkout_shard(0)
        .unwrap()
        .get("http://storage.default.svc:8080/post-rehash")
        .unwrap()
        .version(Version::HTTP_2)
        .send()
        .await
        .unwrap();
    assert_eq!(post_rehash.status(), StatusCode::OK);
    assert_eq!(
        post_rehash.bytes().await.unwrap().as_ref(),
        b"pod-b:/post-rehash"
    );

    // 7. Clean teardown must release every single DPDK TCP 4-tuple flow rule cleanly, and
    //    `rotate_all_shards()` after shutdown must report `WorkerStopped`.
    let stats = client.stats();
    assert!(stats.total_dpdk_connects >= 2);
    assert_eq!(stats.total_kernel_connects, 0);

    let shutdown_client = client.clone();
    tokio::task::spawn_blocking(move || shutdown_client.shutdown())
        .await
        .unwrap();
    assert!(matches!(
        client.rotate_all_shards(),
        Err(AioductDpdkError::WorkerStopped)
    ));
    pod_a_task.abort();
    pod_b_task.abort();
    tokio::task::spawn_blocking(move || {
        pod_a_worker.shutdown();
        pod_b_worker.shutdown();
    })
    .await
    .unwrap();

    assert!(hook0.tcp_bound_count() + hook1.tcp_bound_count() >= 2);
    hook0.assert_balanced();
    hook1.assert_balanced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_dpdk_kernel_service_fallback_resolver_and_kill_switch_rotation() {
    let sim = SimNetwork::new(LinkProfile::default());
    let gw = Ipv4Addr::new(10, 81, 0, 1);

    let client_hook = Arc::new(TrackingFlowHook::default());
    let client_worker = spawn_sim_worker(
        &sim,
        "mixed-client",
        1,
        Ipv4Addr::new(10, 81, 0, 1),
        gw,
        Box::new(Arc::clone(&client_hook)),
    );
    let dpdk_pod_worker = spawn_sim_worker(
        &sim,
        "mixed-dpdk-pod",
        10,
        Ipv4Addr::new(10, 81, 0, 10),
        gw,
        Box::new(NoopFlowHook),
    );

    let dpdk_pod_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 81, 0, 10), 8080));
    let (dpdk_ctrl, mut dpdk_slow_rx) = PodControl::new();
    let dpdk_task = spawn_dpdk_pod(
        dpdk_pod_worker.handle().listen_tcp(Some(8080)).unwrap(),
        "dpdk-pod",
        PodProto::Http1,
        Arc::clone(&dpdk_ctrl),
    );

    let kernel_pod = KernelHttpServer::spawn("kernel-pod").await;
    let external_srv = KernelHttpServer::spawn("external-svc").await;

    let mut fallback = StaticResolver::new(None);
    fallback.add("external.example.com".to_owned(), vec![external_srv.addr()]);

    let directory =
        DpdkEndpointDirectory::with_cidrs_and_fallback(Vec::new(), Some(Arc::new(fallback)));
    directory
        .replace_service_with_ttl(
            "hybrid.default.svc",
            [
                DpdkEndpoint::dpdk(dpdk_pod_addr),
                DpdkEndpoint::kernel(kernel_pod.addr()),
            ],
            Some(Duration::from_millis(50)),
        )
        .unwrap();

    // Intentionally call `.configure_engine(...)` BEFORE `.endpoint_directory(...)` to verify
    // builder setter order independence.
    let client =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![client_worker], TokioTcpConnector)
            .configure_engine(|b| b.timeout(Duration::from_secs(10)))
            .endpoint_directory(directory.clone())
            .client_side_load_balancing(
                ClientSideLoadBalancingConfig::default()
                    .refresh_interval(Duration::from_millis(50))
                    .min_refresh_interval(Duration::from_millis(50)),
            )
            .ecmp_rehash(EcmpRehashConfig::default().with_enabled(false))
            .build()
            .unwrap();

    // 1. Mixed service balances across BOTH the DPDK endpoint and the kernel endpoint.
    let mut saw_dpdk = 0usize;
    let mut saw_kernel = 0usize;
    for i in 0..10 {
        let resp = client
            .get(&format!("http://hybrid.default.svc:8080/mix-{i}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let pod = resp
            .headers()
            .get("x-pod")
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_owned();
        let _ = resp.bytes().await.unwrap();
        match pod.as_str() {
            "dpdk-pod" => saw_dpdk += 1,
            "kernel-pod" => saw_kernel += 1,
            other => panic!("unexpected pod header: {other}"),
        }
    }
    assert!(saw_dpdk > 0, "expected DPDK backend hits, got 0");
    assert!(saw_kernel > 0, "expected kernel backend hits, got 0");
    assert!(kernel_pod.hits() >= 1);
    assert!(dpdk_ctrl.hits() >= 1);

    // 2. Unmanaged external host delegates cleanly to fallback StaticResolver over kernel.
    let ext_resp = client
        .get("http://external.example.com/status")
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(ext_resp.status(), StatusCode::OK);
    assert_eq!(
        ext_resp.bytes().await.unwrap().as_ref(),
        b"external-svc:/status"
    );
    assert_eq!(external_srv.hits(), 1);

    // 3. Emergency kill-switch + `rotate_all_shards()`:
    //    Hold an in-flight slow request on DPDK, then engage `set_dpdk_enabled(false)` and
    //    publish `kernel_pod.addr()` EXPLICITLY tagged as `DpdkEndpoint::dpdk(...)` so the test
    //    proves the global kill-switch itself overrides `EndpointTransport::Dpdk` onto kernel.
    directory
        .replace_service("canary.svc", [DpdkEndpoint::dpdk(dpdk_pod_addr)])
        .unwrap();
    let warm = client
        .get("http://canary.svc:8080/warm")
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(warm.bytes().await.unwrap().as_ref(), b"dpdk-pod:/warm");

    let slow_client = client.clone();
    let slow_task = tokio::spawn(async move {
        let resp = slow_client
            .get("http://canary.svc:8080/slow")
            .unwrap()
            .send()
            .await
            .unwrap();
        resp.bytes().await.unwrap()
    });
    tokio::time::timeout(Duration::from_secs(5), dpdk_slow_rx.recv())
        .await
        .expect("dpdk-pod should receive /slow")
        .expect("channel open");

    directory.set_dpdk_enabled(false);
    directory
        .replace_service("canary.svc", [DpdkEndpoint::dpdk(kernel_pod.addr())])
        .unwrap();
    let rotate_client = client.clone();
    let rotated = tokio::task::spawn_blocking(move || rotate_client.rotate_all_shards())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rotated, 1);
    assert_eq!(client.stats().total_rehashes, 1);

    // New request immediately uses the rotated engine and connects over kernel despite the
    // endpoint carrying `EndpointTransport::Dpdk`.
    let after_switch = client
        .get("http://canary.svc:8080/after-switch")
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(after_switch.status(), StatusCode::OK);
    assert_eq!(
        after_switch.bytes().await.unwrap().as_ref(),
        b"kernel-pod:/after-switch"
    );

    // In-flight DPDK request on the prior engine finishes cleanly.
    dpdk_ctrl.release_slow();
    let slow_bytes = tokio::time::timeout(Duration::from_secs(5), slow_task)
        .await
        .expect("in-flight DPDK request must drain after rotate_all_shards")
        .unwrap();
    assert_eq!(slow_bytes.as_ref(), b"dpdk-pod:/slow");

    let stats = client.stats();
    assert!(stats.total_dpdk_connects >= 1);
    assert!(stats.total_kernel_connects >= 2);

    tokio::task::spawn_blocking(move || client.shutdown())
        .await
        .unwrap();
    dpdk_task.abort();
    drop(kernel_pod);
    drop(external_srv);
    tokio::task::spawn_blocking(move || dpdk_pod_worker.shutdown())
        .await
        .unwrap();

    client_hook.assert_balanced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passive_isolation_and_authoritative_empty_drain_and_recovery() {
    let sim = SimNetwork::new(LinkProfile::default());
    let gw = Ipv4Addr::new(10, 82, 0, 1);

    let client_hook = Arc::new(TrackingFlowHook::default());
    let client_worker = spawn_sim_worker(
        &sim,
        "iso-client",
        1,
        Ipv4Addr::new(10, 82, 0, 1),
        gw,
        Box::new(Arc::clone(&client_hook)),
    );
    let dead_pod_worker = spawn_sim_worker(
        &sim,
        "iso-dead-pod",
        10,
        Ipv4Addr::new(10, 82, 0, 10),
        gw,
        Box::new(NoopFlowHook),
    );
    let live_pod_worker = spawn_sim_worker(
        &sim,
        "iso-live-pod",
        11,
        Ipv4Addr::new(10, 82, 0, 11),
        gw,
        Box::new(NoopFlowHook),
    );

    // dead_pod has NO listener bound on port 8080, so its DPDK TCP stack replies with immediate RST.
    let dead_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 82, 0, 10), 8080));
    let live_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 82, 0, 11), 8080));

    let (live_ctrl, _rx) = PodControl::new();
    let live_task = spawn_dpdk_pod(
        live_pod_worker.handle().listen_tcp(Some(8080)).unwrap(),
        "live-pod",
        PodProto::Http1,
        Arc::clone(&live_ctrl),
    );

    let directory = DpdkEndpointDirectory::new();
    directory
        .replace_service_with_ttl(
            "resilient.svc",
            [DpdkEndpoint::dpdk(dead_addr), DpdkEndpoint::dpdk(live_addr)],
            Some(Duration::from_millis(50)),
        )
        .unwrap();

    let observer = EndpointEventRecorder::default();
    let client =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![client_worker], TokioTcpConnector)
            .endpoint_directory(directory.clone())
            .client_side_load_balancing(
                ClientSideLoadBalancingConfig::default()
                    .refresh_interval(Duration::from_millis(50))
                    .min_refresh_interval(Duration::from_millis(50)),
            )
            .observer(observer.clone())
            .configure_engine(|b| b.timeout(Duration::from_secs(5)))
            .build()
            .unwrap();

    // 1. Repeated requests trigger consecutive dial RST failures on dead_addr -> passive isolation,
    //    while healthy requests continue succeeding on live_addr.
    for i in 0..8 {
        let resp = client
            .get(&format!("http://resilient.svc:8080/req-{i}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.bytes().await.unwrap().as_ref(),
            format!("live-pod:/req-{i}").as_bytes()
        );
    }
    assert!(
        observer.has_isolated(dead_addr, TransportKind::Tcp),
        "expected dead backend to enter TCP passive isolation; events={:?}",
        observer.snapshot()
    );

    // 2. Authoritative empty update drains all backends and fails new requests with ConfirmedEmpty.
    directory
        .replace_service_with_ttl("resilient.svc", [], Some(Duration::from_millis(50)))
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_confirmed_empty = false;
    while tokio::time::Instant::now() < deadline {
        match client
            .get("http://resilient.svc:8080/while-empty")
            .unwrap()
            .send()
            .await
        {
            Err(err)
                if matches!(
                    root_error(&err),
                    AioductError::NoAvailableEndpoints {
                        reason: NoEndpointsReason::ConfirmedEmpty
                    }
                ) =>
            {
                saw_confirmed_empty = true;
                break;
            }
            Ok(resp) => {
                // Previous non-empty answer was still within its 50ms TTL window.
                let _ = resp.bytes().await;
            }
            Err(other) => {
                panic!("expected ConfirmedEmpty or stale 200 during TTL window, got {other:?}")
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_confirmed_empty,
        "timed out waiting for ConfirmedEmpty; events={:?}",
        observer.snapshot()
    );
    assert!(
        observer.has_member_removed(live_addr),
        "expected MemberRemoved for live_addr; events={:?}",
        observer.snapshot()
    );

    // 3. Re-publishing live_addr recovers service discovery cleanly.
    directory
        .replace_service_with_ttl(
            "resilient.svc",
            [DpdkEndpoint::dpdk(live_addr)],
            Some(Duration::from_millis(50)),
        )
        .unwrap();

    let mut recovered = false;
    let recover_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < recover_deadline {
        if let Ok(resp) = client
            .get("http://resilient.svc:8080/recovered")
            .unwrap()
            .send()
            .await
        {
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.bytes().await.unwrap().as_ref(), b"live-pod:/recovered");
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        recovered,
        "service should recover after re-publishing live backend"
    );

    tokio::task::spawn_blocking(move || client.shutdown())
        .await
        .unwrap();
    live_task.abort();
    tokio::task::spawn_blocking(move || {
        dead_pod_worker.shutdown();
        live_pod_worker.shutdown();
    })
    .await
    .unwrap();
    client_hook.assert_balanced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hybrid_h3_directory_routes_dpdk_and_kernel_on_tokio_and_smol() {
    // 1. Start a real OS kernel HTTP/3 server on loopback.
    let (kernel_h3_addr, _kernel_cert, kernel_counter) =
        aioduct_test_server::h3::h3_server_with(|_req, _body| {
            (StatusCode::OK, Bytes::from_static(b"kernel-h3"))
        })
        .await;

    // 2. Start a DPDK HTTP/3 server over SimNetwork.
    let sim = SimNetwork::new(LinkProfile::default());
    let gw = Ipv4Addr::new(10, 83, 0, 1);
    let tokio_hook = Arc::new(TrackingFlowHook::default());
    let smol_hook = Arc::new(TrackingFlowHook::default());
    let tokio_client_worker = spawn_sim_worker(
        &sim,
        "h3-disc-tokio",
        1,
        Ipv4Addr::new(10, 83, 0, 1),
        gw,
        Box::new(Arc::clone(&tokio_hook)),
    );
    let smol_client_worker = spawn_sim_worker(
        &sim,
        "h3-disc-smol",
        2,
        Ipv4Addr::new(10, 83, 0, 2),
        gw,
        Box::new(Arc::clone(&smol_hook)),
    );
    let dpdk_h3_worker = spawn_sim_worker(
        &sim,
        "h3-disc-server",
        10,
        Ipv4Addr::new(10, 83, 0, 10),
        gw,
        Box::new(NoopFlowHook),
    );

    let dpdk_h3_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 83, 0, 10), 4433));
    let h3_cfg =
        make_dpdk_h3_server_tls(vec!["h3.default.svc".to_owned(), "10.83.0.10".to_owned()]);
    let dpdk_h3_ep = DpdkH3ServerEndpoint::new(
        dpdk_h3_worker.handle().bind_udp(Some(4433)).unwrap(),
        h3_cfg,
    )
    .unwrap();
    let dpdk_h3_task = spawn_dpdk_h3_pod(dpdk_h3_ep, "dpdk-h3", None);

    // Note: NO static dpdk_cidrs — routing is driven purely by per-endpoint directory metadata.
    let directory = DpdkEndpointDirectory::new();
    directory
        .replace_service_with_ttl(
            "h3.default.svc",
            [
                DpdkEndpoint::dpdk(dpdk_h3_addr),
                DpdkEndpoint::kernel(kernel_h3_addr),
            ],
            Some(Duration::from_millis(50)),
        )
        .unwrap();

    // 3a. Verify on TokioRuntime.
    let tokio_client = DpdkClientBuilder::<TokioRuntime, _>::from_workers(
        vec![tokio_client_worker],
        TokioTcpConnector,
    )
    .endpoint_directory(directory.clone())
    .enable_http3(true)
    .configure_engine(|b| {
        b.tls(RustlsConnector::danger_accept_invalid_certs())
            .http3(Http3Mode::Strict)
            .http3_config(Http3Config::new().initial_rtt(Duration::from_millis(1)))
            .timeout(Duration::from_secs(10))
    })
    .build()
    .unwrap();

    let mut tokio_dpdk = 0usize;
    let mut tokio_kernel = 0usize;
    for i in 0..8 {
        let resp = tokio_client
            .get(&format!("https://h3.default.svc:4433/tokio-{i}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_3);
        let body = resp.bytes().await.unwrap();
        match body.as_ref() {
            b"dpdk-h3" => tokio_dpdk += 1,
            b"kernel-h3" => tokio_kernel += 1,
            other => panic!("unexpected H3 body: {:?}", String::from_utf8_lossy(other)),
        }
    }
    assert!(tokio_dpdk > 0, "expected DPDK H3 hits on Tokio");
    assert!(tokio_kernel > 0, "expected kernel H3 hits on Tokio");

    // 3b. Verify on SmolRuntime on a plain OS thread with NO ambient Tokio runtime.
    let dir_for_smol = directory.clone();
    let smol_thread = std::thread::spawn(move || {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "SmolRuntime H3 test must run without an ambient Tokio runtime"
        );
        let smol_client = DpdkClientBuilder::<SmolRuntime, _>::from_workers(
            vec![smol_client_worker],
            SmolTcpConnector,
        )
        .endpoint_directory(dir_for_smol.clone())
        .enable_http3(true)
        .configure_engine(|b| {
            b.tls(RustlsConnector::danger_accept_invalid_certs())
                .http3(Http3Mode::Strict)
                .http3_config(Http3Config::new().initial_rtt(Duration::from_millis(1)))
                .timeout(Duration::from_secs(10))
        })
        .build()
        .unwrap();

        let counts = SmolRuntime::block_on(async {
            let mut dpdk_hits = 0usize;
            let mut kernel_hits = 0usize;
            for i in 0..8 {
                let resp = smol_client
                    .get(&format!("https://h3.default.svc:4433/smol-{i}"))
                    .unwrap()
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                assert_eq!(resp.version(), Version::HTTP_3);
                let body = resp.bytes().await.unwrap();
                match body.as_ref() {
                    b"dpdk-h3" => dpdk_hits += 1,
                    b"kernel-h3" => kernel_hits += 1,
                    other => panic!(
                        "unexpected smol H3 body: {:?}",
                        String::from_utf8_lossy(other)
                    ),
                }
            }

            // Also directly exercise public `HybridH3SocketFactory::with_directory` +
            // `.with_runtime::<SmolRuntime>()` on a standalone `HttpEngine<SmolRuntime>`.
            let direct_worker = smol_client.shard(0).unwrap().worker().clone();
            let direct_h3 =
                HybridH3SocketFactory::with_directory(direct_worker.clone(), dir_for_smol.clone())
                    .with_runtime::<SmolRuntime>();
            let direct_conn = HybridTcpConnector::with_directory(
                direct_worker,
                SmolTcpConnector,
                dir_for_smol.clone(),
            );
            let direct_engine =
                HttpEngine::<SmolRuntime, _, NoopObserver, SendMode>::builder_with_connector(
                    direct_conn,
                )
                .resolver(dir_for_smol)
                .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
                .h3_udp_socket_factory(direct_h3)
                .tls(RustlsConnector::danger_accept_invalid_certs())
                .http3(Http3Mode::Strict)
                .http3_config(Http3Config::new().initial_rtt(Duration::from_millis(1)))
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap();
            let direct_resp = direct_engine
                .get("https://h3.default.svc:4433/smol-direct")
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(direct_resp.status(), StatusCode::OK);
            assert_eq!(direct_resp.version(), Version::HTTP_3);
            let direct_body = direct_resp.bytes().await.unwrap();
            assert!(
                direct_body.as_ref() == b"dpdk-h3" || direct_body.as_ref() == b"kernel-h3",
                "unexpected direct smol H3 body: {:?}",
                String::from_utf8_lossy(&direct_body)
            );
            drop(direct_engine);

            (dpdk_hits, kernel_hits)
        })
        .unwrap();
        smol_client.shutdown();
        counts
    });
    let (smol_dpdk, smol_kernel) = tokio::task::spawn_blocking(move || smol_thread.join().unwrap())
        .await
        .unwrap();

    assert!(smol_dpdk > 0, "expected DPDK H3 hits on SmolRuntime");
    assert!(smol_kernel > 0, "expected kernel H3 hits on SmolRuntime");
    assert!(kernel_counter.requests() >= 2);

    // 3c. Verify exclusive H3 socket mode (`pool_max_connections_per_key(1)` + `no_connection_reuse`)
    //     routes DPDK vs kernel using the directory predicate in `bind_exclusive`.
    let exclusive_client = DpdkClientBuilder::<TokioRuntime, _>::from_handles(
        vec![tokio_client.shard(0).unwrap().worker().clone()],
        TokioTcpConnector,
    )
    .endpoint_directory(directory.clone())
    .enable_http3(true)
    .configure_engine(|b| {
        b.tls(RustlsConnector::danger_accept_invalid_certs())
            .http3(Http3Mode::Strict)
            .http3_config(Http3Config::new().initial_rtt(Duration::from_millis(1)))
            .no_connection_reuse()
            .pool_max_connections_per_key(1)
            .pool_connection_wait_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
    })
    .build()
    .unwrap();

    let mut excl_dpdk = 0usize;
    let mut excl_kernel = 0usize;
    for i in 0..6 {
        let resp = exclusive_client
            .get(&format!("https://h3.default.svc:4433/excl-{i}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_3);
        match resp.bytes().await.unwrap().as_ref() {
            b"dpdk-h3" => excl_dpdk += 1,
            b"kernel-h3" => excl_kernel += 1,
            other => panic!(
                "unexpected exclusive H3 body: {:?}",
                String::from_utf8_lossy(other)
            ),
        }
    }
    assert!(excl_dpdk > 0, "expected DPDK H3 hits in exclusive mode");
    assert!(excl_kernel > 0, "expected kernel H3 hits in exclusive mode");

    tokio::task::spawn_blocking(move || {
        exclusive_client.shutdown();
        tokio_client.shutdown();
    })
    .await
    .unwrap();
    dpdk_h3_task.abort();
    tokio::task::spawn_blocking(move || dpdk_h3_worker.shutdown())
        .await
        .unwrap();

    assert!(tokio_hook.udp_bound_count() >= 2);
    assert!(smol_hook.udp_bound_count() >= 1);
    tokio_hook.assert_balanced();
    smol_hook.assert_balanced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hybrid_h3_rolling_deploy_and_kill_switch_graceful_drain() {
    let (kernel_h3_addr, _kernel_cert, kernel_counter) =
        aioduct_test_server::h3::h3_server_with(|_req, _body| {
            (StatusCode::OK, Bytes::from_static(b"kernel-h3"))
        })
        .await;

    let sim = SimNetwork::new(LinkProfile::default());
    let gw = Ipv4Addr::new(10, 86, 0, 1);
    let client_hook = Arc::new(TrackingFlowHook::default());
    let client_worker = spawn_sim_worker(
        &sim,
        "h3-drain-client",
        1,
        Ipv4Addr::new(10, 86, 0, 1),
        gw,
        Box::new(Arc::clone(&client_hook)),
    );
    let pod_a_worker = spawn_sim_worker(
        &sim,
        "h3-drain-pod-a",
        10,
        Ipv4Addr::new(10, 86, 0, 10),
        gw,
        Box::new(NoopFlowHook),
    );
    let pod_b_worker = spawn_sim_worker(
        &sim,
        "h3-drain-pod-b",
        11,
        Ipv4Addr::new(10, 86, 0, 11),
        gw,
        Box::new(NoopFlowHook),
    );

    let pod_a_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 86, 0, 10), 4433));
    let pod_b_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 86, 0, 11), 4433));

    let (pod_a_ctrl, mut pod_a_slow_rx) = PodControl::new();
    let (pod_b_ctrl, mut pod_b_slow_rx) = PodControl::new();
    let pod_a_ep = DpdkH3ServerEndpoint::new(
        pod_a_worker.handle().bind_udp(Some(4433)).unwrap(),
        make_dpdk_h3_server_tls(vec!["h3-roll.svc".to_owned(), "10.86.0.10".to_owned()]),
    )
    .unwrap();
    let pod_b_ep = DpdkH3ServerEndpoint::new(
        pod_b_worker.handle().bind_udp(Some(4433)).unwrap(),
        make_dpdk_h3_server_tls(vec!["h3-roll.svc".to_owned(), "10.86.0.11".to_owned()]),
    )
    .unwrap();
    let pod_a_task = spawn_dpdk_h3_pod(pod_a_ep, "h3-pod-a", Some(Arc::clone(&pod_a_ctrl)));
    let pod_b_task = spawn_dpdk_h3_pod(pod_b_ep, "h3-pod-b", Some(Arc::clone(&pod_b_ctrl)));

    // Zero static dpdk_cidrs: removing pod-a immediately unregisters its route in `DirectoryState`,
    // proving per-sender transport pinning in `HybridUdpSender` preserves in-flight H3 streams.
    let directory = DpdkEndpointDirectory::new();
    directory
        .replace_service_with_ttl(
            "h3-roll.svc",
            [DpdkEndpoint::dpdk(pod_a_addr)],
            Some(Duration::from_millis(50)),
        )
        .unwrap();

    let observer = EndpointEventRecorder::default();
    let client =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![client_worker], TokioTcpConnector)
            .endpoint_directory(directory.clone())
            .client_side_load_balancing(
                ClientSideLoadBalancingConfig::default()
                    .refresh_interval(Duration::from_millis(50))
                    .min_refresh_interval(Duration::from_millis(50)),
            )
            .enable_http3(true)
            .observer(observer.clone())
            .configure_engine(|b| {
                b.tls(RustlsConnector::danger_accept_invalid_certs())
                    .http3(Http3Mode::Strict)
                    .http3_config(Http3Config::new().initial_rtt(Duration::from_millis(1)))
                    .timeout(Duration::from_secs(10))
            })
            .build()
            .unwrap();

    // 1. Warm up pod-a, then hold an in-flight /slow H3 request on pod-a.
    let warm = client
        .get("https://h3-roll.svc:4433/warm")
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(warm.version(), Version::HTTP_3);
    assert_eq!(warm.bytes().await.unwrap().as_ref(), b"h3-pod-a");

    let slow_a_client = client.clone();
    let slow_a = tokio::spawn(async move {
        let resp = slow_a_client
            .get("https://h3-roll.svc:4433/slow")
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), Version::HTTP_3);
        resp.bytes().await.unwrap()
    });
    tokio::time::timeout(Duration::from_secs(5), pod_a_slow_rx.recv())
        .await
        .expect("h3-pod-a should receive /slow")
        .expect("channel open");

    // 2. Roll directory from pod-a to pod-b while /slow is STILL active on pod-a.
    directory
        .replace_service_with_ttl(
            "h3-roll.svc",
            [DpdkEndpoint::dpdk(pod_b_addr)],
            Some(Duration::from_millis(50)),
        )
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(observer.has_member_removed(pod_a_addr) && observer.has_member_added(pod_b_addr)) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for H3 rolling update: {:?}",
            observer.snapshot()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // New H3 requests hit pod-b while pod-a's in-flight /slow request is still open.
    for i in 0..4 {
        let resp = client
            .get(&format!("https://h3-roll.svc:4433/new-{i}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), Version::HTTP_3);
        assert_eq!(resp.bytes().await.unwrap().as_ref(), b"h3-pod-b");
    }

    // Release /slow on pod-a -> must finish over its pinned DPDK sender without stalling.
    pod_a_ctrl.release_slow();
    let slow_a_body = tokio::time::timeout(Duration::from_secs(5), slow_a)
        .await
        .expect("in-flight H3 request on pod-a must drain cleanly")
        .unwrap();
    assert_eq!(slow_a_body.as_ref(), b"h3-pod-a");

    // 3. Now hold an in-flight /slow H3 request on pod-b, flip global kill-switch
    //    `set_dpdk_enabled(false)` + rotate shards, and verify new H3 requests cut over to
    //    kernel while the in-flight DPDK H3 request on pod-b drains cleanly.
    let slow_b_client = client.clone();
    let slow_b = tokio::spawn(async move {
        let resp = slow_b_client
            .get("https://h3-roll.svc:4433/slow")
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), Version::HTTP_3);
        resp.bytes().await.unwrap()
    });
    tokio::time::timeout(Duration::from_secs(5), pod_b_slow_rx.recv())
        .await
        .expect("h3-pod-b should receive /slow")
        .expect("channel open");

    directory.set_dpdk_enabled(false);
    // Keep `kernel_h3_addr` explicitly tagged `Dpdk` to prove kill-switch forces kernel fallback.
    directory
        .replace_service_with_ttl(
            "h3-roll.svc",
            [DpdkEndpoint::dpdk(kernel_h3_addr)],
            Some(Duration::from_millis(50)),
        )
        .unwrap();
    let rotate_client = client.clone();
    let rotated = tokio::task::spawn_blocking(move || rotate_client.rotate_all_shards())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rotated, 1);

    let kern_resp = client
        .get("https://h3-roll.svc:4433/after-kill-switch")
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(kern_resp.version(), Version::HTTP_3);
    assert_eq!(kern_resp.bytes().await.unwrap().as_ref(), b"kernel-h3");
    assert!(kernel_counter.requests() >= 1);

    pod_b_ctrl.release_slow();
    let slow_b_body = tokio::time::timeout(Duration::from_secs(5), slow_b)
        .await
        .expect("in-flight H3 request on pod-b must drain after kill-switch rotation")
        .unwrap();
    assert_eq!(slow_b_body.as_ref(), b"h3-pod-b");

    tokio::task::spawn_blocking(move || client.shutdown())
        .await
        .unwrap();
    pod_a_task.abort();
    pod_b_task.abort();
    tokio::task::spawn_blocking(move || {
        pod_a_worker.shutdown();
        pod_b_worker.shutdown();
    })
    .await
    .unwrap();

    assert!(client_hook.udp_bound_count() >= 2);
    client_hook.assert_balanced();
}

struct FlakyFallbackResolver {
    fail: AtomicBool,
    target: SocketAddr,
    view: EndpointView,
}

impl Resolve for FlakyFallbackResolver {
    fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
        if self.fail.load(Ordering::Acquire) {
            ResolvePlan::ready(Err(AioductError::Io(IoError::new(
                io::ErrorKind::TimedOut,
                "transient fallback dns outage",
            ))))
        } else {
            ResolvePlan::ready(Ok(vec![self.target]))
        }
    }

    fn resolve_endpoints(&self, _query: EndpointQuery) -> EndpointPlan {
        if self.fail.load(Ordering::Acquire) {
            return EndpointPlan::from_stream(stream::iter([Err(AioductError::Io(IoError::new(
                io::ErrorKind::TimedOut,
                "transient fallback dns outage",
            )))]));
        }
        let scope = EndpointScope {
            fqdn: None,
            view: self.view.clone(),
            families: EndpointFamilies::Ipv4,
        };
        EndpointPlan::from_stream(stream::iter([Ok(EndpointAnswer {
            scope,
            families: EndpointFamilies::Ipv4,
            outcome: EndpointOutcome::Addresses(vec![self.target]),
            ttl: Some(Duration::from_millis(50)),
        })]))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rolling_deploy_under_packet_loss_reordering_and_discovery_jitter() {
    // 1.5% packet loss + 5% reordering + 0.25ms one-way delay across the simulated L2 fabric.
    let link = LinkProfile::default()
        .with_loss_ppm(15_000)
        .with_reorder_ppm(50_000)
        .with_latency_ns(250_000)
        .with_seed(0xC0A5_0001);
    let sim = SimNetwork::new(link);
    let sim_clock = sim.clone();
    let clock_start = tokio::time::Instant::now();
    let sim_clock_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_micros(500));
        loop {
            tick.tick().await;
            let now_ns = u64::try_from(clock_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
            sim_clock.advance(now_ns);
        }
    });
    let gw = Ipv4Addr::new(10, 87, 0, 1);

    let client_hook = Arc::new(TrackingFlowHook::default());
    let client_worker = spawn_sim_worker(
        &sim,
        "chaos-client",
        1,
        Ipv4Addr::new(10, 87, 0, 1),
        gw,
        Box::new(Arc::clone(&client_hook)),
    );
    let pod_a_worker = spawn_sim_worker(
        &sim,
        "chaos-pod-a",
        10,
        Ipv4Addr::new(10, 87, 0, 10),
        gw,
        Box::new(NoopFlowHook),
    );
    let pod_b_worker = spawn_sim_worker(
        &sim,
        "chaos-pod-b",
        11,
        Ipv4Addr::new(10, 87, 0, 11),
        gw,
        Box::new(NoopFlowHook),
    );

    let pod_a_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 87, 0, 10), 8080));
    let pod_b_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 87, 0, 11), 8080));

    let (pod_a_ctrl, _rx_a) = PodControl::new();
    let (pod_b_ctrl, _rx_b) = PodControl::new();
    let pod_a_task = spawn_dpdk_pod(
        pod_a_worker.handle().listen_tcp(Some(8080)).unwrap(),
        "chaos-a",
        PodProto::Http1,
        Arc::clone(&pod_a_ctrl),
    );
    let pod_b_task = spawn_dpdk_pod(
        pod_b_worker.handle().listen_tcp(Some(8080)).unwrap(),
        "chaos-b",
        PodProto::Http1,
        Arc::clone(&pod_b_ctrl),
    );

    let kernel_srv = KernelHttpServer::spawn("jitter-kernel").await;
    let flaky = Arc::new(FlakyFallbackResolver {
        fail: AtomicBool::new(false),
        target: kernel_srv.addr(),
        view: EndpointView::new(),
    });

    let directory =
        DpdkEndpointDirectory::with_cidrs_and_fallback(Vec::new(), Some(Arc::clone(&flaky) as _));
    directory
        .replace_service_with_ttl(
            "chaos.default.svc",
            [DpdkEndpoint::dpdk(pod_a_addr)],
            Some(Duration::from_millis(50)),
        )
        .unwrap();

    let observer = EndpointEventRecorder::default();
    let client =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![client_worker], TokioTcpConnector)
            .endpoint_directory(directory.clone())
            .client_side_load_balancing(
                ClientSideLoadBalancingConfig::default()
                    .refresh_interval(Duration::from_millis(50))
                    .min_refresh_interval(Duration::from_millis(50)),
            )
            .observer(observer.clone())
            .configure_engine(|b| b.timeout(Duration::from_secs(10)))
            .build()
            .unwrap();

    // 1. Prime unmanaged fallback host, induce transient DNS outage (RefreshFailed), keep
    //    serving stale kernel endpoints, then recover (RefreshRecovered).
    let r0 = client
        .get("http://jitter.external.svc:8080/ok")
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r0.bytes().await.unwrap().as_ref(), b"jitter-kernel:/ok");

    flaky.fail.store(true, Ordering::Release);
    let fail_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !observer.has_refresh_failed() {
        assert!(
            tokio::time::Instant::now() < fail_deadline,
            "expected RefreshFailed during transient fallback DNS outage: {:?}",
            observer.snapshot()
        );
        // Stale confirmed endpoint stays usable during transient refresh failure.
        let r = client
            .get("http://jitter.external.svc:8080/stale")
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r.bytes().await.unwrap().as_ref(), b"jitter-kernel:/stale");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    flaky.fail.store(false, Ordering::Release);
    let recover_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !observer.has_refresh_recovered() {
        assert!(
            tokio::time::Instant::now() < recover_deadline,
            "expected RefreshRecovered after DNS outage ends: {:?}",
            observer.snapshot()
        );
        let r = client
            .get("http://jitter.external.svc:8080/recover")
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r.bytes().await.unwrap().as_ref(), b"jitter-kernel:/recover");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 2. Roll DPDK service from pod-a to pod-b across the lossy/reordered fabric with zero errors.
    let payload = Bytes::from(vec![0x5A; 64 * 1024]);
    for i in 0..4 {
        let r = client
            .post(&format!("http://chaos.default.svc:8080/a-{i}"))
            .unwrap()
            .body(payload.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.bytes().await.unwrap().as_ref(),
            format!("chaos-a:/a-{i}").as_bytes()
        );
    }

    directory
        .replace_service_with_ttl(
            "chaos.default.svc",
            [DpdkEndpoint::dpdk(pod_b_addr)],
            Some(Duration::from_millis(50)),
        )
        .unwrap();
    let roll_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !observer.has_member_added(pod_b_addr) {
        assert!(
            tokio::time::Instant::now() < roll_deadline,
            "expected chaos-b MemberAdded under packet loss/reordering"
        );
        let r = client
            .get("http://chaos.default.svc:8080/probe")
            .unwrap()
            .send()
            .await
            .unwrap();
        let _ = r.bytes().await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    for i in 0..4 {
        let r = client
            .post(&format!("http://chaos.default.svc:8080/b-{i}"))
            .unwrap()
            .body(payload.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.bytes().await.unwrap().as_ref(),
            format!("chaos-b:/b-{i}").as_bytes()
        );
    }

    let tcp_stats = client.stats().shards[0].tcp_stats;
    assert!(
        tcp_stats.total_retransmits > 0,
        "expected TCP retransmits under 1.5% loss + 5% reorder, got {tcp_stats:?}"
    );

    tokio::task::spawn_blocking(move || client.shutdown())
        .await
        .unwrap();
    sim_clock_task.abort();
    pod_a_task.abort();
    pod_b_task.abort();
    drop(kernel_srv);
    tokio::task::spawn_blocking(move || {
        pod_a_worker.shutdown();
        pod_b_worker.shutdown();
    })
    .await
    .unwrap();

    client_hook.assert_balanced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compio_local_engine_with_directory_and_wildcard_ip_endpoint() {
    let sim = SimNetwork::new(LinkProfile::default());
    let gw = Ipv4Addr::new(10, 85, 0, 1);

    let client_hook = Arc::new(TrackingFlowHook::default());
    let client_worker = spawn_sim_worker(
        &sim,
        "compio-disc-client",
        1,
        Ipv4Addr::new(10, 85, 0, 1),
        gw,
        Box::new(Arc::clone(&client_hook)),
    );
    let dpdk_pod_worker = spawn_sim_worker(
        &sim,
        "compio-disc-pod",
        10,
        Ipv4Addr::new(10, 85, 0, 10),
        gw,
        Box::new(NoopFlowHook),
    );

    let (dpdk_ctrl, _rx) = PodControl::new();
    let dpdk_task = spawn_dpdk_pod(
        dpdk_pod_worker.handle().listen_tcp(Some(8080)).unwrap(),
        "compio-dpdk-pod",
        PodProto::Http1,
        Arc::clone(&dpdk_ctrl),
    );
    let kernel_srv = KernelHttpServer::spawn("compio-kernel-pod").await;

    // Exercise port-0 wildcard `DpdkEndpoint::dpdk_ip` alongside explicit kernel endpoint.
    let directory = DpdkEndpointDirectory::new();
    directory
        .replace_service_with_ttl(
            "compio.default.svc",
            [
                DpdkEndpoint::dpdk_ip(Ipv4Addr::new(10, 85, 0, 10)),
                DpdkEndpoint::kernel(kernel_srv.addr()),
            ],
            Some(Duration::from_millis(50)),
        )
        .unwrap();

    // Verify `ResolveRequest::with_timeout(Some(Duration::ZERO))` expires cleanly.
    let zero_timeout = directory
        .resolve(ResolveRequest::new("compio.default.svc", 8080).with_timeout(Some(Duration::ZERO)))
        .drive::<TokioRuntime>()
        .await;
    assert!(matches!(zero_timeout, Err(AioductError::Timeout)));

    // Run CompioRuntime on a plain OS thread with NO ambient Tokio runtime.
    let dir_for_compio = directory.clone();
    let compio_thread = std::thread::spawn(move || {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "CompioRuntime test must run without an ambient Tokio runtime"
        );
        let connector = HybridTcpConnector::with_directory(
            client_worker.handle(),
            CompioTcpConnector,
            dir_for_compio.clone(),
        );
        let engine = HttpEngine::<
            CompioRuntime,
            HybridTcpConnector<CompioTcpConnector>,
            NoopObserver,
            LocalMode,
        >::builder_with_connector(connector.clone())
        .resolver(dir_for_compio)
        .client_side_load_balancing(
            ClientSideLoadBalancingConfig::default()
                .refresh_interval(Duration::from_millis(50))
                .min_refresh_interval(Duration::from_millis(50)),
        )
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

        let (dpdk_hits, kern_hits) = CompioRuntime::block_on(async {
            let mut dpdk = 0usize;
            let mut kern = 0usize;
            for i in 0..8 {
                let resp = engine
                    .get(&format!("http://compio.default.svc:8080/c-{i}"))
                    .unwrap()
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let pod = resp
                    .headers()
                    .get("x-pod")
                    .and_then(|v| v.to_str().ok())
                    .unwrap()
                    .to_owned();
                let _ = resp.bytes().await.unwrap();
                match pod.as_str() {
                    "compio-dpdk-pod" => dpdk += 1,
                    "compio-kernel-pod" => kern += 1,
                    other => panic!("unexpected pod header on compio: {other}"),
                }
            }
            (dpdk, kern)
        })
        .unwrap();

        drop(engine);
        let stats = (
            dpdk_hits,
            kern_hits,
            connector.dpdk_connects(),
            connector.kernel_connects(),
        );
        client_worker.shutdown();
        stats
    });
    let (saw_dpdk, saw_kernel, dpdk_connects, kernel_connects) =
        tokio::task::spawn_blocking(move || compio_thread.join().unwrap())
            .await
            .unwrap();

    assert!(saw_dpdk > 0, "expected DPDK hits on CompioRuntime");
    assert!(saw_kernel > 0, "expected kernel hits on CompioRuntime");
    assert!(dpdk_connects >= 1);
    assert!(kernel_connects >= 1);
    assert!(kernel_srv.hits() >= 1);

    dpdk_task.abort();
    drop(kernel_srv);
    tokio::task::spawn_blocking(move || dpdk_pod_worker.shutdown())
        .await
        .unwrap();
    client_hook.assert_balanced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_stack_staggered_ttl_and_ipv4_only_clients_migrate_across_directory_and_fallback() {
    let sim = SimNetwork::new(LinkProfile::default());
    let gw = Ipv4Addr::new(10, 85, 0, 1);
    let dpdk_pod_ip = Ipv4Addr::new(10, 85, 0, 20);
    let cli_dual_ip = Ipv4Addr::new(10, 85, 0, 30);
    let cli_v4_ip = Ipv4Addr::new(10, 85, 0, 31);

    let dpdk_pod_worker =
        spawn_sim_worker(&sim, "mig-dpdk", 1, dpdk_pod_ip, gw, Box::new(NoopFlowHook));
    let dpdk_listener = dpdk_pod_worker.handle().listen_tcp(Some(8080)).unwrap();
    let dpdk_addr = SocketAddr::V4(SocketAddrV4::new(dpdk_pod_ip, 8080));
    let (dpdk_ctrl, _dpdk_rx) = PodControl::new();
    let dpdk_task = spawn_dpdk_pod(dpdk_listener, "dpdk-mig", PodProto::Http1, dpdk_ctrl);
    let kernel_srv = KernelHttpServer::spawn("kernel-mig").await;

    // 1. Real dual-stack staggered-TTL fallback (A TTL=50ms, AAAA TTL=5s, `scope.families = Both`)
    //    mimicking `DnsResolver`. When `A` expires first, `DiscoveryOriginMachine` issues a
    //    partial `Ipv4Only` refresh against the foreign `Both` scope; `DpdkEndpointDirectory` must
    //    preserve `Both` so IPv6 is not lost, and `remove_service` must restore `AddressFamily::Any`
    //    + `EndpointSelection::Initial` when returning to the fallback.
    struct StaggeredDualStackFallback {
        view: EndpointView,
        v4: SocketAddr,
        v6: SocketAddr,
        calls: AtomicUsize,
        saw_fresh_dual_stack_return: AtomicBool,
    }

    impl Resolve for StaggeredDualStackFallback {
        fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
            ResolvePlan::ready(Ok(vec![self.v4, self.v6]))
        }

        fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
            let call = self.calls.fetch_add(1, Ordering::Relaxed);
            if call > 0
                && matches!(query.selection, EndpointSelection::Initial)
                && matches!(
                    query.address_family,
                    AddressFamily::Any | AddressFamily::PreferIpv4 | AddressFamily::PreferIpv6
                )
            {
                self.saw_fresh_dual_stack_return
                    .store(true, Ordering::Release);
            }
            let scope = EndpointScope {
                fqdn: None,
                view: self.view.clone(),
                families: match query.address_family {
                    AddressFamily::Ipv4Only => EndpointFamilies::Ipv4,
                    AddressFamily::Ipv6Only => EndpointFamilies::Ipv6,
                    AddressFamily::Any
                    | AddressFamily::PreferIpv4
                    | AddressFamily::PreferIpv6
                    | _ => EndpointFamilies::Both,
                },
            };
            if scope.families == EndpointFamilies::Both {
                // Emit staggered A (50ms TTL) and AAAA (5s TTL) answers on the same `Both` scope.
                let a = Ok(EndpointAnswer {
                    scope: scope.clone(),
                    families: EndpointFamilies::Ipv4,
                    outcome: EndpointOutcome::Addresses(vec![self.v4]),
                    ttl: Some(Duration::from_millis(50)),
                });
                let aaaa = Ok(EndpointAnswer {
                    scope,
                    families: EndpointFamilies::Ipv6,
                    outcome: EndpointOutcome::Addresses(vec![self.v6]),
                    ttl: Some(Duration::from_secs(5)),
                });
                EndpointPlan::from_stream(stream::iter([a, aaaa]))
            } else {
                let addrs = if scope.families == EndpointFamilies::Ipv4 {
                    vec![self.v4]
                } else {
                    vec![self.v6]
                };
                EndpointPlan::from_stream(stream::iter([Ok(EndpointAnswer {
                    scope: scope.clone(),
                    families: scope.families,
                    outcome: EndpointOutcome::Addresses(addrs),
                    ttl: Some(Duration::from_millis(50)),
                })]))
            }
        }
    }

    let v6_placeholder = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080);
    let fallback = Arc::new(StaggeredDualStackFallback {
        view: EndpointView::new(),
        v4: kernel_srv.addr(),
        v6: v6_placeholder,
        calls: AtomicUsize::new(0),
        saw_fresh_dual_stack_return: AtomicBool::new(false),
    });

    let directory =
        DpdkEndpointDirectory::with_cidrs_and_fallback(Vec::new(), Some(fallback.clone()));
    let dual_hook = Arc::new(TrackingFlowHook::default());
    let dual_worker = spawn_sim_worker(
        &sim,
        "mig-dual-cli",
        2,
        cli_dual_ip,
        gw,
        Box::new(Arc::clone(&dual_hook)),
    );
    let dual_observer = EndpointEventRecorder::default();

    let dual_client =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![dual_worker], TokioTcpConnector)
            .endpoint_directory(directory.clone())
            .client_side_load_balancing(
                ClientSideLoadBalancingConfig::default()
                    .refresh_interval(Duration::from_millis(50))
                    .min_refresh_interval(Duration::from_millis(50)),
            )
            .ecmp_rehash(EcmpRehashConfig::default().with_enabled(false))
            .observer(dual_observer.clone())
            .configure_engine(|b| b.timeout(Duration::from_secs(5)))
            .build()
            .unwrap();

    // Dual-stack client adopts staggered fallback (`A` TTL=50ms, `AAAA` TTL=5s).
    let initial = dual_client
        .get("http://migrate.svc:8080/initial")
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(initial.status(), StatusCode::OK);
    assert_eq!(
        initial.bytes().await.unwrap().as_ref(),
        b"kernel-mig:/initial"
    );

    // Publish dual-stack DPDK v4 + kernel v6 in directory while only `A` TTL is expiring.
    let v6_dir = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9)),
        8080,
    );
    directory
        .replace_service_with_ttl(
            "migrate.svc",
            [DpdkEndpoint::dpdk(dpdk_addr), DpdkEndpoint::kernel(v6_dir)],
            Some(Duration::from_millis(50)),
        )
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while dual_observer.member_added_count(dpdk_addr) == 0
        || dual_observer.member_added_count(v6_dir) == 0
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "dual-stack client must adopt BOTH v4 and v6 directory members during partial A refresh (v4={}, v6={})",
            dual_observer.member_added_count(dpdk_addr),
            dual_observer.member_added_count(v6_dir)
        );
        let _ = dual_client
            .get("http://migrate.svc:8080/probe-dual")
            .unwrap()
            .send()
            .await;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Remove `migrate.svc`: directory must rewrite Refresh(dir_scope { Both }) to Initial + Any.
    assert!(directory.remove_service("migrate.svc").is_some());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut returned_to_fallback = false;
    while tokio::time::Instant::now() < deadline {
        if let Ok(resp) = dual_client
            .get("http://migrate.svc:8080/after-remove")
            .unwrap()
            .send()
            .await
            && resp.bytes().await.unwrap().as_ref() == b"kernel-mig:/after-remove"
        {
            returned_to_fallback = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        returned_to_fallback,
        "dual-stack client failed to return to fallback after remove_service"
    );
    assert!(
        fallback.saw_fresh_dual_stack_return.load(Ordering::Acquire),
        "expected remove_service to restore Initial + dual-stack family when returning to fallback"
    );

    // 2. Conforming `Ipv4Only` client backed by `StaticResolver` migrates cleanly onto
    //    `DpdkEndpointDirectory` and back to `StaticResolver` on `remove_service`.
    let mut static_fb = StaticResolver::new(None);
    static_fb.add("v4only.svc".to_owned(), vec![kernel_srv.addr()]);
    let v4_dir = DpdkEndpointDirectory::with_fallback(static_fb);
    let v4_hook = Arc::new(TrackingFlowHook::default());
    let v4_worker = spawn_sim_worker(
        &sim,
        "mig-v4-cli",
        3,
        cli_v4_ip,
        gw,
        Box::new(Arc::clone(&v4_hook)),
    );
    let v4_client =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![v4_worker], TokioTcpConnector)
            .endpoint_directory(v4_dir.clone())
            .client_side_load_balancing(
                ClientSideLoadBalancingConfig::default()
                    .refresh_interval(Duration::from_millis(50))
                    .min_refresh_interval(Duration::from_millis(50)),
            )
            .ecmp_rehash(EcmpRehashConfig::default().with_enabled(false))
            .configure_engine(|b| {
                b.address_family(AddressFamily::Ipv4Only)
                    .timeout(Duration::from_secs(5))
            })
            .build()
            .unwrap();

    let v4_init = v4_client
        .get("http://v4only.svc:8080/init")
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(v4_init.bytes().await.unwrap().as_ref(), b"kernel-mig:/init");

    v4_dir
        .replace_service_with_ttl(
            "v4only.svc",
            [DpdkEndpoint::dpdk(dpdk_addr)],
            Some(Duration::from_millis(50)),
        )
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut v4_reached_dpdk = false;
    while tokio::time::Instant::now() < deadline {
        let resp = v4_client
            .get("http://v4only.svc:8080/on-dpdk")
            .unwrap()
            .send()
            .await
            .unwrap();
        if resp.bytes().await.unwrap().as_ref() == b"dpdk-mig:/on-dpdk" {
            v4_reached_dpdk = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(v4_reached_dpdk, "Ipv4Only client failed to adopt directory");

    assert!(v4_dir.remove_service("v4only.svc").is_some());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut v4_returned = false;
    while tokio::time::Instant::now() < deadline {
        let resp = v4_client
            .get("http://v4only.svc:8080/back")
            .unwrap()
            .send()
            .await
            .unwrap();
        if resp.bytes().await.unwrap().as_ref() == b"kernel-mig:/back" {
            v4_returned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        v4_returned,
        "Ipv4Only client failed to return to fallback after remove_service"
    );

    tokio::task::spawn_blocking(move || {
        dual_client.shutdown();
        v4_client.shutdown();
    })
    .await
    .unwrap();
    dpdk_task.abort();
    drop(kernel_srv);
    tokio::task::spawn_blocking(move || dpdk_pod_worker.shutdown())
        .await
        .unwrap();
    dual_hook.assert_balanced();
    v4_hook.assert_balanced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_resolver_and_rotate_all_shards_error_and_partial_stop_semantics() {
    let sim = SimNetwork::new(LinkProfile::default());
    let gw = Ipv4Addr::new(10, 86, 0, 1);
    let dpdk_pod_ip = Ipv4Addr::new(10, 86, 0, 20);
    let cli_ip = Ipv4Addr::new(10, 86, 0, 30);

    let dpdk_pod_worker = spawn_sim_worker(
        &sim,
        "custom-dpdk",
        1,
        dpdk_pod_ip,
        gw,
        Box::new(NoopFlowHook),
    );
    let dpdk_listener = dpdk_pod_worker.handle().listen_tcp(Some(8080)).unwrap();
    let dpdk_addr = SocketAddr::V4(SocketAddrV4::new(dpdk_pod_ip, 8080));
    let (dpdk_ctrl, _dpdk_rx) = PodControl::new();
    let dpdk_task = spawn_dpdk_pod(dpdk_listener, "custom-pod", PodProto::Http1, dpdk_ctrl);

    // 1. Happy path for `DpdkClientBuilder::resolver(...)` (`SharedResolver`) +
    //    `client_side_load_balancing` + `dpdk_cidrs` + `rotate_all_shards()` +
    //    `HybridH3SocketFactory::with_predicate`.
    let mut static_res = StaticResolver::new(None);
    static_res.add("custom.svc".to_owned(), vec![dpdk_addr]);
    let cidr: Ipv4Cidr = "10.86.0.0/24".parse().unwrap();

    let cli_worker = spawn_sim_worker(&sim, "custom-cli", 2, cli_ip, gw, Box::new(NoopFlowHook));
    let _pred_h3 = HybridH3SocketFactory::with_predicate(cli_worker.handle(), move |addr| {
        addr.is_ipv4() && addr.port() == 8080
    });
    let client =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![cli_worker], TokioTcpConnector)
            .dpdk_cidrs(vec![cidr])
            .resolver(static_res)
            .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
            .ecmp_rehash(EcmpRehashConfig::default().with_enabled(false))
            .configure_engine(|b| b.timeout(Duration::from_secs(5)))
            .build()
            .unwrap();

    let resp = client
        .get("http://custom.svc:8080/before-rot")
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.bytes().await.unwrap().as_ref(),
        b"custom-pod:/before-rot"
    );

    let rot_client = client.clone();
    assert_eq!(
        tokio::task::spawn_blocking(move || rot_client.rotate_all_shards())
            .await
            .unwrap()
            .unwrap(),
        1
    );
    let resp2 = client
        .get("http://custom.svc:8080/after-rot")
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp2.bytes().await.unwrap().as_ref(),
        b"custom-pod:/after-rot"
    );

    tokio::task::spawn_blocking(move || client.shutdown())
        .await
        .unwrap();

    // 2. `rotate_all_shards()` continues rotating remaining healthy shards even when shard 0's
    //    `engine_factory` returns an error, returning that first error after visiting all shards.
    let w_a = spawn_sim_worker(
        &sim,
        "rot-err-a",
        10,
        Ipv4Addr::new(10, 86, 0, 40),
        gw,
        Box::new(NoopFlowHook),
    );
    let w_b = spawn_sim_worker(
        &sim,
        "rot-err-b",
        11,
        Ipv4Addr::new(10, 86, 0, 41),
        gw,
        Box::new(NoopFlowHook),
    );
    let build_calls = Arc::new(AtomicUsize::new(0));
    let build_calls_c = Arc::clone(&build_calls);
    let err_client =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![w_a, w_b], TokioTcpConnector)
            .ecmp_rehash(EcmpRehashConfig::default().with_enabled(false))
            .with_engine_factory(move |conn, _| {
                // Calls 0 and 1 are initial shard builds; call 2 is shard 0 rotation (inject error);
                // call 3 is shard 1 rotation (must still succeed).
                let idx = build_calls_c.fetch_add(1, Ordering::Relaxed);
                if idx == 2 {
                    return Err(AioductError::InvalidConfig {
                        field: "test",
                        message: "injected shard-0 build failure".to_owned(),
                    });
                }
                HttpEngine::<TokioRuntime, _, NoopObserver, SendMode>::builder_with_connector(conn)
                    .build()
            })
            .build()
            .unwrap();

    let err_client_rot = err_client.clone();
    let rot_err = tokio::task::spawn_blocking(move || err_client_rot.rotate_all_shards())
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(rot_err, AioductDpdkError::HttpEngine(_)));
    let st = err_client.stats();
    assert_eq!(st.shards[0].rehash_count, 0);
    assert_eq!(
        st.shards[1].rehash_count, 1,
        "shard 1 must still rotate when shard 0 returns an HttpEngine build error"
    );
    tokio::task::spawn_blocking(move || err_client.shutdown())
        .await
        .unwrap();

    // 3. `from_handles`: stopping one external worker still rotates the remaining live shard
    //    (`Ok(1)`); stopping all workers returns `Err(WorkerStopped)`.
    let ext_a = spawn_sim_worker(
        &sim,
        "rot-ext-a",
        12,
        Ipv4Addr::new(10, 86, 0, 42),
        gw,
        Box::new(NoopFlowHook),
    );
    let ext_b = spawn_sim_worker(
        &sim,
        "rot-ext-b",
        13,
        Ipv4Addr::new(10, 86, 0, 43),
        gw,
        Box::new(NoopFlowHook),
    );
    let ext_client = DpdkClientBuilder::<TokioRuntime, _>::from_handles(
        vec![ext_a.handle(), ext_b.handle()],
        TokioTcpConnector,
    )
    .ecmp_rehash(EcmpRehashConfig::default().with_enabled(false))
    .build()
    .unwrap();

    tokio::task::spawn_blocking(move || ext_a.shutdown())
        .await
        .unwrap();
    let ext_rot_1 = ext_client.clone();
    assert_eq!(
        tokio::task::spawn_blocking(move || ext_rot_1.rotate_all_shards())
            .await
            .unwrap()
            .unwrap(),
        1
    );

    tokio::task::spawn_blocking(move || ext_b.shutdown())
        .await
        .unwrap();
    let ext_rot_2 = ext_client.clone();
    assert!(matches!(
        tokio::task::spawn_blocking(move || ext_rot_2.rotate_all_shards())
            .await
            .unwrap(),
        Err(AioductDpdkError::WorkerStopped)
    ));
    tokio::task::spawn_blocking(move || ext_client.shutdown())
        .await
        .unwrap();

    dpdk_task.abort();
    tokio::task::spawn_blocking(move || dpdk_pod_worker.shutdown())
        .await
        .unwrap();
}

#[test]
fn builder_rejects_conflicting_observer_and_custom_factory_combinations() {
    let sim = SimNetwork::new(LinkProfile::default());
    let gw = Ipv4Addr::new(10, 84, 0, 1);
    let cidr: Ipv4Cidr = "10.84.0.0/24".parse().unwrap();
    let custom_factory = |conn, _| {
        HttpEngine::<TokioRuntime, _, NoopObserver, SendMode>::builder_with_connector(conn).build()
    };

    let worker = |idx: u8| {
        spawn_sim_worker(
            &sim,
            &format!("cfg-{idx}"),
            idx,
            Ipv4Addr::new(10, 84, 0, idx),
            gw,
            Box::new(NoopFlowHook),
        )
    };

    // `.configure_engine` before `.observer`.
    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(1)], TokioTcpConnector)
            .configure_engine(|b| b.timeout(Duration::from_secs(5)))
            .observer(EndpointEventRecorder::default())
            .build()
            .unwrap_err();
    assert!(matches!(err, AioductDpdkError::InvalidConfig(_)));

    // `.endpoint_directory` + `.with_engine_factory` in both orders, preserving first error even
    // when a second conflict (`.configure_engine`) follows.
    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(2)], TokioTcpConnector)
            .endpoint_directory(DpdkEndpointDirectory::new())
            .with_engine_factory(custom_factory)
            .configure_engine(|b| b.timeout(Duration::from_secs(5)))
            .build()
            .unwrap_err();
    assert!(
        matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("endpoint_directory")),
        "expected first conflict (endpoint_directory + with_engine_factory), got {err:?}"
    );

    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(3)], TokioTcpConnector)
            .with_engine_factory(custom_factory)
            .endpoint_directory(DpdkEndpointDirectory::new())
            .configure_engine(|b| b.timeout(Duration::from_secs(5)))
            .build()
            .unwrap_err();
    assert!(
        matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("endpoint_directory")),
        "expected first conflict (with_engine_factory + endpoint_directory), got {err:?}"
    );

    // `.observer` + `.with_engine_factory` in both orders + first-error preservation.
    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(4)], TokioTcpConnector)
            .observer(EndpointEventRecorder::default())
            .with_engine_factory(custom_factory)
            .build()
            .unwrap_err();
    assert!(matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("observer")));

    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(5)], TokioTcpConnector)
            .with_engine_factory(custom_factory)
            .configure_engine(|b| b.timeout(Duration::from_secs(5)))
            .observer(EndpointEventRecorder::default())
            .build()
            .unwrap_err();
    assert!(
        matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("configure_engine")),
        "expected first conflict error to be preserved, got {err:?}"
    );

    // `.endpoint_directory` + `.dpdk_cidrs` / `.route_predicate` / `.resolver` rejected in both
    // orders (no silent split-brain).
    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(6)], TokioTcpConnector)
            .endpoint_directory(DpdkEndpointDirectory::new())
            .dpdk_cidrs(vec![cidr])
            .build()
            .unwrap_err();
    assert!(matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("dpdk_cidrs")));

    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(7)], TokioTcpConnector)
            .dpdk_cidrs(vec![cidr])
            .endpoint_directory(DpdkEndpointDirectory::new())
            .build()
            .unwrap_err();
    assert!(matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("dpdk_cidrs")));

    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(8)], TokioTcpConnector)
            .endpoint_directory(DpdkEndpointDirectory::new())
            .route_predicate(|_| true)
            .build()
            .unwrap_err();
    assert!(
        matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("route_predicate"))
    );

    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(9)], TokioTcpConnector)
            .route_predicate(|_| true)
            .endpoint_directory(DpdkEndpointDirectory::new())
            .build()
            .unwrap_err();
    assert!(
        matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("route_predicate"))
    );

    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(10)], TokioTcpConnector)
            .endpoint_directory(DpdkEndpointDirectory::new())
            .resolver(StaticResolver::new(None))
            .build()
            .unwrap_err();
    assert!(matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("resolver")));

    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(11)], TokioTcpConnector)
            .resolver(StaticResolver::new(None))
            .endpoint_directory(DpdkEndpointDirectory::new())
            .build()
            .unwrap_err();
    assert!(matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("resolver")));

    // `.resolver` / `.client_side_load_balancing` / `.observer` + `.with_engine_factory` in both
    // orders.
    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(12)], TokioTcpConnector)
            .with_engine_factory(custom_factory)
            .resolver(StaticResolver::new(None))
            .build()
            .unwrap_err();
    assert!(
        matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("with_engine_factory"))
    );

    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(13)], TokioTcpConnector)
            .resolver(StaticResolver::new(None))
            .with_engine_factory(custom_factory)
            .build()
            .unwrap_err();
    assert!(
        matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("with_engine_factory"))
    );

    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(14)], TokioTcpConnector)
            .with_engine_factory(custom_factory)
            .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
            .build()
            .unwrap_err();
    assert!(
        matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("with_engine_factory"))
    );

    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(15)], TokioTcpConnector)
            .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
            .with_engine_factory(custom_factory)
            .build()
            .unwrap_err();
    assert!(
        matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("with_engine_factory"))
    );

    let err =
        DpdkClientBuilder::<TokioRuntime, _>::from_workers(vec![worker(16)], TokioTcpConnector)
            .with_engine_factory(custom_factory)
            .observer(EndpointEventRecorder::default())
            .build()
            .unwrap_err();
    assert!(
        matches!(err, AioductDpdkError::InvalidConfig(ref msg) if msg.contains("with_engine_factory"))
    );
}
