use std::future::{Future, poll_fn};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aioduct::HttpEngine;
use aioduct::io::{PollRead, PollWrite, ReadStatus};
use aioduct::runtime::tokio_rt::TokioRuntime;
use aioduct::runtime::{ConnectorSend, SocketConfig, TransportLifetime};
use aioduct::tls::{Certificate, TlsVersion};
use atomic_waker::AtomicWaker;
use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::rt::{Read as HyperRead, ReadBuf as HyperReadBuf, ReadBufCursor, Write as HyperWrite};
use hyper::service::service_fn;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf as TokioReadBuf};

use aioduct_dpdk_net::{
    DpdkTcpListener, DpdkTcpStream, LinkProfile, MacAddr, NetConfig, NetStack, OffloadCaps,
    SimNetwork, SimPacketDevice,
};

struct SimHost {
    stack: Arc<Mutex<NetStack<SimPacketDevice>>>,
    waker: Arc<AtomicWaker>,
    stop: Arc<AtomicBool>,
    driver: Option<tokio::task::JoinHandle<()>>,
}

impl SimHost {
    fn start(network: &SimNetwork, mac: MacAddr, ip: Ipv4Addr) -> Self {
        let placeholder_waker = Arc::new(AtomicWaker::new());
        let dev = network.attach_port(mac, Arc::clone(&placeholder_waker));
        let cfg = NetConfig::new(ip, 24, Ipv4Addr::new(10, 42, 0, 1));
        let stack = NetStack::new(dev, cfg).unwrap();
        let driver_waker = stack.driver_waker();
        stack.device().set_rx_waker(Arc::clone(&driver_waker));
        let stack = Arc::new(Mutex::new(stack));
        let stop = Arc::new(AtomicBool::new(false));

        let net = network.clone();
        let stack_bg = Arc::clone(&stack);
        let waker_bg = Arc::clone(&driver_waker);
        let stop_bg = Arc::clone(&stop);
        let start = Instant::now();
        let driver = tokio::spawn(async move {
            while !stop_bg.load(Ordering::Relaxed) {
                let now_ns = start.elapsed().as_nanos() as u64;
                net.advance(now_ns);
                let (stats, next_dl, pending_tx) = {
                    let mut guard = stack_bg.lock();
                    let s = guard.poll_once(now_ns);
                    let dl = guard.next_tcp_timer_deadline_ns();
                    let pending = guard.has_pending_tcp_tx();
                    (s, dl, pending)
                };
                if stats.rx_frames == 0 && stats.tx_frames == 0 && !pending_tx {
                    let wait_dur = match next_dl {
                        Some(dl) if dl > now_ns => {
                            Duration::from_nanos(dl - now_ns).min(Duration::from_millis(1))
                        }
                        Some(_) => Duration::from_micros(50),
                        None => Duration::from_millis(1),
                    };
                    let wait = poll_fn(|cx| {
                        waker_bg.register(cx.waker());
                        if stop_bg.load(Ordering::Relaxed) {
                            return Poll::Ready(());
                        }
                        Poll::Pending
                    });
                    let _ = tokio::time::timeout(wait_dur, wait).await;
                } else {
                    tokio::task::yield_now().await;
                }
            }
        });

        Self {
            stack,
            waker: driver_waker,
            stop,
            driver: Some(driver),
        }
    }

    fn listen_tcp(&self, port: Option<u16>) -> io::Result<DpdkTcpListener> {
        let listener = self
            .stack
            .lock()
            .listen_tcp(port)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.waker.wake();
        Ok(listener)
    }

    fn connector(&self) -> SimTcpConnector {
        SimTcpConnector {
            stack: Arc::clone(&self.stack),
            waker: Arc::clone(&self.waker),
        }
    }
}

impl Drop for SimHost {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.waker.wake();
        self.stack.lock().shutdown_tcp();
        if let Some(handle) = self.driver.take() {
            handle.abort();
        }
    }
}

struct SimManagedTcpStream {
    inner: DpdkTcpStream,
    lifetime: Option<TransportLifetime>,
}

impl Drop for SimManagedTcpStream {
    fn drop(&mut self) {
        if let Some(lt) = self.lifetime.take() {
            lt.finish(Ok(()));
        }
    }
}

impl PollRead for SimManagedTcpStream {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        self.inner.poll_read(cx, buf)
    }
}

impl PollWrite for SimManagedTcpStream {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.inner.poll_write(cx, buf)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_flush(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_write_vectored(cx, bufs)
    }
}

impl SocketConfig for SimManagedTcpStream {
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        self.inner.set_keepalive(time, interval, retries)
    }
}

#[derive(Clone)]
struct SimTcpConnector {
    stack: Arc<Mutex<NetStack<SimPacketDevice>>>,
    waker: Arc<AtomicWaker>,
}

impl ConnectorSend for SimTcpConnector {
    type Stream = SimManagedTcpStream;

    fn connect(
        &self,
        addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let stack = Arc::clone(&self.stack);
        let waker = Arc::clone(&self.waker);
        async move {
            let SocketAddr::V4(v4) = addr else {
                lifetime.finish(Ok(()));
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "SimTcpConnector is IPv4-only",
                ));
            };
            let connect_fut = {
                let res = stack
                    .lock()
                    .connect_tcp(v4, None)
                    .map_err(|e| io::Error::other(e.to_string()));
                waker.wake();
                match res {
                    Ok(f) => f,
                    Err(e) => {
                        lifetime.finish(Ok(()));
                        return Err(e);
                    }
                }
            };
            tokio::select! {
                res = connect_fut => match res {
                    Ok(stream) => Ok(SimManagedTcpStream {
                        inner: stream,
                        lifetime: Some(lifetime),
                    }),
                    Err(e) => {
                        lifetime.finish(Ok(()));
                        Err(e)
                    }
                },
                () = lifetime.close_requested() => {
                    lifetime.finish(Ok(()));
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "connection attempt cancelled",
                    ))
                }
            }
        }
    }
}

/// Safe adapter bridging `DpdkTcpStream` (`aioduct::io::{PollRead, PollWrite}`) to
/// `tokio::io::{AsyncRead, AsyncWrite}` for `tokio_rustls::TlsAcceptor` on the simulated server.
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

/// Safe adapter bridging `aioduct::io::{PollRead, PollWrite}` streams to `hyper::rt::{Read, Write}`
/// for the local `hyper::server` instances in this test suite.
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

/// Safe adapter bridging `tokio_rustls::server::TlsStream<TokioIoAdapter>` back to `hyper::rt::{Read, Write}`.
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

fn make_self_signed_server_tls(alpn: Vec<Vec<u8>>) -> (tokio_rustls::TlsAcceptor, Certificate) {
    #[allow(deprecated, reason = "simulated TLS test explicitly uses ring")]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.clone().install_default();
    let provider = Arc::new(provider);
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "10.42.0.2".to_owned()])
            .unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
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

async fn echo_service(
    req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let body = req.into_body().collect().await?.to_bytes();
    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(body))
        .unwrap())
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
async fn sim_tcp_http1_large_post_keepalive_tso_and_impairment() {
    for (label, profile, payload_len) in [
        (
            "clean-tso",
            LinkProfile::default()
                .with_latency_ns(100_000)
                .with_offloads(tso_offloads()),
            512 * 1024,
        ),
        (
            "impaired-tso",
            LinkProfile::default()
                .with_latency_ns(200_000)
                .with_loss_ppm(15_000)
                .with_reorder_ppm(25_000)
                .with_duplicate_ppm(10_000)
                .with_seed(0xA10D_0C71)
                .with_offloads(tso_offloads()),
            256 * 1024,
        ),
    ] {
        let net = SimNetwork::new(profile);
        let client_host = SimHost::start(
            &net,
            MacAddr::new([0x02, 0, 0, 0, 0, 1]),
            Ipv4Addr::new(10, 42, 0, 1),
        );
        let server_host = SimHost::start(
            &net,
            MacAddr::new([0x02, 0, 0, 0, 0, 2]),
            Ipv4Addr::new(10, 42, 0, 2),
        );

        let listener = server_host.listen_tcp(Some(8080)).unwrap();
        let server_task = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(PollHyperIo(stream), service_fn(echo_service))
                        .await;
                });
            }
        });

        let client = HttpEngine::<TokioRuntime, SimTcpConnector>::builder_with_connector(
            client_host.connector(),
        )
        .build()
        .unwrap();

        let payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 37 + 13) % 251) as u8)
            .collect();
        let resp = tokio::time::timeout(
            Duration::from_secs(15),
            client
                .post("http://10.42.0.2:8080/echo")
                .unwrap()
                .body(payload.clone())
                .send(),
        )
        .await
        .unwrap_or_else(|_| panic!("{label}: HTTP/1.1 POST timed out"))
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{label}");
        assert_eq!(resp.version(), Version::HTTP_11, "{label}");
        let body = resp.bytes().await.unwrap();
        assert_eq!(body.len(), payload.len(), "{label}: length mismatch");
        assert_eq!(body.as_ref(), payload.as_slice(), "{label}: body mismatch");

        // Second request reuses the pooled keep-alive connection.
        let resp2 = tokio::time::timeout(
            Duration::from_secs(10),
            client.get("http://10.42.0.2:8080/ping").unwrap().send(),
        )
        .await
        .unwrap_or_else(|_| panic!("{label}: keep-alive GET timed out"))
        .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK, "{label}");
        assert!(resp2.bytes().await.unwrap().is_empty(), "{label}");

        server_task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_tcp_https_tls13_large_post_echo() {
    let profile = LinkProfile::default()
        .with_latency_ns(100_000)
        .with_offloads(tso_offloads());
    let net = SimNetwork::new(profile);
    let client_host = SimHost::start(
        &net,
        MacAddr::new([0x02, 0, 0, 0, 0, 1]),
        Ipv4Addr::new(10, 42, 0, 1),
    );
    let server_host = SimHost::start(
        &net,
        MacAddr::new([0x02, 0, 0, 0, 0, 2]),
        Ipv4Addr::new(10, 42, 0, 2),
    );

    let (acceptor, cert) = make_self_signed_server_tls(vec![b"http/1.1".to_vec()]);
    let listener = server_host.listen_tcp(Some(8443)).unwrap();
    let server_task = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(TokioIoAdapter(stream)).await else {
                    return;
                };
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(HyperIoAdapter(tls_stream), service_fn(echo_service))
                    .await;
            });
        }
    });

    let client = HttpEngine::<TokioRuntime, SimTcpConnector>::builder_with_connector(
        client_host.connector(),
    )
    .add_root_certificates(&[cert])
    .min_tls_version(TlsVersion::Tls1_3)
    .build()
    .unwrap();

    let payload: Vec<u8> = (0..(512 * 1024))
        .map(|i| ((i * 53 + 19) % 251) as u8)
        .collect();
    let resp = tokio::time::timeout(
        Duration::from_secs(15),
        client
            .post("https://10.42.0.2:8443/tls-echo")
            .unwrap()
            .body(payload.clone())
            .send(),
    )
    .await
    .expect("HTTPS POST timed out")
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.version(), Version::HTTP_11);
    let body = resp.bytes().await.unwrap();
    assert_eq!(body.as_ref(), payload.as_slice());

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_tcp_http2_alpn_multiplexed_concurrent_streams() {
    let profile = LinkProfile::default()
        .with_latency_ns(100_000)
        .with_offloads(tso_offloads());
    let net = SimNetwork::new(profile);
    let client_host = SimHost::start(
        &net,
        MacAddr::new([0x02, 0, 0, 0, 0, 1]),
        Ipv4Addr::new(10, 42, 0, 1),
    );
    let server_host = SimHost::start(
        &net,
        MacAddr::new([0x02, 0, 0, 0, 0, 2]),
        Ipv4Addr::new(10, 42, 0, 2),
    );

    let (acceptor, cert) = make_self_signed_server_tls(vec![b"h2".to_vec()]);
    let listener = server_host.listen_tcp(Some(8444)).unwrap();
    let server_task = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(TokioIoAdapter(stream)).await else {
                    return;
                };
                let _ = hyper::server::conn::http2::Builder::new(TokioHyperExecutor)
                    .serve_connection(HyperIoAdapter(tls_stream), service_fn(echo_service))
                    .await;
            });
        }
    });

    let client = HttpEngine::<TokioRuntime, SimTcpConnector>::builder_with_connector(
        client_host.connector(),
    )
    .add_root_certificates(&[cert])
    .build()
    .unwrap();

    // Warm up one HTTP/2 connection, then fire 8 concurrent multiplexed POST streams.
    let warmup = tokio::time::timeout(
        Duration::from_secs(10),
        client.get("https://10.42.0.2:8444/warmup").unwrap().send(),
    )
    .await
    .expect("H2 warmup timed out")
    .unwrap();
    assert_eq!(warmup.version(), Version::HTTP_2);
    assert_eq!(warmup.status(), StatusCode::OK);
    let _ = warmup.bytes().await.unwrap();

    let mut handles = Vec::new();
    for stream_idx in 0u8..8 {
        let client = client.clone();
        handles.push(tokio::spawn(async move {
            let payload: Vec<u8> = (0..(32 * 1024))
                .map(|i| ((i * 19 + usize::from(stream_idx) * 7) % 251) as u8)
                .collect();
            let url = format!("https://10.42.0.2:8444/stream/{stream_idx}");
            let resp = client
                .post(&url)
                .unwrap()
                .body(payload.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(resp.version(), Version::HTTP_2);
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.bytes().await.unwrap();
            assert_eq!(body.as_ref(), payload.as_slice());
        }));
    }

    for h in handles {
        tokio::time::timeout(Duration::from_secs(15), h)
            .await
            .expect("H2 concurrent stream timed out")
            .unwrap();
    }

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_tcp_websocket_upgrade_bidirectional_and_half_close() {
    let profile = LinkProfile::default()
        .with_latency_ns(100_000)
        .with_offloads(tso_offloads());
    let net = SimNetwork::new(profile);
    let client_host = SimHost::start(
        &net,
        MacAddr::new([0x02, 0, 0, 0, 0, 1]),
        Ipv4Addr::new(10, 42, 0, 1),
    );
    let server_host = SimHost::start(
        &net,
        MacAddr::new([0x02, 0, 0, 0, 0, 2]),
        Ipv4Addr::new(10, 42, 0, 2),
    );

    let listener = server_host.listen_tcp(Some(8085)).unwrap();
    let server_task = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let on_upgrade = hyper::upgrade::on(req);
                    tokio::spawn(async move {
                        let Ok(mut upgraded) = on_upgrade.await else {
                            return;
                        };
                        // Echo 2 length-prefixed WebSocket-like frames, then read until client
                        // performs SHUT_WR half-close, send a final goodbye frame, and close.
                        for _ in 0..2 {
                            let Ok(hdr) = hyper_read_exact(&mut upgraded, 4).await else {
                                return;
                            };
                            let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                            let Ok(msg) = hyper_read_exact(&mut upgraded, len).await else {
                                return;
                            };
                            let mut reply = Vec::with_capacity(4 + msg.len());
                            reply.extend_from_slice(&(msg.len() as u32).to_be_bytes());
                            reply.extend_from_slice(&msg);
                            if hyper_write_all(&mut upgraded, &reply).await.is_err() {
                                return;
                            }
                        }
                        // Wait for client SHUT_WR (EOF on server RX) while keeping server TX open!
                        let trailing = hyper_read_to_eof(&mut upgraded).await.unwrap();
                        assert!(trailing.is_empty());
                        let goodbye = b"ws-half-close-goodbye";
                        hyper_write_all(&mut upgraded, goodbye).await.unwrap();
                        hyper_shutdown(&mut upgraded).await.unwrap();
                    });

                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header(header::CONNECTION, "upgrade")
                            .header(header::UPGRADE, "websocket")
                            .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                });

                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(PollHyperIo(stream), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    let client = HttpEngine::<TokioRuntime, SimTcpConnector>::builder_with_connector(
        client_host.connector(),
    )
    .build()
    .unwrap();

    let resp = tokio::time::timeout(
        Duration::from_secs(10),
        client
            .get("http://10.42.0.2:8085/ws")
            .unwrap()
            .header(header::CONNECTION, HeaderValue::from_static("upgrade"))
            .header(header::UPGRADE, HeaderValue::from_static("websocket"))
            .header(
                HeaderName::from_static("sec-websocket-version"),
                HeaderValue::from_static("13"),
            )
            .header(
                HeaderName::from_static("sec-websocket-key"),
                HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
            )
            .send(),
    )
    .await
    .expect("WebSocket upgrade request timed out")
    .unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    let mut upgraded = tokio::time::timeout(Duration::from_secs(5), resp.upgrade())
        .await
        .expect("upgrade handoff timed out")
        .unwrap();

    // Exchange 2 bidirectional framed payloads (including a 16 KiB frame).
    for msg in [b"hello-dpdk-websocket".to_vec(), vec![0xCDu8; 16 * 1024]] {
        let mut frame = Vec::with_capacity(4 + msg.len());
        frame.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        frame.extend_from_slice(&msg);
        poll_write_all(&mut upgraded, &frame).await.unwrap();
        let hdr = poll_read_exact(&mut upgraded, 4).await.unwrap();
        let reply_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        assert_eq!(reply_len, msg.len());
        let reply = poll_read_exact(&mut upgraded, reply_len).await.unwrap();
        assert_eq!(reply, msg);
    }

    // Half-close client write side (`SHUT_WR`) and confirm server's final goodbye still arrives!
    poll_shutdown(&mut upgraded).await.unwrap();
    let goodbye = tokio::time::timeout(Duration::from_secs(5), poll_read_to_eof(&mut upgraded))
        .await
        .expect("WebSocket half-close drain timed out")
        .unwrap();
    assert_eq!(goodbye, b"ws-half-close-goodbye");

    server_task.abort();
}
