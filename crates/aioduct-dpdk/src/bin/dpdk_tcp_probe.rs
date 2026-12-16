//! Dual-side DPDK TCP HTTP/1.1, HTTPS/1.1, HTTP/2, and hybrid kernel-fallback probe.
//!
//! Supports both [`PortOwnershipMode::DedicatedVf`] and [`PortOwnershipMode::SharedBifurcated`]
//! (`rte_flow_isolate`) across arbitrary `1..=max_queues` workers with streaming byte-for-byte
//! `POST` payload verification and hardware/software TSO benchmarking.

#![forbid(unsafe_code)]
#![deny(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

#[cfg(not(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring")))]
compile_error!("dpdk-tcp-probe requires either the `rustls-aws-lc-rs` or `rustls-ring` feature");

use std::convert::Infallible;
use std::fs::File;
use std::future::Future;
use std::io::{self, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aioduct::HttpEngine;
use aioduct::runtime::tokio_rt::{TcpConnector as TokioTcpConnector, TokioRuntime};
use aioduct_dpdk::{
    AioductDpdkError, DpdkEalConfig, DpdkPort, DpdkPortConfig, DpdkRuntime, DpdkTcpStream,
    DpdkWorker, HybridTcpConnector, Ipv4Cidr, MemoryMode, OffloadOverrides, PollMode,
    PortOwnershipMode, pin_current_thread, read_linux_proc_arp, split_port_range,
};
use aioduct_dpdk_net::{ArpTable, MacAddr, NetConfig};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt as _, Full};
use hyper::rt::{Read as HyperRead, ReadBuf as HyperReadBuf, ReadBufCursor, Write as HyperWrite};
use hyper::service::service_fn;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf as TokioReadBuf};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Server,
    Client,
    KernelServer,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Proto {
    Http1,
    Https1,
    Http2,
}

impl Proto {
    fn uses_tls(self) -> bool {
        matches!(self, Self::Https1 | Self::Http2)
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Http1 => "http1",
            Self::Https1 => "https1",
            Self::Http2 => "http2",
        }
    }
}

struct PatternBody {
    remaining: u64,
    chunk: Bytes,
}

fn build_pattern_chunk(chunk_size: usize) -> Bytes {
    let mut buf = vec![0u8; chunk_size];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((i & 0xff) as u8) ^ 0xA5;
    }
    Bytes::from(buf)
}

impl PatternBody {
    fn new(total_bytes: u64, chunk: Bytes) -> Self {
        Self {
            remaining: total_bytes,
            chunk,
        }
    }
}

impl Body for PatternBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        let take = (self.remaining as usize).min(self.chunk.len());
        self.remaining -= take as u64;
        let data = if take == self.chunk.len() {
            self.chunk.clone()
        } else {
            self.chunk.slice(..take)
        };
        Poll::Ready(Some(Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

fn verify_pattern(mut chunk: &[u8], mut offset: u64, expected: &[u8]) -> bool {
    let period = expected.len();
    while !chunk.is_empty() {
        let pos = (offset as usize) % period;
        let take = chunk.len().min(period - pos);
        if chunk[..take] != expected[pos..pos + take] {
            return false;
        }
        chunk = &chunk[take..];
        offset += take as u64;
    }
    true
}

/// Safe adapter bridging [`DpdkTcpStream`] (`hyper::rt::{Read, Write}`) to `tokio::io`.
struct TokioIoAdapter(DpdkTcpStream);

impl AsyncRead for TokioIoAdapter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut TokioReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut scratch = [0u8; 32 * 1024];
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

/// Safe adapter bridging `tokio::io` (e.g., `tokio_rustls::server::TlsStream`) to `hyper::rt`.
struct HyperIoAdapter<T>(T);

impl<T: AsyncRead + Unpin> HyperRead for HyperIoAdapter<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut scratch = [0u8; 32 * 1024];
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

struct Args {
    role: Role,
    proto: Proto,
    mode: PortOwnershipMode,
    hugepages: bool,
    file_prefix: String,
    no_huge_mb: u32,
    lcores: Option<String>,
    pci: Option<String>,
    iova_mode: Option<String>,
    workers: usize,
    worker_cores: Vec<usize>,
    local_ip: Ipv4Addr,
    prefix_len: u8,
    gateway: Ipv4Addr,
    iface: Option<String>,
    peer_ip: Option<Ipv4Addr>,
    peer_mac: Option<MacAddr>,
    base_port: u16,
    client_port_start: u16,
    client_port_end: u16,
    mtu: u16,
    size_mb: u64,
    warmup_mb: u64,
    requests_per_worker: usize,
    streams_per_worker: usize,
    chunk_kb: usize,
    verify: bool,
    cipher: String,
    ca_cert_path: Option<String>,
    cert_path: String,
    key_path: String,
    dpdk_cidr: Option<Ipv4Cidr>,
    kernel_fallback_port: Option<u16>,
    hybrid_kernel_url: Option<String>,
    disable_hw_rx_cksum: bool,
    disable_hw_tx_cksum: bool,
    disable_hw_tso: bool,
    busy_poll: bool,
    server_expected_reqs: Option<u64>,
}

fn parse_args() -> Result<Args, String> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() {
        return Err(
            "usage: dpdk-tcp-probe <server|client|kernel-server> [--proto http1|https1|http2] \
             [--mode vf|bifurcated] [--huge|--no-huge] [--workers N] [--local-ip IP] ..."
                .into(),
        );
    }
    let role = match raw[0].as_str() {
        "server" => Role::Server,
        "client" => Role::Client,
        "kernel-server" => Role::KernelServer,
        other => {
            return Err(format!(
                "expected role `server`, `client`, or `kernel-server`, got `{other}`"
            ));
        }
    };

    let mut args = Args {
        role,
        proto: Proto::Http1,
        mode: PortOwnershipMode::SharedBifurcated,
        hugepages: false,
        file_prefix: "aioduct_tcp".to_owned(),
        no_huge_mb: 512,
        lcores: None,
        pci: None,
        iova_mode: Some("va".to_owned()),
        workers: 1,
        worker_cores: Vec::new(),
        local_ip: Ipv4Addr::UNSPECIFIED,
        prefix_len: 24,
        gateway: Ipv4Addr::UNSPECIFIED,
        iface: Some("bond0".to_owned()),
        peer_ip: None,
        peer_mac: None,
        base_port: 45300,
        client_port_start: 41000,
        client_port_end: 44000,
        mtu: 1500,
        size_mb: 256,
        warmup_mb: 16,
        requests_per_worker: 1,
        streams_per_worker: 1,
        chunk_kb: 256,
        verify: true,
        cipher: "aes128".to_owned(),
        ca_cert_path: None,
        cert_path: String::new(),
        key_path: String::new(),
        dpdk_cidr: None,
        kernel_fallback_port: None,
        hybrid_kernel_url: None,
        disable_hw_rx_cksum: false,
        disable_hw_tx_cksum: false,
        disable_hw_tso: false,
        busy_poll: true,
        server_expected_reqs: None,
    };

    let mut i = 1usize;
    while i < raw.len() {
        let key = raw[i].as_str();
        let next = |idx: &mut usize| -> Result<String, String> {
            *idx += 1;
            raw.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {key}"))
        };
        match key {
            "--proto" => {
                let v = next(&mut i)?;
                args.proto = match v.as_str() {
                    "http1" | "h1" => Proto::Http1,
                    "https1" | "https" => Proto::Https1,
                    "http2" | "h2" => Proto::Http2,
                    _ => return Err(format!("unknown --proto {v}")),
                };
            }
            "--mode" => {
                let v = next(&mut i)?;
                args.mode = match v.as_str() {
                    "vf" | "dedicated" => PortOwnershipMode::DedicatedVf,
                    "bifurcated" | "shared" => PortOwnershipMode::SharedBifurcated,
                    _ => return Err(format!("unknown --mode {v}")),
                };
            }
            "--huge" => args.hugepages = true,
            "--no-huge" => args.hugepages = false,
            "--file-prefix" => args.file_prefix = next(&mut i)?,
            "--no-huge-mb" => {
                args.no_huge_mb = next(&mut i)?.parse().map_err(|e| format!("bad mb: {e}"))?;
            }
            "--lcores" => args.lcores = Some(next(&mut i)?),
            "--pci" => args.pci = Some(next(&mut i)?),
            "--iova-mode" => args.iova_mode = Some(next(&mut i)?),
            "--workers" => {
                args.workers = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad workers: {e}"))?;
            }
            "--worker-cores" => {
                let s = next(&mut i)?;
                args.worker_cores = s
                    .split(',')
                    .filter(|p| !p.is_empty())
                    .map(|p| p.parse::<usize>().map_err(|e| format!("bad core {p}: {e}")))
                    .collect::<Result<_, _>>()?;
            }
            "--local-ip" => {
                args.local_ip = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad local-ip: {e}"))?;
            }
            "--prefix-len" => {
                args.prefix_len = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad prefix: {e}"))?;
            }
            "--gateway" => {
                args.gateway = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad gateway: {e}"))?;
            }
            "--iface" => args.iface = Some(next(&mut i)?),
            "--peer-ip" => {
                args.peer_ip = Some(
                    next(&mut i)?
                        .parse()
                        .map_err(|e| format!("bad peer-ip: {e}"))?,
                );
            }
            "--peer-mac" => {
                args.peer_mac = Some(
                    next(&mut i)?
                        .parse()
                        .map_err(|e| format!("bad peer-mac: {e}"))?,
                );
            }
            "--base-port" => {
                args.base_port = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad base-port: {e}"))?;
            }
            "--client-port-start" => {
                args.client_port_start = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad client-port-start: {e}"))?;
            }
            "--client-port-end" => {
                args.client_port_end = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad client-port-end: {e}"))?;
            }
            "--mtu" => {
                args.mtu = next(&mut i)?.parse().map_err(|e| format!("bad mtu: {e}"))?;
            }
            "--size-mb" => {
                args.size_mb = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad size-mb: {e}"))?;
            }
            "--warmup-mb" => {
                args.warmup_mb = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad warmup-mb: {e}"))?;
            }
            "--reqs" => {
                args.requests_per_worker = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad reqs: {e}"))?;
            }
            "--streams" => {
                args.streams_per_worker = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad streams: {e}"))?;
            }
            "--chunk-kb" => {
                args.chunk_kb = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad chunk-kb: {e}"))?;
            }
            "--verify" => {
                args.verify = next(&mut i)? != "0";
            }
            "--cipher" => args.cipher = next(&mut i)?,
            "--ca-cert" => args.ca_cert_path = Some(next(&mut i)?),
            "--cert" => args.cert_path = next(&mut i)?,
            "--key" => args.key_path = next(&mut i)?,
            "--dpdk-cidr" => {
                args.dpdk_cidr = Some(
                    next(&mut i)?
                        .parse()
                        .map_err(|e| format!("bad dpdk-cidr: {e}"))?,
                );
            }
            "--kernel-fallback-port" => {
                args.kernel_fallback_port = Some(
                    next(&mut i)?
                        .parse()
                        .map_err(|e| format!("bad kernel-fallback-port: {e}"))?,
                );
            }
            "--hybrid-kernel-url" => args.hybrid_kernel_url = Some(next(&mut i)?),
            "--disable-hw-rx-cksum" => args.disable_hw_rx_cksum = true,
            "--disable-hw-tx-cksum" => args.disable_hw_tx_cksum = true,
            "--disable-hw-tso" => args.disable_hw_tso = true,
            "--adaptive-poll" => args.busy_poll = false,
            "--expected-reqs" => {
                args.server_expected_reqs = Some(
                    next(&mut i)?
                        .parse()
                        .map_err(|e| format!("bad expected-reqs: {e}"))?,
                );
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    if args.gateway.is_unspecified() {
        args.gateway = args.local_ip;
    }
    if args.workers == 0
        || args.workers > usize::from(u16::MAX - args.base_port) + 1
        || args.workers > usize::from(u16::MAX)
        || args.base_port == 0
        || args.chunk_kb == 0
        || args.requests_per_worker == 0
        || args.streams_per_worker == 0
        || args.size_mb == 0
    {
        return Err(
            "invalid worker count, port range, chunk size, stream count, or request count/size"
                .into(),
        );
    }
    Ok(args)
}

fn load_certs(path: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    if path.ends_with(".der") {
        let raw =
            std::fs::read(Path::new(path)).map_err(|e| format!("read cert der {path}: {e}"))?;
        return Ok(vec![rustls::pki_types::CertificateDer::from(raw)]);
    }
    let cert_file = File::open(Path::new(path)).map_err(|e| format!("open cert {path}: {e}"))?;
    let mut cert_reader = BufReader::new(cert_file);
    rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("parse certs {path}: {e}"))
}

fn load_cert_and_key(
    cert_path: &str,
    key_path: &str,
) -> Result<
    (
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ),
    String,
> {
    let certs = load_certs(cert_path)?;
    let key = if key_path.ends_with(".der") {
        let raw = std::fs::read(Path::new(key_path))
            .map_err(|e| format!("read key der {key_path}: {e}"))?;
        rustls::pki_types::PrivateKeyDer::Pkcs8(raw.into())
    } else {
        let key_file =
            File::open(Path::new(key_path)).map_err(|e| format!("open key {key_path}: {e}"))?;
        let mut key_reader = BufReader::new(key_file);
        rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| format!("parse key {key_path}: {e}"))?
            .ok_or_else(|| "no private key found in PEM".to_owned())?
    };
    Ok((certs, key))
}

fn make_crypto_provider(cipher: &str) -> Arc<rustls::crypto::CryptoProvider> {
    #[cfg(feature = "rustls-aws-lc-rs")]
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(all(feature = "rustls-ring", not(feature = "rustls-aws-lc-rs")))]
    let mut provider = rustls::crypto::ring::default_provider();

    let (first, second) = if cipher == "aes256" {
        (
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        )
    } else {
        (
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
        )
    };
    provider.cipher_suites.sort_by_key(|suite| {
        if suite.suite() == first {
            0
        } else if suite.suite() == second {
            1
        } else {
            2
        }
    });
    Arc::new(provider)
}

fn make_server_tls(args: &Args) -> Result<Option<tokio_rustls::TlsAcceptor>, String> {
    if !args.proto.uses_tls() {
        return Ok(None);
    }
    let (certs, key) = load_cert_and_key(&args.cert_path, &args.key_path)?;
    let provider = make_crypto_provider(&args.cipher);
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("server tls versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("server cert: {e}"))?;
    tls.alpn_protocols = match args.proto {
        Proto::Http2 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        Proto::Https1 => vec![b"http/1.1".to_vec()],
        Proto::Http1 => Vec::new(),
    };
    Ok(Some(tokio_rustls::TlsAcceptor::from(Arc::new(tls))))
}

fn make_client_tls(args: &Args) -> Result<Option<aioduct::tls::RustlsConnector>, String> {
    if !args.proto.uses_tls() {
        return Ok(None);
    }
    let root_path = args.ca_cert_path.as_deref().unwrap_or(&args.cert_path);
    let certs = load_certs(root_path)?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots.add(cert).map_err(|e| format!("add root cert: {e}"))?;
    }
    let provider = make_crypto_provider(&args.cipher);
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("client tls versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = match args.proto {
        Proto::Http2 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        Proto::Https1 => vec![b"http/1.1".to_vec()],
        Proto::Http1 => Vec::new(),
    };
    Ok(Some(aioduct::tls::RustlsConnector::new(Arc::new(cfg))))
}

fn init_dpdk(args: &Args) -> Result<(DpdkRuntime, Arc<DpdkPort>), AioductDpdkError> {
    let memory = if args.hugepages {
        MemoryMode::HugePages {
            file_prefix: args.file_prefix.clone(),
            in_memory: true,
        }
    } else {
        MemoryMode::NoHuge {
            memory_mb: args.no_huge_mb,
        }
    };
    let mut eal = DpdkEalConfig::default();
    eal.program_name = "dpdk-tcp-probe".to_owned();
    eal.lcores = args.lcores.clone();
    eal.pci_allow = args.pci.clone().into_iter().collect();
    eal.memory = memory;
    eal.iova_mode = args.iova_mode.clone();
    let runtime = DpdkRuntime::init(&eal)?;
    let info = runtime.probe_port(0)?;
    eprintln!(
        "DPDK version={} port0 driver={} mac={} mtu={} max_rxq={} max_txq={} \
         hw_tcp=(rx_cksum={},tx_cksum={},tso={})",
        runtime.version(),
        info.driver_name,
        info.mac,
        info.mtu,
        info.max_rx_queues,
        info.max_tx_queues,
        info.offloads.rx_tcp_cksum,
        info.offloads.tx_tcp_cksum,
        info.offloads.tx_tcp_tso
    );

    let mut offloads = OffloadOverrides::default();
    offloads.disable_hw_rx_cksum = args.disable_hw_rx_cksum;
    offloads.disable_hw_tx_cksum = args.disable_hw_tx_cksum;
    offloads.disable_hw_tso = args.disable_hw_tso;

    let mut port_cfg = DpdkPortConfig::default();
    port_cfg.port_id = 0;
    port_cfg.num_queues = args.workers as u16;
    port_cfg.ownership_mode = args.mode;
    port_cfg.mtu = args.mtu;
    port_cfg.rx_desc = 4096;
    port_cfg.tx_desc = 2048;
    port_cfg.mbufs_per_queue = 8192;
    port_cfg.mempool_cache_size = 256;
    port_cfg.offloads = offloads;
    let port = runtime.open_port(&port_cfg)?;
    let caps = port.active_caps();
    eprintln!(
        "Port0 active: mac={} mtu={} isolated={} rss={} \
         rx_cksum=(ip={},tcp={}) tx_cksum=(ip={},tcp={}) tso=({},max={})",
        caps.mac,
        caps.mtu,
        caps.flow_isolated,
        caps.rss_enabled,
        caps.offloads.rx_ipv4_cksum,
        caps.offloads.rx_tcp_cksum,
        caps.offloads.tx_ipv4_cksum,
        caps.offloads.tx_tcp_cksum,
        caps.offloads.tx_tcp_tso,
        caps.offloads.max_tso_payload
    );
    Ok((runtime, port))
}

fn collect_neighbors(args: &Args) -> Result<Vec<(Ipv4Addr, MacAddr)>, String> {
    let mut neighbors = read_linux_proc_arp(args.iface.as_deref()).unwrap_or_default();
    if let Some(peer) = args.peer_ip {
        let next_hop = ArpTable::new(args.local_ip, args.prefix_len, args.gateway).next_hop(peer);
        if let Some(mac) = args.peer_mac {
            if mac == MacAddr::ZERO || mac.is_broadcast() {
                return Err("invalid next-hop MAC".into());
            }
            neighbors.push((next_hop, mac));
        }
        if args.mode == PortOwnershipMode::SharedBifurcated
            && !neighbors.iter().any(|(ip, _)| *ip == next_hop)
        {
            return Err(format!(
                "shared port has no neighbor for {next_hop}, supply --peer-mac for the next hop \
                 or populate the kernel neighbor cache"
            ));
        }
    }
    Ok(neighbors)
}

async fn handle_upload(
    req: Request<hyper::body::Incoming>,
    expected_pattern: Bytes,
    verify: bool,
    served_reqs: Arc<AtomicU64>,
    expected_total: Option<u64>,
    done: Arc<AtomicBool>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut body = req.into_body();
    let mut received = 0u64;
    let mut ok = true;
    while let Some(frame_res) = body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    if verify && !verify_pattern(data, received, &expected_pattern) {
                        ok = false;
                    }
                    received += data.len() as u64;
                }
            }
            Err(_) => {
                ok = false;
                break;
            }
        }
    }

    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    let summary = format!("ok={ok} bytes={received}");
    let count = served_reqs.fetch_add(1, Ordering::Relaxed) + 1;
    if let Some(exp) = expected_total
        && count >= exp
    {
        done.store(true, Ordering::Release);
    }
    let resp = Response::builder()
        .status(status)
        .header("x-path", "dpdk-tcp")
        .body(Full::new(Bytes::from(summary)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"err"))));
    Ok(resp)
}

async fn serve_kernel_http1_loop(
    listener: tokio::net::TcpListener,
    done: Arc<AtomicBool>,
    served: Option<(Arc<AtomicU64>, u64)>,
) {
    loop {
        if done.load(Ordering::Acquire) {
            break;
        }
        let accept_res = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        let Ok(Ok((stream, _))) = accept_res else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let served_c = served.clone();
        let done_c = Arc::clone(&done);
        tokio::spawn(async move {
            let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                let served_inner = served_c.clone();
                let done_inner = Arc::clone(&done_c);
                async move {
                    if let Some((counter, expected)) = served_inner {
                        let c = counter.fetch_add(1, Ordering::Relaxed) + 1;
                        if c >= expected {
                            done_inner.store(true, Ordering::Release);
                        }
                    }
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("x-path", "kernel-tcp")
                        .body(Full::new(Bytes::from_static(b"kernel-ok")))
                        .unwrap_or_else(|_| {
                            Response::new(Full::new(Bytes::from_static(b"kernel-ok")))
                        });
                    Ok::<_, Infallible>(resp)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(HyperIoAdapter(stream), svc)
                .await;
        });
    }
}

fn spawn_kernel_fallback_server(
    bind_ip: Ipv4Addr,
    port: u16,
    done: Arc<AtomicBool>,
) -> Result<std::thread::JoinHandle<()>, String> {
    let std_listener = std::net::TcpListener::bind(SocketAddr::from((bind_ip, port)))
        .map_err(|e| format!("bind kernel fallback TCP {bind_ip}:{port}: {e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("kernel fallback nonblocking: {e}"))?;
    std::thread::Builder::new()
        .name("kernel-tcp-fallback".to_owned())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                let Ok(listener) = tokio::net::TcpListener::from_std(std_listener) else {
                    return;
                };
                serve_kernel_http1_loop(listener, done, None).await;
            });
        })
        .map_err(|e| format!("spawn kernel fallback thread: {e}"))
}

fn run_server(args: Args) -> Result<(), String> {
    let (_runtime, port) = init_dpdk(&args).map_err(|e| e.to_string())?;
    let neighbors = collect_neighbors(&args)?;
    let tls_acceptor = make_server_tls(&args)?;
    let poll_mode = if args.busy_poll {
        PollMode::BusyPoll
    } else {
        PollMode::default()
    };

    let done = Arc::new(AtomicBool::new(false));
    let served_reqs = Arc::new(AtomicU64::new(0));
    let expected_pattern = build_pattern_chunk(args.chunk_kb * 1024);

    let kernel_thread = if let Some(kport) = args.kernel_fallback_port {
        Some(spawn_kernel_fallback_server(
            args.local_ip,
            kport,
            Arc::clone(&done),
        )?)
    } else {
        None
    };

    let mut workers = Vec::with_capacity(args.workers);
    let mut threads = Vec::with_capacity(args.workers);

    for w in 0..args.workers {
        let q = w as u16;
        let q_dev = port.queue_device(q).map_err(|e| e.to_string())?;
        let mut net_cfg = NetConfig::new(args.local_ip, args.prefix_len, args.gateway);
        net_cfg.static_neighbors = neighbors.clone();
        net_cfg.rx_ring_capacity = 8192;
        net_cfg.tx_ring_capacity = 8192;
        let flow_hook = port.flow_hook(q, args.local_ip);
        let pmd_core = args.worker_cores.get(w * 2).copied();
        let app_core = args.worker_cores.get(w * 2 + 1).copied();
        let worker = DpdkWorker::spawn(
            format!("dpdk-tcp-srv-pmd-{w}"),
            q_dev,
            net_cfg,
            flow_hook,
            poll_mode,
            pmd_core,
        )
        .map_err(|e| e.to_string())?;

        let listen_port = args.base_port + q;
        let listener = worker
            .handle()
            .listen_tcp(Some(listen_port))
            .map_err(|e| format!("listen TCP port {listen_port}: {e}"))?;

        let tls_clone = tls_acceptor.clone();
        let proto = args.proto;
        let served_clone = Arc::clone(&served_reqs);
        let done_clone = Arc::clone(&done);
        let expected = args.server_expected_reqs;
        let verify = args.verify;
        let pat_clone = expected_pattern.clone();

        let handle = std::thread::Builder::new()
            .name(format!("dpdk-tcp-srv-app-{w}"))
            .spawn(move || {
                if let Some(cpu) = app_core {
                    pin_current_thread(cpu);
                }
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(async move {
                    loop {
                        if done_clone.load(Ordering::Acquire) {
                            break;
                        }
                        let accepted =
                            tokio::time::timeout(Duration::from_millis(200), listener.accept())
                                .await;
                        let Ok(Ok((stream, _peer))) = accepted else {
                            continue;
                        };
                        let tls_opt = tls_clone.clone();
                        let served = Arc::clone(&served_clone);
                        let done_req = Arc::clone(&done_clone);
                        let pat = pat_clone.clone();
                        tokio::spawn(async move {
                            let svc = service_fn(move |req| {
                                handle_upload(
                                    req,
                                    pat.clone(),
                                    verify,
                                    Arc::clone(&served),
                                    expected,
                                    Arc::clone(&done_req),
                                )
                            });
                            match (proto, tls_opt) {
                                (Proto::Http1, _) => {
                                    let _ = hyper::server::conn::http1::Builder::new()
                                        .serve_connection(stream, svc)
                                        .await;
                                }
                                (Proto::Https1, Some(acceptor)) => {
                                    if let Ok(tls_stream) =
                                        acceptor.accept(TokioIoAdapter(stream)).await
                                    {
                                        let _ = hyper::server::conn::http1::Builder::new()
                                            .serve_connection(HyperIoAdapter(tls_stream), svc)
                                            .await;
                                    }
                                }
                                (Proto::Http2, Some(acceptor)) => {
                                    if let Ok(tls_stream) =
                                        acceptor.accept(TokioIoAdapter(stream)).await
                                    {
                                        let _ = hyper::server::conn::http2::Builder::new(
                                            TokioHyperExecutor,
                                        )
                                        .initial_stream_window_size(16 * 1024 * 1024)
                                        .initial_connection_window_size(32 * 1024 * 1024)
                                        .serve_connection(HyperIoAdapter(tls_stream), svc)
                                        .await;
                                    }
                                }
                                _ => {}
                            }
                        });
                    }
                });
            })
            .map_err(|e| format!("spawn server app thread {w}: {e}"))?;

        workers.push(worker);
        threads.push(handle);
    }

    eprintln!(
        "SERVER_READY proto={} workers={} base_port={} mode={:?} expected_reqs={:?}",
        args.proto.as_str(),
        args.workers,
        args.base_port,
        args.mode,
        args.server_expected_reqs
    );

    if args.server_expected_reqs.is_some() {
        while !done.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(Duration::from_millis(200));
    } else {
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    done.store(true, Ordering::Release);
    for w in workers {
        w.shutdown();
    }
    for t in threads {
        let _ = t.join();
    }
    if let Some(kt) = kernel_thread {
        let _ = kt.join();
    }

    if let Ok(stats) = port.stats() {
        eprintln!(
            "SERVER_STATS served={} rx_pkts={} tx_pkts={} rx_bytes={} tx_bytes={} \
             imissed={} ierrors={} oerrors={} rx_nombuf={} active_flows={}",
            served_reqs.load(Ordering::Relaxed),
            stats.ipackets,
            stats.opackets,
            stats.ibytes,
            stats.obytes,
            stats.imissed,
            stats.ierrors,
            stats.oerrors,
            stats.rx_nombuf,
            port.active_flow_count()
        );
    }
    Ok(())
}

fn run_kernel_server(args: Args) -> Result<(), String> {
    let std_listener =
        std::net::TcpListener::bind(SocketAddr::from((args.local_ip, args.base_port)))
            .map_err(|e| format!("bind kernel TCP {}:{}: {e}", args.local_ip, args.base_port))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("kernel nonblocking: {e}"))?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio rt: {e}"))?;
    let served = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let expected = args.server_expected_reqs.unwrap_or(1);

    rt.block_on(async {
        let listener = tokio::net::TcpListener::from_std(std_listener)
            .map_err(|e| format!("tokio listener: {e}"))?;
        eprintln!(
            "KERNEL_READY ip={} port={} expected_reqs={expected}",
            args.local_ip, args.base_port
        );
        serve_kernel_http1_loop(listener, done, Some((Arc::clone(&served), expected))).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        Ok::<(), String>(())
    })?;
    eprintln!(
        "KERNEL_SERVER_STATS served={}",
        served.load(Ordering::Relaxed)
    );
    Ok(())
}

struct WorkerRunResult {
    worker_id: usize,
    bytes: u64,
    elapsed: Duration,
    finish_offset: Duration,
    dpdk_connects: usize,
    kernel_connects: usize,
}

async fn send_upload_stream<K>(
    client: &aioduct::HttpEngine<TokioRuntime, HybridTcpConnector<K>>,
    url: &str,
    pattern: &Bytes,
    total_bytes_per_req: u64,
    reqs: usize,
    label: &str,
) -> Result<u64, String>
where
    K: aioduct::runtime::ConnectorSend + Clone + 'static,
{
    let mut sent = 0u64;
    for r in 0..reqs {
        let body = PatternBody::new(total_bytes_per_req, pattern.clone())
            .map_err(|never| match never {})
            .boxed_unsync();
        let resp = client
            .post(url)
            .map_err(|e| format!("req build {label}r{r}: {e}"))?
            .body_stream(body)
            .send()
            .await
            .map_err(|e| format!("req send {label}r{r}: {e}"))?;
        if resp.status() != StatusCode::OK {
            return Err(format!("{label} req {r} bad status {}", resp.status()));
        }
        let _ = resp
            .bytes()
            .await
            .map_err(|e| format!("resp body {label}r{r}: {e}"))?;
        sent += total_bytes_per_req;
    }
    Ok(sent)
}

fn parse_http_url_socket_addr(url: &str) -> Option<SocketAddr> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let authority = rest.split('/').next()?;
    authority.parse::<SocketAddr>().ok()
}

fn run_client(args: Args) -> Result<(), String> {
    if args.streams_per_worker > 1 && args.proto != Proto::Http2 {
        return Err("--streams > 1 is only supported with --proto http2".to_owned());
    }
    let peer_ip = args
        .peer_ip
        .ok_or_else(|| "client role requires --peer-ip".to_owned())?;
    let (_runtime, port) = init_dpdk(&args).map_err(|e| e.to_string())?;
    let neighbors = collect_neighbors(&args)?;
    let client_tls = make_client_tls(&args)?;
    let dpdk_cidr = match args.dpdk_cidr {
        Some(cidr) => cidr,
        None => Ipv4Cidr::new(args.local_ip, args.prefix_len).map_err(|e| e.to_string())?,
    };
    let poll_mode = if args.busy_poll {
        PollMode::BusyPoll
    } else {
        PollMode::default()
    };

    let slices = split_port_range(args.client_port_start..=args.client_port_end, args.workers)
        .map_err(|e| e.to_string())?;
    let total_bytes_per_req = args.size_mb * 1024 * 1024;
    let warmup_bytes = args.warmup_mb * 1024 * 1024;
    let pattern_chunk = build_pattern_chunk(args.chunk_kb * 1024);
    let scheme = if args.proto.uses_tls() {
        "https"
    } else {
        "http"
    };

    let (ready_tx, ready_rx) = mpsc::channel::<tokio::sync::oneshot::Sender<()>>();
    let mut workers = Vec::with_capacity(args.workers);
    let mut handles = Vec::with_capacity(args.workers);
    let base_instant = Instant::now();

    for (w, slice) in slices.into_iter().enumerate() {
        let q = w as u16;
        let q_dev = port.queue_device(q).map_err(|e| e.to_string())?;
        let mut net_cfg = NetConfig::new(args.local_ip, args.prefix_len, args.gateway);
        net_cfg.ephemeral_ports = slice;
        net_cfg.static_neighbors = neighbors.clone();
        net_cfg.rx_ring_capacity = 8192;
        net_cfg.tx_ring_capacity = 8192;
        let flow_hook = port.flow_hook(q, args.local_ip);
        let pmd_core = args.worker_cores.get(w * 2).copied();
        let app_core = args.worker_cores.get(w * 2 + 1).copied();
        let worker = DpdkWorker::spawn(
            format!("dpdk-tcp-cli-pmd-{w}"),
            q_dev,
            net_cfg,
            flow_hook,
            poll_mode,
            pmd_core,
        )
        .map_err(|e| e.to_string())?;

        let worker_handle = worker.handle();
        let tls_clone = client_tls.clone();
        let ready = ready_tx.clone();
        let target_port = args.base_port + q;
        let reqs = args.requests_per_worker;
        let streams = args.streams_per_worker;
        let proto = args.proto;
        let pat_clone = pattern_chunk.clone();
        let hybrid_url = if w == 0 {
            args.hybrid_kernel_url.clone()
        } else {
            None
        };

        let handle = std::thread::Builder::new()
            .name(format!("dpdk-tcp-cli-app-{w}"))
            .spawn(move || -> Result<WorkerRunResult, String> {
                if let Some(cpu) = app_core {
                    pin_current_thread(cpu);
                }
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("tokio rt: {e}"))?;
                rt.block_on(async move {
                    let kernel_exclude = hybrid_url
                        .as_deref()
                        .and_then(parse_http_url_socket_addr);
                    let connector = if let Some(excluded) = kernel_exclude {
                        HybridTcpConnector::with_predicate(
                            worker_handle,
                            TokioTcpConnector,
                            move |addr| {
                                addr != excluded
                                    && matches!(addr, SocketAddr::V4(v4) if dpdk_cidr.contains(*v4.ip()))
                            },
                        )
                    } else {
                        HybridTcpConnector::new(
                            worker_handle,
                            TokioTcpConnector,
                            vec![dpdk_cidr],
                        )
                    };
                    let mut builder = HttpEngine::<TokioRuntime, _>::builder_with_connector(
                        connector.clone(),
                    )
                    .timeout(Duration::from_secs(120));
                    if let Some(tls) = tls_clone {
                        builder = builder.tls(tls);
                    }
                    if proto == Proto::Http2 {
                        builder = builder.http2(
                            aioduct::Http2Config::new()
                                .initial_stream_window_size(16 * 1024 * 1024)
                                .initial_connection_window_size(32 * 1024 * 1024),
                        );
                    }
                    let client = builder
                        .build()
                        .map_err(|e| format!("build client {w}: {e}"))?;

                    let url = format!("{scheme}://{peer_ip}:{target_port}/upload");

                    // Optional warmup + same-client kernel fallback outside the timed interval.
                    if warmup_bytes > 0 {
                        let _ = send_upload_stream(
                            &client,
                            &url,
                            &pat_clone,
                            warmup_bytes,
                            1,
                            &format!("warmup-w{w}"),
                        )
                        .await?;
                    }

                    if let Some(kurl) = hybrid_url {
                        let kernel_before = connector.kernel_connects();
                        let kresp = client
                            .get(&kurl)
                            .map_err(|e| format!("kernel fallback req: {e}"))?
                            .send()
                            .await
                            .map_err(|e| format!("kernel fallback send: {e}"))?;
                        if kresp.status() != StatusCode::OK {
                            return Err(format!(
                                "kernel fallback bad status {}",
                                kresp.status()
                            ));
                        }
                        let kbody = kresp
                            .bytes()
                            .await
                            .map_err(|e| format!("kernel fallback body: {e}"))?;
                        if kbody.as_ref() != b"kernel-ok" {
                            return Err(format!(
                                "kernel fallback unexpected body len={}",
                                kbody.len()
                            ));
                        }
                        if connector.kernel_connects() <= kernel_before {
                            return Err(format!(
                                "kernel fallback url {kurl} did not route via kernel connector"
                            ));
                        }
                        eprintln!(
                            "HYBRID_KERNEL_FALLBACK_OK url={kurl} dpdk_connects={} kernel_connects={}",
                            connector.dpdk_connects(),
                            connector.kernel_connects()
                        );
                    }

                    let (go_tx, go_rx) = tokio::sync::oneshot::channel();
                    ready
                        .send(go_tx)
                        .map_err(|_| "client startup cancelled".to_owned())?;
                    drop(ready);
                    go_rx
                        .await
                        .map_err(|_| "another worker failed during warmup".to_owned())?;

                    let start = Instant::now();
                    let mut bytes_sent = 0u64;

                    if proto == Proto::Http2 && streams > 1 {
                        let mut join_set = Vec::with_capacity(streams);
                        for s in 0..streams {
                            let c = client.clone();
                            let u = url.clone();
                            let p = pat_clone.clone();
                            join_set.push(tokio::spawn(async move {
                                send_upload_stream(
                                    &c,
                                    &u,
                                    &p,
                                    total_bytes_per_req,
                                    reqs,
                                    &format!("w{w}s{s}"),
                                )
                                .await
                            }));
                        }
                        for task in join_set {
                            bytes_sent += task
                                .await
                                .map_err(|e| format!("join stream task: {e}"))??;
                        }
                    } else {
                        bytes_sent += send_upload_stream(
                            &client,
                            &url,
                            &pat_clone,
                            total_bytes_per_req,
                            reqs,
                            &format!("w{w}"),
                        )
                        .await?;
                    }

                    let elapsed = start.elapsed();
                    let finish_offset = base_instant.elapsed();
                    Ok(WorkerRunResult {
                        worker_id: w,
                        bytes: bytes_sent,
                        elapsed,
                        finish_offset,
                        dpdk_connects: connector.dpdk_connects(),
                        kernel_connects: connector.kernel_connects(),
                    })
                })
            })
            .map_err(|e| format!("spawn client app thread {w}: {e}"))?;

        workers.push(worker);
        handles.push(handle);
    }
    drop(ready_tx);

    let starters: Vec<_> = ready_rx.into_iter().collect();
    let wall_start = Instant::now();
    if starters.len() == args.workers {
        for tx in starters {
            let _ = tx.send(());
        }
    } else {
        drop(starters);
    }

    let mut results = Vec::with_capacity(args.workers);
    for h in handles {
        let res = h
            .join()
            .map_err(|_| "client app thread panicked".to_owned())??;
        results.push(res);
    }
    let wall = wall_start.elapsed();

    for w in workers {
        w.shutdown();
    }

    let total_bytes: u64 = results.iter().map(|r| r.bytes).sum();
    let agg_gbps = (total_bytes as f64 * 8.0) / (wall.as_secs_f64() * 1e9);
    let sum_gbps: f64 = results
        .iter()
        .map(|r| (r.bytes as f64 * 8.0) / (r.elapsed.as_secs_f64() * 1e9))
        .sum();
    let min_finish = results
        .iter()
        .map(|r| r.finish_offset)
        .min()
        .unwrap_or(Duration::ZERO);
    let max_finish = results
        .iter()
        .map(|r| r.finish_offset)
        .max()
        .unwrap_or(Duration::ZERO);
    let skew_ms = max_finish.saturating_sub(min_finish).as_secs_f64() * 1e3;

    for r in &results {
        let w_gbps = (r.bytes as f64 * 8.0) / (r.elapsed.as_secs_f64() * 1e9);
        eprintln!(
            "WORKER_{} bytes={} elapsed_ms={:.1} gbps={:.2} dpdk_connects={} kernel_connects={}",
            r.worker_id,
            r.bytes,
            r.elapsed.as_secs_f64() * 1e3,
            w_gbps,
            r.dpdk_connects,
            r.kernel_connects
        );
    }
    eprintln!(
        "CLIENT_SUMMARY proto={} workers={} total_mb={} wall_ms={:.1} agg_gbps={:.2} sum_gbps={:.2} finish_skew_ms={:.2}",
        args.proto.as_str(),
        args.workers,
        total_bytes / (1024 * 1024),
        wall.as_secs_f64() * 1e3,
        agg_gbps,
        sum_gbps,
        skew_ms
    );

    if let Ok(stats) = port.stats() {
        eprintln!(
            "CLIENT_STATS rx_pkts={} tx_pkts={} rx_bytes={} tx_bytes={} \
             imissed={} ierrors={} oerrors={} rx_nombuf={} active_flows={}",
            stats.ipackets,
            stats.opackets,
            stats.ibytes,
            stats.obytes,
            stats.imissed,
            stats.ierrors,
            stats.oerrors,
            stats.rx_nombuf,
            port.active_flow_count()
        );
    }
    Ok(())
}

fn main() {
    let res = parse_args().and_then(|args| match args.role {
        Role::Server => run_server(args),
        Role::Client => run_client(args),
        Role::KernelServer => run_kernel_server(args),
    });
    if let Err(err) = res {
        eprintln!("dpdk-tcp-probe error: {err}");
        std::process::exit(1);
    }
}
