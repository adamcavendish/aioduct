//! Dual-side DPDK HTTP/3 probe and hybrid kernel-fallback verifier.
//!
//! Supports both [`PortOwnershipMode::DedicatedVf`] and [`PortOwnershipMode::SharedBifurcated`]
//! (`rte_flow_isolate`) across arbitrary `1..=max_queues` workers with byte-for-byte `POST`
//! payload verification.

#![forbid(unsafe_code)]
#![deny(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

#[cfg(not(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring")))]
compile_error!("dpdk-h3-probe requires either the `rustls-aws-lc-rs` or `rustls-ring` feature");

use std::convert::Infallible;
use std::fs::File;
use std::io::BufReader;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aioduct::{Http3Config, TokioClient};
use aioduct_dpdk::server::DpdkH3ServerEndpoint;
use aioduct_dpdk::{
    AioductDpdkError, DpdkEalConfig, DpdkPort, DpdkPortConfig, DpdkRuntime, DpdkWorker,
    HybridH3SocketFactory, Ipv4Cidr, MemoryMode, OffloadOverrides, PollMode, PortOwnershipMode,
    pin_current_thread, read_linux_proc_arp, split_port_range,
};
use aioduct_dpdk_net::{ArpTable, MacAddr, NetConfig};
use bytes::{Buf, Bytes};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt as _;
use quinn::Runtime as _;
use tokio::sync::oneshot;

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

#[derive(Clone, Debug)]
struct Args {
    role: String,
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
    requests_per_worker: usize,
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
    busy_poll: bool,
    server_expected_reqs: Option<u64>,
}

fn parse_args() -> Result<Args, String> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() {
        return Err("usage: dpdk-h3-probe <server|client> [options]".to_owned());
    }
    let role = raw[0].clone();
    let mut args = Args {
        role,
        mode: PortOwnershipMode::SharedBifurcated,
        hugepages: false,
        file_prefix: "aioduct_h3".to_owned(),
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
        base_port: 44300,
        client_port_start: 41000,
        client_port_end: 44000,
        mtu: 1500,
        size_mb: 256,
        requests_per_worker: 1,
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
            "--reqs" => {
                args.requests_per_worker = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad reqs: {e}"))?;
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
        || args.size_mb == 0
    {
        return Err("invalid worker count, port range, chunk size or request count/size".into());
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
    #[allow(
        deprecated,
        reason = "rustls-ring explicitly selects the ring provider"
    )]
    let mut provider = rustls::crypto::ring::default_provider();

    // RFC 9001 requires TLS13_AES_128_GCM_SHA256 for Initial packet protection.
    if cipher == "aes256" {
        provider.cipher_suites.sort_by_key(|suite| {
            if suite.suite() == rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 {
                0
            } else if suite.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 {
                1
            } else {
                2
            }
        });
    } else {
        provider.cipher_suites.sort_by_key(|suite| {
            if suite.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 {
                0
            } else if suite.suite() == rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 {
                1
            } else {
                2
            }
        });
    }
    Arc::new(provider)
}

fn make_server_config(args: &Args) -> Result<quinn::ServerConfig, String> {
    let (certs, key) = load_cert_and_key(&args.cert_path, &args.key_path)?;
    let provider = make_crypto_provider(&args.cipher);
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("server tls versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("server cert: {e}"))?;
    tls.alpn_protocols = vec![b"h3".to_vec()];

    let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| format!("quic server cfg: {e}"))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(quinn::VarInt::from_u32(32 * 1024 * 1024));
    transport.receive_window(quinn::VarInt::from_u32(64 * 1024 * 1024));
    transport.send_window(64 * 1024 * 1024);
    transport.initial_rtt(Duration::from_millis(1));
    transport.initial_mtu(args.mtu.saturating_sub(28).max(1200));
    transport.mtu_discovery_config(None);
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

fn make_client_tls(args: &Args) -> Result<Arc<rustls::ClientConfig>, String> {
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
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    Ok(Arc::new(cfg))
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
    eal.program_name = "dpdk-h3-probe".to_owned();
    eal.lcores = args.lcores.clone();
    eal.pci_allow = args.pci.clone().into_iter().collect();
    eal.memory = memory;
    eal.iova_mode = args.iova_mode.clone();
    let runtime = DpdkRuntime::init(&eal)?;
    let info = runtime.probe_port(0)?;
    eprintln!(
        "DPDK version={} port0 driver={} mac={} mtu={} max_rxq={} max_txq={} hw_cksum=(rx_ip={},rx_udp={},tx_ip={},tx_udp={})",
        runtime.version(),
        info.driver_name,
        info.mac,
        info.mtu,
        info.max_rx_queues,
        info.max_tx_queues,
        info.offloads.rx_ipv4_cksum,
        info.offloads.rx_udp_cksum,
        info.offloads.tx_ipv4_cksum,
        info.offloads.tx_udp_cksum
    );

    let mut offloads = OffloadOverrides::default();
    offloads.disable_hw_rx_cksum = args.disable_hw_rx_cksum;
    offloads.disable_hw_tx_cksum = args.disable_hw_tx_cksum;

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
        "Port0 active: mac={} mtu={} isolated={} rss={} rx_cksum=({},{}) tx_cksum=({},{})",
        caps.mac,
        caps.mtu,
        caps.flow_isolated,
        caps.rss_enabled,
        caps.offloads.rx_ipv4_cksum,
        caps.offloads.rx_udp_cksum,
        caps.offloads.tx_ipv4_cksum,
        caps.offloads.tx_udp_cksum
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
                "shared port has no neighbor for {next_hop}, supply --peer-mac for the next hop or populate the kernel neighbor cache"
            ));
        }
    }
    Ok(neighbors)
}

fn spawn_endpoint_close_watcher(endpoint: quinn::Endpoint, done: Arc<AtomicBool>) {
    tokio::spawn(async move {
        while !done.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        endpoint.close(0u32.into(), b"done");
    });
}

async fn serve_h3_endpoint(
    endpoint: quinn::Endpoint,
    verify: bool,
    expected_pattern: Bytes,
    served_reqs: Arc<AtomicU64>,
    expected_reqs: Option<u64>,
    done: Arc<AtomicBool>,
    tag: &'static str,
) {
    while !done.load(Ordering::Acquire) {
        let Some(incoming) = endpoint.accept().await else {
            break;
        };
        let served = Arc::clone(&served_reqs);
        let done_flag = Arc::clone(&done);
        let pat = expected_pattern.clone();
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
                let served = Arc::clone(&served);
                let done_flag = Arc::clone(&done_flag);
                let pat = pat.clone();
                tokio::spawn(async move {
                    let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                        return;
                    };
                    let mut total: u64 = 0;
                    let mut ok = true;
                    loop {
                        let mut chunk = match stream.recv_data().await {
                            Ok(Some(chunk)) => chunk,
                            Ok(None) => break,
                            Err(error) => {
                                eprintln!("{tag} request body failed after {total} bytes: {error}");
                                return;
                            }
                        };
                        while chunk.has_remaining() {
                            let s = chunk.chunk();
                            if verify && ok && !verify_pattern(s, total, &pat) {
                                ok = false;
                            }
                            let n = s.len();
                            total += n as u64;
                            chunk.advance(n);
                        }
                    }
                    let status = if ok {
                        http::StatusCode::OK
                    } else {
                        http::StatusCode::BAD_REQUEST
                    };
                    let body = format!("{tag}:bytes={total}:ok={ok}:verified={verify}");
                    let Ok(resp) = http::Response::builder().status(status).body(()) else {
                        return;
                    };
                    if stream.send_response(resp).await.is_err()
                        || stream.send_data(Bytes::from(body)).await.is_err()
                        || stream.finish().await.is_err()
                        || !ok
                    {
                        return;
                    }
                    let count = served.fetch_add(1, Ordering::AcqRel) + 1;
                    if let Some(target) = expected_reqs
                        && count >= target
                    {
                        done_flag.store(true, Ordering::Release);
                    }
                });
            }
        });
    }
}

fn run_server(args: Args) -> Result<(), String> {
    if args.mode == PortOwnershipMode::SharedBifurcated && args.peer_ip.is_none() {
        return Err("shared probe server requires --peer-ip for next-hop validation".into());
    }
    let neighbors = collect_neighbors(&args)?;
    let (_rt, port) = init_dpdk(&args).map_err(|e| e.to_string())?;
    let mut args = args;
    args.mtu = port.active_caps().mtu;
    let server_cfg = make_server_config(&args)?;
    let poll_mode = if args.busy_poll {
        PollMode::BusyPoll
    } else {
        PollMode::default()
    };

    let done = Arc::new(AtomicBool::new(false));
    let served_reqs = Arc::new(AtomicU64::new(0));
    let expected_pattern = build_pattern_chunk(args.chunk_kb * 1024);
    let mut workers = Vec::with_capacity(args.workers);
    let mut threads = Vec::with_capacity(args.workers);

    for w in 0..args.workers {
        let q = w as u16;
        let q_dev = port.queue_device(q).map_err(|e| e.to_string())?;
        let mut net_cfg = NetConfig::new(args.local_ip, args.prefix_len, args.gateway);
        net_cfg.static_neighbors = neighbors.clone();
        net_cfg.rx_ring_capacity = 8192;
        net_cfg.tx_ring_capacity = 8192;
        net_cfg.max_transmit_segments = 64;
        net_cfg.max_receive_segments = 16;
        let flow_hook = port.flow_hook(q, args.local_ip);
        let pmd_core = args.worker_cores.get(w * 2).copied();
        let app_core = args.worker_cores.get(w * 2 + 1).copied();
        let worker = DpdkWorker::spawn(
            format!("dpdk-srv-pmd-{w}"),
            q_dev,
            net_cfg,
            flow_hook,
            poll_mode,
            pmd_core,
        )
        .map_err(|e| e.to_string())?;

        let listen_port = args.base_port + q;
        let sock = worker
            .handle()
            .bind_udp(Some(listen_port))
            .map_err(|e| format!("bind server port {listen_port}: {e}"))?;

        let cfg_clone = server_cfg.clone();
        let served_clone = Arc::clone(&served_reqs);
        let done_clone = Arc::clone(&done);
        let expected = args.server_expected_reqs;
        let verify = args.verify;
        let pat_clone = expected_pattern.clone();
        let handle = std::thread::Builder::new()
            .name(format!("dpdk-srv-app-{w}"))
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
                    let Ok(ep) = DpdkH3ServerEndpoint::new(sock, cfg_clone) else {
                        return;
                    };
                    let raw = ep.into_inner();
                    spawn_endpoint_close_watcher(raw.clone(), Arc::clone(&done_clone));
                    serve_h3_endpoint(
                        raw,
                        verify,
                        pat_clone,
                        served_clone,
                        expected,
                        done_clone,
                        "dpdk",
                    )
                    .await;
                });
            })
            .map_err(|e| format!("spawn app thread: {e}"))?;

        workers.push(worker);
        threads.push(handle);
    }

    // Optional kernel H3 fallback server in the same process.
    let kernel_thread = if let Some(kport) = args.kernel_fallback_port {
        let cfg_clone = server_cfg;
        let done_clone = Arc::clone(&done);
        let served_clone = Arc::clone(&served_reqs);
        let expected = args.server_expected_reqs;
        let verify = args.verify;
        let bind_ip = args.local_ip;
        let pat_clone = expected_pattern.clone();
        Some(
            std::thread::Builder::new()
                .name("kernel-srv-fallback".to_owned())
                .spawn(move || {
                    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    else {
                        return;
                    };
                    rt.block_on(async move {
                        let Ok(std_sock) = UdpSocket::bind(SocketAddr::from((bind_ip, kport)))
                        else {
                            return;
                        };
                        let Ok(wrapped) = quinn::TokioRuntime.wrap_udp_socket(std_sock) else {
                            return;
                        };
                        let Ok(raw) = quinn::Endpoint::new_with_abstract_socket(
                            quinn::EndpointConfig::default(),
                            Some(cfg_clone),
                            wrapped,
                            Arc::new(quinn::TokioRuntime),
                        ) else {
                            return;
                        };
                        spawn_endpoint_close_watcher(raw.clone(), Arc::clone(&done_clone));
                        serve_h3_endpoint(
                            raw,
                            verify,
                            pat_clone,
                            served_clone,
                            expected,
                            done_clone,
                            "kernel",
                        )
                        .await;
                    });
                })
                .map_err(|e| format!("spawn kernel server: {e}"))?,
        )
    } else {
        None
    };

    println!(
        "READY workers={} base_port={} kernel_fallback_port={:?}",
        args.workers, args.base_port, args.kernel_fallback_port
    );

    for t in threads {
        let _ = t.join();
    }
    if let Some(kt) = kernel_thread {
        let _ = kt.join();
    }
    for w in workers {
        w.shutdown();
    }

    if port.active_flow_count() != 0 {
        return Err(format!(
            "{} UDP flow removals unconfirmed",
            port.active_flow_count()
        ));
    }
    {
        let stats = port.stats().map_err(|e| e.to_string())?;
        println!(
            "SERVER_STATS served={} ipackets={} opackets={} ibytes={} obytes={} imissed={} ierrors={} oerrors={} rx_nombuf={} mempool_avail={} mempool_in_use={} active_flows={}",
            served_reqs.load(Ordering::Acquire),
            stats.ipackets,
            stats.opackets,
            stats.ibytes,
            stats.obytes,
            stats.imissed,
            stats.ierrors,
            stats.oerrors,
            stats.rx_nombuf,
            stats.mempool_avail,
            stats.mempool_in_use,
            port.active_flow_count()
        );
    }
    Ok(())
}

struct WorkerRunResult {
    worker_id: usize,
    elapsed_ms: f64,
    start_us: u128,
    end_us: u128,
    bytes: u64,
    hybrid_result: Option<String>,
}

fn check_response(
    status: http::StatusCode,
    text: &str,
    tag: &str,
    bytes: u64,
    verify: bool,
) -> Result<(), String> {
    if status != http::StatusCode::OK
        || text != format!("{tag}:bytes={bytes}:ok=true:verified={verify}")
    {
        return Err(format!(
            "expected {tag} upload of {bytes} bytes (verify={verify}), received {status} {text}"
        ));
    }
    Ok(())
}

async fn upload(
    client: &TokioClient,
    url: &str,
    pattern: Bytes,
    bytes: u64,
    tag: &str,
    verify: bool,
) -> Result<String, String> {
    let body = aioduct::body::StreamingBody::new(PatternBody::new(bytes, pattern));
    let response = client
        .post(url)
        .map_err(|e| format!("{tag} request: {e}"))?
        .version(http::Version::HTTP_3)
        .body_stream(body)
        .send()
        .await
        .map_err(|e| format!("{tag} send: {e}"))?;
    let status = response.status();
    let text = response
        .text()
        .await
        .map_err(|e| format!("{tag} response: {e}"))?;
    check_response(status, &text, tag, bytes, verify)?;
    Ok(text)
}

// Each worker owns one sender until its warmup completes or fails. Closing
// the channel with fewer than N arrivals cancels every pending start.
fn start_workers(ready: mpsc::Receiver<oneshot::Sender<()>>, workers: usize) {
    let starts: Vec<_> = ready.into_iter().collect();
    if starts.len() == workers {
        for start in starts {
            let _ = start.send(());
        }
    }
}

fn run_client(args: Args) -> Result<(), String> {
    let peer_ip = args
        .peer_ip
        .ok_or_else(|| "client requires --peer-ip".to_owned())?;
    let neighbors = collect_neighbors(&args)?;
    let (_rt, port) = init_dpdk(&args).map_err(|e| e.to_string())?;
    let mut args = args;
    args.mtu = port.active_caps().mtu;
    let client_tls = make_client_tls(&args)?;
    let slices = split_port_range(args.client_port_start..=args.client_port_end, args.workers)
        .map_err(|e| e.to_string())?;
    let poll_mode = if args.busy_poll {
        PollMode::BusyPoll
    } else {
        PollMode::default()
    };

    let dpdk_cidr = match args.dpdk_cidr {
        Some(cidr) => cidr,
        None => Ipv4Cidr::new(peer_ip, 32).map_err(|e| e.to_string())?,
    };
    if !dpdk_cidr.contains(peer_ip) {
        return Err("the measured peer must match --dpdk-cidr".into());
    }
    let mut workers = Vec::with_capacity(args.workers);
    let (ready, arrivals) = mpsc::channel();
    let verify = args.verify;
    let mut threads = Vec::with_capacity(args.workers);
    let total_bytes_per_req = args.size_mb * 1024 * 1024;
    let warmup_bytes = total_bytes_per_req.min(16 * 1024 * 1024);
    let pattern_chunk = build_pattern_chunk(args.chunk_kb * 1024);
    let base_instant = Instant::now();

    for (w, slice) in slices.into_iter().enumerate() {
        let q = w as u16;
        let q_dev = port.queue_device(q).map_err(|e| e.to_string())?;
        let mut net_cfg = NetConfig::new(args.local_ip, args.prefix_len, args.gateway);
        net_cfg.ephemeral_ports = slice;
        net_cfg.static_neighbors = neighbors.clone();
        net_cfg.rx_ring_capacity = 8192;
        net_cfg.tx_ring_capacity = 8192;
        net_cfg.max_transmit_segments = 64;
        net_cfg.max_receive_segments = 16;
        let flow_hook = port.flow_hook(q, args.local_ip);
        let pmd_core = args.worker_cores.get(w * 2).copied();
        let app_core = args.worker_cores.get(w * 2 + 1).copied();
        let worker = DpdkWorker::spawn(
            format!("dpdk-cli-pmd-{w}"),
            q_dev,
            net_cfg,
            flow_hook,
            poll_mode,
            pmd_core,
        )
        .map_err(|e| e.to_string())?;

        let binder = worker.handle();
        let tls_clone = Arc::clone(&client_tls);
        let arrived = ready.clone();
        let target_port = args.base_port + q;
        let reqs = args.requests_per_worker;
        let initial_mtu = args.mtu.saturating_sub(28).max(1200);
        let pat_clone = pattern_chunk.clone();
        let hybrid_url = if w == 0 {
            args.hybrid_kernel_url.clone()
        } else {
            None
        };

        let handle = std::thread::Builder::new()
            .name(format!("dpdk-cli-app-{w}"))
            .spawn(move || -> Result<WorkerRunResult, String> {
                if let Some(cpu) = app_core {
                    pin_current_thread(cpu);
                }
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("tokio rt: {e}"))?;
                rt.block_on(async move {
                    let factory = Arc::new(HybridH3SocketFactory::new(binder, vec![dpdk_cidr]));
                    let h3_cfg = Http3Config::new()
                        .stream_receive_window(32 * 1024 * 1024)
                        .receive_window(64 * 1024 * 1024)
                        .send_window(64 * 1024 * 1024)
                        .initial_rtt(Duration::from_millis(1))
                        .initial_mtu(initial_mtu)
                        .enable_mtu_discovery(false)
                        .keep_alive_interval(Some(Duration::from_secs(5)));

                    let client = TokioClient::builder()
                        .tls(aioduct::tls::RustlsConnector::new(tls_clone))
                        .http3(true)
                        .http3_config(h3_cfg)
                        .h3_udp_socket_factory(factory)
                        .timeout(Duration::from_secs(60))
                        .build()
                        .map_err(|e| format!("build client: {e}"))?;

                    let url = format!("https://{peer_ip}:{target_port}/upload");

                    // Exercise both paths concurrently on the same client,
                    // keeping the fallback upload outside the timed interval.
                    let warm = upload(
                        &client,
                        &url,
                        pat_clone.clone(),
                        warmup_bytes,
                        "dpdk",
                        verify,
                    );
                    let hybrid_result = if let Some(kurl) = hybrid_url {
                        let kernel = upload(
                            &client,
                            &kurl,
                            pat_clone.clone(),
                            1024 * 1024,
                            "kernel",
                            verify,
                        );
                        let (_, text) = tokio::try_join!(warm, kernel)?;
                        Some(text)
                    } else {
                        warm.await?;
                        None
                    };
                    let (start, wait) = oneshot::channel();
                    arrived
                        .send(start)
                        .map_err(|_| "client startup cancelled".to_owned())?;
                    drop(arrived);
                    wait.await
                        .map_err(|_| "another worker failed during warmup".to_owned())?;
                    let t0 = Instant::now();
                    let start_us = t0.duration_since(base_instant).as_micros();
                    let mut bytes = 0;
                    for r in 0..reqs {
                        upload(
                            &client,
                            &url,
                            pat_clone.clone(),
                            total_bytes_per_req,
                            "dpdk",
                            verify,
                        )
                        .await
                        .map_err(|e| format!("worker {w} req {r}: {e}"))?;
                        bytes += total_bytes_per_req;
                    }
                    let t1 = Instant::now();
                    let end_us = t1.duration_since(base_instant).as_micros();
                    let elapsed_ms = t1.duration_since(t0).as_secs_f64() * 1000.0;
                    Ok(WorkerRunResult {
                        worker_id: w,
                        elapsed_ms,
                        start_us,
                        end_us,
                        bytes,
                        hybrid_result,
                    })
                })
            })
            .map_err(|e| format!("spawn client thread: {e}"))?;

        workers.push(worker);
        threads.push(handle);
    }

    drop(ready);
    start_workers(arrivals, args.workers);
    let mut results = Vec::with_capacity(args.workers);
    let mut failures = Vec::new();
    for t in threads {
        match t.join() {
            Ok(Ok(result)) => results.push(result),
            Ok(Err(error)) => failures.push(error),
            Err(_) => failures.push("client thread panicked".into()),
        }
    }
    if !failures.is_empty() {
        return Err(failures.join(", "));
    }

    let mut sum_gbps = 0.0f64;
    let mut min_ms = f64::MAX;
    let mut max_ms = 0.0f64;
    let mut min_start_us = u128::MAX;
    let mut min_end_us = u128::MAX;
    let mut max_end_us = 0u128;
    let mut total_bytes = 0u64;
    for res in &results {
        let gbps = (res.bytes as f64) * 8.0 / (res.elapsed_ms / 1000.0) / 1e9;
        sum_gbps += gbps;
        min_ms = min_ms.min(res.elapsed_ms);
        max_ms = max_ms.max(res.elapsed_ms);
        min_start_us = min_start_us.min(res.start_us);
        min_end_us = min_end_us.min(res.end_us);
        max_end_us = max_end_us.max(res.end_us);
        total_bytes += res.bytes;
        println!(
            "WORKER w={} bytes={} ms={:.2} gbps={gbps:.3}",
            res.worker_id, res.bytes, res.elapsed_ms
        );
        if let Some(h) = &res.hybrid_result {
            println!("HYBRID_KERNEL_FALLBACK ok response={h}");
        }
    }
    let agg_wall_s = (max_end_us.saturating_sub(min_start_us).max(1) as f64) * 1e-6;
    let agg_gbps = (total_bytes as f64) * 8.0 / agg_wall_s / 1e9;
    let skew_ms = (max_end_us.saturating_sub(min_end_us) as f64) / 1000.0;
    println!(
        "SUMMARY workers={} cipher={} size_mb={} reqs={} verify={} agg_gbps={:.3} sum_gbps={:.3} min_ms={:.2} max_ms={:.2} finish_skew_ms={:.2}",
        args.workers,
        args.cipher,
        args.size_mb,
        args.requests_per_worker,
        u8::from(args.verify),
        agg_gbps,
        sum_gbps,
        min_ms,
        max_ms,
        skew_ms
    );

    for w in workers {
        w.shutdown();
    }
    if port.active_flow_count() != 0 {
        return Err(format!(
            "{} UDP flow removals unconfirmed",
            port.active_flow_count()
        ));
    }
    {
        let stats = port.stats().map_err(|e| e.to_string())?;
        println!(
            "CLIENT_STATS ipackets={} opackets={} ibytes={} obytes={} imissed={} ierrors={} oerrors={} rx_nombuf={} mempool_avail={} mempool_in_use={} active_flows={}",
            stats.ipackets,
            stats.opackets,
            stats.ibytes,
            stats.obytes,
            stats.imissed,
            stats.ierrors,
            stats.oerrors,
            stats.rx_nombuf,
            stats.mempool_avail,
            stats.mempool_in_use,
            port.active_flow_count()
        );
    }
    Ok(())
}

fn run_kernel_server(args: Args) -> Result<(), String> {
    let server_cfg = make_server_config(&args)?;
    let done = Arc::new(AtomicBool::new(false));
    let served_reqs = Arc::new(AtomicU64::new(0));
    let expected_pattern = build_pattern_chunk(args.chunk_kb * 1024);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio rt: {e}"))?;
    rt.block_on(async move {
        let std_sock = UdpSocket::bind(SocketAddr::from((args.local_ip, args.base_port)))
            .map_err(|e| format!("bind kernel udp: {e}"))?;
        let wrapped = quinn::TokioRuntime
            .wrap_udp_socket(std_sock)
            .map_err(|e| format!("wrap kernel udp: {e}"))?;
        let raw = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            wrapped,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| format!("kernel endpoint: {e}"))?;
        spawn_endpoint_close_watcher(raw.clone(), Arc::clone(&done));
        println!("KERNEL_READY addr={}:{}", args.local_ip, args.base_port);
        serve_h3_endpoint(
            raw,
            args.verify,
            expected_pattern,
            Arc::clone(&served_reqs),
            args.server_expected_reqs,
            done,
            "kernel",
        )
        .await;
        println!(
            "KERNEL_SERVER_STATS served={}",
            served_reqs.load(Ordering::Acquire)
        );
        Ok(())
    })
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    let res = match args.role.as_str() {
        "server" => run_server(args),
        "client" => run_client(args),
        "kernel-server" => run_kernel_server(args),
        other => Err(format!(
            "unknown role `{other}`, expected `server`, `client`, or `kernel-server`"
        )),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_requires_path_size_and_server_mode() {
        let check = |text| check_response(http::StatusCode::OK, text, "dpdk", 32, true);
        assert!(check("dpdk:bytes=32:ok=true:verified=true").is_ok());
        for bad in [
            "kernel:bytes=32:ok=true:verified=true",
            "dpdk:bytes=3:ok=true:verified=true",
            "dpdk:bytes=32:ok=true:verified=false",
            "dpdk:bytes=32:ok=false:verified=true",
        ] {
            assert!(check(bad).is_err());
        }
    }

    #[tokio::test]
    async fn warmup_failure_cancels_the_other_workers() {
        let (sender, arrivals) = mpsc::channel();
        let (start, wait) = oneshot::channel();
        assert!(sender.send(start).is_ok());
        drop(sender);
        start_workers(arrivals, 2);
        assert!(wait.await.is_err());
    }
}
