use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use aioduct::{H3UdpSocket, H3UdpSocketFactory, Http3Config, TokioClient};
use aioduct_dpdk_net::{
    DpdkUdpSocket, LinkProfile, MacAddr, NetConfig, NetStack, SimNetwork, SimPacketDevice,
    UdpPortEvent,
};
use atomic_waker::AtomicWaker;
use bytes::{Buf, Bytes};
use parking_lot::Mutex;

mod common;
use common::h3_server::DpdkH3ServerEndpoint;

struct SimHost {
    stack: Arc<Mutex<NetStack<SimPacketDevice>>>,
    waker: Arc<AtomicWaker>,
    stop: Arc<AtomicBool>,
    driver: Option<tokio::task::JoinHandle<()>>,
}

impl SimHost {
    fn start(network: &SimNetwork, mac: MacAddr, ip: Ipv4Addr, vlan_id: Option<u16>) -> Self {
        let placeholder_waker = Arc::new(AtomicWaker::new());
        let dev = network.attach_port(mac, Arc::clone(&placeholder_waker));
        let mut cfg = NetConfig::new(ip, 24, Ipv4Addr::new(10, 42, 0, 1));
        cfg.vlan_id = vlan_id;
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
                let stats = stack_bg.lock().poll_once(now_ns);
                if stats.rx_frames == 0 && stats.tx_frames == 0 {
                    let wait = std::future::poll_fn(|cx| {
                        waker_bg.register(cx.waker());
                        if stop_bg.load(Ordering::Relaxed) {
                            return std::task::Poll::Ready(());
                        }
                        std::task::Poll::Pending
                    });
                    let _ = tokio::time::timeout(Duration::from_millis(1), wait).await;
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

    fn bind_udp(&self, port: Option<u16>) -> io::Result<DpdkUdpSocket> {
        let sock = self
            .stack
            .lock()
            .bind_udp(port)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.waker.wake();
        Ok(sock)
    }

    fn drain_port_events(&self) -> Vec<UdpPortEvent> {
        let mut events = Vec::new();
        self.stack.lock().drain_port_events(&mut events);
        events
    }
}

impl Drop for SimHost {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.waker.wake();
        if let Some(handle) = self.driver.take() {
            handle.abort();
        }
    }
}

struct SimUdpFactory {
    stack: Arc<Mutex<NetStack<SimPacketDevice>>>,
    waker: Arc<AtomicWaker>,
}

impl H3UdpSocketFactory for SimUdpFactory {
    fn bind_shared(&self, local: SocketAddr) -> io::Result<Arc<dyn H3UdpSocket>> {
        if local.is_ipv6() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SimUdpFactory is IPv4-only",
            ));
        }
        let port = (local.port() != 0).then_some(local.port());
        let sock = self
            .stack
            .lock()
            .bind_udp(port)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.waker.wake();
        Ok(Arc::new(sock))
    }

    fn bind_exclusive(
        &self,
        local: IpAddr,
        _remote: SocketAddr,
    ) -> io::Result<Box<dyn H3UdpSocket>> {
        if local.is_ipv6() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SimUdpFactory is IPv4-only",
            ));
        }
        let sock = self
            .stack
            .lock()
            .bind_udp(None)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.waker.wake();
        Ok(Box::new(sock))
    }
}

fn make_self_signed_tls() -> (aioduct_test_server::h3::ServerConfig, rustls::ClientConfig) {
    aioduct_test_server::tls::install_crypto_provider();
    let provider = aioduct_test_server::tls::crypto_provider();
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "10.42.0.2".to_owned()])
            .unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server = aioduct_test_server::h3::QuicServerConfig::try_from(server_tls).unwrap();
    let mut server_cfg = aioduct_test_server::h3::ServerConfig::with_crypto(Arc::new(quic_server));
    let mut transport = aioduct_test_server::h3::TransportConfig::default();
    transport.stream_receive_window(aioduct_test_server::h3::VarInt::from_u32(8 * 1024 * 1024));
    transport.receive_window(aioduct_test_server::h3::VarInt::from_u32(16 * 1024 * 1024));
    transport.send_window(16 * 1024 * 1024);
    transport.initial_rtt(Duration::from_millis(1));
    server_cfg.transport_config(Arc::new(transport));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];

    (server_cfg, client_tls)
}

async fn spawn_sim_h3_server(
    socket: DpdkUdpSocket,
    server_cfg: aioduct_test_server::h3::ServerConfig,
) -> tokio::task::JoinHandle<()> {
    let endpoint = DpdkH3ServerEndpoint::new(socket, server_cfg)
        .unwrap()
        .into_inner();

    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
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
                                let slice = chunk.chunk();
                                body.extend_from_slice(slice);
                                let len = slice.len();
                                chunk.advance(len);
                            }
                        }
                        let resp = http::Response::builder()
                            .status(http::StatusCode::OK)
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

async fn run_sim_h3_roundtrip(profile: LinkProfile, vlan_id: Option<u16>, payload_len: usize) {
    let network = SimNetwork::new(profile);
    let client_host = SimHost::start(
        &network,
        MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        Ipv4Addr::new(10, 42, 0, 1),
        vlan_id,
    );
    let server_host = SimHost::start(
        &network,
        MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]),
        Ipv4Addr::new(10, 42, 0, 2),
        vlan_id,
    );

    let (server_cfg, client_tls) = make_self_signed_tls();
    let server_sock = server_host.bind_udp(Some(4433)).unwrap();
    let server_task = spawn_sim_h3_server(server_sock, server_cfg).await;

    let factory = SimUdpFactory {
        stack: Arc::clone(&client_host.stack),
        waker: Arc::clone(&client_host.waker),
    };
    let h3_cfg = Http3Config::new()
        .stream_receive_window(8 * 1024 * 1024)
        .receive_window(16 * 1024 * 1024)
        .send_window(16 * 1024 * 1024)
        .initial_rtt(Duration::from_millis(2));

    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::new(Arc::new(client_tls)))
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(h3_cfg)
        .h3_udp_socket_factory(factory)
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    // Verify GET + dynamic ARP discovery without any pre-seeded static neighbor.
    let get_resp = client
        .get("https://10.42.0.2:4433/ping")
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), http::StatusCode::OK);
    assert_eq!(get_resp.version(), http::Version::HTTP_3);
    assert!(get_resp.bytes().await.unwrap().is_empty());

    // Verify large POST echo byte-for-byte across the simulated L2/L3/UDP network.
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
        .collect();
    let post_resp = client
        .post("https://10.42.0.2:4433/upload")
        .unwrap()
        .body(Bytes::from(payload.clone()))
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), http::StatusCode::OK);
    assert_eq!(post_resp.version(), http::Version::HTTP_3);
    let echoed = post_resp.bytes().await.unwrap();
    assert_eq!(echoed.as_ref(), payload.as_slice());

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_network_end_to_end_aioduct_h3_large_post_and_vlan() {
    run_sim_h3_roundtrip(LinkProfile::default(), Some(200), 512 * 1024).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_network_end_to_end_aioduct_h3_under_loss_and_reordering() {
    let impaired = LinkProfile::default()
        .with_mtu(1500)
        .with_latency_ns(200_000) // 0.2ms
        .with_loss_ppm(15_000) // 1.5% loss
        .with_reorder_ppm(40_000) // 4% reorder
        .with_duplicate_ppm(5_000)
        .with_seed(0xDEAD_BEEF_CAFE_0001);
    run_sim_h3_roundtrip(impaired, None, 256 * 1024).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_network_exclusive_endpoint_releases_udp_port_on_disposal() {
    let network = SimNetwork::new(LinkProfile::default());
    let client_host = SimHost::start(
        &network,
        MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x11]),
        Ipv4Addr::new(10, 42, 0, 1),
        None,
    );
    let server_host = SimHost::start(
        &network,
        MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x12]),
        Ipv4Addr::new(10, 42, 0, 2),
        None,
    );

    let (server_cfg, client_tls) = make_self_signed_tls();
    let server_sock = server_host.bind_udp(Some(4433)).unwrap();
    let server_task = spawn_sim_h3_server(server_sock, server_cfg).await;

    let factory = SimUdpFactory {
        stack: Arc::clone(&client_host.stack),
        waker: Arc::clone(&client_host.waker),
    };

    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::new(Arc::new(client_tls)))
        .http3(aioduct::Http3Mode::Strict)
        .no_connection_reuse()
        .pool_max_connections_per_key(1)
        .h3_udp_socket_factory(factory)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    for _ in 0..2 {
        let resp = client
            .get("https://10.42.0.2:4433/exclusive")
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.version(), http::Version::HTTP_3);
        let _ = resp.bytes().await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while client.pool_stats().connections != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    // Drain port events and verify every bound port was released.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let events = client_host.drain_port_events();
    let bound: Vec<u16> = events
        .iter()
        .filter_map(|e| match *e {
            UdpPortEvent::Bound(p) => Some(p),
            _ => None,
        })
        .collect();
    let released: Vec<u16> = events
        .iter()
        .filter_map(|e| match *e {
            UdpPortEvent::Released(p) => Some(p),
            _ => None,
        })
        .collect();
    assert_eq!(bound.len(), 2);
    assert_eq!(released, bound);

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtu_discovery_survives_probes_above_the_link_mtu() {
    for mtu in [1300, 1450, 1500] {
        run_sim_h3_roundtrip(LinkProfile::default().with_mtu(mtu), None, 256 * 1024).await;
    }
}
