use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use aioduct::{Http3Config, TokioClient};
use aioduct_dpdk::{DpdkWorker, HybridH3SocketFactory, Ipv4Cidr, NoopFlowHook, PollMode};
use aioduct_dpdk_net::{LinkProfile, MacAddr, NetConfig, SimNetwork};
use atomic_waker::AtomicWaker;
use bytes::{Buf, Bytes};

mod common;
use common::h3_server::DpdkH3ServerEndpoint;

fn make_dpdk_server_tls() -> (
    aioduct_test_server::h3::ServerConfig,
    rustls::pki_types::CertificateDer<'static>,
) {
    aioduct_test_server::tls::install_crypto_provider();
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "10.77.0.2".to_owned()])
            .unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let mut server_tls =
        rustls::ServerConfig::builder_with_provider(aioduct_test_server::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server = aioduct_test_server::h3::QuicServerConfig::try_from(server_tls).unwrap();
    let mut cfg = aioduct_test_server::h3::ServerConfig::with_crypto(Arc::new(quic_server));
    let mut transport = aioduct_test_server::h3::TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(1));
    cfg.transport_config(Arc::new(transport));
    (cfg, cert_der)
}

async fn spawn_dpdk_echo_server(endpoint: DpdkH3ServerEndpoint) -> tokio::task::JoinHandle<()> {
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
                        let resp = http::Response::builder()
                            .status(http::StatusCode::OK)
                            .header("x-path", "dpdk")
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

async fn run_hybrid_dual_path_test(exclusive_mode: bool) {
    // 1. Start a real OS kernel loopback HTTP/3 server (127.0.0.1 — outside DPDK CIDR).
    let (kernel_addr, _kernel_cert, kernel_counter) =
        aioduct_test_server::h3::h3_server_with(|_req, body| {
            (
                http::StatusCode::OK,
                if body.is_empty() {
                    Bytes::from_static(b"kernel-ok")
                } else {
                    body
                },
            )
        })
        .await;

    // 2. Start a DPDK simulated L2/L3/UDP network (10.77.0.0/24 — inside DPDK CIDR).
    let sim = SimNetwork::new(LinkProfile::default());
    let client_dev = sim.attach_port(
        MacAddr::new([0x02, 0x77, 0x00, 0x00, 0x00, 0x01]),
        Arc::new(AtomicWaker::new()),
    );
    let server_dev = sim.attach_port(
        MacAddr::new([0x02, 0x77, 0x00, 0x00, 0x00, 0x02]),
        Arc::new(AtomicWaker::new()),
    );

    let client_worker = DpdkWorker::spawn(
        "dpdk-sim-client".to_owned(),
        client_dev,
        NetConfig::new(Ipv4Addr::new(10, 77, 0, 1), 24, Ipv4Addr::new(10, 77, 0, 1)),
        Box::new(NoopFlowHook),
        PollMode::Adaptive {
            idle_spins: 32,
            idle_sleep: Duration::from_micros(100),
        },
        None,
    )
    .unwrap();
    let server_worker = DpdkWorker::spawn(
        "dpdk-sim-server".to_owned(),
        server_dev,
        NetConfig::new(Ipv4Addr::new(10, 77, 0, 2), 24, Ipv4Addr::new(10, 77, 0, 1)),
        Box::new(NoopFlowHook),
        PollMode::Adaptive {
            idle_spins: 32,
            idle_sleep: Duration::from_micros(100),
        },
        None,
    )
    .unwrap();

    let (dpdk_server_cfg, _cert) = make_dpdk_server_tls();
    let dpdk_server_sock = server_worker.handle().bind_udp(Some(4433)).unwrap();
    let dpdk_server_ep = DpdkH3ServerEndpoint::new(dpdk_server_sock, dpdk_server_cfg).unwrap();
    let dpdk_server_task = spawn_dpdk_echo_server(dpdk_server_ep).await;

    // 3. Build ONE aioduct TokioClient with HybridH3SocketFactory routing 10.77.0.0/24 -> DPDK
    //    and everything else (including 127.0.0.1) -> OS kernel UDP fallback.
    let dpdk_cidr: Ipv4Cidr = "10.77.0.0/24".parse().unwrap();
    let factory = Arc::new(HybridH3SocketFactory::new(
        client_worker.handle(),
        vec![dpdk_cidr],
    ));

    let mut builder = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(
            Http3Config::new()
                .stream_receive_window(8 * 1024 * 1024)
                .receive_window(16 * 1024 * 1024)
                .send_window(16 * 1024 * 1024)
                .initial_rtt(Duration::from_millis(1)),
        )
        .h3_udp_socket_factory(factory.clone())
        .timeout(Duration::from_secs(10));

    if exclusive_mode {
        builder = builder
            .no_connection_reuse()
            .pool_max_connections_per_key(1);
    }

    let client = builder.build().unwrap();

    // 4a. Send large POST to 10.77.0.2:4433 -> MUST traverse DPDK path.
    let dpdk_payload = Bytes::from(vec![0xCD; 128 * 1024]);
    let dpdk_resp = client
        .post("https://10.77.0.2:4433/dpdk")
        .unwrap()
        .body(dpdk_payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(dpdk_resp.status(), http::StatusCode::OK);
    assert_eq!(dpdk_resp.version(), http::Version::HTTP_3);
    assert_eq!(
        dpdk_resp
            .headers()
            .get("x-path")
            .and_then(|v| v.to_str().ok()),
        Some("dpdk")
    );
    assert_eq!(dpdk_resp.bytes().await.unwrap(), dpdk_payload);

    // 4b. Send request from the SAME client to 127.0.0.1:<kernel_port> -> MUST fall back to kernel.
    let kernel_resp = client
        .get(&format!("https://127.0.0.1:{}/kernel", kernel_addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(kernel_resp.status(), http::StatusCode::OK);
    assert_eq!(kernel_resp.version(), http::Version::HTTP_3);
    assert_eq!(kernel_resp.bytes().await.unwrap().as_ref(), b"kernel-ok");
    assert_eq!(kernel_counter.requests(), 1);

    if exclusive_mode {
        assert_eq!(factory.dpdk_exclusive_binds(), 1);
        assert_eq!(factory.kernel_exclusive_binds(), 1);
        assert_eq!(factory.dpdk_shared_binds(), 0);
    } else {
        assert_eq!(factory.dpdk_shared_binds(), 1);
    }

    dpdk_server_task.abort();
    client_worker.shutdown();
    server_worker.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_h3_shared_mode_routes_dpdk_and_kernel_fallback() {
    run_hybrid_dual_path_test(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_h3_exclusive_mode_routes_dpdk_and_kernel_fallback() {
    run_hybrid_dual_path_test(true).await;
}
