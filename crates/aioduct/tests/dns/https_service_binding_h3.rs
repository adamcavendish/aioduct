//! Multi-runtime contract integration tests for HTTP/3 first-hop discovery via
//! RFC 9460 `HTTPS` service bindings, opportunistic H3 -> TCP fallback,
//! RFC 9460 §5.1 warm connection reuse, RFC 9460 §9.3 `Alt-Svc` consistency
//! reconciliation, coalesced H3 421 rejection, and `H3_VERSION_FALLBACK`.
//!
//! Runs symmetrically across all three native runtimes (`tokio`, `smol`, and
//! `compio`) using an isolated background server runtime so `SmolClient` and
//! `CompioClient` execute outside any ambient Tokio runtime context.

use std::convert::Infallible;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(any(feature = "tokio", feature = "smol"))]
use aioduct::RetryConfig;
use aioduct::dns::{DnsConfig, LookupSource, NameServer};
#[cfg(any(feature = "tokio", feature = "smol"))]
use aioduct::runtime::{ConnectorSend, RuntimePoll};
use aioduct::tls::{Certificate, RustlsConnector};
use aioduct::{
    ConnectionAcquisitionEvent, ConnectionAcquisitionPhase, EngineMode, Http3Config, HttpEngine,
    Interest, NoopConnectionObservation, NoopObserver, Observer, PoolLookupResult, RequestInfo,
    RequestObservation, RuntimeCompletion, ServiceEndpoint,
};
use aioduct_test_server::h3::quic::{
    Endpoint, EndpointConfig, QuicServerConfig, ServerConfig, TokioServerRuntime, TransportConfig,
};
use aioduct_test_server::h3::{Code as H3ErrorCode, ServerConnection as H3ServerConnection};
use aioduct_test_server::tls::{crypto_provider, generate_self_signed, install_crypto_provider};
use aioduct_test_server::{ConnectionCounter, TokioExec, TokioIo, peer_runtime as peers};
use bytes::{Buf as _, Bytes};
use http::header::{ALT_SVC, CONNECTION, HeaderValue, UPGRADE};
use http::{Request, Response, StatusCode, Version};
use http_body_util::Full;
use hyper::service::service_fn;
use rustls::pki_types::CertificateDer;
use socket2::Socket;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::mock_server::{
    MockDnsServer, MockRecord, MockReply, TYPE_A, TYPE_AAAA, TYPE_HTTPS, encode_alpn_param_value,
    encode_svc_param_wire,
};

fn loopback_quic_config() -> Http3Config {
    Http3Config::new().initial_rtt(Duration::from_millis(10))
}

fn dns_cfg(server: SocketAddr) -> DnsConfig {
    DnsConfig::from_name_servers([NameServer::udp(server).unwrap()])
        .with_lookup_order([LookupSource::Dns])
        .with_timeout(Duration::from_secs(2))
        .with_attempts(1)
}

fn encode_port_param(port: u16, out: &mut Vec<u8>) {
    encode_svc_param_wire(ServiceEndpoint::KEY_PORT, &port.to_be_bytes(), out);
}

fn encode_ipv4hint_param(ip: Ipv4Addr, out: &mut Vec<u8>) {
    encode_svc_param_wire(ServiceEndpoint::KEY_IPV4HINT, &ip.octets(), out);
}

/// Holds a bound silent loopback UDP socket so parallel tests never collide
/// on the ephemeral port and QUIC packets hit deterministic `ConnectTimeout`.
struct UnusedUdpPort {
    _socket: UdpSocket,
    port: u16,
}

impl UnusedUdpPort {
    fn reserve() -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = sock.local_addr().unwrap().port();
        Self {
            _socket: sock,
            port,
        }
    }

    fn port(&self) -> u16 {
        self.port
    }
}

/// Reserves an ephemeral loopback TCP port and immediately aborts any
/// incoming connection with TCP RST (`SO_LINGER(0)`), preventing parallel test
/// port races while failing connect/TLS immediately across macOS, Linux, and Windows.
struct UnusedTcpPort {
    port: u16,
    abort: tokio::task::JoinHandle<()>,
}

impl UnusedTcpPort {
    async fn reserve() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let abort = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                if let Ok(std_stream) = stream.into_std() {
                    let sock = Socket::from(std_stream);
                    let _ = sock.set_linger(Some(Duration::ZERO));
                    drop(sock);
                }
            }
        });
        Self { port, abort }
    }

    fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for UnusedTcpPort {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

fn dual_stack_udp_sockets() -> (UdpSocket, UdpSocket) {
    let mut busy = Vec::new();
    for _ in 0..64 {
        let v4 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = v4.local_addr().unwrap().port();
        match UdpSocket::bind((Ipv6Addr::LOCALHOST, port)) {
            Ok(v6) => return (v4, v6),
            Err(err) if err.kind() == ErrorKind::AddrInUse => busy.push(v4),
            Err(err) => panic!("failed to bind IPv6 UDP socket on port {port}: {err}"),
        }
    }
    panic!("failed to reserve a dual-stack UDP port after 64 attempts");
}

fn bind_h3_endpoint(
    socket: UdpSocket,
    domains: &[&str],
) -> (Endpoint, SocketAddr, CertificateDer<'static>) {
    install_crypto_provider();
    let cert = generate_self_signed(domains);
    let cert_der = cert.cert_der.clone();

    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der], cert.key_der)
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    tls_cfg.max_early_data_size = 0;

    let mut transport = TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    let mut server_cfg =
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls_cfg).unwrap()));
    server_cfg.transport_config(Arc::new(transport));

    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(server_cfg),
        socket,
        Arc::new(TokioServerRuntime),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    (endpoint, addr, cert_der)
}

async fn custom_domain_h3_server_with_socket(
    socket: UdpSocket,
    domains: &[&str],
    handler: impl Fn(Request<()>, Bytes) -> (StatusCode, Bytes) + Send + Sync + Clone + 'static,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    let (endpoint, addr, cert_der) = bind_h3_endpoint(socket, domains);

    let counter = ConnectionCounter::new();
    let counter_accept = counter.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let handler = handler.clone();
            counter_accept.inc_connections();
            let counter_conn = counter_accept.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok(mut h3_conn) = H3ServerConnection::new(conn).await else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let handler = handler.clone();
                    counter_conn.inc_requests();
                    tokio::spawn(async move {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let mut body_buf = Vec::new();
                        while let Some(mut chunk) = stream.recv_data().await.unwrap_or(None) {
                            body_buf.extend_from_slice(chunk.chunk());
                            chunk.advance(chunk.remaining());
                        }
                        let (status, resp_body) = handler(req, Bytes::from(body_buf));
                        let resp = Response::builder().status(status).body(()).unwrap();
                        if stream.send_response(resp).await.is_err() {
                            return;
                        }
                        if !resp_body.is_empty() {
                            let _ = stream.send_data(resp_body).await;
                        }
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });

    (addr, cert_der, counter)
}

async fn custom_domain_h3_server(
    domains: &[&str],
    handler: impl Fn(Request<()>, Bytes) -> (StatusCode, Bytes) + Send + Sync + Clone + 'static,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    custom_domain_h3_server_with_socket(socket, domains, handler).await
}

async fn custom_domain_h3_version_fallback_server(
    domains: &[&str],
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (endpoint, addr, cert_der) = bind_h3_endpoint(socket, domains);

    let counter = ConnectionCounter::new();
    let counter_accept = counter.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            counter_accept.inc_connections();
            let counter_conn = counter_accept.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok(mut h3_conn) = H3ServerConnection::new(conn).await else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    counter_conn.inc_requests();
                    tokio::spawn(async move {
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        stream.stop_stream(H3ErrorCode::H3_VERSION_FALLBACK);
                    });
                }
            });
        }
    });

    (addr, cert_der, counter)
}

async fn custom_domain_tls_server(
    domains: &[&str],
    alt_svc: Option<String>,
    body: &'static str,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    custom_domain_tls_server_with_alpn(domains, &[b"h2", b"http/1.1"], alt_svc, body).await
}

async fn custom_domain_tls_server_with_alpn(
    domains: &[&str],
    alpn: &[&[u8]],
    alt_svc: Option<String>,
    body: &'static str,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    install_crypto_provider();
    let cert = generate_self_signed(domains);
    let cert_der = cert.cert_der.clone();

    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der], cert.key_der)
        .unwrap();
    tls_cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counter = ConnectionCounter::new();
    let counter_accept = counter.clone();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            counter_accept.inc_connections();
            let acceptor = acceptor.clone();
            let counter_conn = counter_accept.clone();
            let alt_svc = alt_svc.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let use_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
                let io = TokioIo::new(tls_stream);
                let svc = service_fn(move |_req| {
                    counter_conn.inc_requests();
                    let alt_svc = alt_svc.clone();
                    async move {
                        let mut builder = Response::builder().status(StatusCode::OK);
                        if let Some(val) = alt_svc {
                            builder = builder.header(ALT_SVC, val);
                        }
                        Ok::<_, Infallible>(builder.body(Full::new(Bytes::from(body))).unwrap())
                    }
                });
                if use_h2 {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExec)
                        .serve_connection(io, svc)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    (addr, cert_der, counter)
}

fn check_first_hop_h3_via_https_rr_skips_tcp_and_reuses_quic_connection<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let ((h3_addr, h3_cert, h3_count), (tcp_addr, tcp_cert, tcp_count)) = peers().block_on(async {
        let h3 = custom_domain_h3_server(&["h3first.example"], |req, _| {
            assert_eq!(req.uri().authority().unwrap().host(), "h3first.example");
            (StatusCode::OK, Bytes::from_static(b"first-hop-h3"))
        })
        .await;
        let tcp = custom_domain_tls_server(&["h3first.example"], None, "tcp-unused").await;
        (h3, tcp)
    });
    let tcp_port = tcp_addr.port();
    let h3_port = h3_addr.port();

    let mut params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3", b"h2"]),
        &mut params,
    );
    encode_port_param(h3_port, &mut params);

    let qname = format!("_{tcp_port}._https.h3first.example.");
    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == qname => MockReply::noerror(vec![MockRecord::https_service(
            &qname,
            60,
            1,
            "h3-edge.example.",
            params.clone(),
        )]),
        ("h3-edge.example.", TYPE_A) | ("h3first.example.", TYPE_A) => {
            MockReply::noerror(vec![MockRecord::A {
                name: q.qname_lower.clone(),
                ttl: 60,
                ip: Ipv4Addr::LOCALHOST,
            }])
        }
        (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls = RustlsConnector::with_extra_roots(&[
            Certificate::from_der(h3_cert.to_vec()),
            Certificate::from_der(tcp_cert.to_vec()),
        ]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .alt_svc_h3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let url = format!("https://h3first.example:{tcp_port}/hello");
        for _ in 0..2 {
            let resp = client.get(&url).unwrap().send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.version(), Version::HTTP_3);
            assert_eq!(resp.text().await.unwrap(), "first-hop-h3");
        }

        assert_eq!(
            tcp_count.connections(),
            0,
            "first-hop H3 via HTTPS RR must require zero TCP preflight"
        );
        assert_eq!(
            h3_count.connections(),
            1,
            "second request must reuse pooled H3"
        );
        assert_eq!(h3_count.requests(), 2);
        let stats = client.pool_stats();
        assert_eq!(stats.checkout_misses, 1);
        assert_eq!(stats.checkout_hits, 1);
    })
    .unwrap();
}

fn check_opportunistic_h3_https_rr_falls_back_to_tcp_and_reuses_warm_tcp<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let _dead_udp = UnusedUdpPort::reserve();
    let dead_udp = _dead_udp.port();
    let (tcp_addr, tcp_cert, tcp_count) = peers().block_on(async {
        custom_domain_tls_server(&["fallback.example"], None, "tcp-edge").await
    });
    let tcp_port = tcp_addr.port();

    let mut h3_params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut h3_params,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut h3_params);
    encode_port_param(dead_udp, &mut h3_params);

    let mut h2_params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h2"]),
        &mut h2_params,
    );
    encode_port_param(tcp_port, &mut h2_params);

    let qname = format!("_{tcp_port}._https.fallback.example.");
    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == qname => MockReply::noerror(vec![
            MockRecord::https_service(&qname, 60, 1, "dead-h3.example.", h3_params.clone()),
            MockRecord::https_service(&qname, 60, 2, "live-h2.example.", h2_params.clone()),
        ]),
        ("dead-h3.example.", TYPE_A)
        | ("live-h2.example.", TYPE_A)
        | ("fallback.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
            name: q.qname_lower.clone(),
            ttl: 60,
            ip: Ipv4Addr::LOCALHOST,
        }]),
        (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls = RustlsConnector::with_extra_roots(&[Certificate::from_der(tcp_cert.to_vec())]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .alt_svc_h3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .connect_timeout(Duration::from_millis(150))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let url = format!("https://fallback.example:{tcp_port}/");
        let resp1 = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(resp1.version(), Version::HTTP_2);
        assert_eq!(resp1.text().await.unwrap(), "tcp-edge");

        let resp2 = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        assert_eq!(resp2.version(), Version::HTTP_2);
        assert_eq!(resp2.text().await.unwrap(), "tcp-edge");
        assert_eq!(tcp_count.connections(), 1);
        assert_eq!(tcp_count.requests(), 2);
    })
    .unwrap();
}

fn check_tier2_plaintext_connect_timeout_on_quic_falls_back_to_tcp<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let (tcp_addr, tcp_cert, tcp_count) = peers().block_on(async {
        custom_domain_tls_server(&["t2timeout.example"], None, "tcp-after-tier2-timeout").await
    });
    let tcp_port = tcp_addr.port();
    let _unused_h3 = UnusedUdpPort::reserve();
    let unused_h3_port = _unused_h3.port();

    let mut h3_params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut h3_params,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut h3_params);
    encode_port_param(unused_h3_port, &mut h3_params);

    let mut tcp_params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h2"]),
        &mut tcp_params,
    );
    encode_port_param(tcp_port, &mut tcp_params);

    let qname = format!("_{tcp_port}._https.t2timeout.example.");
    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == qname => MockReply::noerror(vec![
            MockRecord::https_service(&qname, 60, 1, "slow-a-h3.example.", h3_params.clone()),
            MockRecord::https_service(&qname, 60, 2, "fast-tcp.example.", tcp_params.clone()),
        ]),
        // Tier 2 A/AAAA for priority 1 QUIC candidate drops silently until
        // `connect_timeout`; client must classify it as `ConnectTimeout`
        // (not `Timeout`) and fall back to priority 2 TCP with a fresh connect budget.
        ("slow-a-h3.example.", TYPE_A) | ("slow-a-h3.example.", TYPE_AAAA) => {
            MockReply::drop_silently()
        }
        ("fast-tcp.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
            name: "fast-tcp.example.".to_owned(),
            ttl: 60,
            ip: Ipv4Addr::LOCALHOST,
        }]),
        (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls = RustlsConnector::with_extra_roots(&[Certificate::from_der(tcp_cert.to_vec())]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .alt_svc_h3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .connect_timeout(Duration::from_millis(120))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let resp = client
            .get(&format!("https://t2timeout.example:{tcp_port}/"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_2);
        assert_eq!(resp.text().await.unwrap(), "tcp-after-tier2-timeout");
        assert_eq!(tcp_count.requests(), 1);
    })
    .unwrap();
}

fn check_interleaved_quic_blackholes_do_not_starve_lower_priority_tcp_candidate<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let blackhole_1 = UnusedUdpPort::reserve();
    let blackhole_2 = UnusedUdpPort::reserve();
    let (refused_tcp, (live_tcp_addr, live_tcp_cert, live_tcp_count)) = peers().block_on(async {
        let refused = UnusedTcpPort::reserve().await;
        let live = custom_domain_tls_server(&["interleaved.example"], None, "p2-tcp-live").await;
        (refused, live)
    });
    let live_tcp_port = live_tcp_addr.port();

    // Priority 1 advertises h3 (UDP blackhole) and Priority 2 advertises h2 (TCP RST);
    // Priority 3 advertises h3 (UDP blackhole) and Priority 4 advertises h2 (live TCP).
    // Once Priority 1 QUIC exhausts the QUIC connect budget, TCP receives a single
    // connect-budget reset and Priority 3 QUIC is skipped so total connect latency
    // stays bounded while Priority 4 TCP dials cleanly.
    let mut p1_h3 = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut p1_h3,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut p1_h3);
    encode_port_param(blackhole_1.port(), &mut p1_h3);

    let mut p1_tcp = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h2"]),
        &mut p1_tcp,
    );
    encode_port_param(refused_tcp.port(), &mut p1_tcp);

    let mut p2_h3 = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut p2_h3,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut p2_h3);
    encode_port_param(blackhole_2.port(), &mut p2_h3);

    let mut p2_tcp = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h2"]),
        &mut p2_tcp,
    );
    encode_port_param(live_tcp_port, &mut p2_tcp);

    let qname = format!("_{live_tcp_port}._https.interleaved.example.");
    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == qname => MockReply::noerror(vec![
            MockRecord::https_service(&qname, 60, 1, "p1-h3.example.", p1_h3.clone()),
            MockRecord::https_service(&qname, 60, 2, "p1-tcp.example.", p1_tcp.clone()),
            MockRecord::https_service(&qname, 60, 3, "p2-h3.example.", p2_h3.clone()),
            MockRecord::https_service(&qname, 60, 4, "p2-tcp.example.", p2_tcp.clone()),
        ]),
        ("p1-h3.example.", TYPE_A)
        | ("p1-tcp.example.", TYPE_A)
        | ("p2-h3.example.", TYPE_A)
        | ("p2-tcp.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
            name: q.qname_lower.clone(),
            ttl: 60,
            ip: Ipv4Addr::LOCALHOST,
        }]),
        (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls =
            RustlsConnector::with_extra_roots(&[Certificate::from_der(live_tcp_cert.to_vec())]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .alt_svc_h3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .connect_timeout(Duration::from_millis(120))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let started = Instant::now();
        let resp = client
            .get(&format!("https://interleaved.example:{live_tcp_port}/"))
            .unwrap()
            .send()
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_2);
        assert_eq!(resp.text().await.unwrap(), "p2-tcp-live");
        assert_eq!(live_tcp_count.requests(), 1);
        assert!(
            !dns.queries()
                .iter()
                .any(|q| q.qname_lower == "p2-h3.example."),
            "second opportunistic QUIC candidate should be skipped after QUIC connect budget exhaustion, elapsed={elapsed:?}"
        );
    })
    .unwrap();
}

fn check_plaintext_alt_svc_https_rr_connect_timeout_falls_back_to_origin_tcp<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let _alt_port = UnusedUdpPort::reserve();
    let alt_port = _alt_port.port();
    let (tcp_addr, tcp_cert, tcp_count) = peers().block_on(async {
        custom_domain_tls_server(
            &["altsvc-t65-to.example"],
            Some(format!(r#"h3="slow-alt-t65.example:{alt_port}"; ma=3600"#)),
            "origin-tcp-after-alt-t65-timeout",
        )
        .await
    });
    let tcp_port = tcp_addr.port();
    let q_slow_alt = format!("_{alt_port}._https.slow-alt-t65.example.");

    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == q_slow_alt => MockReply::drop_silently(),
        ("altsvc-t65-to.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
            name: "altsvc-t65-to.example.".to_owned(),
            ttl: 60,
            ip: Ipv4Addr::LOCALHOST,
        }]),
        (_, TYPE_AAAA) | (_, TYPE_HTTPS) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls = RustlsConnector::with_extra_roots(&[Certificate::from_der(tcp_cert.to_vec())]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .alt_svc_h3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .connect_timeout(Duration::from_millis(120))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let r1 = client
            .get(&format!("https://altsvc-t65-to.example:{tcp_port}/seed"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r1.version(), Version::HTTP_2);
        let _ = r1.bytes().await.unwrap();

        let r2 = client
            .get(&format!("https://altsvc-t65-to.example:{tcp_port}/second"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(r2.version(), Version::HTTP_2);
        assert_eq!(r2.text().await.unwrap(), "origin-tcp-after-alt-t65-timeout");
        assert_eq!(tcp_count.requests(), 2);
    })
    .unwrap();
}

fn check_opportunistic_h3_connect_timeout_with_glue_and_hints_falls_back_to_tcp<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let blackhole_1 = UnusedUdpPort::reserve();
    let blackhole_2 = UnusedUdpPort::reserve();
    let bh1_port = blackhole_1.port();
    let bh2_port = blackhole_2.port();

    let (tcp_addr, tcp_cert, tcp_count) = peers().block_on(async {
        custom_domain_tls_server(&["qtimeout.example"], None, "tcp-after-quic-timeout").await
    });
    let tcp_port = tcp_addr.port();

    let mut h3_p1 = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut h3_p1,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut h3_p1);
    encode_port_param(bh1_port, &mut h3_p1);
    encode_ipv4hint_param(Ipv4Addr::LOCALHOST, &mut h3_p1);

    let mut h3_p2 = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut h3_p2,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut h3_p2);
    encode_port_param(bh2_port, &mut h3_p2);

    let mut tcp_p3 = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h2"]),
        &mut tcp_p3,
    );
    encode_port_param(tcp_port, &mut tcp_p3);

    let qname = format!("_{tcp_port}._https.qtimeout.example.");
    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == qname => MockReply::noerror(vec![
            MockRecord::https_service(&qname, 60, 1, "bh1.example.", h3_p1.clone()),
            MockRecord::https_service(&qname, 60, 2, "bh2.example.", h3_p2.clone()),
            MockRecord::https_service(&qname, 60, 3, "live-tcp.example.", tcp_p3.clone()),
        ])
        .with_additionals(vec![MockRecord::A {
            name: "bh1.example.".to_owned(),
            ttl: 60,
            ip: Ipv4Addr::LOCALHOST,
        }]),
        ("bh1.example.", TYPE_A) | ("bh1.example.", TYPE_AAAA) => {
            MockReply::nxdomain_with_soa("example.", 60)
        }
        ("bh2.example.", TYPE_A) | ("live-tcp.example.", TYPE_A) => {
            MockReply::noerror(vec![MockRecord::A {
                name: q.qname_lower.clone(),
                ttl: 60,
                ip: Ipv4Addr::LOCALHOST,
            }])
        }
        (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls = RustlsConnector::with_extra_roots(&[Certificate::from_der(tcp_cert.to_vec())]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .alt_svc_h3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .connect_timeout(Duration::from_millis(120))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let resp = client
            .get(&format!("https://qtimeout.example:{tcp_port}/"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_2);
        assert_eq!(resp.text().await.unwrap(), "tcp-after-quic-timeout");
        assert_eq!(tcp_count.requests(), 1);
    })
    .unwrap();

    drop((blackhole_1, blackhole_2));
}

fn check_prefer_h3_redirects_via_https_rr_and_never_downgrades_to_tcp<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let (
        (h3_edge_addr, h3_edge_cert, h3_edge_count),
        (h3_origin_addr, h3_origin_cert, h3_origin_count),
        (tcp_addr, tcp_cert, tcp_count),
    ) = peers().block_on(async {
        let edge = custom_domain_h3_server(&["preferh3.example"], |_, _| {
            (StatusCode::OK, Bytes::from_static(b"h3-edge"))
        })
        .await;
        let origin = custom_domain_h3_server(&["preferh3-tcp-rr.example"], |_, _| {
            (StatusCode::OK, Bytes::from_static(b"h3-origin"))
        })
        .await;
        let tcp =
            custom_domain_tls_server(&["preferh3-tcp-rr.example"], None, "tcp-forbidden").await;
        (edge, origin, tcp)
    });

    let h3_edge_port = h3_edge_addr.port();
    let h3_origin_port = h3_origin_addr.port();
    let tcp_port = tcp_addr.port();

    let mut h3_params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut h3_params,
    );
    encode_port_param(h3_edge_port, &mut h3_params);

    let mut tcp_only_params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h2"]),
        &mut tcp_only_params,
    );
    encode_port_param(tcp_port, &mut tcp_only_params);

    let q_edge = format!("_{tcp_port}._https.preferh3.example.");
    let q_tcp_rr = format!("_{h3_origin_port}._https.preferh3-tcp-rr.example.");
    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == q_edge => MockReply::noerror(vec![MockRecord::https_service(
            &q_edge,
            60,
            1,
            "h3-target.example.",
            h3_params.clone(),
        )]),
        (n, TYPE_HTTPS) if n == q_tcp_rr => MockReply::noerror(vec![MockRecord::https_service(
            &q_tcp_rr,
            60,
            1,
            "tcp-target.example.",
            tcp_only_params.clone(),
        )]),
        ("h3-target.example.", TYPE_A)
        | ("tcp-target.example.", TYPE_A)
        | ("preferh3-tcp-rr.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
            name: q.qname_lower.clone(),
            ttl: 60,
            ip: Ipv4Addr::LOCALHOST,
        }]),
        (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls = RustlsConnector::with_extra_roots(&[
            Certificate::from_der(h3_edge_cert.to_vec()),
            Certificate::from_der(h3_origin_cert.to_vec()),
            Certificate::from_der(tcp_cert.to_vec()),
        ]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .http3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let resp = client
            .get(&format!("https://preferh3.example:{tcp_port}/"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), Version::HTTP_3);
        assert_eq!(resp.text().await.unwrap(), "h3-edge");
        assert_eq!(h3_edge_count.requests(), 1);

        let resp = client
            .get(&format!(
                "https://preferh3-tcp-rr.example:{h3_origin_port}/"
            ))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), Version::HTTP_3);
        assert_eq!(resp.text().await.unwrap(), "h3-origin");
        assert_eq!(tcp_count.connections(), 0);
        assert_eq!(h3_origin_count.requests(), 1);
    })
    .unwrap();
}

fn check_alt_svc_reconciled_with_alt_authority_https_rr_per_rfc9460_section_9_3<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let _alt_a = UnusedUdpPort::reserve();
    let alt_a_advertised_port = _alt_a.port();
    let (
        (real_h3_addr, real_h3_cert, real_h3_count),
        (tcp_a_addr, tcp_a_cert, tcp_a_count),
        (unused_h3_b_addr, unused_h3_b_cert, unused_h3_b_count),
        (tcp_b_addr, tcp_b_cert, tcp_b_count),
        (unused_h3_c_addr, unused_h3_c_cert, unused_h3_c_count),
        (tcp_c_addr, tcp_c_cert, tcp_c_count),
    ) = peers().block_on(async {
        let real_h3 = custom_domain_h3_server(&["altsvc-a.example"], |req, _| {
            if req.uri().path() == "/misdirected" {
                (StatusCode::MISDIRECTED_REQUEST, Bytes::from_static(b"421"))
            } else {
                (StatusCode::OK, Bytes::from_static(b"h3-refined"))
            }
        })
        .await;
        let tcp_a = custom_domain_tls_server(
            &["altsvc-a.example"],
            Some(format!(
                r#"h3="alt-a.example:{alt_a_advertised_port}"; ma=3600"#
            )),
            "tcp-a",
        )
        .await;
        let unused_h3_b = custom_domain_h3_server(&["altsvc-b.example"], |_, _| {
            (StatusCode::OK, Bytes::from_static(b"forbidden-h3"))
        })
        .await;
        let alt_b_port = unused_h3_b.0.port();
        let tcp_b = custom_domain_tls_server(
            &["altsvc-b.example"],
            Some(format!(r#"h3="alt-b.example:{alt_b_port}"; ma=3600"#)),
            "tcp-b",
        )
        .await;
        let unused_h3_c = custom_domain_h3_server(&["altsvc-c.example"], |_, _| {
            (StatusCode::OK, Bytes::from_static(b"forbidden-alias-h3"))
        })
        .await;
        let alt_c_port = unused_h3_c.0.port();
        let tcp_c = custom_domain_tls_server(
            &["altsvc-c.example"],
            Some(format!(r#"h3="alt-c.example:{alt_c_port}"; ma=3600"#)),
            "tcp-c",
        )
        .await;
        (real_h3, tcp_a, unused_h3_b, tcp_b, unused_h3_c, tcp_c)
    });

    let real_h3_port = real_h3_addr.port();
    let tcp_a_port = tcp_a_addr.port();
    let alt_b_port = unused_h3_b_addr.port();
    let tcp_b_port = tcp_b_addr.port();
    let alt_c_port = unused_h3_c_addr.port();
    let tcp_c_port = tcp_c_addr.port();

    let mut alt_a_params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h2", b"h3"]),
        &mut alt_a_params,
    );
    encode_port_param(real_h3_port, &mut alt_a_params);

    let mut h2_only = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h2"]),
        &mut h2_only,
    );

    let q_alt_a = format!("_{alt_a_advertised_port}._https.alt-a.example.");
    let q_alt_b = format!("_{alt_b_port}._https.alt-b.example.");
    let q_alt_c = format!("_{alt_c_port}._https.alt-c.example.");

    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == q_alt_a => MockReply::noerror(vec![MockRecord::https_service(
            &q_alt_a,
            60,
            1,
            "alt-real.example.",
            alt_a_params.clone(),
        )]),
        (n, TYPE_HTTPS) if n == q_alt_b => MockReply::noerror(vec![MockRecord::https_service(
            &q_alt_b,
            60,
            1,
            "alt-b-h2.example.",
            h2_only.clone(),
        )]),
        (n, TYPE_HTTPS) if n == q_alt_c => MockReply::noerror(vec![MockRecord::https_alias(
            &q_alt_c,
            60,
            "alt-c-target.example.",
        )]),
        ("alt-c-target.example.", TYPE_HTTPS) => {
            MockReply::noerror(vec![MockRecord::https_service(
                "alt-c-target.example.",
                60,
                1,
                ".",
                h2_only.clone(),
            )])
        }
        ("altsvc-a.example.", TYPE_A)
        | ("alt-real.example.", TYPE_A)
        | ("altsvc-b.example.", TYPE_A)
        | ("alt-b.example.", TYPE_A)
        | ("altsvc-c.example.", TYPE_A)
        | ("alt-c-target.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
            name: q.qname_lower.clone(),
            ttl: 60,
            ip: Ipv4Addr::LOCALHOST,
        }]),
        (_, TYPE_AAAA) | (_, TYPE_HTTPS) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls = RustlsConnector::with_extra_roots(&[
            Certificate::from_der(real_h3_cert.to_vec()),
            Certificate::from_der(tcp_a_cert.to_vec()),
            Certificate::from_der(unused_h3_b_cert.to_vec()),
            Certificate::from_der(tcp_b_cert.to_vec()),
            Certificate::from_der(unused_h3_c_cert.to_vec()),
            Certificate::from_der(tcp_c_cert.to_vec()),
        ]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .alt_svc_h3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        // Subcase A
        let r1 = client
            .get(&format!("https://altsvc-a.example:{tcp_a_port}/seed"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r1.version(), Version::HTTP_2);
        assert_eq!(r1.text().await.unwrap(), "tcp-a");

        let r2 = client
            .get(&format!("https://altsvc-a.example:{tcp_a_port}/ok"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r2.version(), Version::HTTP_3);
        assert_eq!(r2.text().await.unwrap(), "h3-refined");
        assert_eq!(real_h3_count.requests(), 1);

        let r3 = client
            .get(&format!(
                "https://altsvc-a.example:{tcp_a_port}/misdirected"
            ))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r3.version(), Version::HTTP_3);
        assert_eq!(r3.status(), StatusCode::MISDIRECTED_REQUEST);
        let _ = r3.bytes().await.unwrap();

        let r4 = client
            .get(&format!("https://altsvc-a.example:{tcp_a_port}/after421"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r4.version(), Version::HTTP_2);
        assert_eq!(r4.text().await.unwrap(), "tcp-a");
        assert_eq!(tcp_a_count.requests(), 2);

        // Subcase B
        let b1 = client
            .get(&format!("https://altsvc-b.example:{tcp_b_port}/seed"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(b1.version(), Version::HTTP_2);
        let _ = b1.bytes().await.unwrap();

        let b2 = client
            .get(&format!("https://altsvc-b.example:{tcp_b_port}/second"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(b2.version(), Version::HTTP_2);
        assert_eq!(b2.text().await.unwrap(), "tcp-b");
        assert_eq!(unused_h3_b_count.connections(), 0);
        assert_eq!(tcp_b_count.requests(), 2);

        // Subcase C: AliasMode -> ServiceMode(alpn=h2) must not open QUIC.
        let c1 = client
            .get(&format!("https://altsvc-c.example:{tcp_c_port}/seed"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(c1.version(), Version::HTTP_2);
        let _ = c1.bytes().await.unwrap();

        let c2 = client
            .get(&format!("https://altsvc-c.example:{tcp_c_port}/second"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(c2.version(), Version::HTTP_2);
        assert_eq!(c2.text().await.unwrap(), "tcp-c");
        assert_eq!(
            unused_h3_c_count.connections(),
            0,
            "Alt-Svc -> AliasMode -> h2-only ServiceMode must reject QUIC per RFC 9460 §9.3"
        );
        assert_eq!(tcp_c_count.requests(), 2);
    })
    .unwrap();
}

fn check_opportunistic_h3_https_rr_skips_quic_for_upgrade_request<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let ((h3_addr, h3_cert, h3_count), (tcp_addr, tcp_cert, tcp_count)) = peers().block_on(async {
        let h3 = custom_domain_h3_server(&["upgrade.example"], |_, _| {
            (StatusCode::OK, Bytes::from_static(b"forbidden-h3"))
        })
        .await;
        let tcp = custom_domain_tls_server_with_alpn(
            &["upgrade.example"],
            &[b"http/1.1"],
            None,
            "tcp-upgrade",
        )
        .await;
        (h3, tcp)
    });
    let h3_port = h3_addr.port();
    let tcp_port = tcp_addr.port();

    let mut h3_params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut h3_params,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut h3_params);
    encode_port_param(h3_port, &mut h3_params);

    let mut tcp_params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"http/1.1"]),
        &mut tcp_params,
    );
    encode_port_param(tcp_port, &mut tcp_params);

    let _origin = UnusedUdpPort::reserve();
    let origin_port = _origin.port();
    let qname = format!("_{origin_port}._https.upgrade.example.");
    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == qname => MockReply::noerror(vec![
            MockRecord::https_service(&qname, 60, 1, "h3-edge.example.", h3_params.clone()),
            MockRecord::https_service(&qname, 60, 2, "tcp-edge.example.", tcp_params.clone()),
        ]),
        ("h3-edge.example.", TYPE_A) | ("tcp-edge.example.", TYPE_A) => {
            MockReply::noerror(vec![MockRecord::A {
                name: q.qname_lower.clone(),
                ttl: 60,
                ip: Ipv4Addr::LOCALHOST,
            }])
        }
        (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls = RustlsConnector::with_extra_roots(&[
            Certificate::from_der(h3_cert.to_vec()),
            Certificate::from_der(tcp_cert.to_vec()),
        ]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .alt_svc_h3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let resp = client
            .get(&format!("https://upgrade.example:{origin_port}/"))
            .unwrap()
            .header(CONNECTION, HeaderValue::from_static("Upgrade"))
            .header(UPGRADE, HeaderValue::from_static("websocket"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_11);
        assert_eq!(resp.text().await.unwrap(), "tcp-upgrade");
        assert_eq!(
            h3_count.connections(),
            0,
            "Upgrade request must skip opportunistic H3 from HTTPS RR"
        );
        assert_eq!(tcp_count.requests(), 1);
    })
    .unwrap();
}

fn check_upgrade_request_with_cached_alt_svc_and_no_https_rr_stays_on_tcp<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let ((h3_addr, h3_cert, h3_count), (tcp_addr, tcp_cert, tcp_count)) = peers().block_on(async {
        let h3 = custom_domain_h3_server(&["upg-alt.example"], |_, _| {
            (StatusCode::OK, Bytes::from_static(b"forbidden-h3"))
        })
        .await;
        let h3_port = h3.0.port();
        let tcp = custom_domain_tls_server_with_alpn(
            &["upg-alt.example"],
            &[b"http/1.1"],
            Some(format!(r#"h3=":{h3_port}"; ma=3600"#)),
            "tcp-upgrade-altsvc",
        )
        .await;
        (h3, tcp)
    });
    let _ = h3_addr;
    let tcp_port = tcp_addr.port();

    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        ("upg-alt.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
            name: "upg-alt.example.".to_owned(),
            ttl: 60,
            ip: Ipv4Addr::LOCALHOST,
        }]),
        (_, TYPE_AAAA) | (_, TYPE_HTTPS) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls = RustlsConnector::with_extra_roots(&[
            Certificate::from_der(h3_cert.to_vec()),
            Certificate::from_der(tcp_cert.to_vec()),
        ]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .alt_svc_h3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let seed = client
            .get(&format!("https://upg-alt.example:{tcp_port}/seed"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(seed.version(), Version::HTTP_11);
        let _ = seed.bytes().await.unwrap();

        let upgrade = client
            .get(&format!("https://upg-alt.example:{tcp_port}/ws"))
            .unwrap()
            .header(CONNECTION, HeaderValue::from_static("Upgrade"))
            .header(UPGRADE, HeaderValue::from_static("websocket"))
            .send()
            .await
            .unwrap();
        assert_eq!(upgrade.status(), StatusCode::OK);
        assert_eq!(upgrade.version(), Version::HTTP_11);
        assert_eq!(upgrade.text().await.unwrap(), "tcp-upgrade-altsvc");
        assert_eq!(
            h3_count.connections(),
            0,
            "Upgrade request must not dial cached Alt-Svc H3 when no HTTPS RR exists"
        );
        assert_eq!(tcp_count.requests(), 2);
    })
    .unwrap();
}

fn check_h3_tier1_glue_failure_recovers_to_tier2_under_cap_one<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let (v4_sock, v6_sock) = dual_stack_udp_sockets();
    let ((h3_addr, h3_cert, h3_count), (_bad_addr, _bad_cert, bad_count)) =
        peers().block_on(async {
            let live = custom_domain_h3_server_with_socket(v4_sock, &["h3cap1.example"], |_, _| {
                (StatusCode::OK, Bytes::from_static(b"h3-tier2-ok"))
            })
            .await;
            let bad =
                custom_domain_h3_server_with_socket(v6_sock, &["wrong-tier1.example"], |_, _| {
                    (StatusCode::OK, Bytes::from_static(b"wrong"))
                })
                .await;
            (live, bad)
        });
    let h3_port = h3_addr.port();
    let _origin = UnusedUdpPort::reserve();
    let origin_port = _origin.port();

    let mut params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut params,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut params);
    encode_port_param(h3_port, &mut params);

    let qname = format!("_{origin_port}._https.h3cap1.example.");
    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == qname => MockReply::noerror(vec![MockRecord::https_service(
            &qname,
            60,
            1,
            "h3cap1-edge.example.",
            params.clone(),
        )])
        .with_additionals(vec![MockRecord::Aaaa {
            name: "h3cap1-edge.example.".to_owned(),
            ttl: 60,
            ip: Ipv6Addr::LOCALHOST,
        }]),
        ("h3cap1-edge.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
            name: "h3cap1-edge.example.".to_owned(),
            ttl: 60,
            ip: Ipv4Addr::LOCALHOST,
        }]),
        (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls = RustlsConnector::with_extra_roots(&[Certificate::from_der(h3_cert.to_vec())]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .http3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .pool_max_connections_per_key(1)
            .pool_connection_wait_timeout(Duration::from_secs(2))
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let resp = client
            .get(&format!("https://h3cap1.example:{origin_port}/"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_3);
        assert_eq!(resp.text().await.unwrap(), "h3-tier2-ok");
        assert_eq!(
            bad_count.connections(),
            1,
            "Tier 1 glue must be attempted first and fail TLS before Tier 2 succeeds"
        );
        assert_eq!(h3_count.requests(), 1);
    })
    .unwrap();
}

#[cfg(any(feature = "tokio", feature = "smol"))]
fn check_coalesced_h3_service_binding_421_rejects_alias_and_retries_cleanly<
    R: RuntimePoll,
    C: ConnectorSend + Default,
>() {
    let b_attempts = Arc::new(AtomicUsize::new(0));
    let b_attempts_srv = Arc::clone(&b_attempts);
    let (h3_addr, h3_cert, h3_count) = peers().block_on(async {
        custom_domain_h3_server(&["coal-a.example", "coal-b.example"], move |req, _| {
            let host = req.uri().authority().unwrap().host();
            if host == "coal-b.example" {
                let n = b_attempts_srv.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return (StatusCode::MISDIRECTED_REQUEST, Bytes::from_static(b"421"));
                }
                return (StatusCode::OK, Bytes::from_static(b"b-fresh-ok"));
            }
            (StatusCode::OK, Bytes::from_static(b"a-ok"))
        })
        .await
    });
    let h3_port = h3_addr.port();
    let _origin = UnusedUdpPort::reserve();
    let origin_port = _origin.port();

    let mut params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut params,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut params);
    encode_port_param(h3_port, &mut params);

    let q_a = format!("_{origin_port}._https.coal-a.example.");
    let q_b = format!("_{origin_port}._https.coal-b.example.");
    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == q_a => MockReply::noerror(vec![MockRecord::https_service(
            &q_a,
            60,
            1,
            "shared-h3.example.",
            params.clone(),
        )]),
        (n, TYPE_HTTPS) if n == q_b => MockReply::noerror(vec![MockRecord::https_service(
            &q_b,
            60,
            1,
            "shared-h3.example.",
            params.clone(),
        )]),
        ("shared-h3.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
            name: "shared-h3.example.".to_owned(),
            ttl: 60,
            ip: Ipv4Addr::LOCALHOST,
        }]),
        (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls = RustlsConnector::with_extra_roots(&[Certificate::from_der(h3_cert.to_vec())]);
        let client = HttpEngine::<R, C>::builder()
            .tls(tls)
            .alt_svc_h3(true)
            .connection_coalescing(true)
            .retry(RetryConfig::default().max_retries(1))
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let ra = client
            .get(&format!("https://coal-a.example:{origin_port}/"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(ra.version(), Version::HTTP_3);
        assert_eq!(ra.text().await.unwrap(), "a-ok");
        assert_eq!(h3_count.connections(), 1);

        let rb = client
            .get(&format!("https://coal-b.example:{origin_port}/"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(rb.status(), StatusCode::OK);
        assert_eq!(rb.version(), Version::HTTP_3);
        assert_eq!(rb.text().await.unwrap(), "b-fresh-ok");

        assert_eq!(b_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            h3_count.connections(),
            2,
            "421 on coalesced H3 must open a dedicated H3 connection for coal-b.example"
        );
        let stats = client.pool_stats();
        assert_eq!(
            stats.checkout_coalesced_hits, 1,
            "coalesced H3 checkout via service binding must be accounted as a coalesced hit"
        );
    })
    .unwrap();
}

fn check_first_hop_h3_https_rr_handles_h3_version_fallback_to_tcp<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let ((h3_addr, h3_cert, h3_count), (tcp_addr, tcp_cert, tcp_count)) = peers().block_on(async {
        let h3 = custom_domain_h3_version_fallback_server(&["verfb.example"]).await;
        let tcp = custom_domain_tls_server_with_alpn(
            &["verfb.example"],
            &[b"http/1.1"],
            None,
            "h1-after-h3-fallback",
        )
        .await;
        (h3, tcp)
    });
    let h3_port = h3_addr.port();
    let tcp_port = tcp_addr.port();

    let mut params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut params,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut params);
    encode_port_param(h3_port, &mut params);

    let qname = format!("_{tcp_port}._https.verfb.example.");
    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == qname => MockReply::noerror(vec![MockRecord::https_service(
            &qname,
            60,
            1,
            "verfb-h3.example.",
            params.clone(),
        )]),
        ("verfb-h3.example.", TYPE_A) | ("verfb.example.", TYPE_A) => {
            MockReply::noerror(vec![MockRecord::A {
                name: q.qname_lower.clone(),
                ttl: 60,
                ip: Ipv4Addr::LOCALHOST,
            }])
        }
        (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls = RustlsConnector::with_extra_roots(&[
            Certificate::from_der(h3_cert.to_vec()),
            Certificate::from_der(tcp_cert.to_vec()),
        ]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .alt_svc_h3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let resp = client
            .get(&format!("https://verfb.example:{tcp_port}/"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_11);
        assert_eq!(resp.text().await.unwrap(), "h1-after-h3-fallback");
        assert_eq!(h3_count.requests(), 1);
        assert_eq!(tcp_count.requests(), 1);
    })
    .unwrap();
}

fn check_tcp_connect_timeout_before_lower_priority_quic_does_not_double_connect_budget<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let ((h3_addr, h3_cert, h3_count), (tcp_addr, tcp_cert, tcp_count)) = peers().block_on(async {
        let h3 = custom_domain_h3_server(&["tcpfirst.example"], |_, _| {
            (StatusCode::OK, Bytes::from_static(b"h3-should-not-run"))
        })
        .await;
        let tcp = custom_domain_tls_server(&["tcpfirst.example"], None, "tcp-should-not-run").await;
        (h3, tcp)
    });
    let h3_port = h3_addr.port();
    let tcp_port = tcp_addr.port();

    let mut p1_tcp = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h2"]),
        &mut p1_tcp,
    );
    encode_port_param(tcp_port, &mut p1_tcp);

    let mut p2_h3 = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut p2_h3,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut p2_h3);
    encode_port_param(h3_port, &mut p2_h3);

    let mut p3_tcp = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h2"]),
        &mut p3_tcp,
    );
    encode_port_param(tcp_port, &mut p3_tcp);

    let qname = format!("_{tcp_port}._https.tcpfirst.example.");
    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == qname => MockReply::noerror(vec![
            MockRecord::https_service(&qname, 60, 1, "slow-p1-tcp.example.", p1_tcp.clone()),
            MockRecord::https_service(&qname, 60, 2, "live-p2-h3.example.", p2_h3.clone()),
            MockRecord::https_service(&qname, 60, 3, "live-p3-tcp.example.", p3_tcp.clone()),
        ]),
        // Priority 1 TCP candidate stalls until `connect_timeout`. Lower-priority
        // QUIC + TCP candidates must NOT grant a second connect budget.
        ("slow-p1-tcp.example.", TYPE_A) | ("slow-p1-tcp.example.", TYPE_AAAA) => {
            MockReply::drop_silently()
        }
        ("live-p2-h3.example.", TYPE_A)
        | ("live-p3-tcp.example.", TYPE_A)
        | ("tcpfirst.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
            name: q.qname_lower.clone(),
            ttl: 60,
            ip: Ipv4Addr::LOCALHOST,
        }]),
        (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls = RustlsConnector::with_extra_roots(&[
            Certificate::from_der(h3_cert.to_vec()),
            Certificate::from_der(tcp_cert.to_vec()),
        ]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .alt_svc_h3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .connect_timeout(Duration::from_millis(120))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let err = client
            .get(&format!("https://tcpfirst.example:{tcp_port}/"))
            .unwrap()
            .send()
            .await
            .unwrap_err();
        let is_connect_timeout = match &err {
            aioduct::AioductError::ConnectTimeout => true,
            aioduct::AioductError::Context { source, .. } => {
                matches!(source.as_ref(), aioduct::AioductError::ConnectTimeout)
            }
            _ => false,
        };
        assert!(
            err.is_timeout() && is_connect_timeout,
            "TCP candidate exhausting connect_timeout must return ConnectTimeout without resetting budget via lower-priority QUIC, got {err:?}"
        );
        assert_eq!(h3_count.connections(), 0);
        assert_eq!(tcp_count.connections(), 0);
    })
    .unwrap();
}

fn check_fast_failing_quic_does_not_burn_tcp_reset_before_lower_priority_udp_blackhole<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    let blackhole_udp = UnusedUdpPort::reserve();
    let (live_tcp_addr, live_tcp_cert, live_tcp_count) = peers().block_on(async {
        custom_domain_tls_server(&["fastfail-q.example"], None, "p2-tcp-after-fastfail-p1").await
    });
    let live_tcp_port = live_tcp_addr.port();

    // Priority 1 advertises h3+h2 on `dead1.example.` (fails fast with NXDOMAIN).
    // Priority 2 advertises h3 (blackholed UDP) + h2 (live TCP).
    // Fast non-timeout failure on Priority 1 QUIC must NOT burn the one-shot
    // TCP connect-budget reset before Priority 2 QUIC hits the UDP blackhole.
    let mut p1_params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3", b"h2"]),
        &mut p1_params,
    );
    encode_port_param(live_tcp_port, &mut p1_params);

    let mut p2_h3_params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut p2_h3_params,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut p2_h3_params);
    encode_port_param(blackhole_udp.port(), &mut p2_h3_params);

    let mut p2_tcp_params = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h2"]),
        &mut p2_tcp_params,
    );
    encode_port_param(live_tcp_port, &mut p2_tcp_params);

    let qname = format!("_{live_tcp_port}._https.fastfail-q.example.");
    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == qname => MockReply::noerror(vec![
            MockRecord::https_service(&qname, 60, 1, "dead1.example.", p1_params.clone()),
            MockRecord::https_service(&qname, 60, 2, "good2-h3.example.", p2_h3_params.clone()),
            MockRecord::https_service(&qname, 60, 3, "good2-tcp.example.", p2_tcp_params.clone()),
        ]),
        ("dead1.example.", TYPE_A) | ("dead1.example.", TYPE_AAAA) => {
            MockReply::nxdomain_with_soa("example.", 60)
        }
        ("good2-h3.example.", TYPE_A) | ("good2-tcp.example.", TYPE_A) => {
            MockReply::noerror(vec![MockRecord::A {
                name: q.qname_lower.clone(),
                ttl: 60,
                ip: Ipv4Addr::LOCALHOST,
            }])
        }
        (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let tls =
            RustlsConnector::with_extra_roots(&[Certificate::from_der(live_tcp_cert.to_vec())]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .alt_svc_h3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .connect_timeout(Duration::from_millis(120))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let resp = client
            .get(&format!("https://fastfail-q.example:{live_tcp_port}/"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_2);
        assert_eq!(resp.text().await.unwrap(), "p2-tcp-after-fastfail-p1");
        assert_eq!(live_tcp_count.requests(), 1);
    })
    .unwrap();
}

#[derive(Default)]
struct H3AcqTrace {
    pool_lookups: Mutex<Vec<PoolLookupResult>>,
    quic_connect_completed: AtomicUsize,
    acquired_reused: Mutex<Vec<bool>>,
}

#[derive(Clone)]
struct H3AcqObserver(Arc<H3AcqTrace>);

struct H3AcqObservation(Arc<H3AcqTrace>);

impl Observer for H3AcqObserver {
    type Context = ();
    type Observation = H3AcqObservation;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(&self, _: RequestInfo<'_>, _: Option<Self::Context>) -> (Interest, Self::Observation) {
        (
            Interest::CONNECTION_ACQUISITION,
            H3AcqObservation(Arc::clone(&self.0)),
        )
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

impl RequestObservation for H3AcqObservation {
    fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
        match event {
            ConnectionAcquisitionEvent::PoolLookup { result, .. } => {
                self.0.pool_lookups.lock().unwrap().push(*result);
            }
            ConnectionAcquisitionEvent::PhaseCompleted {
                phase: ConnectionAcquisitionPhase::QuicConnect,
                ..
            } => {
                self.0.quic_connect_completed.fetch_add(1, Ordering::SeqCst);
            }
            ConnectionAcquisitionEvent::ConnectionAcquired { reused, .. } => {
                self.0.acquired_reused.lock().unwrap().push(*reused);
            }
            _ => {}
        }
    }
}

fn check_h3_service_binding_observer_and_pool_stats_account_cold_warm_and_fallback<R, C, M>()
where
    R: RuntimeCompletion,
    C: Default,
    M: EngineMode<R, C, H3AcqObserver>,
{
    let dead_udp = UnusedUdpPort::reserve();
    let ((h3_addr, h3_cert, _), (tcp_addr, tcp_cert, _)) = peers().block_on(async {
        let h3 = custom_domain_h3_server(&["h3obs.example"], |_, _| {
            (StatusCode::OK, Bytes::from_static(b"h3-obs"))
        })
        .await;
        let tcp = custom_domain_tls_server(&["h3obs-fb.example"], None, "tcp-obs-fb").await;
        (h3, tcp)
    });
    let h3_port = h3_addr.port();
    let tcp_port = tcp_addr.port();

    let mut live_h3 = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut live_h3,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut live_h3);
    encode_port_param(h3_port, &mut live_h3);

    let mut dead_h3 = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h3"]),
        &mut dead_h3,
    );
    encode_svc_param_wire(ServiceEndpoint::KEY_NO_DEFAULT_ALPN, &[], &mut dead_h3);
    encode_port_param(dead_udp.port(), &mut dead_h3);

    let mut live_tcp = Vec::new();
    encode_svc_param_wire(
        ServiceEndpoint::KEY_ALPN,
        &encode_alpn_param_value(&[b"h2"]),
        &mut live_tcp,
    );
    encode_port_param(tcp_port, &mut live_tcp);

    let q_live = format!("_{tcp_port}._https.h3obs.example.");
    let q_fb = format!("_{tcp_port}._https.h3obs-fb.example.");
    let dns = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
        (n, TYPE_HTTPS) if n == q_live => MockReply::noerror(vec![MockRecord::https_service(
            &q_live,
            60,
            1,
            "h3obs-edge.example.",
            live_h3.clone(),
        )]),
        (n, TYPE_HTTPS) if n == q_fb => MockReply::noerror(vec![
            MockRecord::https_service(&q_fb, 60, 1, "h3obs-dead.example.", dead_h3.clone()),
            MockRecord::https_service(&q_fb, 60, 2, "h3obs-tcp.example.", live_tcp.clone()),
        ]),
        ("h3obs-edge.example.", TYPE_A)
        | ("h3obs-dead.example.", TYPE_A)
        | ("h3obs-tcp.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
            name: q.qname_lower.clone(),
            ttl: 60,
            ip: Ipv4Addr::LOCALHOST,
        }]),
        (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
        _ => MockReply::nxdomain_with_soa("example.", 60),
    });

    R::block_on(async {
        let trace = Arc::new(H3AcqTrace::default());
        let tls = RustlsConnector::with_extra_roots(&[
            Certificate::from_der(h3_cert.to_vec()),
            Certificate::from_der(tcp_cert.to_vec()),
        ]);
        let client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .observer(H3AcqObserver(Arc::clone(&trace)))
            .alt_svc_h3(true)
            .http3_config(loopback_quic_config())
            .dns(dns_cfg(dns.addr()))
            .connect_timeout(Duration::from_millis(120))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        // 1. Cold first-hop H3: single PoolLookup(Miss), QuicConnect completed, Fresh acquire.
        let r1 = client
            .get(&format!("https://h3obs.example:{tcp_port}/1"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r1.version(), Version::HTTP_3);
        assert_eq!(r1.text().await.unwrap(), "h3-obs");

        // 2. Warm H3: single PoolLookup(Hit), Reused acquire.
        let r2 = client
            .get(&format!("https://h3obs.example:{tcp_port}/2"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r2.version(), Version::HTTP_3);
        assert_eq!(r2.text().await.unwrap(), "h3-obs");

        // 3. Opportunistic H3 -> TCP fallback: single PoolLookup(Miss), single checkout miss.
        let r3 = client
            .get(&format!("https://h3obs-fb.example:{tcp_port}/3"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r3.version(), Version::HTTP_2);
        assert_eq!(r3.text().await.unwrap(), "tcp-obs-fb");

        assert_eq!(
            trace.pool_lookups.lock().unwrap().as_slice(),
            &[
                PoolLookupResult::Miss,
                PoolLookupResult::Hit,
                PoolLookupResult::Miss,
            ]
        );
        assert_eq!(trace.quic_connect_completed.load(Ordering::SeqCst), 1);
        assert_eq!(
            trace.acquired_reused.lock().unwrap().as_slice(),
            &[false, true, false]
        );
        let stats = client.pool_stats();
        assert_eq!(stats.checkout_misses, 2);
        assert_eq!(stats.checkout_hits, 1);
    })
    .unwrap();
}

mod contract {
    macro_rules! dns_http3_suite {
        ($name:ident, $runtime:ident, $module:ident, $mode:ident, $assert_no_tokio:expr) => {
            mod $name {
                mod dns_http3 {
                    use aioduct::$mode;
                    use aioduct::runtime::{$module, $runtime};

                    fn check_context() {
                        if $assert_no_tokio {
                            assert!(
                                tokio::runtime::Handle::try_current().is_err(),
                                "non-Tokio H3 contract test must execute outside any Tokio runtime context"
                            );
                        }
                    }

                    #[test]
                    fn first_hop_h3_via_https_rr_skips_tcp_and_reuses_quic_connection() {
                        check_context();
                        super::super::super::check_first_hop_h3_via_https_rr_skips_tcp_and_reuses_quic_connection::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn opportunistic_h3_https_rr_falls_back_to_tcp_and_reuses_warm_tcp() {
                        check_context();
                        super::super::super::check_opportunistic_h3_https_rr_falls_back_to_tcp_and_reuses_warm_tcp::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn tier2_plaintext_connect_timeout_on_quic_falls_back_to_tcp() {
                        check_context();
                        super::super::super::check_tier2_plaintext_connect_timeout_on_quic_falls_back_to_tcp::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn interleaved_quic_blackholes_do_not_starve_lower_priority_tcp_candidate() {
                        check_context();
                        super::super::super::check_interleaved_quic_blackholes_do_not_starve_lower_priority_tcp_candidate::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn plaintext_alt_svc_https_rr_connect_timeout_falls_back_to_origin_tcp() {
                        check_context();
                        super::super::super::check_plaintext_alt_svc_https_rr_connect_timeout_falls_back_to_origin_tcp::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn opportunistic_h3_connect_timeout_with_glue_and_hints_falls_back_to_tcp() {
                        check_context();
                        super::super::super::check_opportunistic_h3_connect_timeout_with_glue_and_hints_falls_back_to_tcp::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn prefer_h3_redirects_via_https_rr_and_never_downgrades_to_tcp() {
                        check_context();
                        super::super::super::check_prefer_h3_redirects_via_https_rr_and_never_downgrades_to_tcp::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn alt_svc_reconciled_with_alt_authority_https_rr_per_rfc9460_section_9_3() {
                        check_context();
                        super::super::super::check_alt_svc_reconciled_with_alt_authority_https_rr_per_rfc9460_section_9_3::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn opportunistic_h3_https_rr_skips_quic_for_upgrade_request() {
                        check_context();
                        super::super::super::check_opportunistic_h3_https_rr_skips_quic_for_upgrade_request::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn upgrade_request_with_cached_alt_svc_and_no_https_rr_stays_on_tcp() {
                        check_context();
                        super::super::super::check_upgrade_request_with_cached_alt_svc_and_no_https_rr_stays_on_tcp::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn h3_tier1_glue_failure_recovers_to_tier2_under_cap_one() {
                        check_context();
                        super::super::super::check_h3_tier1_glue_failure_recovers_to_tier2_under_cap_one::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn first_hop_h3_https_rr_handles_h3_version_fallback_to_tcp() {
                        check_context();
                        super::super::super::check_first_hop_h3_https_rr_handles_h3_version_fallback_to_tcp::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn tcp_connect_timeout_before_lower_priority_quic_does_not_double_connect_budget()
                    {
                        check_context();
                        super::super::super::check_tcp_connect_timeout_before_lower_priority_quic_does_not_double_connect_budget::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn fast_failing_quic_does_not_burn_tcp_reset_before_lower_priority_udp_blackhole()
                    {
                        check_context();
                        super::super::super::check_fast_failing_quic_does_not_burn_tcp_reset_before_lower_priority_udp_blackhole::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn h3_service_binding_observer_and_pool_stats_account_cold_warm_and_fallback() {
                        check_context();
                        super::super::super::check_h3_service_binding_observer_and_pool_stats_account_cold_warm_and_fallback::<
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
    dns_http3_suite!(tokio, TokioRuntime, tokio_rt, SendMode, false);
    #[cfg(feature = "smol")]
    dns_http3_suite!(smol, SmolRuntime, smol_rt, SendMode, true);
    #[cfg(feature = "compio")]
    dns_http3_suite!(compio, CompioRuntime, compio_rt, LocalMode, true);
}

#[cfg(any(feature = "tokio", feature = "smol"))]
mod send_mode_coalescing {
    #[cfg(feature = "tokio")]
    #[test]
    fn tokio_coalesced_h3_service_binding_421_rejects_alias_and_retries_cleanly() {
        super::check_coalesced_h3_service_binding_421_rejects_alias_and_retries_cleanly::<
            aioduct::runtime::TokioRuntime,
            aioduct::runtime::tokio_rt::TcpConnector,
        >();
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_coalesced_h3_service_binding_421_rejects_alias_and_retries_cleanly() {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "smol coalesced H3 test must execute outside any Tokio runtime context"
        );
        super::check_coalesced_h3_service_binding_421_rejects_alias_and_retries_cleanly::<
            aioduct::runtime::SmolRuntime,
            aioduct::runtime::smol_rt::TcpConnector,
        >();
    }
}
