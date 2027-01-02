//! Multi-runtime contract integration tests for RFC 9460 `HTTPS` service-binding
//! consumption in `HttpEngine` across `TokioClient`, `SmolClient`,
//! `CompioClient`, and `Blocking*Client`.

use std::convert::Infallible;
use std::io::{self, Read, Write};
use std::net::{
    Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener as StdTcpListener, TcpStream,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aioduct::dns::{DnsConfig, LookupSource, NameServer};
use aioduct::tls::Certificate;
use aioduct::{
    ConnectionAcquisitionEvent, ConnectionAcquisitionPhase, Interest, NoopConnectionObservation,
    Observer, PhaseSkipReason, PoolLookupResult, RequestInfo, RequestObservation, ServiceEndpoint,
};
use aioduct_test_server::tls::{crypto_provider, generate_self_signed};
use aioduct_test_server::{TokioExec, TokioIo};
use bytes::Bytes;
use http::{Response, StatusCode, Version};
use http_body_util::Full;
use hyper::service::service_fn;
use rustls::pki_types::CertificateDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use socket2::Socket;
use tokio::net::TcpListener as TokioTcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use super::mock_server::{
    MockDnsServer, MockRecord, MockReply, RCODE_SERVFAIL, ReplyGate, TYPE_A, TYPE_AAAA, TYPE_HTTPS,
    encode_alpn_param_value, encode_svc_param_wire,
};

#[derive(Clone)]
enum InspectResponse {
    Ok(&'static str),
    Redirect(String),
}

impl InspectResponse {
    fn format_http1(&self, keep_alive: bool) -> String {
        let conn = if keep_alive { "keep-alive" } else { "close" };
        match self {
            Self::Ok(body) => format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n{body}",
                body.len()
            ),
            Self::Redirect(location) => format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: {conn}\r\n\r\n"
            ),
        }
    }
}

fn read_http_head_until_stop(
    reader: &mut impl Read,
    buf: &mut Vec<u8>,
    stop: &AtomicBool,
    idle_limit: Duration,
) -> bool {
    let start = Instant::now();
    let mut tmp = [0u8; 2048];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        if stop.load(Ordering::Relaxed) || start.elapsed() > idle_limit {
            return false;
        }
        match reader.read(&mut tmp) {
            Ok(0) => return false,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(_) => return false,
        }
    }
    true
}

struct HttpsInspectServer {
    addr: SocketAddr,
    cert_der: CertificateDer<'static>,
    accepted: Arc<AtomicUsize>,
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    snis: Arc<Mutex<Vec<Option<String>>>>,
    hosts: Arc<Mutex<Vec<Option<String>>>>,
    stop: Arc<AtomicBool>,
    accept_handle: Option<JoinHandle<()>>,
}

impl HttpsInspectServer {
    fn spawn(domains: &[&str], body: &'static str) -> Self {
        Self::spawn_with_response(domains, InspectResponse::Ok(body))
    }

    fn spawn_redirect(domains: &[&str], location: String) -> Self {
        Self::spawn_with_response(domains, InspectResponse::Redirect(location))
    }

    fn spawn_with_response(domains: &[&str], response: InspectResponse) -> Self {
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        Self::spawn_on(listener, domains, response)
    }

    fn spawn_on(listener: StdTcpListener, domains: &[&str], response: InspectResponse) -> Self {
        let cert = generate_self_signed(domains);
        let cert_der = cert.cert_der.clone();
        let mut cfg = ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der], cert.key_der)
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);

        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let accepted = Arc::new(AtomicUsize::new(0));
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let snis = Arc::new(Mutex::new(Vec::new()));
        let hosts = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let c_accepted = Arc::clone(&accepted);
        let c_conns = Arc::clone(&connections);
        let c_reqs = Arc::clone(&requests);
        let c_snis = Arc::clone(&snis);
        let c_hosts = Arc::clone(&hosts);
        let c_stop = Arc::clone(&stop);

        let accept_handle = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !c_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        c_accepted.fetch_add(1, Ordering::SeqCst);
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
                        let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
                        let _ = sock.set_nodelay(true);
                        let cfg = Arc::clone(&cfg);
                        let c_conns = Arc::clone(&c_conns);
                        let c_reqs = Arc::clone(&c_reqs);
                        let c_snis = Arc::clone(&c_snis);
                        let c_hosts = Arc::clone(&c_hosts);
                        let w_stop = Arc::clone(&c_stop);
                        let response = response.clone();
                        workers.push(thread::spawn(move || {
                            let Ok(mut server_conn) = ServerConnection::new(cfg) else {
                                return;
                            };
                            let mut sock = sock;
                            let hs_start = Instant::now();
                            while server_conn.is_handshaking() {
                                if w_stop.load(Ordering::Relaxed)
                                    || hs_start.elapsed() > Duration::from_secs(5)
                                {
                                    return;
                                }
                                match server_conn.complete_io(&mut sock) {
                                    Ok(_) => {}
                                    Err(err)
                                        if matches!(
                                            err.kind(),
                                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                        ) => {}
                                    Err(_) => return,
                                }
                            }
                            c_conns.fetch_add(1, Ordering::SeqCst);
                            let sni = server_conn.server_name().map(str::to_owned);
                            c_snis.lock().unwrap().push(sni);

                            let mut tls = StreamOwned::new(server_conn, sock);
                            let mut buf = Vec::new();
                            loop {
                                if !read_http_head_until_stop(
                                    &mut tls,
                                    &mut buf,
                                    &w_stop,
                                    Duration::from_secs(5),
                                ) {
                                    return;
                                }
                                let end =
                                    buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                                let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                                buf.drain(..end);
                                let host = head.lines().find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    k.eq_ignore_ascii_case("host").then(|| v.trim().to_owned())
                                });
                                c_hosts.lock().unwrap().push(host);
                                c_reqs.fetch_add(1, Ordering::SeqCst);
                                let resp = response.format_http1(true);
                                if tls.write_all(resp.as_bytes()).is_err() || tls.flush().is_err() {
                                    return;
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        });

        Self {
            addr,
            cert_der,
            accepted,
            connections,
            requests,
            snis,
            hosts,
            stop,
            accept_handle: Some(accept_handle),
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn cert(&self) -> Certificate {
        Certificate::from_der(self.cert_der.to_vec())
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn snis(&self) -> Vec<Option<String>> {
        self.snis.lock().unwrap().clone()
    }

    fn hosts(&self) -> Vec<Option<String>> {
        self.hosts.lock().unwrap().clone()
    }
}

impl Drop for HttpsInspectServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.accept_handle.take() {
            let _ = handle.join();
        }
    }
}

struct H2InspectServer {
    addr: SocketAddr,
    cert_der: CertificateDer<'static>,
    negotiated_alpns: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<()>>,
}

impl H2InspectServer {
    fn spawn(domains: &[&str], body: &'static str) -> Self {
        let cert = generate_self_signed(domains);
        let cert_der = cert.cert_der.clone();
        let mut cfg = ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der], cert.key_der)
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(cfg));

        let negotiated_alpns = Arc::new(Mutex::new(Vec::new()));
        let alpns_bg = Arc::clone(&negotiated_alpns);
        let (addr_tx, addr_rx) = mpsc::channel();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let join = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let _ = addr_tx.send(addr);

                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        accepted = listener.accept() => {
                            let Ok((stream, _)) = accepted else {
                                break;
                            };
                            let _ = stream.set_nodelay(true);
                            let acceptor = acceptor.clone();
                            let alpns = Arc::clone(&alpns_bg);
                            tokio::spawn(async move {
                                let Ok(tls) = acceptor.accept(stream).await else {
                                    return;
                                };
                                let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                                let is_h2 = alpn.as_deref() == Some(b"h2");
                                alpns.lock().unwrap().push(alpn);
                                let io = TokioIo::new(tls);
                                let svc = service_fn(move |_req| async move {
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap(),
                                    )
                                });
                                if is_h2 {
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
                    }
                }
            });
        });

        let addr = addr_rx.recv().unwrap();
        Self {
            addr,
            cert_der,
            negotiated_alpns,
            shutdown_tx: Some(shutdown_tx),
            join: Some(join),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn cert(&self) -> Certificate {
        Certificate::from_der(self.cert_der.to_vec())
    }

    fn negotiated_alpns(&self) -> Vec<Option<Vec<u8>>> {
        self.negotiated_alpns.lock().unwrap().clone()
    }
}

impl Drop for H2InspectServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

struct PlainHttpInspectServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    accept_handle: Option<JoinHandle<()>>,
}

impl PlainHttpInspectServer {
    fn spawn(body: &'static str) -> Self {
        Self::spawn_with_response(InspectResponse::Ok(body))
    }

    fn spawn_redirect(location: String) -> Self {
        Self::spawn_with_response(InspectResponse::Redirect(location))
    }

    fn spawn_with_response(response: InspectResponse) -> Self {
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let c_stop = Arc::clone(&stop);

        let accept_handle = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !c_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
                        let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
                        let _ = sock.set_nodelay(true);
                        let w_stop = Arc::clone(&c_stop);
                        let response = response.clone();
                        workers.push(thread::spawn(move || {
                            let mut buf = Vec::new();
                            if !read_http_head_until_stop(
                                &mut sock,
                                &mut buf,
                                &w_stop,
                                Duration::from_secs(5),
                            ) {
                                return;
                            }
                            let resp = response.format_http1(false);
                            let _ = sock.write_all(resp.as_bytes());
                            let _ = sock.flush();
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        });

        Self {
            addr,
            stop,
            accept_handle: Some(accept_handle),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for PlainHttpInspectServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.accept_handle.take() {
            let _ = handle.join();
        }
    }
}

struct LocalConnectProxy {
    addr: SocketAddr,
    tunnels: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    accept_handle: Option<JoinHandle<()>>,
}

impl LocalConnectProxy {
    fn spawn(target: SocketAddr) -> Self {
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let tunnels = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let c_tunnels = Arc::clone(&tunnels);
        let c_stop = Arc::clone(&stop);

        let accept_handle = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !c_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        let _ = client.set_nonblocking(false);
                        let _ = client.set_read_timeout(Some(Duration::from_millis(50)));
                        let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
                        let _ = client.set_nodelay(true);
                        let w_stop = Arc::clone(&c_stop);
                        let w_tunnels = Arc::clone(&c_tunnels);
                        workers.push(thread::spawn(move || {
                            let mut buf = Vec::new();
                            if !read_http_head_until_stop(
                                &mut client,
                                &mut buf,
                                &w_stop,
                                Duration::from_secs(5),
                            ) {
                                return;
                            }
                            let end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                            let leftover = buf.split_off(end);
                            let Ok(mut upstream) = TcpStream::connect(target) else {
                                return;
                            };
                            let _ = upstream.set_read_timeout(Some(Duration::from_millis(50)));
                            let _ = upstream.set_write_timeout(Some(Duration::from_secs(5)));
                            let _ = upstream.set_nodelay(true);
                            w_tunnels.fetch_add(1, Ordering::SeqCst);
                            if client
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                .is_err()
                                || client.flush().is_err()
                            {
                                return;
                            }
                            if !leftover.is_empty() && upstream.write_all(&leftover).is_err() {
                                return;
                            }
                            let Ok(mut c_read) = client.try_clone() else {
                                return;
                            };
                            let Ok(mut u_write) = upstream.try_clone() else {
                                return;
                            };
                            let done = Arc::new(AtomicBool::new(false));
                            let done_a = Arc::clone(&done);
                            let stop_a = Arc::clone(&w_stop);
                            let c2u = thread::spawn(move || {
                                let mut tmp = [0u8; 4096];
                                while !stop_a.load(Ordering::Relaxed)
                                    && !done_a.load(Ordering::Relaxed)
                                {
                                    match c_read.read(&mut tmp) {
                                        Ok(0) => break,
                                        Ok(n) => {
                                            if u_write.write_all(&tmp[..n]).is_err() {
                                                break;
                                            }
                                        }
                                        Err(err)
                                            if matches!(
                                                err.kind(),
                                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                            ) => {}
                                        Err(_) => break,
                                    }
                                }
                                done_a.store(true, Ordering::Relaxed);
                                let _ = u_write.shutdown(Shutdown::Write);
                            });

                            let mut tmp = [0u8; 4096];
                            while !w_stop.load(Ordering::Relaxed) && !done.load(Ordering::Relaxed) {
                                match upstream.read(&mut tmp) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        if client.write_all(&tmp[..n]).is_err() {
                                            break;
                                        }
                                    }
                                    Err(err)
                                        if matches!(
                                            err.kind(),
                                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                        ) => {}
                                    Err(_) => break,
                                }
                            }
                            done.store(true, Ordering::Relaxed);
                            let _ = client.shutdown(Shutdown::Write);
                            let _ = c2u.join();
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        });

        Self {
            addr,
            tunnels,
            stop,
            accept_handle: Some(accept_handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn tunnels(&self) -> usize {
        self.tunnels.load(Ordering::SeqCst)
    }
}

impl Drop for LocalConnectProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.accept_handle.take() {
            let _ = handle.join();
        }
    }
}

fn dns_cfg(server: SocketAddr) -> DnsConfig {
    DnsConfig::from_name_servers([NameServer::udp(server).unwrap()])
        .with_lookup_order([LookupSource::Dns])
        .with_timeout(Duration::from_secs(2))
        .with_attempts(1)
}

/// Reserves an ephemeral loopback TCP port and immediately aborts any
/// incoming connection with TCP RST (`SO_LINGER(0)`), preventing parallel test
/// port races while failing connect/TLS immediately across macOS, Linux, and Windows.
struct UnusedTcpPort {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl UnusedTcpPort {
    fn reserve() -> Self {
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let c_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !c_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let sock = Socket::from(stream);
                        let _ = sock.set_linger(Some(Duration::ZERO));
                        drop(sock);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            stop,
            handle: Some(handle),
        }
    }

    fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for UnusedTcpPort {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn dual_stack_tcp_listeners() -> (StdTcpListener, StdTcpListener) {
    let mut busy = Vec::new();
    for _ in 0..64 {
        let v4 = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = v4.local_addr().unwrap().port();
        match StdTcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
            Ok(v6) => return (v4, v6),
            Err(err) if err.kind() == io::ErrorKind::AddrInUse => busy.push(v4),
            Err(err) => panic!("failed to bind IPv6 TCP listener on port {port}: {err}"),
        }
    }
    panic!("failed to reserve a dual-stack TCP port after 64 attempts");
}

fn encode_port_param(port: u16, out: &mut Vec<u8>) {
    encode_svc_param_wire(ServiceEndpoint::KEY_PORT, &port.to_be_bytes(), out);
}

fn encode_ipv4hint_param(ip: Ipv4Addr, out: &mut Vec<u8>) {
    encode_svc_param_wire(ServiceEndpoint::KEY_IPV4HINT, &ip.octets(), out);
}

fn encode_ipv6hint_param(ip: Ipv6Addr, out: &mut Vec<u8>) {
    encode_svc_param_wire(ServiceEndpoint::KEY_IPV6HINT, &ip.octets(), out);
}

fn assert_warm_connection_reuse(
    edge_connections: usize,
    edge_requests: usize,
    queries_before: usize,
    queries_after: usize,
) {
    //= references/rfc/rfc9460.txt#section-5.1
    //= type=test
    //# A SVCB record is consistent with a connection if the client would
    //# attempt an equivalent connection when making use of that record.  If
    //# a SVCB record is consistent with an active or in-progress connection
    //# C, the client MAY prefer that record and use C as its connection.
    assert_eq!(
        edge_connections, 1,
        "second request must reuse warm pooled connection under tcp_target"
    );
    assert_eq!(edge_requests, 2);
    assert_eq!(
        queries_after, queries_before,
        "warm DNS cache + pool hit must issue zero extra DNS queries"
    );
}

fn assert_origin_sni_and_host_preserved(
    snis: &[Option<String>],
    hosts: &[Option<String>],
    origin_host: &str,
    origin_port: u16,
) {
    //= references/rfc/rfc9460.txt#section-9.4
    //= type=test
    //# Note that the TLS SNI (and also the HTTP "Host" or ":authority") will
    //# indicate the origin, not the TargetName.
    assert_eq!(snis, &[Some(origin_host.to_owned())]);
    assert_eq!(
        hosts,
        &[
            Some(format!("{origin_host}:{origin_port}")),
            Some(format!("{origin_host}:{origin_port}")),
        ]
    );
}

fn assert_authoritative_filtered_family_skips_hints(
    edge_connections: usize,
    origin_connections: usize,
    body: &str,
) {
    //= references/rfc/rfc9460.txt#section-7.3
    //= type=test
    //# The "ipv4hint" and "ipv6hint" keys convey IP addresses that clients
    //# MAY use to reach the service.  If A and AAAA records for TargetName
    //# are locally available, the client SHOULD ignore these hints.
    //# Otherwise, clients SHOULD perform A and/or AAAA queries for
    //# TargetName per Section 3, and clients SHOULD use the IP address in
    //# those responses for future connections.
    assert_eq!(
        edge_connections, 0,
        "authoritative AAAA filtered by AddressFamily::Ipv4Only must not fall back to ipv4hint"
    );
    assert_eq!(origin_connections, 1);
    assert_eq!(body, "origin-after-filtered-target");
}

fn assert_alpn_intersection_offers_full_transport_alpn(
    version: Version,
    negotiated_alpns: &[Option<Vec<u8>>],
) {
    //= references/rfc/rfc9460.txt#section-7.1.2
    //= type=test
    //# 3.  For each transport in Intersection-Transports, construct a
    //#     ProtocolNameList containing the Identification Sequences of all
    //#     the client's supported ALPN protocols for that transport, without
    //#     regard to the SVCB ALPN set.
    assert_eq!(
        version,
        Version::HTTP_2,
        "SVCB alpn=http/1.1 selects TLS-over-TCP but ClientHello MUST still offer h2"
    );
    assert_eq!(negotiated_alpns, &[Some(b"h2".to_vec())]);
}

fn assert_proxied_request_bypasses_https_rr(
    proxy_tunnels: usize,
    edge_connections: usize,
    https_queries: usize,
) {
    //= references/rfc/rfc9460.txt#section-3.2
    //= type=test
    //# If this is not possible, SVCB-optional clients MUST
    //# disable SVCB resolution entirely, and SVCB-reliant clients MUST treat
    //# the configuration as invalid.
    assert_eq!(proxy_tunnels, 1, "request must tunnel through HTTP proxy");
    assert_eq!(edge_connections, 0, "proxied request must not use HTTPS RR");
    assert_eq!(
        https_queries, 0,
        "proxied request must emit zero TYPE65 queries"
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PoolLookupTrace {
    Result(PoolLookupResult),
    Skipped(PhaseSkipReason),
}

#[derive(Default)]
struct AcquisitionRecorder {
    pool_events: Mutex<Vec<PoolLookupTrace>>,
    dns_failures: Mutex<Vec<String>>,
}

struct AcquisitionObserver(Arc<AcquisitionRecorder>);

struct AcquisitionObservation(Arc<AcquisitionRecorder>);

impl Observer for AcquisitionObserver {
    type Context = ();
    type Observation = AcquisitionObservation;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(&self, _: RequestInfo<'_>, _: Option<Self::Context>) -> (Interest, Self::Observation) {
        (
            Interest::CONNECTION_ACQUISITION,
            AcquisitionObservation(Arc::clone(&self.0)),
        )
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

impl RequestObservation for AcquisitionObservation {
    fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
        match event {
            ConnectionAcquisitionEvent::PoolLookup { result, .. } => {
                self.0
                    .pool_events
                    .lock()
                    .unwrap()
                    .push(PoolLookupTrace::Result(*result));
            }
            ConnectionAcquisitionEvent::PhaseSkipped {
                phase: ConnectionAcquisitionPhase::PoolLookup,
                reason,
                ..
            } => {
                self.0
                    .pool_events
                    .lock()
                    .unwrap()
                    .push(PoolLookupTrace::Skipped(*reason));
            }
            ConnectionAcquisitionEvent::Failed {
                phase: ConnectionAcquisitionPhase::Dns,
                error,
                ..
            } => {
                self.0.dns_failures.lock().unwrap().push(error.to_string());
            }
            _ => {}
        }
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! https_service_binding_suite {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod dns_tls {
                use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
                use std::sync::atomic::{AtomicUsize, Ordering};
                use std::sync::{Arc, Mutex};
                use std::time::{Duration, Instant};

                use aioduct::dns::{DnsConfig, DnsResolver, LookupSource};
                use aioduct::runtime::$runtime;
                use aioduct::{
                    $client as Client, AddressFamily, FallbackResolver, PhaseSkipReason,
                    PoolLookupResult, ProxyConfig, Resolve, ResolvePlan, ResolveRequest,
                    RuntimeCompletion, ServiceBindingAnswer, ServiceBindingPlan,
                    ServiceBindingQuery, ServiceEndpoint, StaticResolver,
                };
                use http::StatusCode;
                use tokio::sync::oneshot;

                use super::super::super::{
                    AcquisitionObserver, AcquisitionRecorder, H2InspectServer, HttpsInspectServer,
                    InspectResponse, LocalConnectProxy, MockDnsServer, MockRecord, MockReply,
                    PlainHttpInspectServer, PoolLookupTrace, RCODE_SERVFAIL, ReplyGate, TYPE_A,
                    TYPE_AAAA, TYPE_HTTPS, UnusedTcpPort,
                    assert_alpn_intersection_offers_full_transport_alpn,
                    assert_authoritative_filtered_family_skips_hints,
                    assert_origin_sni_and_host_preserved, assert_proxied_request_bypasses_https_rr,
                    assert_warm_connection_reuse, dns_cfg, dual_stack_tcp_listeners,
                    encode_alpn_param_value, encode_ipv4hint_param, encode_ipv6hint_param,
                    encode_port_param, encode_svc_param_wire,
                };

                #[test]
                fn target_port_sni_host_preservation_warm_reuse_and_pool_stats() {
                    // Origin certificate is valid ONLY for `origin.example` (NOT `edge.example`),
                    // proving SNI and cert verification stay anchored to the URI origin (RFC 9460 §9.4).
                    let edge = HttpsInspectServer::spawn(&["origin.example"], "edge-ok");
                    let origin_srv =
                        HttpsInspectServer::spawn(&["origin.example"], "origin-fallback");
                    let edge_port = edge.port();
                    let origin_port = origin_srv.port();

                    let mut params = Vec::new();
                    encode_svc_param_wire(
                        ServiceEndpoint::KEY_ALPN,
                        &encode_alpn_param_value(&[b"http/1.1"]),
                        &mut params,
                    );
                    encode_port_param(edge_port, &mut params);

                    let qname_origin = format!("_{origin_port}._https.origin.example.");
                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (name, TYPE_HTTPS) if name == qname_origin => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &qname_origin,
                                    60,
                                    1,
                                    "edge.example.",
                                    params.clone(),
                                )])
                            }
                            ("edge.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                                name: "edge.example.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::LOCALHOST,
                            }]),
                            ("origin.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "origin.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[edge.cert(), origin_srv.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let url = format!("https://origin.example:{origin_port}/first");
                        let resp1 = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp1.status(), StatusCode::OK);
                        assert_eq!(resp1.text().await.unwrap(), "edge-ok");

                        let queries_after_first = dns.queries().len();
                        let resp2 = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp2.status(), StatusCode::OK);
                        assert_eq!(resp2.text().await.unwrap(), "edge-ok");

                        assert_eq!(origin_srv.connections(), 0, "must not touch origin server");
                        assert_warm_connection_reuse(
                            edge.connections(),
                            edge.requests(),
                            queries_after_first,
                            dns.queries().len(),
                        );

                        let stats = client.pool_stats();
                        assert_eq!(stats.checkout_misses, 1);
                        assert_eq!(stats.checkout_hits, 1);
                        assert_eq!(stats.checkout_coalesced_hits, 0);

                        assert_origin_sni_and_host_preserved(
                            &edge.snis(),
                            &edge.hosts(),
                            "origin.example",
                            origin_port,
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn priority_failover_and_alias_mode_chaining() {
                    let live =
                        HttpsInspectServer::spawn(&["failover.example", "apex.example"], "live");
                    let live_port = live.port();
                    let _dead = UnusedTcpPort::reserve();
                    let _origin = UnusedTcpPort::reserve();
                    let dead_port = _dead.port();
                    let origin_port = _origin.port();

                    let mut dead_params = Vec::new();
                    encode_port_param(dead_port, &mut dead_params);
                    let mut live_params = Vec::new();
                    encode_port_param(live_port, &mut live_params);

                    let q_failover = format!("_{origin_port}._https.failover.example.");
                    let q_apex = format!("_{origin_port}._https.apex.example.");

                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_failover => MockReply::noerror(vec![
                                MockRecord::https_service(
                                    &q_failover,
                                    60,
                                    1,
                                    "dead.example.",
                                    dead_params.clone(),
                                ),
                                MockRecord::https_service(
                                    &q_failover,
                                    60,
                                    2,
                                    "live.example.",
                                    live_params.clone(),
                                ),
                            ]),
                            (n, TYPE_HTTPS) if n == q_apex => MockReply::noerror(vec![
                                MockRecord::https_alias(&q_apex, 60, "pool.example."),
                            ]),
                            ("pool.example.", TYPE_HTTPS) => MockReply::noerror(vec![
                                MockRecord::https_service(
                                    "pool.example.",
                                    60,
                                    1,
                                    ".",
                                    live_params.clone(),
                                ),
                            ]),
                            ("dead.example.", TYPE_A)
                            | ("live.example.", TYPE_A)
                            | ("pool.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: q.qname_lower.clone(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[live.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let r = client
                            .get(&format!("https://failover.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r.status(), StatusCode::OK);
                        assert_eq!(r.text().await.unwrap(), "live");

                        let r = client
                            .get(&format!("https://apex.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r.status(), StatusCode::OK);
                        assert_eq!(r.text().await.unwrap(), "live");
                    })
                    .unwrap();
                }

                #[test]
                fn additional_glue_1rtt_and_tier1_to_tier2_under_cap_one() {
                    let live = HttpsInspectServer::spawn(
                        &["glue.example", "stale-glue.example"],
                        "glue-live",
                    );
                    let live_port = live.port();
                    let _origin = UnusedTcpPort::reserve();
                    let origin_port = _origin.port();

                    let mut live_params = Vec::new();
                    encode_port_param(live_port, &mut live_params);

                    let q_glue = format!("_{origin_port}._https.glue.example.");
                    let q_stale = format!("_{origin_port}._https.stale-glue.example.");

                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_glue => MockReply::noerror(vec![
                                MockRecord::https_service(
                                    &q_glue,
                                    60,
                                    1,
                                    "glue-edge.example.",
                                    live_params.clone(),
                                ),
                            ])
                            .with_additionals(vec![MockRecord::A {
                                name: "glue-edge.example.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::LOCALHOST,
                            }]),
                            (n, TYPE_HTTPS) if n == q_stale => MockReply::noerror(vec![
                                MockRecord::https_service(
                                    &q_stale,
                                    60,
                                    1,
                                    "stale-edge.example.",
                                    live_params.clone(),
                                ),
                            ])
                            // Tier 1 Additional glue points to `[::1]:live_port` (fast
                            // ECONNREFUSED because the test server listens on 127.0.0.1
                            // only); Tier 2 `A` returns the live 127.0.0.1 address.
                            .with_additionals(vec![MockRecord::Aaaa {
                                name: "stale-edge.example.".to_owned(),
                                ttl: 60,
                                ip: Ipv6Addr::LOCALHOST,
                            }]),
                            ("stale-edge.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "stale-edge.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        // Cap of 1 + zero pool wait verifies Tier 1 -> Tier 2 shares the
                        // candidate's DialCandidates slot across disposal without spuriously
                        // failing with `PoolLimit`.
                        let client = Client::builder()
                            .add_root_certificates(&[live.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .pool_max_connections_per_key(1)
                            .pool_connection_wait_timeout(Duration::ZERO)
                            .connect_timeout(Duration::from_secs(2))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let r = client
                            .get(&format!("https://glue.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r.text().await.unwrap(), "glue-live");
                        assert!(
                            !dns.queries().iter().any(|q| {
                                q.qname_lower == "glue-edge.example." && q.qtype == TYPE_A
                            }),
                            "1-RTT Additional glue must avoid a follow-up A query"
                        );

                        let r = client
                            .get(&format!("https://stale-glue.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r.text().await.unwrap(), "glue-live");
                    })
                    .unwrap();
                }

                #[test]
                fn ip_hints_fallback_and_authoritative_a_precedence() {
                    let live = HttpsInspectServer::spawn(
                        &["hint.example", "prefer-a.example"],
                        "hint-live",
                    );
                    let live_port = live.port();
                    let _origin = UnusedTcpPort::reserve();
                    let origin_port = _origin.port();

                    let mut hint_params = Vec::new();
                    encode_port_param(live_port, &mut hint_params);
                    encode_ipv4hint_param(Ipv4Addr::LOCALHOST, &mut hint_params);

                    let mut bad_hint_params = Vec::new();
                    encode_port_param(live_port, &mut bad_hint_params);
                    encode_ipv4hint_param(Ipv4Addr::new(198, 51, 100, 1), &mut bad_hint_params);

                    let q_hint = format!("_{origin_port}._https.hint.example.");
                    let q_prefer_a = format!("_{origin_port}._https.prefer-a.example.");

                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_hint => MockReply::noerror(vec![
                                MockRecord::https_service(
                                    &q_hint,
                                    60,
                                    1,
                                    "hint-only.example.",
                                    hint_params.clone(),
                                ),
                            ]),
                            (n, TYPE_HTTPS) if n == q_prefer_a => MockReply::noerror(vec![
                                MockRecord::https_service(
                                    &q_prefer_a,
                                    60,
                                    1,
                                    "prefer-a-edge.example.",
                                    bad_hint_params.clone(),
                                ),
                            ]),
                            ("prefer-a-edge.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "prefer-a-edge.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            ("hint-only.example.", TYPE_A) | ("hint-only.example.", TYPE_AAAA) => {
                                MockReply::nxdomain_with_soa("example.", 60)
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[live.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let r = client
                            .get(&format!("https://hint.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r.text().await.unwrap(), "hint-live");

                        let r = client
                            .get(&format!("https://prefer-a.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r.text().await.unwrap(), "hint-live");
                    })
                    .unwrap();
                }

                #[test]
                fn authoritative_filtered_by_address_family_skips_ip_hints() {
                    let edge = HttpsInspectServer::spawn(
                        &[
                            "v4only-dns.example",
                            "v4only-addl.example",
                            "v4only-static.example",
                        ],
                        "forbidden-hint-edge",
                    );
                    let origin = HttpsInspectServer::spawn(
                        &[
                            "v4only-dns.example",
                            "v4only-addl.example",
                            "v4only-static.example",
                        ],
                        "origin-after-filtered-target",
                    );
                    let edge_port = edge.port();
                    let origin_port = origin.port();

                    let mut params = Vec::new();
                    encode_port_param(edge_port, &mut params);
                    encode_ipv4hint_param(Ipv4Addr::LOCALHOST, &mut params);

                    let q_dns = format!("_{origin_port}._https.v4only-dns.example.");
                    let q_addl = format!("_{origin_port}._https.v4only-addl.example.");
                    let q_static = format!("_{origin_port}._https.v4only-static.example.");
                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            // Subcase A: Pure DnsResolver with NO Additional glue; TargetName
                            // has authoritative AAAA only (NODATA for A) plus stale ipv4hint.
                            (n, TYPE_HTTPS) if n == q_dns => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &q_dns,
                                    60,
                                    1,
                                    "v6only-dns.example.",
                                    params.clone(),
                                )])
                            }
                            ("v6only-dns.example.", TYPE_A) => {
                                MockReply::nodata_with_soa("example.", 60)
                            }
                            ("v6only-dns.example.", TYPE_AAAA) => {
                                MockReply::noerror(vec![MockRecord::Aaaa {
                                    name: "v6only-dns.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv6Addr::LOCALHOST,
                                }])
                            }
                            // Subcase B: HTTPS response carries locally available Additional
                            // AAAA for TargetName; AddressFamily::Ipv4Only filters it out, and
                            // RFC 9460 §7.3 still ignores ipv4hint.
                            (n, TYPE_HTTPS) if n == q_addl => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &q_addl,
                                    60,
                                    1,
                                    "v6only-addl.example.",
                                    params.clone(),
                                )])
                                .with_additionals(vec![MockRecord::Aaaa {
                                    name: "v6only-addl.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv6Addr::LOCALHOST,
                                }])
                            }
                            // Subcase C: Resolver returns authoritative AAAA (via
                            // StaticResolver override); AddressFamily::Ipv4Only filters it out
                            // via FilteredByAddressFamily and ignores ipv4hint.
                            (n, TYPE_HTTPS) if n == q_static => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &q_static,
                                    60,
                                    1,
                                    "v6only-static.example.",
                                    params.clone(),
                                )])
                            }
                            ("v6only-addl.example.", TYPE_A) => {
                                MockReply::nodata_with_soa("example.", 60)
                            }
                            ("v4only-dns.example.", TYPE_A)
                            | ("v4only-addl.example.", TYPE_A)
                            | ("v4only-static.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: q.qname_lower.clone(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        // Subcase A: Pure DnsResolver without Additional glue.
                        let dns_only_client = Client::builder()
                            .add_root_certificates(&[edge.cert(), origin.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .address_family(AddressFamily::Ipv4Only)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp_dns = dns_only_client
                            .get(&format!("https://v4only-dns.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        let body_dns = resp_dns.text().await.unwrap();
                        assert_authoritative_filtered_family_skips_hints(
                            edge.connections(),
                            origin.connections(),
                            &body_dns,
                        );

                        // Subcase B: Pure DnsResolver + Additional-section AAAA.
                        let resp_addl = dns_only_client
                            .get(&format!("https://v4only-addl.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        let body_addl = resp_addl.text().await.unwrap();
                        assert_authoritative_filtered_family_skips_hints(
                            edge.connections(),
                            origin.connections().saturating_sub(1),
                            &body_addl,
                        );

                        // Subcase C: Resolver returning authoritative AAAA filtered by client.
                        let static_client = Client::builder()
                            .add_root_certificates(&[edge.cert(), origin.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .resolve_to_addrs(
                                "v6only-static.example",
                                &[SocketAddr::from((Ipv6Addr::LOCALHOST, edge_port))],
                            )
                            .address_family(AddressFamily::Ipv4Only)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp_static = static_client
                            .get(&format!("https://v4only-static.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        let body_static = resp_static.text().await.unwrap();
                        assert_authoritative_filtered_family_skips_hints(
                            edge.connections(),
                            origin.connections().saturating_sub(2),
                            &body_static,
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn alpn_http11_still_offers_and_negotiates_h2_per_rfc9460_section_7_1_2() {
                    let h2_edge = H2InspectServer::spawn(&["alpn-full.example"], "h2-negotiated");
                    let edge_port = h2_edge.port();
                    let _origin = UnusedTcpPort::reserve();
                    let origin_port = _origin.port();

                    let mut params = Vec::new();
                    encode_svc_param_wire(
                        ServiceEndpoint::KEY_ALPN,
                        &encode_alpn_param_value(&[b"http/1.1"]),
                        &mut params,
                    );
                    encode_port_param(edge_port, &mut params);

                    let qname = format!("_{origin_port}._https.alpn-full.example.");
                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == qname => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &qname,
                                    60,
                                    1,
                                    "h2-edge.example.",
                                    params.clone(),
                                )])
                            }
                            ("h2-edge.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "h2-edge.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[h2_edge.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("https://alpn-full.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        let version = resp.version();
                        assert_eq!(resp.text().await.unwrap(), "h2-negotiated");
                        assert_alpn_intersection_offers_full_transport_alpn(
                            version,
                            &h2_edge.negotiated_alpns(),
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn alpn_mandatory_filtering_and_plaintext_servfail_fallback() {
                    let live = HttpsInspectServer::spawn(&["filter.example"], "filtered-live");
                    let origin =
                        HttpsInspectServer::spawn(&["servfail.example"], "origin-fallback");
                    let live_port = live.port();
                    let direct_port = origin.port();
                    let _dead = UnusedTcpPort::reserve();
                    let dead_port = _dead.port();

                    let mut live_params = Vec::new();
                    encode_port_param(live_port, &mut live_params);

                    let mut h3_only_params = Vec::new();
                    encode_svc_param_wire(
                        ServiceEndpoint::KEY_ALPN,
                        &encode_alpn_param_value(&[b"h3"]),
                        &mut h3_only_params,
                    );
                    encode_svc_param_wire(
                        ServiceEndpoint::KEY_NO_DEFAULT_ALPN,
                        &[],
                        &mut h3_only_params,
                    );
                    encode_port_param(dead_port, &mut h3_only_params);

                    let mut mand_ech_params = Vec::new();
                    encode_svc_param_wire(
                        ServiceEndpoint::KEY_MANDATORY,
                        &ServiceEndpoint::KEY_ECH.to_be_bytes(),
                        &mut mand_ech_params,
                    );
                    encode_port_param(dead_port, &mut mand_ech_params);
                    encode_svc_param_wire(
                        ServiceEndpoint::KEY_ECH,
                        &[0, 6, 0xfe, 0x0d, 0, 2, 1, 2],
                        &mut mand_ech_params,
                    );

                    let q_filter = format!("_{direct_port}._https.filter.example.");
                    let q_servfail = format!("_{direct_port}._https.servfail.example.");

                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_filter => MockReply::noerror(vec![
                                MockRecord::https_service(
                                    &q_filter,
                                    60,
                                    1,
                                    "dead.example.",
                                    h3_only_params.clone(),
                                ),
                                MockRecord::https_service(
                                    &q_filter,
                                    60,
                                    2,
                                    "dead.example.",
                                    mand_ech_params.clone(),
                                ),
                                MockRecord::https_service(
                                    &q_filter,
                                    60,
                                    3,
                                    "live.example.",
                                    live_params.clone(),
                                ),
                            ]),
                            (n, TYPE_HTTPS) if n == q_servfail => MockReply::error(RCODE_SERVFAIL),
                            ("dead.example.", TYPE_A)
                            | ("live.example.", TYPE_A)
                            | ("servfail.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: q.qname_lower.clone(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[live.cert(), origin.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let r = client
                            .get(&format!("https://filter.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r.text().await.unwrap(), "filtered-live");

                        let r = client
                            .get(&format!("https://servfail.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r.text().await.unwrap(), "origin-fallback");
                    })
                    .unwrap();
                }

                #[test]
                fn opt_out_no_sni_http_and_force_addr_bypass_issue_zero_https_queries() {
                    let edge = HttpsInspectServer::spawn(
                        &["optout.example", "nosni.example", "forced.example"],
                        "edge-unused",
                    );
                    let direct = HttpsInspectServer::spawn(
                        &["optout.example", "nosni.example", "forced.example"],
                        "direct-origin",
                    );
                    let plain = PlainHttpInspectServer::spawn("plain-http");
                    let edge_port = edge.port();
                    let direct_port = direct.port();
                    let plain_port = plain.port();

                    let mut edge_params = Vec::new();
                    encode_port_param(edge_port, &mut edge_params);

                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) => MockReply::noerror(vec![MockRecord::https_service(
                                n,
                                60,
                                1,
                                "edge.example.",
                                edge_params.clone(),
                            )]),
                            (_, TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                                name: q.qname_lower.clone(),
                                ttl: 60,
                                ip: Ipv4Addr::LOCALHOST,
                            }]),
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        // 1. `.https_service_binding(false)` emits zero TYPE65 queries.
                        let optout_client = Client::builder()
                            .add_root_certificates(&[edge.cert(), direct.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .https_service_binding(false)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let r = optout_client
                            .get(&format!("https://optout.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r.text().await.unwrap(), "direct-origin");

                        // 2. `.tls_sni(false)` disables HTTPS RR per RFC 9460 §9.4.
                        let nosni_client = Client::builder()
                            .add_root_certificates(&[edge.cert(), direct.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .tls_sni(false)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let r = nosni_client
                            .get(&format!("https://nosni.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r.text().await.unwrap(), "direct-origin");

                        // 3. Plain `http://` never upgrades or queries HTTPS RR.
                        let default_client = Client::builder()
                            .add_root_certificates(&[edge.cert(), direct.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let r = default_client
                            .get(&format!("http://plain.example:{plain_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r.text().await.unwrap(), "plain-http");

                        // 4. `force_addr` bypasses HTTPS RR completely.
                        let forced_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, direct_port));
                        let r = default_client
                            .get(&format!("https://forced.example:{direct_port}/"))
                            .unwrap()
                            .force_addr(forced_addr)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r.text().await.unwrap(), "direct-origin");

                        assert!(
                            !dns.queries().iter().any(|q| q.qtype == TYPE_HTTPS),
                            "bypassed requests must emit zero TYPE65 queries, saw {:?}",
                            dns.queries()
                        );
                        assert_eq!(edge.connections(), 0);
                    })
                    .unwrap();
                }

                #[test]
                fn proxied_request_bypasses_https_rr_per_rfc9460_section_3_2() {
                    let edge = HttpsInspectServer::spawn(&["proxied.example"], "edge-unused");
                    let origin = HttpsInspectServer::spawn(&["proxied.example"], "via-proxy");
                    let proxy = LocalConnectProxy::spawn(origin.addr());
                    let edge_port = edge.port();
                    let origin_port = origin.port();

                    let mut edge_params = Vec::new();
                    encode_port_param(edge_port, &mut edge_params);

                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) => MockReply::noerror(vec![MockRecord::https_service(
                                n,
                                60,
                                1,
                                "edge.example.",
                                edge_params.clone(),
                            )]),
                            (_, TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                                name: q.qname_lower.clone(),
                                ttl: 60,
                                ip: Ipv4Addr::LOCALHOST,
                            }]),
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[edge.cert(), origin.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("https://proxied.example:{origin_port}/secret"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "via-proxy");

                        let https_queries =
                            dns.queries().iter().filter(|q| q.qtype == TYPE_HTTPS).count();
                        assert_proxied_request_bypasses_https_rr(
                            proxy.tunnels(),
                            edge.connections(),
                            https_queries,
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn cross_origin_redirects_reevaluate_https_rr() {
                    let final_edge =
                        HttpsInspectServer::spawn(&["redir-dst.example"], "final-edge-ok");
                    let final_edge_port = final_edge.port();
                    let _final_origin = UnusedTcpPort::reserve();
                    let final_origin_port = _final_origin.port();
                    let final_url =
                        format!("https://redir-dst.example:{final_origin_port}/landed");

                    let plain_redir = PlainHttpInspectServer::spawn_redirect(final_url.clone());
                    let hop1_edge =
                        HttpsInspectServer::spawn_redirect(&["redir-src.example"], final_url);
                    let plain_port = plain_redir.port();
                    let hop1_edge_port = hop1_edge.port();
                    let _hop1_origin = UnusedTcpPort::reserve();
                    let hop1_origin_port = _hop1_origin.port();

                    let mut hop1_params = Vec::new();
                    encode_port_param(hop1_edge_port, &mut hop1_params);
                    let mut final_params = Vec::new();
                    encode_port_param(final_edge_port, &mut final_params);

                    let q_hop1 = format!("_{hop1_origin_port}._https.redir-src.example.");
                    let q_final = format!("_{final_origin_port}._https.redir-dst.example.");

                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_hop1 => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &q_hop1,
                                    60,
                                    1,
                                    "hop1-edge.example.",
                                    hop1_params.clone(),
                                )])
                            }
                            (n, TYPE_HTTPS) if n == q_final => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &q_final,
                                    60,
                                    1,
                                    "final-edge.example.",
                                    final_params.clone(),
                                )])
                            }
                            ("plain-redir.example.", TYPE_A)
                            | ("hop1-edge.example.", TYPE_A)
                            | ("final-edge.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: q.qname_lower.clone(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[hop1_edge.cert(), final_edge.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        // 1. `http://` -> `https://` redirect evaluates destination's HTTPS RR.
                        let r1 = client
                            .get(&format!("http://plain-redir.example:{plain_port}/go"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r1.status(), StatusCode::OK);
                        assert_eq!(r1.text().await.unwrap(), "final-edge-ok");

                        // 2. `https://` -> `https://` cross-origin redirect evaluates both hops'
                        //    HTTPS RRs and preserves each hop's origin SNI.
                        let r2 = client
                            .get(&format!(
                                "https://redir-src.example:{hop1_origin_port}/start"
                            ))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(r2.status(), StatusCode::OK);
                        assert_eq!(r2.text().await.unwrap(), "final-edge-ok");

                        assert_eq!(hop1_edge.snis(), vec![Some("redir-src.example".to_owned())]);
                        assert_eq!(
                            final_edge.snis(),
                            vec![Some("redir-dst.example".to_owned())]
                        );
                        assert_eq!(final_edge.requests(), 2);
                    })
                    .unwrap();
                }

                #[test]
                fn protected_dns_servfail_fails_closed_per_rfc9460_section_3_1() {
                    let origin = HttpsInspectServer::spawn(&["protected.example"], "origin-unused");
                    let direct_port = origin.port();
                    let q_protected = format!("_{direct_port}._https.protected.example.");

                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_protected => MockReply::error(RCODE_SERVFAIL),
                            ("protected.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "protected.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        // `trust_ad(true)` enables DNSSEC-protected validation semantics;
                        // SERVFAIL on TYPE65 must fail closed rather than downgrade to A.
                        let cfg = dns_cfg(dns.addr()).with_trust_ad(true);
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert()])
                            .dns(cfg)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let err = client
                            .get(&format!("https://protected.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            err.dns().is_some(),
                            "expected fail-closed DNS error under trust_ad, got {err:?}"
                        );
                        assert_eq!(
                            origin.connections(),
                            0,
                            "protected DNS SERVFAIL must not silently fall back to origin A"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn search_list_unqualified_host_falls_back_when_absolute_target_is_nxdomain() {
                    let origin = HttpsInspectServer::spawn(&["app"], "search-list-origin");
                    let origin_port = origin.port();

                    let q_https_expanded = format!("_{origin_port}._https.app.corp.example.");
                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_https_expanded => {
                                // Absolute TargetName `app.` suppresses search-list expansion
                                // and yields NXDOMAIN; client must still fall back to non-SVCB
                                // resolution of relative `app` -> `app.corp.example.`.
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &q_https_expanded,
                                    60,
                                    1,
                                    "app.",
                                    Vec::new(),
                                )])
                            }
                            ("app.corp.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "app.corp.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        let cfg = dns_cfg(dns.addr()).with_search(["corp.example".to_owned()]);
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert()])
                            .dns(cfg)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("https://app:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "search-list-origin");
                        assert_eq!(origin.connections(), 1);
                    })
                    .unwrap();
                }

                #[test]
                fn observer_emits_single_pool_lookup_for_cold_warm_and_no_reuse() {
                    let edge = HttpsInspectServer::spawn(&["obs.example"], "obs-ok");
                    let edge_port = edge.port();
                    let _origin = UnusedTcpPort::reserve();
                    let origin_port = _origin.port();

                    let mut params = Vec::new();
                    encode_port_param(edge_port, &mut params);
                    let qname = format!("_{origin_port}._https.obs.example.");

                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == qname => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &qname,
                                    60,
                                    1,
                                    "obs-edge.example.",
                                    params.clone(),
                                )])
                            }
                            ("obs-edge.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "obs-edge.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        let recorder = Arc::new(AcquisitionRecorder::default());
                        let client = Client::builder()
                            .add_root_certificates(&[edge.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .observer(AcquisitionObserver(Arc::clone(&recorder)))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let url = format!("https://obs.example:{origin_port}/");
                        let r1 = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(r1.text().await.unwrap(), "obs-ok");
                        let r2 = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(r2.text().await.unwrap(), "obs-ok");

                        assert_eq!(
                            recorder.pool_events.lock().unwrap().as_slice(),
                            &[
                                PoolLookupTrace::Result(PoolLookupResult::Miss),
                                PoolLookupTrace::Result(PoolLookupResult::Hit),
                            ],
                            "cold then warm service-binding requests must emit exactly one PoolLookup each"
                        );

                        let no_reuse_recorder = Arc::new(AcquisitionRecorder::default());
                        let no_reuse_client = Client::builder()
                            .add_root_certificates(&[edge.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .no_connection_reuse()
                            .observer(AcquisitionObserver(Arc::clone(&no_reuse_recorder)))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let r3 = no_reuse_client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(r3.text().await.unwrap(), "obs-ok");

                        assert_eq!(
                            no_reuse_recorder.pool_events.lock().unwrap().as_slice(),
                            &[PoolLookupTrace::Skipped(
                                PhaseSkipReason::BypassedByConfiguration
                            )],
                            "no_connection_reuse(true) must emit PoolLookup PhaseSkipped"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn static_resolver_wrapping_system_resolver_emits_no_dns_failure_event() {
                    let origin = HttpsInspectServer::spawn(&["static-sys.example"], "static-ok");
                    let origin_addr = origin.addr();

                    $runtime::block_on(async {
                        let recorder = Arc::new(AcquisitionRecorder::default());
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert()])
                            .resolve("static-sys.example", origin_addr)
                            .observer(AcquisitionObserver(Arc::clone(&recorder)))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("https://static-sys.example:{}/", origin.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "static-ok");
                        assert!(
                            recorder.dns_failures.lock().unwrap().is_empty(),
                            "StaticResolver(SystemResolver) must not emit spurious failed Dns events, saw {:?}",
                            recorder.dns_failures.lock().unwrap()
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn ipv4_only_tier2_does_not_stall_on_blackholed_aaaa() {
                    let edge = HttpsInspectServer::spawn(&["v4-fast.example"], "v4-fast-ok");
                    let edge_port = edge.port();
                    let _origin = UnusedTcpPort::reserve();
                    let origin_port = _origin.port();

                    let mut params = Vec::new();
                    encode_port_param(edge_port, &mut params);
                    encode_ipv4hint_param(Ipv4Addr::new(198, 51, 100, 1), &mut params);
                    let qname = format!("_{origin_port}._https.v4-fast.example.");

                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == qname => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &qname,
                                    60,
                                    1,
                                    "v4-fast-edge.example.",
                                    params.clone(),
                                )])
                            }
                            ("v4-fast-edge.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "v4-fast-edge.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            // Blackholed AAAA: single-family Ipv4Only must query A first and
                            // never stall waiting for AAAA when A succeeds immediately.
                            ("v4-fast-edge.example.", TYPE_AAAA) => MockReply::drop_silently(),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    let cfg = dns_cfg(dns.addr())
                        .with_timeout(Duration::from_secs(3))
                        .with_cache_max_entries(0);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[edge.cert()])
                            .dns(cfg)
                            .address_family(AddressFamily::Ipv4Only)
                            .timeout(Duration::from_millis(1200))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("https://v4-fast.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "v4-fast-ok");
                        assert!(
                            !dns.queries().iter().any(|q| {
                                q.qname_lower == "v4-fast-edge.example." && q.qtype == TYPE_AAAA
                            }),
                            "Ipv4Only Tier 2 must not issue AAAA query when A succeeds"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn ipv4_only_nodata_a_caps_blackholed_aaaa_probe_before_ipv4hint() {
                    let edge = HttpsInspectServer::spawn(
                        &["v4-hint-cap.example"],
                        "v4-hint-after-capped-probe",
                    );
                    let edge_port = edge.port();
                    let _origin = UnusedTcpPort::reserve();
                    let origin_port = _origin.port();

                    let mut params = Vec::new();
                    encode_port_param(edge_port, &mut params);
                    encode_ipv4hint_param(Ipv4Addr::LOCALHOST, &mut params);
                    let qname = format!("_{origin_port}._https.v4-hint-cap.example.");

                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == qname => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &qname,
                                    60,
                                    1,
                                    "v4-hint-edge.example.",
                                    params.clone(),
                                )])
                            }
                            // A is NODATA while opposite-family AAAA is blackholed;
                            // Step 2 opposite-family probe must be tightly capped so
                            // ipv4hint connects quickly instead of stalling for full
                            // connect_timeout.
                            ("v4-hint-edge.example.", TYPE_A) => {
                                MockReply::nodata_with_soa("example.", 60)
                            }
                            ("v4-hint-edge.example.", TYPE_AAAA) => MockReply::drop_silently(),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    let cfg = dns_cfg(dns.addr())
                        .with_timeout(Duration::from_secs(3))
                        .with_cache_max_entries(0);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[edge.cert()])
                            .dns(cfg)
                            .address_family(AddressFamily::Ipv4Only)
                            .connect_timeout(Duration::from_secs(3))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let started = Instant::now();
                        let resp = client
                            .get(&format!("https://v4-hint-cap.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        let elapsed = started.elapsed();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "v4-hint-after-capped-probe");
                        assert!(
                            elapsed < Duration::from_millis(1500),
                            "opposite-family probe should be capped well below 3s connect_timeout, elapsed={elapsed:?}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn search_list_unqualified_host_falls_back_when_absolute_target_and_hint_fail() {
                    let (v4_listener, v6_listener) = dual_stack_tcp_listeners();
                    let origin = HttpsInspectServer::spawn_on(
                        v4_listener,
                        &["app"],
                        InspectResponse::Ok("search-list-hint-fallback-ok"),
                    );
                    let bad_hint = HttpsInspectServer::spawn_on(
                        v6_listener,
                        &["wrong-hint.example"],
                        InspectResponse::Ok("wrong"),
                    );
                    let origin_port = origin.port();

                    // Same port as origin (no `port` SvcParam -> `cand_key.tcp_target == None`)
                    // with absolute TargetName `app.` (NXDOMAIN) and failing `ipv6hint`.
                    // Because authoritative A/AAAA for `app.` was never attempted, the client
                    // must still fall back to non-SVCB search-list resolution `app.corp.example.`.
                    let mut params = Vec::new();
                    encode_ipv6hint_param(Ipv6Addr::LOCALHOST, &mut params);
                    let q_https_expanded = format!("_{origin_port}._https.app.corp.example.");

                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_https_expanded => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &q_https_expanded,
                                    60,
                                    1,
                                    "app.",
                                    params.clone(),
                                )])
                            }
                            ("app.corp.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "app.corp.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        let cfg = dns_cfg(dns.addr()).with_search(["corp.example".to_owned()]);
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert()])
                            .dns(cfg)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("https://app:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "search-list-hint-fallback-ok");
                        assert_eq!(
                            bad_hint.accepted(),
                            1,
                            "failing ipv6hint must have been attempted before search-list fallback"
                        );
                        assert_eq!(origin.connections(), 1);
                    })
                    .unwrap();
                }

                #[test]
                fn search_list_unqualified_host_falls_back_when_absolute_target_resolves_to_failing_addr() {
                    let (v4_listener, v6_listener) = dual_stack_tcp_listeners();
                    let origin = HttpsInspectServer::spawn_on(
                        v4_listener,
                        &["app"],
                        InspectResponse::Ok("search-list-direct-fallback-ok"),
                    );
                    let bad_target = HttpsInspectServer::spawn_on(
                        v6_listener,
                        &["wrong-target.example"],
                        InspectResponse::Ok("wrong"),
                    );
                    let origin_port = origin.port();
                    let q_https_expanded = format!("_{origin_port}._https.app.corp.example.");

                    // Same port as origin (`cand_key.tcp_target == None`) with absolute
                    // TargetName `app.` that resolves authoritatively to failing `[::1]`.
                    // Because unqualified `app` search-expands to `app.corp.example.`
                    // ahead of `app.`, failing `app.` must NOT suppress non-SVCB fallback.
                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_https_expanded => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &q_https_expanded,
                                    60,
                                    1,
                                    "app.",
                                    Vec::new(),
                                )])
                            }
                            ("app.", TYPE_AAAA) => MockReply::noerror(vec![MockRecord::Aaaa {
                                name: "app.".to_owned(),
                                ttl: 60,
                                ip: Ipv6Addr::LOCALHOST,
                            }]),
                            ("app.", TYPE_A) => MockReply::nodata_with_soa("app.", 60),
                            ("app.corp.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "app.corp.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    $runtime::block_on(async {
                        let cfg = dns_cfg(dns.addr()).with_search(["corp.example".to_owned()]);
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert()])
                            .dns(cfg)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("https://app:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "search-list-direct-fallback-ok");
                        assert_eq!(
                            bad_target.accepted(),
                            1,
                            "authoritative absolute TargetName `app.` must be tried before search-list fallback"
                        );
                        assert_eq!(origin.connections(), 1);
                    })
                    .unwrap();
                }

                #[test]
                fn inner_unprotected_service_binding_plan_timeout_falls_back_to_origin() {
                    let origin = HttpsInspectServer::spawn(
                        &["inner-to.example"],
                        "inner-timeout-fallback-ok",
                    );
                    let origin_addr = origin.addr();

                    struct ShortInnerTimeoutResolver(SocketAddr);
                    impl Resolve for ShortInnerTimeoutResolver {
                        fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
                            ResolvePlan::ready(Ok(vec![self.0]))
                        }
                        fn resolve_service_binding(
                            &self,
                            _query: ServiceBindingQuery,
                        ) -> ServiceBindingPlan {
                            ServiceBindingPlan::from_future(futures_util::future::pending())
                                .with_timeout(Some(Duration::from_millis(30)))
                        }
                    }

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert()])
                            .resolver(ShortInnerTimeoutResolver(origin_addr))
                            .connect_timeout(Duration::from_secs(3))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("https://inner-to.example:{}/", origin.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "inner-timeout-fallback-ok");
                    })
                    .unwrap();
                }

                #[test]
                fn ipv4_only_custom_resolver_opposite_family_probe_respects_250ms_cap() {
                    let edge = HttpsInspectServer::spawn(
                        &["custom-cap.example"],
                        "custom-probe-cap-ok",
                    );
                    let edge_port = edge.port();
                    let _origin = UnusedTcpPort::reserve();
                    let origin_port = _origin.port();

                    struct HangingOppositeFamilyResolver {
                        edge_port: u16,
                    }
                    impl Resolve for HangingOppositeFamilyResolver {
                        fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
                            match request.address_family {
                                AddressFamily::Ipv4Only => ResolvePlan::ready(Ok(Vec::new())),
                                // Deliberately ignores `request.timeout` to verify
                                // `resolve_service_binding_target` attaches `.with_timeout(probe_timeout)`.
                                AddressFamily::Ipv6Only => {
                                    ResolvePlan::from_future(futures_util::future::pending())
                                }
                                _ => ResolvePlan::ready(Ok(Vec::new())),
                            }
                        }
                        fn resolve_service_binding(
                            &self,
                            _query: ServiceBindingQuery,
                        ) -> ServiceBindingPlan {
                            let mut answer = ServiceBindingAnswer::empty();
                            let mut ep = ServiceEndpoint::new(1, "custom-edge.example.");
                            ep.port = Some(self.edge_port);
                            ep.ipv4_hints = vec![Ipv4Addr::LOCALHOST];
                            answer.endpoints.push(ep);
                            ServiceBindingPlan::ready(Ok(answer))
                        }
                    }

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[edge.cert()])
                            .resolver(HangingOppositeFamilyResolver { edge_port })
                            .address_family(AddressFamily::Ipv4Only)
                            .connect_timeout(Duration::from_secs(3))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let started = Instant::now();
                        let resp = client
                            .get(&format!("https://custom-cap.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        let elapsed = started.elapsed();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "custom-probe-cap-ok");
                        assert!(
                            elapsed < Duration::from_millis(1500),
                            "custom resolver opposite-family probe must be capped well below 3s connect_timeout, elapsed={elapsed:?}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn empty_name_servers_fallback_resolver_succeeds_for_https_requests() {
                    let origin = HttpsInspectServer::spawn(
                        &["empty-ns.example"],
                        "fallback-after-empty-ns-ok",
                    );
                    let origin_addr = origin.addr();

                    // Primary DnsResolver has zero name servers (`NoNameServers` on
                    // TYPE65); secondary StaticResolver resolves `empty-ns.example`.
                    // Under SVCB-optional behavior, `NoNameServers` on TYPE65 must
                    // fall back to ordinary `FallbackResolver::resolve()` instead of
                    // aborting `https://` requests.
                    let empty_dns = DnsResolver::from_config(
                        DnsConfig::from_name_servers([])
                            .with_lookup_order([LookupSource::Dns]),
                    );
                    let mut fallback = StaticResolver::new(None);
                    fallback.add("empty-ns.example".to_owned(), vec![origin_addr]);
                    let resolver = FallbackResolver::new(empty_dns, fallback);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert()])
                            .resolver(resolver)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("https://empty-ns.example:{}/", origin.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "fallback-after-empty-ns-ok");
                    })
                    .unwrap();
                }

                #[test]
                fn tier1_failure_releases_cap_one_slot_before_tier2_dns_for_concurrent_reuse() {
                    let (v4_listener, v6_listener) = dual_stack_tcp_listeners();
                    let live = HttpsInspectServer::spawn_on(
                        v4_listener,
                        &["cap-reuse.example"],
                        InspectResponse::Ok("cap-reuse-ok"),
                    );
                    let bad_tier1 = HttpsInspectServer::spawn_on(
                        v6_listener,
                        &["wrong-tier1.example"],
                        InspectResponse::Ok("wrong"),
                    );
                    let edge_port = live.port();
                    let _origin = UnusedTcpPort::reserve();
                    let origin_port = _origin.port();

                    let mut params = Vec::new();
                    encode_port_param(edge_port, &mut params);
                    let qname = format!("_{origin_port}._https.cap-reuse.example.");

                    let https_count = Arc::new(AtomicUsize::new(0));
                    let a_count = Arc::new(AtomicUsize::new(0));
                    let (tier2_started_tx, tier2_started_rx) = oneshot::channel::<()>();
                    let tier2_started_tx = Arc::new(Mutex::new(Some(tier2_started_tx)));
                    let tier2_gate = ReplyGate::new();
                    let tier2_gate_srv = tier2_gate.clone();

                    let dns =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == qname => {
                                let seq = https_count.fetch_add(1, Ordering::SeqCst);
                                let reply = MockReply::noerror(vec![MockRecord::https_service(
                                    &qname,
                                    60,
                                    1,
                                    "cap-edge.example.",
                                    params.clone(),
                                )]);
                                if seq == 0 {
                                    // First request gets failing Tier 1 glue `[::1]:edge_port`.
                                    reply.with_additionals(vec![MockRecord::Aaaa {
                                        name: "cap-edge.example.".to_owned(),
                                        ttl: 60,
                                        ip: Ipv6Addr::LOCALHOST,
                                    }])
                                } else {
                                    // Second concurrent request goes directly to Tier 2.
                                    reply
                                }
                            }
                            ("cap-edge.example.", TYPE_A) => {
                                let seq = a_count.fetch_add(1, Ordering::SeqCst);
                                let reply = MockReply::noerror(vec![MockRecord::A {
                                    name: "cap-edge.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }]);
                                if seq == 0 {
                                    if let Some(tx) = tier2_started_tx.lock().unwrap().take() {
                                        let _ = tx.send(());
                                    }
                                    reply.with_gate(tier2_gate_srv.clone())
                                } else {
                                    reply
                                }
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    let cfg = dns_cfg(dns.addr()).with_cache_max_entries(0);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[live.cert()])
                            .dns(cfg)
                            .pool_max_connections_per_key(1)
                            .pool_connection_wait_timeout(Duration::from_secs(2))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let url_a = format!("https://cap-reuse.example:{origin_port}/a");
                        let url_b = format!("https://cap-reuse.example:{origin_port}/b");

                        let req_a = async {
                            client
                                .get(&url_a)
                                .unwrap()
                                .send()
                                .await
                                .unwrap()
                                .text()
                                .await
                                .unwrap()
                        };
                        let req_b = async {
                            // Wait until Request A has failed Tier 1 glue and entered Tier 2 DNS.
                            // Because Request A released the sole `cap = 1` slot on Tier 1 failure,
                            // Request B acquires it immediately, establishes the warm connection,
                            // returns it to the pool, and unblocks Request A's Tier 2 DNS.
                            tier2_started_rx.await.unwrap();
                            let body = client
                                .get(&url_b)
                                .unwrap()
                                .send()
                                .await
                                .unwrap()
                                .text()
                                .await
                                .unwrap();
                            tier2_gate.open();
                            body
                        };

                        let (body_a, body_b) = futures_util::future::join(req_a, req_b).await;
                        assert_eq!(body_a, "cap-reuse-ok");
                        assert_eq!(body_b, "cap-reuse-ok");
                        assert_eq!(
                            bad_tier1.accepted(),
                            1,
                            "Request A must attempt Tier 1 glue before releasing the cap=1 slot"
                        );
                        assert_eq!(
                            live.connections(),
                            1,
                            "Request A must reuse Request B's warm connection after Tier 2 DNS"
                        );
                        assert_eq!(live.requests(), 2);
                        assert!(client.pool_stats().checkout_hits >= 1);
                    })
                    .unwrap();
                }
            }

            #[cfg(feature = "dot")]
            mod dot {
                use std::net::{Ipv4Addr, Ipv6Addr};
                use std::time::Duration;

                use aioduct::dns::{DnsConfig, DnsResolver, DomainRoute, LookupSource, NameServer};
                use aioduct::runtime::$runtime;
                use aioduct::{
                    $client as Client, AddressFamily, FallbackResolver, RuntimeCompletion,
                    StaticResolver,
                };

                use super::super::super::super::mock_tls_server::{DotAlpnMode, MockDotServer};
                use super::super::super::{
                    HttpsInspectServer, MockDnsServer, MockRecord, MockReply, RCODE_SERVFAIL,
                    TYPE_A, TYPE_AAAA, TYPE_HTTPS, encode_ipv4hint_param, encode_ipv6hint_param,
                    encode_port_param,
                };

                #[test]
                fn dot_protected_dns_servfail_fails_closed_for_https_and_tier2_a() {
                    let origin = HttpsInspectServer::spawn(
                        &["dot-https.example", "dot-tier2.example"],
                        "origin-unused",
                    );
                    let edge = HttpsInspectServer::spawn(&["dot-tier2.example"], "hint-unused");
                    let direct_port = origin.port();
                    let edge_port = edge.port();

                    let mut tier2_params = Vec::new();
                    encode_port_param(edge_port, &mut tier2_params);
                    encode_ipv4hint_param(Ipv4Addr::LOCALHOST, &mut tier2_params);

                    let q_https = format!("_{direct_port}._https.dot-https.example.");
                    let q_tier2 = format!("_{direct_port}._https.dot-tier2.example.");

                    let dot = MockDotServer::spawn(
                        &["dot.service-binding.test"],
                        DotAlpnMode::Dot,
                        move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_https => MockReply::error(RCODE_SERVFAIL),
                            (n, TYPE_HTTPS) if n == q_tier2 => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &q_tier2,
                                    60,
                                    1,
                                    "dot-edge.example.",
                                    tier2_params.clone(),
                                )])
                            }
                            ("dot-edge.example.", TYPE_A) | ("dot-edge.example.", TYPE_AAAA) => {
                                MockReply::error(RCODE_SERVFAIL)
                            }
                            ("dot-https.example.", TYPE_A) | ("dot-tier2.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: q.qname_lower.clone(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        },
                    );

                    let ns = NameServer::dot(dot.addr(), "dot.service-binding.test").unwrap();
                    let cfg = DnsConfig::from_name_servers([ns])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0);
                    let resolver = DnsResolver::builder()
                        .config(cfg)
                        .tls(dot.trusted_connector())
                        .build()
                        .unwrap();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert(), edge.cert()])
                            .resolver(resolver)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        // 1. TYPE65 SERVFAIL over DoT fails closed without downgrading to origin A.
                        let err1 = client
                            .get(&format!("https://dot-https.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            err1.dns().is_some(),
                            "expected fail-closed DoT DNS error on TYPE65 SERVFAIL, got {err1:?}"
                        );

                        // 2. Tier 2 A/AAAA SERVFAIL over DoT fails closed without falling back
                        //    to ipv4hint or origin.
                        let err2 = client
                            .get(&format!("https://dot-tier2.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            err2.dns().is_some(),
                            "expected fail-closed DoT DNS error on Tier 2 A/AAAA SERVFAIL, got {err2:?}"
                        );

                        assert_eq!(origin.connections(), 0);
                        assert_eq!(edge.connections(), 0);
                    })
                    .unwrap();
                }

                #[test]
                fn mixed_dot_and_udp_refused_fails_closed_after_dot_servfail() {
                    let origin =
                        HttpsInspectServer::spawn(&["mixed-refused.example"], "origin-unused");
                    let direct_port = origin.port();
                    let q_https = format!("_{direct_port}._https.mixed-refused.example.");
                    let q_https_udp = q_https.clone();

                    // Primary DoT server fails with SERVFAIL; secondary plaintext UDP
                    // replies REFUSED (RCODE 5). ExchangeMachine must preserve the
                    // earlier fatal DoT failure so RFC 9460 §3.1 fails closed instead
                    // of downgrading to plaintext A.
                    let dot = MockDotServer::spawn(
                        &["dot.mixed-refused.test"],
                        DotAlpnMode::Dot,
                        move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_https => MockReply::error(RCODE_SERVFAIL),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        },
                    );
                    let udp =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_https_udp => MockReply::error(5),
                            ("mixed-refused.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "mixed-refused.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    let cfg = DnsConfig::from_name_servers([
                        NameServer::dot(dot.addr(), "dot.mixed-refused.test").unwrap(),
                        NameServer::udp(udp.addr()).unwrap(),
                    ])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(2))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                    let resolver = DnsResolver::builder()
                        .config(cfg)
                        .tls(dot.trusted_connector())
                        .build()
                        .unwrap();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert()])
                            .resolver(resolver)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let err = client
                            .get(&format!("https://mixed-refused.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            err.dns().is_some(),
                            "mixed [DoT SERVFAIL, UDP REFUSED] must stay fail-closed per RFC 9460 §3.1, got {err:?}"
                        );
                        assert_eq!(origin.connections(), 0);
                    })
                    .unwrap();
                }

                #[test]
                fn mixed_dot_and_udp_failover_keeps_protected_dns_fail_closed() {
                    let origin = HttpsInspectServer::spawn(&["mixed-dot.example"], "origin-unused");
                    let direct_port = origin.port();
                    let q_https = format!("_{direct_port}._https.mixed-dot.example.");
                    let q_https_udp = q_https.clone();

                    // Primary DoT server fails with SERVFAIL; secondary plaintext
                    // UDP server also fails with SERVFAIL (while serving A).
                    // `protected_dns` must stay monotonically latched `true` so the
                    // lookup fails closed instead of downgrading to plaintext A.
                    let dot = MockDotServer::spawn(
                        &["dot.mixed.test"],
                        DotAlpnMode::Dot,
                        move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_https => MockReply::error(RCODE_SERVFAIL),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        },
                    );
                    let udp =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_https_udp => MockReply::error(RCODE_SERVFAIL),
                            ("mixed-dot.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "mixed-dot.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    let cfg = DnsConfig::from_name_servers([
                        NameServer::dot(dot.addr(), "dot.mixed.test").unwrap(),
                        NameServer::udp(udp.addr()).unwrap(),
                    ])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(2))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                    let resolver = DnsResolver::builder()
                        .config(cfg)
                        .tls(dot.trusted_connector())
                        .build()
                        .unwrap();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert()])
                            .resolver(resolver)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let err = client
                            .get(&format!("https://mixed-dot.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            err.dns().is_some(),
                            "mixed [DoT, UDP] failure must stay fail-closed per RFC 9460 §3.1, got {err:?}"
                        );
                        assert_eq!(origin.connections(), 0);
                    })
                    .unwrap();
                }

                #[test]
                fn ipv6_only_dot_aaaa_servfail_fails_closed_even_when_a_exists() {
                    let origin = HttpsInspectServer::spawn(&["v6-dot.example"], "origin-unused");
                    let direct_port = origin.port();
                    let q_https = format!("_{direct_port}._https.v6-dot.example.");

                    let mut params = Vec::new();
                    encode_port_param(direct_port, &mut params);
                    encode_ipv6hint_param(Ipv6Addr::LOCALHOST, &mut params);

                    // TargetName has AAAA=SERVFAIL and A=127.0.0.1 over DoT.
                    // An Ipv6Only client MUST fail closed on the protected AAAA
                    // SERVFAIL instead of widening to AddressFamily::Any and
                    // masking it behind FilteredByAddressFamily.
                    let dot = MockDotServer::spawn(
                        &["dot.v6only.test"],
                        DotAlpnMode::Dot,
                        move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_https => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &q_https,
                                    60,
                                    1,
                                    "v6-edge.example.",
                                    params.clone(),
                                )])
                            }
                            ("v6-edge.example.", TYPE_AAAA) => MockReply::error(RCODE_SERVFAIL),
                            ("v6-edge.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "v6-edge.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            ("v6-dot.example.", TYPE_AAAA) => {
                                MockReply::noerror(vec![MockRecord::Aaaa {
                                    name: "v6-dot.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv6Addr::LOCALHOST,
                                }])
                            }
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        },
                    );

                    let cfg = DnsConfig::from_name_servers([
                        NameServer::dot(dot.addr(), "dot.v6only.test").unwrap(),
                    ])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                    let resolver = DnsResolver::builder()
                        .config(cfg)
                        .tls(dot.trusted_connector())
                        .build()
                        .unwrap();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert()])
                            .resolver(resolver)
                            .address_family(AddressFamily::Ipv6Only)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let err = client
                            .get(&format!("https://v6-dot.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            err.dns().is_some(),
                            "Ipv6Only protected AAAA SERVFAIL must fail closed, got {err:?}"
                        );
                        assert_eq!(origin.connections(), 0);
                    })
                    .unwrap();
                }

                #[test]
                fn fallback_resolver_dot_primary_servfail_fails_closed_when_secondary_fails() {
                    let origin = HttpsInspectServer::spawn(
                        &["fb-https.example", "fb-tier2.example"],
                        "origin-unused",
                    );
                    let edge = HttpsInspectServer::spawn(&["fb-tier2.example"], "hint-unused");
                    let direct_port = origin.port();
                    let edge_port = edge.port();

                    let mut params = Vec::new();
                    encode_port_param(edge_port, &mut params);
                    encode_ipv4hint_param(Ipv4Addr::LOCALHOST, &mut params);

                    let q_https = format!("_{direct_port}._https.fb-https.example.");
                    let q_tier2 = format!("_{direct_port}._https.fb-tier2.example.");

                    let dot = MockDotServer::spawn(
                        &["dot.fb.test"],
                        DotAlpnMode::Dot,
                        move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_https => MockReply::error(RCODE_SERVFAIL),
                            (n, TYPE_HTTPS) if n == q_tier2 => {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    &q_tier2,
                                    60,
                                    1,
                                    "fb-edge.example.",
                                    params.clone(),
                                )])
                            }
                            ("fb-edge.example.", TYPE_A) | ("fb-edge.example.", TYPE_AAAA) => {
                                MockReply::error(RCODE_SERVFAIL)
                            }
                            ("fb-https.example.", TYPE_A) | ("fb-tier2.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: q.qname_lower.clone(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        },
                    );

                    let cfg = DnsConfig::from_name_servers([
                        NameServer::dot(dot.addr(), "dot.fb.test").unwrap(),
                    ])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                    let dot_resolver = DnsResolver::builder()
                        .config(cfg)
                        .tls(dot.trusted_connector())
                        .build()
                        .unwrap();
                    // Secondary resolver fails both TYPE65 (Unsupported) and A/AAAA
                    // (AddrNotAvailable); FallbackResolver must preserve the primary
                    // protected DoT SERVFAIL so both stages fail closed.
                    let resolver = FallbackResolver::new(dot_resolver, StaticResolver::new(None));

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert(), edge.cert()])
                            .resolver(resolver)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let err1 = client
                            .get(&format!("https://fb-https.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            err1.dns().is_some(),
                            "FallbackResolver must preserve primary DoT TYPE65 SERVFAIL, got {err1:?}"
                        );

                        let err2 = client
                            .get(&format!("https://fb-tier2.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            err2.dns().is_some(),
                            "FallbackResolver must preserve primary DoT Tier 2 SERVFAIL, got {err2:?}"
                        );

                        assert_eq!(origin.connections(), 0);
                        assert_eq!(edge.connections(), 0);
                    })
                    .unwrap();
                }

                #[test]
                fn dot_unrelated_split_dns_route_does_not_fail_closed_plaintext_timeout() {
                    let origin = HttpsInspectServer::spawn(
                        &["public-split.example", "app.corp.internal"],
                        "public-origin",
                    );
                    let direct_port = origin.port();
                    let q_pub = format!("_{direct_port}._https.public-split.example.");
                    let q_corp = format!("_{direct_port}._https.app.corp.internal.");

                    let udp =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_pub => MockReply::drop_silently(),
                            ("public-split.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "public-split.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    let dot = MockDotServer::spawn(
                        &["dot.split.test"],
                        DotAlpnMode::Dot,
                        move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_corp => MockReply::error(RCODE_SERVFAIL),
                            ("app.corp.internal.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "app.corp.internal.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("corp.internal.", 60),
                            _ => MockReply::nxdomain_with_soa("corp.internal.", 60),
                        },
                    );

                    let route = DomainRoute::new(
                        "corp.internal",
                        [NameServer::dot(dot.addr(), "dot.split.test").unwrap()],
                    )
                    .unwrap();
                    let cfg = DnsConfig::from_name_servers([NameServer::udp(udp.addr()).unwrap()])
                        .with_domain_route(route)
                        .with_search(["corp.internal"])
                        .with_ndots(1)
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_millis(200))
                        .with_attempts(1)
                        .with_cache_max_entries(0);
                    let resolver = DnsResolver::builder()
                        .config(cfg)
                        .tls(dot.trusted_connector())
                        .build()
                        .unwrap();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert()])
                            .resolver(resolver)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        // 1. Plaintext global UDP host must still fall back to origin
                        //    despite an unrelated DoT DomainRoute for `corp.internal`.
                        let resp = client
                            .get(&format!("https://public-split.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.text().await.unwrap(), "public-origin");

                        // 2. Host routed to `corp.internal`'s DoT server still fails closed.
                        let err = client
                            .get(&format!("https://app.corp.internal:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            err.dns().is_some(),
                            "corp.internal DoT route must fail closed, got {err:?}"
                        );
                        assert_eq!(origin.connections(), 1);
                    })
                    .unwrap();
                }

                #[test]
                fn fallback_resolver_dot_primary_servfail_fails_closed_over_empty_secondary() {
                    let origin = HttpsInspectServer::spawn(
                        &["fb-empty.example"],
                        "origin-unused",
                    );
                    let direct_port = origin.port();
                    let q_https = format!("_{direct_port}._https.fb-empty.example.");

                    let dot = MockDotServer::spawn(
                        &["dot.fb-empty.test"],
                        DotAlpnMode::Dot,
                        move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_https => MockReply::error(RCODE_SERVFAIL),
                            ("fb-empty.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "fb-empty.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        },
                    );
                    // Plaintext secondary returns NODATA (`Ok(ServiceBindingAnswer::empty())`)
                    // for TYPE65 and `127.0.0.1` for A; `FallbackResolver` must still fail
                    // closed with the primary DoT SERVFAIL rather than downgrading.
                    let udp =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            ("fb-empty.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "fb-empty.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_HTTPS) | (_, TYPE_AAAA) => {
                                MockReply::nodata_with_soa("example.", 60)
                            }
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    let dot_cfg = DnsConfig::from_name_servers([
                        NameServer::dot(dot.addr(), "dot.fb-empty.test").unwrap(),
                    ])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                    let dot_resolver = DnsResolver::builder()
                        .config(dot_cfg)
                        .tls(dot.trusted_connector())
                        .build()
                        .unwrap();

                    let udp_cfg = DnsConfig::from_name_servers([
                        NameServer::udp(udp.addr()).unwrap(),
                    ])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                    let udp_resolver = DnsResolver::from_config(udp_cfg);

                    let resolver = FallbackResolver::new(dot_resolver, udp_resolver);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert()])
                            .resolver(resolver)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let err = client
                            .get(&format!("https://fb-empty.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            err.dns().is_some(),
                            "FallbackResolver(DoT SERVFAIL, plaintext NODATA) must fail closed, got {err:?}"
                        );
                        assert_eq!(origin.connections(), 0);
                    })
                    .unwrap();
                }

                #[test]
                fn mid_lookup_alias_into_mixed_udp_dot_split_route_fails_closed_on_udp_timeout() {
                    let origin = HttpsInspectServer::spawn(
                        &["alias-cross.example"],
                        "origin-unused",
                    );
                    let direct_port = origin.port();
                    let q_pub = format!("_{direct_port}._https.alias-cross.example.");

                    let global_udp =
                        MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                            (n, TYPE_HTTPS) if n == q_pub => {
                                MockReply::noerror(vec![MockRecord::https_alias(
                                    &q_pub,
                                    60,
                                    "svc.mixed.internal.",
                                )])
                            }
                            ("alias-cross.example.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "alias-cross.example.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            (_, TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                            _ => MockReply::nxdomain_with_soa("example.", 60),
                        });

                    // Split route for `mixed.internal` lists plaintext UDP first (drops
                    // silently until timeout) followed by DoT. Even though the lookup
                    // began on plaintext global UDP and the outer connect_timeout fires
                    // during the UDP server attempt, crossing into `mixed.internal`'s
                    // protected `[UDP, DoT]` route must latch protection and fail closed.
                    let route_udp = MockDnsServer::spawn(move |_| MockReply::drop_silently());
                    let route_dot = MockDotServer::spawn(
                        &["dot.mixed.internal"],
                        DotAlpnMode::Dot,
                        move |_| MockReply::error(RCODE_SERVFAIL),
                    );

                    let route = DomainRoute::new(
                        "mixed.internal",
                        [
                            NameServer::udp(route_udp.addr()).unwrap(),
                            NameServer::dot(route_dot.addr(), "dot.mixed.internal").unwrap(),
                        ],
                    )
                    .unwrap();
                    let cfg = DnsConfig::from_name_servers([
                        NameServer::udp(global_udp.addr()).unwrap(),
                    ])
                    .with_domain_route(route)
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                    let resolver = DnsResolver::builder()
                        .config(cfg)
                        .tls(route_dot.trusted_connector())
                        .build()
                        .unwrap();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.cert()])
                            .resolver(resolver)
                            .connect_timeout(Duration::from_millis(200))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let err = client
                            .get(&format!("https://alias-cross.example:{direct_port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            err.is_timeout() || err.dns().is_some(),
                            "mid-lookup crossing into mixed [UDP, DoT] route must fail closed, got {err:?}"
                        );
                        assert_eq!(
                            origin.connections(),
                            0,
                            "mid-lookup crossing into mixed [UDP, DoT] route must not downgrade to origin A"
                        );
                    })
                    .unwrap();
                }
            }
        }
    };
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod contract {
    #[cfg(feature = "tokio")]
    https_service_binding_suite!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    https_service_binding_suite!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    https_service_binding_suite!(compio, CompioRuntime, CompioClient);
}

#[cfg(feature = "blocking")]
mod blocking_https_service_binding {
    use super::*;

    macro_rules! blocking_https_service_binding_suite {
        ($rt_mod:ident, $client:ident, $blocking:ident) => {
            mod $rt_mod {
                mod blocking {
                    use super::super::super::*;

                    #[test]
                    fn https_service_binding() {
                        let edge =
                            HttpsInspectServer::spawn(&["blocking.example"], "blocking-edge");
                        let origin =
                            HttpsInspectServer::spawn(&["blocking.example"], "blocking-origin");
                        let edge_port = edge.port();
                        let origin_port = origin.port();

                        let mut params = Vec::new();
                        encode_port_param(edge_port, &mut params);
                        let qname = format!("_{origin_port}._https.blocking.example.");

                        let dns = MockDnsServer::spawn(move |q| {
                            match (q.qname_lower.as_str(), q.qtype) {
                                (n, TYPE_HTTPS) if n == qname => {
                                    MockReply::noerror(vec![MockRecord::https_service(
                                        &qname,
                                        60,
                                        1,
                                        "edge.blocking.example.",
                                        params.clone(),
                                    )])
                                }
                                ("edge.blocking.example.", TYPE_A)
                                | ("blocking.example.", TYPE_A) => {
                                    MockReply::noerror(vec![MockRecord::A {
                                        name: q.qname_lower.clone(),
                                        ttl: 60,
                                        ip: Ipv4Addr::LOCALHOST,
                                    }])
                                }
                                (_, TYPE_AAAA) => {
                                    MockReply::nodata_with_soa("blocking.example.", 60)
                                }
                                _ => MockReply::nxdomain_with_soa("blocking.example.", 60),
                            }
                        });

                        let inner = aioduct::$client::builder()
                            .add_root_certificates(&[edge.cert(), origin.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let client = aioduct::$blocking::new(inner).unwrap();
                        let body = client
                            .get(&format!("https://blocking.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .unwrap()
                            .text()
                            .unwrap();
                        assert_eq!(body, "blocking-edge");
                        assert_eq!(edge.snis(), vec![Some("blocking.example".to_owned())]);

                        let optout_inner = aioduct::$client::builder()
                            .add_root_certificates(&[edge.cert(), origin.cert()])
                            .dns(dns_cfg(dns.addr()))
                            .https_service_binding(false)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let optout = aioduct::$blocking::new(optout_inner).unwrap();
                        let body = optout
                            .get(&format!("https://blocking.example:{origin_port}/"))
                            .unwrap()
                            .send()
                            .unwrap()
                            .text()
                            .unwrap();
                        assert_eq!(body, "blocking-origin");
                    }
                }
            }
        };
    }

    mod contract {
        #[cfg(feature = "tokio")]
        blocking_https_service_binding_suite!(tokio, TokioClient, BlockingTokioClient);

        #[cfg(feature = "smol")]
        blocking_https_service_binding_suite!(smol, SmolClient, BlockingSmolClient);

        #[cfg(feature = "compio")]
        blocking_https_service_binding_suite!(compio, CompioClient, BlockingCompioClient);
    }
}
