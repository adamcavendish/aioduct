//! Self-signed local TLS/QUIC mock DNS-over-TLS (RFC 7858), DNS-over-HTTPS
//! (RFC 8484), DNS-over-HTTP/3 (RFC 8484 over RFC 9114), and DNS-over-QUIC
//! (RFC 9250) test servers running on an isolated Tokio thread so every
//! runtime (`tokio`, `smol`, `compio`, `blocking`, and custom
//! `RuntimeCompletion`) can exercise encrypted DNS hermetically on loopback.

use std::collections::HashMap;
#[cfg(feature = "doh")]
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::Duration;
#[cfg(any(feature = "doq", feature = "doh3"))]
use std::time::Instant;

use aioduct::tls::{Certificate, RustlsConnector};
#[cfg(any(feature = "doq", feature = "doh3"))]
use aioduct_test_server::h3::quic::{
    ConnectionError as QuicConnectionError, Endpoint as QuicEndpoint,
    EndpointConfig as QuicEndpointConfig, HandshakeData as QuicHandshakeData, QuicServerConfig,
    ServerConfig as QuicServerEndpointConfig, TokioServerRuntime,
    TransportConfig as QuicTransportConfig, VarInt as QuicVarInt,
};
#[cfg(feature = "doh3")]
use aioduct_test_server::h3::server::{Code as H3Code, ServerConnection as H3ServerConnection};
use aioduct_test_server::tls::{TlsCert, crypto_provider, generate_self_signed};
#[cfg(feature = "doh")]
use aioduct_test_server::{TokioExec, TokioIo};
#[cfg(any(feature = "doh", feature = "doh3"))]
use bytes::Bytes;
#[cfg(any(feature = "doh", feature = "doh3"))]
use http::StatusCode;
#[cfg(feature = "doh")]
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
#[cfg(feature = "doh")]
use hyper::body::Frame;
#[cfg(feature = "doh")]
use hyper::service::service_fn;
#[cfg(feature = "doh")]
use hyper::{Request, Response};
#[cfg(feature = "dot")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(any(feature = "dot", feature = "doh"))]
use tokio::net::TcpListener;
use tokio::sync::oneshot;
#[cfg(feature = "dot")]
use tokio::sync::watch;
#[cfg(any(feature = "dot", feature = "doh"))]
use tokio_rustls::TlsAcceptor;

#[cfg(any(feature = "doh", feature = "doh3"))]
use super::mock_server::ReplyGate;
#[cfg(feature = "dot")]
use super::mock_server::TcpDelivery;
use super::mock_server::{MockReply, ParsedQuery, TransportKind, parse_query};

fn cached_self_signed(domains: &[&str]) -> TlsCert {
    static CACHE: OnceLock<Mutex<HashMap<Vec<String>, TlsCert>>> = OnceLock::new();
    let mut key: Vec<String> = domains.iter().map(|d| (*d).to_owned()).collect();
    key.sort();
    let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap();
    let entry = guard
        .entry(key)
        .or_insert_with(|| generate_self_signed(domains));
    TlsCert {
        cert_der: entry.cert_der.clone(),
        key_der: entry.key_der.clone_key(),
    }
}

#[cfg(any(feature = "dot", feature = "doh"))]
fn make_server_config(cert: &TlsCert, alpns: &[&[u8]]) -> Arc<rustls::ServerConfig> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("configured test crypto provider supports TLS 1.2/1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der.clone()], cert.key_der.clone_key())
        .unwrap();
    cfg.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    Arc::new(cfg)
}

pub(crate) fn connector_trusting(cert_der: &[u8]) -> RustlsConnector {
    RustlsConnector::with_extra_roots(&[Certificate::from_der(cert_der.to_vec())])
}

// ── Mock DoT (RFC 7858) Server ───────────────────────────────────────────────

#[cfg(feature = "dot")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DotAlpnMode {
    Dot,
    None,
    WrongH2,
}

#[cfg(feature = "dot")]
#[derive(Clone, Debug)]
pub(crate) struct RecordedDotQuery {
    pub(crate) query: ParsedQuery,
    pub(crate) sni: Option<String>,
    pub(crate) alpn: Option<Vec<u8>>,
}

#[cfg(feature = "dot")]
pub(crate) struct MockDotServer {
    addr: SocketAddr,
    cert_der: Vec<u8>,
    queries: Arc<Mutex<Vec<RecordedDotQuery>>>,
    accepted_connections: Arc<AtomicUsize>,
    closed_connections: Arc<AtomicUsize>,
    cleartext_connections: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<thread::JoinHandle<()>>,
}

#[cfg(feature = "dot")]
impl MockDotServer {
    pub(crate) fn spawn<F>(domains: &[&str], alpn_mode: DotAlpnMode, handler: F) -> Self
    where
        F: Fn(&ParsedQuery) -> MockReply + Send + Sync + 'static,
    {
        Self::spawn_inner(domains, alpn_mode, false, false, Arc::new(handler))
    }

    pub(crate) fn spawn_close_after_one<F>(
        domains: &[&str],
        alpn_mode: DotAlpnMode,
        handler: F,
    ) -> Self
    where
        F: Fn(&ParsedQuery) -> MockReply + Send + Sync + 'static,
    {
        Self::spawn_inner(domains, alpn_mode, false, true, Arc::new(handler))
    }

    pub(crate) fn spawn_stalled_handshake(domains: &[&str]) -> Self {
        Self::spawn_inner(
            domains,
            DotAlpnMode::Dot,
            true,
            false,
            Arc::new(|_| MockReply::drop_silently()),
        )
    }

    fn spawn_inner(
        domains: &[&str],
        alpn_mode: DotAlpnMode,
        stall_handshake: bool,
        close_after_one: bool,
        handler: Arc<dyn Fn(&ParsedQuery) -> MockReply + Send + Sync>,
    ) -> Self {
        let cert = cached_self_signed(domains);
        let cert_der = cert.cert_der.as_ref().to_vec();
        let alpns: &[&[u8]] = match alpn_mode {
            DotAlpnMode::Dot => &[b"dot"],
            DotAlpnMode::None => &[],
            DotAlpnMode::WrongH2 => &[b"h2"],
        };
        let tls_cfg = make_server_config(&cert, alpns);
        let acceptor = TlsAcceptor::from(tls_cfg);

        let queries = Arc::new(Mutex::new(Vec::new()));
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let closed_connections = Arc::new(AtomicUsize::new(0));
        let cleartext_connections = Arc::new(AtomicUsize::new(0));
        let (addr_tx, addr_rx) = mpsc::channel();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let queries_bg = Arc::clone(&queries);
        let accepted_bg = Arc::clone(&accepted_connections);
        let closed_bg = Arc::clone(&closed_connections);
        let cleartext_bg = Arc::clone(&cleartext_connections);

        let join = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();

            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let _ = addr_tx.send(addr);

                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        accepted = listener.accept() => {
                            let Ok((tcp, peer)) = accepted else {
                                break;
                            };
                            let _ = tcp.set_nodelay(true);
                            accepted_bg.fetch_add(1, Ordering::SeqCst);
                            if stall_handshake {
                                let closed = Arc::clone(&closed_bg);
                                tokio::spawn(async move {
                                    // Hold socket open without replying to TLS ClientHello.
                                    let _keep = tcp;
                                    tokio::time::sleep(Duration::from_secs(30)).await;
                                    closed.fetch_add(1, Ordering::SeqCst);
                                });
                                continue;
                            }
                            let acceptor = acceptor.clone();
                            let handler = Arc::clone(&handler);
                            let queries = Arc::clone(&queries_bg);
                            let closed = Arc::clone(&closed_bg);
                            let cleartext = Arc::clone(&cleartext_bg);
                            tokio::spawn(async move {
                                struct CountClose(Arc<AtomicUsize>);
                                impl Drop for CountClose {
                                    fn drop(&mut self) {
                                        self.0.fetch_add(1, Ordering::SeqCst);
                                    }
                                }
                                let _on_close = CountClose(closed);

                                // Peek first byte: TLS record layer always starts with 0x16 (Handshake).
                                let mut peek = [0u8; 1];
                                if let Ok(1) = tcp.peek(&mut peek).await
                                    && peek[0] != 0x16
                                {
                                    cleartext.fetch_add(1, Ordering::SeqCst);
                                }
                                let Ok(tls) = acceptor.accept(tcp).await else {
                                    return;
                                };
                                let sni = tls.get_ref().1.server_name().map(str::to_owned);
                                let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                                let (mut reader, writer) = tokio::io::split(tls);
                                let writer = Arc::new(tokio::sync::Mutex::new(Some(writer)));
                                let (abort_tx, mut abort_rx) = watch::channel(false);

                                loop {
                                    let mut len_buf = [0u8; 2];
                                    let read_len = tokio::select! {
                                        biased;
                                        _ = abort_rx.wait_for(|v| *v) => break,
                                        res = reader.read_exact(&mut len_buf) => res,
                                    };
                                    if read_len.is_err() {
                                        break;
                                    }
                                    let frame_len = usize::from(u16::from_be_bytes(len_buf));
                                    if frame_len == 0 {
                                        break;
                                    }
                                    let mut packet = vec![0u8; frame_len];
                                    let read_body = tokio::select! {
                                        biased;
                                        _ = abort_rx.wait_for(|v| *v) => break,
                                        res = reader.read_exact(&mut packet) => res,
                                    };
                                    if read_body.is_err() {
                                        break;
                                    }
                                    let Some(parsed) = parse_query(&packet, TransportKind::Dot, peer) else {
                                        break;
                                    };
                                    queries.lock().unwrap().push(RecordedDotQuery {
                                        query: parsed.clone(),
                                        sni: sni.clone(),
                                        alpn: alpn.clone(),
                                    });
                                    let reply = handler(&parsed);
                                    let writer_task = Arc::clone(&writer);
                                    let abort_task = abort_tx.clone();
                                    let handle = tokio::spawn(async move {
                                        if let Some(gate) = &reply.gate {
                                            gate.wait().await;
                                        }
                                        if reply.drop_silently {
                                            return;
                                        }
                                        let wire = reply.encode(&parsed, None, None);
                                        let len_bytes = (wire.len() as u16).to_be_bytes();
                                        let mut guard = writer_task.lock().await;
                                        let Some(tls) = guard.as_mut() else {
                                            return;
                                        };
                                        let close_after = match reply.tcp_delivery {
                                            TcpDelivery::SingleWrite => {
                                                let mut framed = Vec::with_capacity(2 + wire.len());
                                                framed.extend_from_slice(&len_bytes);
                                                framed.extend_from_slice(&wire);
                                                let _ = tls.write_all(&framed).await;
                                                let _ = tls.flush().await;
                                                close_after_one
                                            }
                                            TcpDelivery::SplitHeaderAndChunks => {
                                                let _ = tls.write_all(&len_bytes[..1]).await;
                                                let _ = tls.flush().await;
                                                tokio::time::sleep(Duration::from_millis(1)).await;
                                                let _ = tls.write_all(&len_bytes[1..]).await;
                                                let _ = tls.flush().await;
                                                for chunk in wire.chunks(16) {
                                                    tokio::time::sleep(Duration::from_millis(1)).await;
                                                    let _ = tls.write_all(chunk).await;
                                                    let _ = tls.flush().await;
                                                }
                                                close_after_one
                                            }
                                            TcpDelivery::TruncatedMidFrameEof => {
                                                let _ = tls.write_all(&len_bytes).await;
                                                let half = (wire.len() / 2).max(1);
                                                let _ = tls.write_all(&wire[..half]).await;
                                                let _ = tls.flush().await;
                                                true
                                            }
                                            TcpDelivery::ZeroLengthFrame => {
                                                let _ = tls.write_all(&[0u8, 0u8]).await;
                                                let _ = tls.flush().await;
                                                true
                                            }
                                        };
                                        if close_after {
                                            if let Some(mut w) = guard.take() {
                                                let _ = w.shutdown().await;
                                            }
                                            let _ = abort_task.send_replace(true);
                                        }
                                    });
                                    if close_after_one {
                                        let _ = handle.await;
                                        break;
                                    }
                                }
                                if let Some(mut w) = writer.lock().await.take() {
                                    let _ = w.shutdown().await;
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
            queries,
            accepted_connections,
            closed_connections,
            cleartext_connections,
            shutdown_tx: Some(shutdown_tx),
            join: Some(join),
        }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) fn trusted_connector(&self) -> RustlsConnector {
        connector_trusting(&self.cert_der)
    }

    pub(crate) fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub(crate) fn queries(&self) -> Vec<RecordedDotQuery> {
        self.queries.lock().unwrap().clone()
    }

    pub(crate) fn accepted_connections(&self) -> usize {
        self.accepted_connections.load(Ordering::SeqCst)
    }

    pub(crate) fn closed_connections(&self) -> usize {
        self.closed_connections.load(Ordering::SeqCst)
    }

    #[cfg(feature = "blocking")]
    pub(crate) fn wait_for_closed_connections(&self, min_closed: usize, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if self.closed_connections() >= min_closed {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub(crate) fn cleartext_connections(&self) -> usize {
        self.cleartext_connections.load(Ordering::SeqCst)
    }
}

#[cfg(feature = "dot")]
impl Drop for MockDotServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

// ── Mock DoH (RFC 8484) Server ───────────────────────────────────────────────

#[cfg(feature = "doh")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DohAlpnMode {
    Http1Only,
    Http2Only,
    Http2AndHttp1,
    NoAlpn,
    WrongDot,
}

#[cfg(feature = "doh")]
#[derive(Clone, Debug)]
pub(crate) struct RecordedDohRequest {
    pub(crate) version: http::Version,
    pub(crate) method: http::Method,
    pub(crate) path_and_query: String,
    pub(crate) host_or_authority: Option<String>,
    pub(crate) content_type: Option<String>,
    pub(crate) accept: Option<String>,
    pub(crate) has_cookie: bool,
    pub(crate) has_user_agent: bool,
    pub(crate) has_accept_language: bool,
    pub(crate) sni: Option<String>,
    pub(crate) alpn: Option<Vec<u8>>,
    pub(crate) query: ParsedQuery,
}

#[cfg(feature = "doh")]
#[derive(Clone, Debug)]
pub(crate) enum MockDohReply {
    Dns {
        reply: MockReply,
        status: StatusCode,
        content_type: Option<String>,
        age: Option<String>,
        set_cookie: Option<String>,
        connection_close: bool,
    },
    Redirect {
        status: StatusCode,
        location: String,
    },
    EmptyBody {
        status: StatusCode,
        content_type: String,
    },
    OversizedContentLength {
        total_bytes: usize,
    },
    OversizedStreamed {
        chunk_size: usize,
        chunk_count: usize,
    },
    HangBeforeHeaders {
        gate: Option<ReplyGate>,
    },
    /// Abort this single HTTP/2 stream (triggering `RST_STREAM`) without
    /// tearing down the parent HTTP/2 connection.
    ResetStream,
}

#[cfg(feature = "doh")]
impl MockDohReply {
    pub(crate) fn ok(reply: MockReply) -> Self {
        Self::Dns {
            reply,
            status: StatusCode::OK,
            content_type: Some("application/dns-message".to_owned()),
            age: None,
            set_cookie: None,
            connection_close: false,
        }
    }

    pub(crate) fn with_content_type(mut self, ct: Option<&str>) -> Self {
        if let Self::Dns { content_type, .. } = &mut self {
            *content_type = ct.map(str::to_owned);
        }
        self
    }

    pub(crate) fn with_status(mut self, code: StatusCode) -> Self {
        if let Self::Dns { status, .. } = &mut self {
            *status = code;
        }
        self
    }

    pub(crate) fn with_age(mut self, age_val: &str) -> Self {
        if let Self::Dns { age, .. } = &mut self {
            *age = Some(age_val.to_owned());
        }
        self
    }

    pub(crate) fn with_set_cookie(mut self, cookie: &str) -> Self {
        if let Self::Dns { set_cookie, .. } = &mut self {
            *set_cookie = Some(cookie.to_owned());
        }
        self
    }

    pub(crate) fn with_connection_close(mut self) -> Self {
        if let Self::Dns {
            connection_close, ..
        } = &mut self
        {
            *connection_close = true;
        }
        self
    }
}

#[cfg(feature = "doh")]
#[derive(Clone, Default)]
pub(crate) struct DohServerHooks {
    pub(crate) first_conn_goaway_gate: Option<ReplyGate>,
    pub(crate) first_conn_abrupt_drop_gate: Option<ReplyGate>,
}

#[cfg(feature = "doh")]
pub(crate) struct MockDohServer {
    addr: SocketAddr,
    cert_der: Vec<u8>,
    requests: Arc<Mutex<Vec<RecordedDohRequest>>>,
    accepted_connections: Arc<AtomicUsize>,
    closed_connections: Arc<AtomicUsize>,
    cleartext_connections: Arc<AtomicUsize>,
    streamed_chunks_sent: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<thread::JoinHandle<()>>,
}

#[cfg(feature = "doh")]
impl MockDohServer {
    pub(crate) fn spawn<F>(domains: &[&str], alpn_mode: DohAlpnMode, handler: F) -> Self
    where
        F: Fn(&RecordedDohRequest) -> MockDohReply + Send + Sync + 'static,
    {
        Self::spawn_inner(
            domains,
            alpn_mode,
            false,
            DohServerHooks::default(),
            Arc::new(handler),
        )
    }

    pub(crate) fn spawn_with_hooks<F>(
        domains: &[&str],
        alpn_mode: DohAlpnMode,
        hooks: DohServerHooks,
        handler: F,
    ) -> Self
    where
        F: Fn(&RecordedDohRequest) -> MockDohReply + Send + Sync + 'static,
    {
        Self::spawn_inner(domains, alpn_mode, false, hooks, Arc::new(handler))
    }

    pub(crate) fn spawn_stalled_handshake(domains: &[&str]) -> Self {
        Self::spawn_inner(
            domains,
            DohAlpnMode::Http2AndHttp1,
            true,
            DohServerHooks::default(),
            Arc::new(|_| MockDohReply::HangBeforeHeaders { gate: None }),
        )
    }

    fn spawn_inner(
        domains: &[&str],
        alpn_mode: DohAlpnMode,
        stall_handshake: bool,
        hooks: DohServerHooks,
        handler: Arc<dyn Fn(&RecordedDohRequest) -> MockDohReply + Send + Sync>,
    ) -> Self {
        let cert = cached_self_signed(domains);
        let cert_der = cert.cert_der.as_ref().to_vec();
        let alpns: &[&[u8]] = match alpn_mode {
            DohAlpnMode::Http1Only => &[b"http/1.1"],
            DohAlpnMode::Http2Only => &[b"h2"],
            DohAlpnMode::Http2AndHttp1 => &[b"h2", b"http/1.1"],
            DohAlpnMode::NoAlpn => &[],
            DohAlpnMode::WrongDot => &[b"dot"],
        };
        let tls_cfg = make_server_config(&cert, alpns);
        let acceptor = TlsAcceptor::from(tls_cfg);

        let requests = Arc::new(Mutex::new(Vec::new()));
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let closed_connections = Arc::new(AtomicUsize::new(0));
        let cleartext_connections = Arc::new(AtomicUsize::new(0));
        let streamed_chunks_sent = Arc::new(AtomicUsize::new(0));
        let (addr_tx, addr_rx) = mpsc::channel();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let requests_bg = Arc::clone(&requests);
        let accepted_bg = Arc::clone(&accepted_connections);
        let closed_bg = Arc::clone(&closed_connections);
        let cleartext_bg = Arc::clone(&cleartext_connections);
        let chunks_bg = Arc::clone(&streamed_chunks_sent);

        let join = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();

            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let _ = addr_tx.send(addr);

                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        accepted = listener.accept() => {
                            let Ok((tcp, peer)) = accepted else {
                                break;
                            };
                            let _ = tcp.set_nodelay(true);
                            let conn_index = accepted_bg.fetch_add(1, Ordering::SeqCst) + 1;
                            if stall_handshake {
                                let closed = Arc::clone(&closed_bg);
                                tokio::spawn(async move {
                                    // Hold socket open without replying to TLS ClientHello.
                                    let _keep = tcp;
                                    tokio::time::sleep(Duration::from_secs(30)).await;
                                    closed.fetch_add(1, Ordering::SeqCst);
                                });
                                continue;
                            }
                            let acceptor = acceptor.clone();
                            let handler = Arc::clone(&handler);
                            let requests = Arc::clone(&requests_bg);
                            let closed = Arc::clone(&closed_bg);
                            let cleartext = Arc::clone(&cleartext_bg);
                            let chunks_sent = Arc::clone(&chunks_bg);
                            let goaway_gate = if conn_index == 1 {
                                hooks.first_conn_goaway_gate.clone()
                            } else {
                                None
                            };
                            let abrupt_drop_gate = if conn_index == 1 {
                                hooks.first_conn_abrupt_drop_gate.clone()
                            } else {
                                None
                            };
                            tokio::spawn(async move {
                                struct CountClose(Arc<AtomicUsize>);
                                impl Drop for CountClose {
                                    fn drop(&mut self) {
                                        self.0.fetch_add(1, Ordering::SeqCst);
                                    }
                                }
                                let _on_close = CountClose(closed);

                                let mut peek = [0u8; 1];
                                if let Ok(1) = tcp.peek(&mut peek).await
                                    && peek[0] != 0x16
                                {
                                    cleartext.fetch_add(1, Ordering::SeqCst);
                                }
                                let Ok(tls) = acceptor.accept(tcp).await else {
                                    return;
                                };
                                let sni = tls.get_ref().1.server_name().map(str::to_owned);
                                let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                                let use_h2 = alpn.as_deref() == Some(b"h2");
                                let io = TokioIo::new(tls);

                                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                                    let handler = Arc::clone(&handler);
                                    let requests = Arc::clone(&requests);
                                    let chunks_sent = Arc::clone(&chunks_sent);
                                    let sni = sni.clone();
                                    let alpn = alpn.clone();
                                    async move {
                                        handle_doh_http_request(
                                            req,
                                            peer,
                                            sni,
                                            alpn,
                                            handler,
                                            requests,
                                            chunks_sent,
                                        )
                                        .await
                                    }
                                });

                                if use_h2 {
                                    let mut conn = std::pin::pin!(
                                        hyper::server::conn::http2::Builder::new(TokioExec)
                                            .serve_connection(io, svc)
                                    );
                                    if let Some(gate) = goaway_gate {
                                        tokio::select! {
                                            _ = conn.as_mut() => {}
                                            _ = gate.wait() => {
                                                conn.as_mut().graceful_shutdown();
                                                let _ = conn.await;
                                            }
                                        }
                                    } else if let Some(gate) = abrupt_drop_gate {
                                        tokio::select! {
                                            _ = conn.as_mut() => {}
                                            _ = gate.wait() => {}
                                        }
                                    } else {
                                        let _ = conn.await;
                                    }
                                } else {
                                    let mut conn = std::pin::pin!(
                                        hyper::server::conn::http1::Builder::new()
                                            .serve_connection(io, svc)
                                    );
                                    if let Some(gate) = abrupt_drop_gate {
                                        tokio::select! {
                                            _ = conn.as_mut() => {}
                                            _ = gate.wait() => {}
                                        }
                                    } else {
                                        let _ = conn.await;
                                    }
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
            requests,
            accepted_connections,
            closed_connections,
            cleartext_connections,
            streamed_chunks_sent,
            shutdown_tx: Some(shutdown_tx),
            join: Some(join),
        }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) fn trusted_connector(&self) -> RustlsConnector {
        connector_trusting(&self.cert_der)
    }

    pub(crate) fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub(crate) fn requests(&self) -> Vec<RecordedDohRequest> {
        self.requests.lock().unwrap().clone()
    }

    pub(crate) fn accepted_connections(&self) -> usize {
        self.accepted_connections.load(Ordering::SeqCst)
    }

    pub(crate) fn closed_connections(&self) -> usize {
        self.closed_connections.load(Ordering::SeqCst)
    }

    #[cfg(feature = "blocking")]
    pub(crate) fn wait_for_closed_connections(&self, min_closed: usize, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if self.closed_connections() >= min_closed {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub(crate) fn cleartext_connections(&self) -> usize {
        self.cleartext_connections.load(Ordering::SeqCst)
    }

    pub(crate) fn streamed_chunks_sent(&self) -> usize {
        self.streamed_chunks_sent.load(Ordering::SeqCst)
    }
}

#[cfg(feature = "doh")]
impl Drop for MockDohServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(feature = "doh")]
async fn handle_doh_http_request(
    req: Request<hyper::body::Incoming>,
    peer: SocketAddr,
    sni: Option<String>,
    alpn: Option<Vec<u8>>,
    handler: Arc<dyn Fn(&RecordedDohRequest) -> MockDohReply + Send + Sync>,
    requests: Arc<Mutex<Vec<RecordedDohRequest>>>,
    streamed_chunks_sent: Arc<AtomicUsize>,
) -> Result<Response<BoxBody<Bytes, io::Error>>, io::Error> {
    let version = req.version();
    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    let host_or_authority = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_owned())
        .or_else(|| {
            req.headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        });
    let content_type = req
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let accept = req
        .headers()
        .get(http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let has_cookie = req.headers().contains_key(http::header::COOKIE);
    let has_user_agent = req.headers().contains_key(http::header::USER_AGENT);
    let has_accept_language = req.headers().contains_key(http::header::ACCEPT_LANGUAGE);

    let full_body = |bytes: Bytes| Full::new(bytes).map_err(|never| match never {}).boxed();

    let body_bytes = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return Ok(Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(full_body(Bytes::new()))
                .unwrap());
        }
    };
    let Some(parsed) = parse_query(&body_bytes, TransportKind::Doh, peer) else {
        return Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(full_body(Bytes::new()))
            .unwrap());
    };

    let recorded = RecordedDohRequest {
        version,
        method,
        path_and_query,
        host_or_authority,
        content_type,
        accept,
        has_cookie,
        has_user_agent,
        has_accept_language,
        sni,
        alpn,
        query: parsed.clone(),
    };
    requests.lock().unwrap().push(recorded.clone());

    match handler(&recorded) {
        MockDohReply::Dns {
            reply,
            status,
            content_type,
            age,
            set_cookie,
            connection_close,
        } => {
            if let Some(gate) = &reply.gate {
                gate.wait().await;
            }
            if reply.drop_silently {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
            let wire = reply.encode(&parsed, None, None);
            let mut builder = Response::builder().status(status);
            if let Some(ct) = content_type {
                builder = builder.header(http::header::CONTENT_TYPE, ct);
            }
            if let Some(age_val) = age {
                builder = builder.header(http::header::AGE, age_val);
            }
            if let Some(cookie) = set_cookie {
                builder = builder.header(http::header::SET_COOKIE, cookie);
            }
            if connection_close {
                builder = builder.header(http::header::CONNECTION, "close");
            }
            Ok(builder.body(full_body(Bytes::from(wire))).unwrap())
        }
        MockDohReply::Redirect { status, location } => Ok(Response::builder()
            .status(status)
            .header(http::header::LOCATION, location)
            .body(full_body(Bytes::new()))
            .unwrap()),
        MockDohReply::EmptyBody {
            status,
            content_type,
        } => Ok(Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, content_type)
            .body(full_body(Bytes::new()))
            .unwrap()),
        MockDohReply::OversizedContentLength { total_bytes } => {
            let payload = vec![0x42u8; total_bytes];
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .header(http::header::CONTENT_LENGTH, total_bytes.to_string())
                .body(full_body(Bytes::from(payload)))
                .unwrap())
        }
        MockDohReply::OversizedStreamed {
            chunk_size,
            chunk_count,
        } => {
            let counter = Arc::clone(&streamed_chunks_sent);
            let stream = futures_util::stream::unfold(0usize, move |idx| {
                let counter = Arc::clone(&counter);
                async move {
                    if idx >= chunk_count {
                        return None;
                    }
                    if idx > 0 {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    let chunk = Bytes::from(vec![0x5Au8; chunk_size]);
                    Some((Ok::<_, io::Error>(Frame::data(chunk)), idx + 1))
                }
            });
            let body = StreamBody::new(stream).boxed();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .body(body)
                .unwrap())
        }
        MockDohReply::HangBeforeHeaders { gate } => {
            if let Some(gate) = gate {
                gate.wait().await;
            } else {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
            Ok(Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(full_body(Bytes::new()))
                .unwrap())
        }
        MockDohReply::ResetStream => Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "simulated HTTP/2 single-stream reset",
        )),
    }
}

// ── Mock DoQ (RFC 9250) Server ───────────────────────────────────────────────

#[cfg(feature = "doq")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DoqAlpnMode {
    Doq,
    None,
    WrongH2,
    WrongDot,
}

#[cfg(feature = "doq")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DoqDelivery {
    #[default]
    Normal,
    SplitChunks,
    EmptyStreamFin,
    ShortFrame,
    TruncatedMidFrameFin,
    ZeroLengthFrame,
    TrailingExtraBytes,
    NonZeroMessageId(u16),
    ResetStream(u64),
    CloseConnection(u64),
    DanglingNoFin,
}

#[cfg(feature = "doq")]
#[derive(Clone, Debug)]
pub(crate) struct MockDoqReply {
    pub(crate) reply: MockReply,
    pub(crate) delivery: DoqDelivery,
    pub(crate) close_conn_after_with_code: Option<u64>,
}

#[cfg(feature = "doq")]
impl MockDoqReply {
    pub(crate) fn ok(reply: MockReply) -> Self {
        Self {
            reply,
            delivery: DoqDelivery::Normal,
            close_conn_after_with_code: None,
        }
    }

    pub(crate) fn with_delivery(mut self, delivery: DoqDelivery) -> Self {
        self.delivery = delivery;
        self
    }

    pub(crate) fn with_close_conn_after(mut self, error_code: u64) -> Self {
        self.close_conn_after_with_code = Some(error_code);
        self
    }
}

#[cfg(feature = "doq")]
#[derive(Clone, Debug)]
pub(crate) struct RecordedDoqQuery {
    pub(crate) query: ParsedQuery,
    pub(crate) sni: Option<String>,
    pub(crate) alpn: Option<Vec<u8>>,
    pub(crate) stream_id: u64,
    pub(crate) client_sent_fin: bool,
}

#[cfg(feature = "doq")]
#[derive(Clone, Copy, Debug)]
enum DoqServerMode {
    Normal,
    StopSendingOnAccept {
        code: u64,
        stream_recv_window: Option<u32>,
    },
}

#[cfg(any(feature = "doq", feature = "doh3"))]
fn make_quic_server_config(
    cert: &TlsCert,
    alpns: &[&[u8]],
    stream_recv_window: Option<u32>,
) -> QuicServerEndpointConfig {
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("configured test crypto provider supports TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der.clone()], cert.key_der.clone_key())
        .unwrap();
    tls_cfg.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    tls_cfg.max_early_data_size = 0;

    let mut transport = QuicTransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    transport.keep_alive_interval(None);
    if let Some(window) = stream_recv_window {
        transport.stream_receive_window(QuicVarInt::from_u32(window));
    }

    let mut server_cfg = QuicServerEndpointConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls_cfg).unwrap(),
    ));
    server_cfg.transport_config(Arc::new(transport));
    server_cfg
}

#[cfg(feature = "doq")]
pub(crate) struct MockDoqServer {
    addr: SocketAddr,
    cert_der: Vec<u8>,
    queries: Arc<Mutex<Vec<RecordedDoqQuery>>>,
    accepted_connections: Arc<AtomicUsize>,
    closed_connections: Arc<AtomicUsize>,
    observed_close_codes: Arc<Mutex<Vec<u64>>>,
    observed_stop_sending_codes: Arc<Mutex<Vec<u64>>>,
    max_concurrent_streams: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<thread::JoinHandle<()>>,
}

#[cfg(feature = "doq")]
impl MockDoqServer {
    pub(crate) fn spawn<F>(domains: &[&str], alpn_mode: DoqAlpnMode, handler: F) -> Self
    where
        F: Fn(&RecordedDoqQuery) -> MockDoqReply + Send + Sync + 'static,
    {
        Self::spawn_inner(domains, alpn_mode, DoqServerMode::Normal, Arc::new(handler))
    }

    pub(crate) fn spawn_stop_sending(domains: &[&str], stop_code: u64) -> Self {
        Self::spawn_inner(
            domains,
            DoqAlpnMode::Doq,
            DoqServerMode::StopSendingOnAccept {
                code: stop_code,
                stream_recv_window: Some(16),
            },
            Arc::new(|_| MockDoqReply::ok(MockReply::drop_silently())),
        )
    }

    pub(crate) fn spawn_stop_sending_normal_window(domains: &[&str], stop_code: u64) -> Self {
        Self::spawn_inner(
            domains,
            DoqAlpnMode::Doq,
            DoqServerMode::StopSendingOnAccept {
                code: stop_code,
                stream_recv_window: None,
            },
            Arc::new(|_| MockDoqReply::ok(MockReply::drop_silently())),
        )
    }

    fn spawn_inner(
        domains: &[&str],
        alpn_mode: DoqAlpnMode,
        mode: DoqServerMode,
        handler: Arc<dyn Fn(&RecordedDoqQuery) -> MockDoqReply + Send + Sync>,
    ) -> Self {
        let cert = cached_self_signed(domains);
        let cert_der = cert.cert_der.as_ref().to_vec();
        let alpns: &[&[u8]] = match alpn_mode {
            DoqAlpnMode::Doq => &[b"doq"],
            DoqAlpnMode::None => &[],
            DoqAlpnMode::WrongH2 => &[b"h2"],
            DoqAlpnMode::WrongDot => &[b"dot"],
        };
        let stream_recv_window = match mode {
            DoqServerMode::Normal => None,
            DoqServerMode::StopSendingOnAccept {
                stream_recv_window, ..
            } => stream_recv_window,
        };
        let server_cfg = make_quic_server_config(&cert, alpns, stream_recv_window);

        let queries = Arc::new(Mutex::new(Vec::new()));
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let closed_connections = Arc::new(AtomicUsize::new(0));
        let observed_close_codes = Arc::new(Mutex::new(Vec::new()));
        let observed_stop_sending_codes = Arc::new(Mutex::new(Vec::new()));
        let max_concurrent_streams = Arc::new(AtomicUsize::new(0));
        let (addr_tx, addr_rx) = mpsc::channel();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let queries_bg = Arc::clone(&queries);
        let accepted_bg = Arc::clone(&accepted_connections);
        let closed_bg = Arc::clone(&closed_connections);
        let close_codes_bg = Arc::clone(&observed_close_codes);
        let stop_codes_bg = Arc::clone(&observed_stop_sending_codes);
        let max_concurrent_bg = Arc::clone(&max_concurrent_streams);

        let join = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();

            rt.block_on(async move {
                let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let addr = udp.local_addr().unwrap();
                let endpoint = QuicEndpoint::new(
                    QuicEndpointConfig::default(),
                    Some(server_cfg),
                    udp,
                    Arc::new(TokioServerRuntime),
                )
                .unwrap();
                let _ = addr_tx.send(addr);

                let active_streams = Arc::new(AtomicUsize::new(0));

                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => {
                            endpoint.close(QuicVarInt::from_u32(0), b"shutdown");
                            break;
                        }
                        incoming = endpoint.accept() => {
                            let Some(incoming) = incoming else {
                                break;
                            };
                            accepted_bg.fetch_add(1, Ordering::SeqCst);
                            let handler = Arc::clone(&handler);
                            let queries = Arc::clone(&queries_bg);
                            let closed = Arc::clone(&closed_bg);
                            let close_codes = Arc::clone(&close_codes_bg);
                            let stop_codes = Arc::clone(&stop_codes_bg);
                            let active_streams = Arc::clone(&active_streams);
                            let max_concurrent = Arc::clone(&max_concurrent_bg);

                            tokio::spawn(async move {
                                let Ok(conn) = incoming.await else {
                                    closed.fetch_add(1, Ordering::SeqCst);
                                    return;
                                };
                                let peer = conn.remote_address();
                                let (sni, alpn) = conn
                                    .handshake_data()
                                    .and_then(|d| d.downcast::<QuicHandshakeData>().ok())
                                    .map(|hs| (hs.server_name, hs.protocol))
                                    .unwrap_or((None, None));

                                // Observe peer CONNECTION_CLOSE application error code and teardown.
                                let conn_watch = conn.clone();
                                let closed_watch = Arc::clone(&closed);
                                let close_codes_watch = Arc::clone(&close_codes);
                                tokio::spawn(async move {
                                    let reason = conn_watch.closed().await;
                                    if let QuicConnectionError::ApplicationClosed(app) = reason {
                                        close_codes_watch
                                            .lock()
                                            .unwrap()
                                            .push(app.error_code.into_inner());
                                    }
                                    closed_watch.fetch_add(1, Ordering::SeqCst);
                                });

                                let mut kept_stop_sends = Vec::new();
                                loop {
                                    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                                        break;
                                    };
                                    if let DoqServerMode::StopSendingOnAccept { code, .. } = mode {
                                        let _ = recv.stop(
                                            QuicVarInt::from_u64(code).unwrap_or(QuicVarInt::MAX),
                                        );
                                        // Keep the server send half open so dropping `send`
                                        // does not emit an empty `STREAM FIN` racing ahead of
                                        // the peer's `STOP_SENDING` handling.
                                        kept_stop_sends.push(send);
                                        continue;
                                    }

                                    let handler = Arc::clone(&handler);
                                    let queries = Arc::clone(&queries);
                                    let stop_codes = Arc::clone(&stop_codes);
                                    let active_streams = Arc::clone(&active_streams);
                                    let max_concurrent = Arc::clone(&max_concurrent);
                                    let sni = sni.clone();
                                    let alpn = alpn.clone();
                                    let conn_for_stream = conn.clone();

                                    tokio::spawn(async move {
                                        let cur =
                                            active_streams.fetch_add(1, Ordering::SeqCst) + 1;
                                        max_concurrent.fetch_max(cur, Ordering::SeqCst);
                                        struct ActiveGuard(Arc<AtomicUsize>);
                                        impl Drop for ActiveGuard {
                                            fn drop(&mut self) {
                                                self.0.fetch_sub(1, Ordering::SeqCst);
                                            }
                                        }
                                        let _guard = ActiveGuard(active_streams);

                                        let mut len_buf = [0u8; 2];
                                        if recv.read_exact(&mut len_buf).await.is_err() {
                                            return;
                                        }
                                        let frame_len = usize::from(u16::from_be_bytes(len_buf));
                                        if frame_len == 0 {
                                            return;
                                        }
                                        let mut packet = vec![0u8; frame_len];
                                        if recv.read_exact(&mut packet).await.is_err() {
                                            return;
                                        }
                                        let client_sent_fin =
                                            matches!(recv.read_chunk(1, true).await, Ok(None));

                                        let Some(parsed) =
                                            parse_query(&packet, TransportKind::Doq, peer)
                                        else {
                                            return;
                                        };
                                        let recorded = RecordedDoqQuery {
                                            query: parsed.clone(),
                                            sni,
                                            alpn,
                                            stream_id: u64::from(send.id()),
                                            client_sent_fin,
                                        };
                                        queries.lock().unwrap().push(recorded.clone());

                                        let doq_reply = handler(&recorded);
                                        if let Some(gate) = &doq_reply.reply.gate {
                                            gate.wait().await;
                                        }
                                        if doq_reply.reply.drop_silently {
                                            if let Ok(Some(code)) = send.stopped().await {
                                                stop_codes
                                                    .lock()
                                                    .unwrap()
                                                    .push(code.into_inner());
                                            }
                                            return;
                                        }

                                        let txid_override = match doq_reply.delivery {
                                            DoqDelivery::NonZeroMessageId(id) => Some(id),
                                            _ => None,
                                        };
                                        let wire = doq_reply.reply.encode(
                                            &parsed,
                                            txid_override,
                                            None,
                                        );
                                        let len_bytes = (wire.len() as u16).to_be_bytes();

                                        match doq_reply.delivery {
                                            DoqDelivery::Normal
                                            | DoqDelivery::NonZeroMessageId(_) => {
                                                let mut framed =
                                                    Vec::with_capacity(2 + wire.len());
                                                framed.extend_from_slice(&len_bytes);
                                                framed.extend_from_slice(&wire);
                                                let _ = send.write_all(&framed).await;
                                                let _ = send.finish();
                                            }
                                            DoqDelivery::SplitChunks => {
                                                let _ = send.write_all(&len_bytes[..1]).await;
                                                tokio::time::sleep(Duration::from_millis(2)).await;
                                                let _ = send.write_all(&len_bytes[1..]).await;
                                                for chunk in wire.chunks(7) {
                                                    tokio::time::sleep(Duration::from_millis(1))
                                                        .await;
                                                    let _ = send.write_all(chunk).await;
                                                }
                                                let _ = send.finish();
                                            }
                                            DoqDelivery::EmptyStreamFin => {
                                                let _ = send.finish();
                                            }
                                            DoqDelivery::ShortFrame => {
                                                let _ = send
                                                    .write_all(&[0x00, 0x05, 0, 0, 0, 0, 0])
                                                    .await;
                                                let _ = send.finish();
                                            }
                                            DoqDelivery::TruncatedMidFrameFin => {
                                                let half = (wire.len() / 2).max(1);
                                                let mut partial = Vec::with_capacity(2 + half);
                                                partial.extend_from_slice(&len_bytes);
                                                partial.extend_from_slice(&wire[..half]);
                                                let _ = send.write_all(&partial).await;
                                                let _ = send.finish();
                                            }
                                            DoqDelivery::ZeroLengthFrame => {
                                                let _ = send.write_all(&[0u8, 0u8]).await;
                                                let _ = send.finish();
                                            }
                                            DoqDelivery::TrailingExtraBytes => {
                                                let mut framed =
                                                    Vec::with_capacity(2 + wire.len() + 2);
                                                framed.extend_from_slice(&len_bytes);
                                                framed.extend_from_slice(&wire);
                                                framed.extend_from_slice(&[0x00, 0x0c]);
                                                let _ = send.write_all(&framed).await;
                                                let _ = send.finish();
                                            }
                                            DoqDelivery::ResetStream(code) => {
                                                let _ = send.reset(
                                                    QuicVarInt::from_u64(code)
                                                        .unwrap_or(QuicVarInt::MAX),
                                                );
                                            }
                                            DoqDelivery::CloseConnection(code) => {
                                                conn_for_stream.close(
                                                    QuicVarInt::from_u64(code)
                                                        .unwrap_or(QuicVarInt::MAX),
                                                    b"mock close",
                                                );
                                            }
                                            DoqDelivery::DanglingNoFin => {
                                                // RFC 9250 §§4.2, 4.3.3: send the full framed
                                                // response WITHOUT `STREAM FIN` so the client's
                                                // decoder holds it waiting for `FIN` until the
                                                // caller times out and cancels via `STOP_SENDING`.
                                                let mut framed =
                                                    Vec::with_capacity(2 + wire.len());
                                                framed.extend_from_slice(&len_bytes);
                                                framed.extend_from_slice(&wire);
                                                let _ = send.write_all(&framed).await;
                                                if let Ok(Some(code)) = send.stopped().await {
                                                    stop_codes
                                                        .lock()
                                                        .unwrap()
                                                        .push(code.into_inner());
                                                }
                                                return;
                                            }
                                        }

                                        if let Some(close_code) =
                                            doq_reply.close_conn_after_with_code
                                        {
                                            // Wait briefly so the response datagram is flushed
                                            // before the server emits CONNECTION_CLOSE.
                                            tokio::time::sleep(Duration::from_millis(15)).await;
                                            conn_for_stream.close(
                                                QuicVarInt::from_u64(close_code)
                                                    .unwrap_or(QuicVarInt::MAX),
                                                b"idle close after reply",
                                            );
                                        }
                                    });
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
            queries,
            accepted_connections,
            closed_connections,
            observed_close_codes,
            observed_stop_sending_codes,
            max_concurrent_streams,
            shutdown_tx: Some(shutdown_tx),
            join: Some(join),
        }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) fn trusted_connector(&self) -> RustlsConnector {
        connector_trusting(&self.cert_der)
    }

    pub(crate) fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub(crate) fn queries(&self) -> Vec<RecordedDoqQuery> {
        self.queries.lock().unwrap().clone()
    }

    pub(crate) fn accepted_connections(&self) -> usize {
        self.accepted_connections.load(Ordering::SeqCst)
    }

    pub(crate) fn closed_connections(&self) -> usize {
        self.closed_connections.load(Ordering::SeqCst)
    }

    pub(crate) fn max_concurrent_streams(&self) -> usize {
        self.max_concurrent_streams.load(Ordering::SeqCst)
    }

    fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if pred() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub(crate) fn has_close_code(&self, expected_code: u64) -> bool {
        self.observed_close_codes
            .lock()
            .unwrap()
            .contains(&expected_code)
    }

    #[cfg(feature = "blocking")]
    pub(crate) fn wait_for_closed_connections(&self, min_closed: usize, timeout: Duration) -> bool {
        Self::wait_until(timeout, || self.closed_connections() >= min_closed)
    }

    pub(crate) fn wait_for_close_code(&self, expected_code: u64, timeout: Duration) -> bool {
        Self::wait_until(timeout, || self.has_close_code(expected_code))
    }

    pub(crate) fn wait_for_stop_sending_code(&self, expected_code: u64, timeout: Duration) -> bool {
        Self::wait_until(timeout, || {
            self.observed_stop_sending_codes
                .lock()
                .unwrap()
                .contains(&expected_code)
        })
    }
}

#[cfg(feature = "doq")]
impl Drop for MockDoqServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

// ── Mock DoH3 (RFC 8484 over RFC 9114 HTTP/3) Server ─────────────────────────

#[cfg(feature = "doh3")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Doh3AlpnMode {
    H3,
    None,
    WrongH2,
    WrongDoq,
}

#[cfg(feature = "doh3")]
#[derive(Clone, Default)]
pub(crate) struct Doh3ServerHooks {
    pub(crate) first_conn_goaway_gate: Option<ReplyGate>,
    pub(crate) send_push_stream_on_accept: bool,
    pub(crate) close_control_stream_on_accept: bool,
    pub(crate) send_grease_uni_stream: bool,
}

#[cfg(feature = "doh3")]
#[derive(Clone, Debug)]
pub(crate) struct RecordedDoh3Request {
    pub(crate) query: ParsedQuery,
    pub(crate) method: http::Method,
    pub(crate) path_and_query: String,
    pub(crate) content_type: Option<String>,
    pub(crate) accept: Option<String>,
    pub(crate) has_cookie: bool,
    pub(crate) has_user_agent: bool,
    pub(crate) has_accept_language: bool,
    pub(crate) sni: Option<String>,
    pub(crate) alpn: Option<Vec<u8>>,
    pub(crate) stream_id: u64,
}

#[cfg(feature = "doh3")]
#[derive(Clone, Debug)]
pub(crate) struct MockDoh3Response {
    pub(crate) reply: MockReply,
    pub(crate) status: StatusCode,
    pub(crate) content_type: Option<String>,
    pub(crate) content_encoding: Option<String>,
    pub(crate) age: Option<String>,
    pub(crate) set_cookie: Option<String>,
    pub(crate) location: Option<String>,
    pub(crate) split_chunks: bool,
    pub(crate) send_1xx: bool,
    pub(crate) stop_sending_early: bool,
    pub(crate) empty_body: bool,
    pub(crate) dangling_no_fin: bool,
}

#[cfg(feature = "doh3")]
#[derive(Clone, Debug)]
pub(crate) enum MockDoh3Reply {
    Response(Box<MockDoh3Response>),
    OversizedStreamed {
        chunk_size: usize,
        chunk_count: usize,
    },
    ResetStream(u64),
    CloseConnection(u64),
    HangBeforeHeaders,
}

#[cfg(feature = "doh3")]
impl MockDoh3Reply {
    pub(crate) fn ok(reply: MockReply) -> Self {
        Self::Response(Box::new(MockDoh3Response {
            reply,
            status: StatusCode::OK,
            content_type: Some("application/dns-message".to_owned()),
            content_encoding: None,
            age: None,
            set_cookie: None,
            location: None,
            split_chunks: false,
            send_1xx: false,
            stop_sending_early: false,
            empty_body: false,
            dangling_no_fin: false,
        }))
    }

    pub(crate) fn with_status(mut self, new_status: StatusCode) -> Self {
        if let Self::Response(resp) = &mut self {
            resp.status = new_status;
        }
        self
    }

    pub(crate) fn with_content_type(mut self, ct: Option<&str>) -> Self {
        if let Self::Response(resp) = &mut self {
            resp.content_type = ct.map(str::to_owned);
        }
        self
    }

    pub(crate) fn with_content_encoding(mut self, encoding: &str) -> Self {
        if let Self::Response(resp) = &mut self {
            resp.content_encoding = Some(encoding.to_owned());
        }
        self
    }

    pub(crate) fn with_age(mut self, value: &str) -> Self {
        if let Self::Response(resp) = &mut self {
            resp.age = Some(value.to_owned());
        }
        self
    }

    pub(crate) fn with_set_cookie(mut self, cookie: &str) -> Self {
        if let Self::Response(resp) = &mut self {
            resp.set_cookie = Some(cookie.to_owned());
        }
        self
    }

    pub(crate) fn with_location(mut self, loc: &str) -> Self {
        if let Self::Response(resp) = &mut self {
            resp.location = Some(loc.to_owned());
        }
        self
    }

    pub(crate) fn with_split_chunks(mut self) -> Self {
        if let Self::Response(resp) = &mut self {
            resp.split_chunks = true;
        }
        self
    }

    pub(crate) fn with_1xx_interim(mut self) -> Self {
        if let Self::Response(resp) = &mut self {
            resp.send_1xx = true;
        }
        self
    }

    pub(crate) fn with_stop_sending_early(mut self) -> Self {
        if let Self::Response(resp) = &mut self {
            resp.stop_sending_early = true;
        }
        self
    }

    pub(crate) fn with_empty_body(mut self) -> Self {
        if let Self::Response(resp) = &mut self {
            resp.empty_body = true;
        }
        self
    }

    pub(crate) fn with_dangling_no_fin(mut self) -> Self {
        if let Self::Response(resp) = &mut self {
            resp.dangling_no_fin = true;
        }
        self
    }
}

#[cfg(feature = "doh3")]
pub(crate) struct MockDoh3Server {
    addr: SocketAddr,
    cert_der: Vec<u8>,
    requests: Arc<Mutex<Vec<RecordedDoh3Request>>>,
    accepted_connections: Arc<AtomicUsize>,
    closed_connections: Arc<AtomicUsize>,
    observed_close_codes: Arc<Mutex<Vec<u64>>>,
    observed_stop_sending_codes: Arc<Mutex<Vec<u64>>>,
    max_concurrent_streams: Arc<AtomicUsize>,
    streamed_chunks_sent: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<thread::JoinHandle<()>>,
}

#[cfg(feature = "doh3")]
impl MockDoh3Server {
    pub(crate) fn spawn<F>(domains: &[&str], alpn_mode: Doh3AlpnMode, handler: F) -> Self
    where
        F: Fn(&RecordedDoh3Request) -> MockDoh3Reply + Send + Sync + 'static,
    {
        Self::spawn_with_hooks(domains, alpn_mode, Doh3ServerHooks::default(), handler)
    }

    pub(crate) fn spawn_with_hooks<F>(
        domains: &[&str],
        alpn_mode: Doh3AlpnMode,
        hooks: Doh3ServerHooks,
        handler: F,
    ) -> Self
    where
        F: Fn(&RecordedDoh3Request) -> MockDoh3Reply + Send + Sync + 'static,
    {
        let cert = cached_self_signed(domains);
        let cert_der = cert.cert_der.as_ref().to_vec();
        let alpns: &[&[u8]] = match alpn_mode {
            Doh3AlpnMode::H3 => &[b"h3"],
            Doh3AlpnMode::None => &[],
            Doh3AlpnMode::WrongH2 => &[b"h2"],
            Doh3AlpnMode::WrongDoq => &[b"doq"],
        };
        let server_cfg = make_quic_server_config(&cert, alpns, None);

        let requests = Arc::new(Mutex::new(Vec::new()));
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let closed_connections = Arc::new(AtomicUsize::new(0));
        let observed_close_codes = Arc::new(Mutex::new(Vec::new()));
        let observed_stop_sending_codes = Arc::new(Mutex::new(Vec::new()));
        let max_concurrent_streams = Arc::new(AtomicUsize::new(0));
        let streamed_chunks_sent = Arc::new(AtomicUsize::new(0));
        let (addr_tx, addr_rx) = mpsc::channel();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let requests_bg = Arc::clone(&requests);
        let accepted_bg = Arc::clone(&accepted_connections);
        let closed_bg = Arc::clone(&closed_connections);
        let close_codes_bg = Arc::clone(&observed_close_codes);
        let stop_codes_bg = Arc::clone(&observed_stop_sending_codes);
        let max_concurrent_bg = Arc::clone(&max_concurrent_streams);
        let streamed_bg = Arc::clone(&streamed_chunks_sent);
        let handler: Arc<dyn Fn(&RecordedDoh3Request) -> MockDoh3Reply + Send + Sync> =
            Arc::new(handler);

        let join = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();

            rt.block_on(async move {
                let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let addr = udp.local_addr().unwrap();
                let endpoint = QuicEndpoint::new(
                    QuicEndpointConfig::default(),
                    Some(server_cfg),
                    udp,
                    Arc::new(TokioServerRuntime),
                )
                .unwrap();
                let _ = addr_tx.send(addr);

                let active_streams = Arc::new(AtomicUsize::new(0));

                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => {
                            endpoint.close(QuicVarInt::from_u32(0x100), b"shutdown");
                            break;
                        }
                        incoming = endpoint.accept() => {
                            let Some(incoming) = incoming else {
                                break;
                            };
                            let conn_index = accepted_bg.fetch_add(1, Ordering::SeqCst);
                            let handler = Arc::clone(&handler);
                            let requests = Arc::clone(&requests_bg);
                            let closed = Arc::clone(&closed_bg);
                            let close_codes = Arc::clone(&close_codes_bg);
                            let stop_codes = Arc::clone(&stop_codes_bg);
                            let active_streams = Arc::clone(&active_streams);
                            let max_concurrent = Arc::clone(&max_concurrent_bg);
                            let streamed_chunks = Arc::clone(&streamed_bg);
                            let hooks = hooks.clone();

                            tokio::spawn(async move {
                                let Ok(conn) = incoming.await else {
                                    closed.fetch_add(1, Ordering::SeqCst);
                                    return;
                                };
                                let peer = conn.remote_address();
                                let (sni, alpn) = conn
                                    .handshake_data()
                                    .and_then(|d| d.downcast::<QuicHandshakeData>().ok())
                                    .map(|hs| (hs.server_name, hs.protocol))
                                    .unwrap_or((None, None));

                                let conn_watch = conn.clone();
                                let closed_watch = Arc::clone(&closed);
                                let close_codes_watch = Arc::clone(&close_codes);
                                tokio::spawn(async move {
                                    let reason = conn_watch.closed().await;
                                    if let QuicConnectionError::ApplicationClosed(app) = reason {
                                        close_codes_watch
                                            .lock()
                                            .unwrap()
                                            .push(app.error_code.into_inner());
                                    }
                                    closed_watch.fetch_add(1, Ordering::SeqCst);
                                });

                                let Ok(mut h3_conn) = H3ServerConnection::new(conn.clone()).await
                                else {
                                    return;
                                };

                                if hooks.send_grease_uni_stream {
                                    let _ = h3_conn.open_grease_uni_stream().await;
                                }
                                if hooks.send_push_stream_on_accept {
                                    let _ = h3_conn.open_push_stream().await;
                                }
                                if hooks.close_control_stream_on_accept {
                                    let _ = h3_conn.finish_control_stream();
                                }

                                let goaway_gate = if conn_index == 0 {
                                    hooks.first_conn_goaway_gate.clone()
                                } else {
                                    None
                                };
                                let mut goaway_sent = false;

                                loop {
                                    let resolver = if let Some(gate) =
                                        goaway_gate.as_ref().filter(|_| !goaway_sent)
                                    {
                                        tokio::select! {
                                            biased;
                                            _ = gate.wait() => {
                                                // Allow all already-accepted streams to finish
                                                // cleanly while rejecting any subsequent stream.
                                                let _ = h3_conn.shutdown(1).await;
                                                goaway_sent = true;
                                                continue;
                                            }
                                            accepted = h3_conn.accept() => {
                                                match accepted {
                                                    Ok(Some(r)) => r,
                                                    Ok(None) | Err(_) => break,
                                                }
                                            }
                                        }
                                    } else {
                                        match h3_conn.accept().await {
                                            Ok(Some(r)) => r,
                                            Ok(None) | Err(_) => break,
                                        }
                                    };

                                    let handler = Arc::clone(&handler);
                                    let requests = Arc::clone(&requests);
                                    let stop_codes = Arc::clone(&stop_codes);
                                    let active_streams = Arc::clone(&active_streams);
                                    let max_concurrent = Arc::clone(&max_concurrent);
                                    let streamed_chunks = Arc::clone(&streamed_chunks);
                                    let sni = sni.clone();
                                    let alpn = alpn.clone();
                                    let conn_for_stream = conn.clone();

                                    tokio::spawn(async move {
                                        let cur =
                                            active_streams.fetch_add(1, Ordering::SeqCst) + 1;
                                        max_concurrent.fetch_max(cur, Ordering::SeqCst);
                                        struct ActiveGuard(Arc<AtomicUsize>);
                                        impl Drop for ActiveGuard {
                                            fn drop(&mut self) {
                                                self.0.fetch_sub(1, Ordering::SeqCst);
                                            }
                                        }
                                        let _guard = ActiveGuard(active_streams);

                                        let Ok((req, mut stream)) = resolver.resolve_request().await
                                        else {
                                            return;
                                        };
                                        let stream_id = stream.id().into_inner();
                                        let mut body = Vec::new();
                                        while let Ok(Some(chunk)) = stream.recv_data().await {
                                            body.extend_from_slice(&chunk);
                                        }
                                        let Some(parsed) =
                                            parse_query(&body, TransportKind::Doh3, peer)
                                        else {
                                            return;
                                        };
                                        let path_and_query = req
                                            .uri()
                                            .path_and_query()
                                            .map(|pq| pq.as_str().to_owned())
                                            .unwrap_or_else(|| "/".to_owned());
                                        let recorded = RecordedDoh3Request {
                                            query: parsed.clone(),
                                            method: req.method().clone(),
                                            path_and_query,
                                            content_type: req
                                                .headers()
                                                .get(http::header::CONTENT_TYPE)
                                                .and_then(|v| v.to_str().ok())
                                                .map(str::to_owned),
                                            accept: req
                                                .headers()
                                                .get(http::header::ACCEPT)
                                                .and_then(|v| v.to_str().ok())
                                                .map(str::to_owned),
                                            has_cookie: req
                                                .headers()
                                                .contains_key(http::header::COOKIE),
                                            has_user_agent: req
                                                .headers()
                                                .contains_key(http::header::USER_AGENT),
                                            has_accept_language: req
                                                .headers()
                                                .contains_key(http::header::ACCEPT_LANGUAGE),
                                            sni,
                                            alpn,
                                            stream_id,
                                        };
                                        requests.lock().unwrap().push(recorded.clone());

                                        match handler(&recorded) {
                                            MockDoh3Reply::Response(box_resp) => {
                                                let MockDoh3Response {
                                                    reply,
                                                    status,
                                                    content_type,
                                                    content_encoding,
                                                    age,
                                                    set_cookie,
                                                    location,
                                                    split_chunks,
                                                    send_1xx,
                                                    stop_sending_early,
                                                    empty_body,
                                                    dangling_no_fin,
                                                } = *box_resp;
                                                if let Some(gate) = &reply.gate {
                                                    gate.wait().await;
                                                }
                                                if reply.drop_silently {
                                                    if let Ok(Some(code)) = stream.stopped().await {
                                                        stop_codes
                                                            .lock()
                                                            .unwrap()
                                                            .push(code.value());
                                                    }
                                                    return;
                                                }
                                                if stop_sending_early {
                                                    stream.stop_sending(H3Code::H3_NO_ERROR);
                                                }
                                                if send_1xx {
                                                    let interim = http::Response::builder()
                                                        .status(StatusCode::EARLY_HINTS)
                                                        .body(())
                                                        .unwrap();
                                                    let _ = stream.send_response(interim).await;
                                                }
                                                let mut builder =
                                                    http::Response::builder().status(status);
                                                if let Some(ct) = content_type {
                                                    builder = builder
                                                        .header(http::header::CONTENT_TYPE, ct);
                                                }
                                                if let Some(ce) = content_encoding {
                                                    builder = builder
                                                        .header(http::header::CONTENT_ENCODING, ce);
                                                }
                                                if let Some(age_val) = age {
                                                    builder =
                                                        builder.header(http::header::AGE, age_val);
                                                }
                                                if let Some(cookie) = set_cookie {
                                                    builder = builder
                                                        .header(http::header::SET_COOKIE, cookie);
                                                }
                                                if let Some(loc) = location {
                                                    builder = builder
                                                        .header(http::header::LOCATION, loc);
                                                }
                                                let resp = builder.body(()).unwrap();
                                                if stream.send_response(resp).await.is_err() {
                                                    return;
                                                }
                                                if !empty_body {
                                                    let wire = reply.encode(&parsed, None, None);
                                                    if split_chunks {
                                                        for chunk in wire.chunks(7) {
                                                            tokio::time::sleep(
                                                                Duration::from_millis(1),
                                                            )
                                                            .await;
                                                            if stream
                                                                .send_data(Bytes::copy_from_slice(
                                                                    chunk,
                                                                ))
                                                                .await
                                                                .is_err()
                                                            {
                                                                return;
                                                            }
                                                        }
                                                    } else if stream
                                                        .send_data(Bytes::from(wire))
                                                        .await
                                                        .is_err()
                                                    {
                                                        return;
                                                    }
                                                }
                                                if dangling_no_fin {
                                                    if let Ok(Some(code)) = stream.stopped().await {
                                                        stop_codes
                                                            .lock()
                                                            .unwrap()
                                                            .push(code.value());
                                                    }
                                                    return;
                                                }
                                                let _ = stream.finish().await;
                                            }
                                            MockDoh3Reply::OversizedStreamed {
                                                chunk_size,
                                                chunk_count,
                                            } => {
                                                let resp = http::Response::builder()
                                                    .status(StatusCode::OK)
                                                    .header(
                                                        http::header::CONTENT_TYPE,
                                                        "application/dns-message",
                                                    )
                                                    .body(())
                                                    .unwrap();
                                                if stream.send_response(resp).await.is_err() {
                                                    return;
                                                }
                                                for idx in 0..chunk_count {
                                                    if idx > 0 {
                                                        tokio::time::sleep(
                                                            Duration::from_millis(2),
                                                        )
                                                        .await;
                                                    }
                                                    let chunk = Bytes::from(vec![0x5Au8; chunk_size]);
                                                    if stream.send_data(chunk).await.is_err() {
                                                        return;
                                                    }
                                                    streamed_chunks.fetch_add(1, Ordering::SeqCst);
                                                }
                                                let _ = stream.finish().await;
                                            }
                                            MockDoh3Reply::ResetStream(code) => {
                                                stream.stop_stream(H3Code::new(code));
                                            }
                                            MockDoh3Reply::CloseConnection(code) => {
                                                conn_for_stream.close(
                                                    QuicVarInt::from_u64(code)
                                                        .unwrap_or(QuicVarInt::MAX),
                                                    b"mock doh3 close",
                                                );
                                            }
                                            MockDoh3Reply::HangBeforeHeaders => {
                                                if let Ok(Some(code)) = stream.stopped().await {
                                                    stop_codes
                                                        .lock()
                                                        .unwrap()
                                                        .push(code.value());
                                                }
                                            }
                                        }
                                    });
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
            requests,
            accepted_connections,
            closed_connections,
            observed_close_codes,
            observed_stop_sending_codes,
            max_concurrent_streams,
            streamed_chunks_sent,
            shutdown_tx: Some(shutdown_tx),
            join: Some(join),
        }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) fn trusted_connector(&self) -> RustlsConnector {
        connector_trusting(&self.cert_der)
    }

    pub(crate) fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub(crate) fn requests(&self) -> Vec<RecordedDoh3Request> {
        self.requests.lock().unwrap().clone()
    }

    pub(crate) fn accepted_connections(&self) -> usize {
        self.accepted_connections.load(Ordering::SeqCst)
    }

    pub(crate) fn closed_connections(&self) -> usize {
        self.closed_connections.load(Ordering::SeqCst)
    }

    pub(crate) fn max_concurrent_streams(&self) -> usize {
        self.max_concurrent_streams.load(Ordering::SeqCst)
    }

    pub(crate) fn streamed_chunks_sent(&self) -> usize {
        self.streamed_chunks_sent.load(Ordering::SeqCst)
    }

    fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if pred() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub(crate) fn has_close_code(&self, expected_code: u64) -> bool {
        self.observed_close_codes
            .lock()
            .unwrap()
            .contains(&expected_code)
    }

    #[cfg(feature = "blocking")]
    pub(crate) fn wait_for_closed_connections(&self, min_closed: usize, timeout: Duration) -> bool {
        Self::wait_until(timeout, || self.closed_connections() >= min_closed)
    }

    pub(crate) fn wait_for_close_code(&self, expected_code: u64, timeout: Duration) -> bool {
        Self::wait_until(timeout, || self.has_close_code(expected_code))
    }

    pub(crate) fn wait_for_stop_sending_code(&self, expected_code: u64, timeout: Duration) -> bool {
        Self::wait_until(timeout, || {
            self.observed_stop_sending_codes
                .lock()
                .unwrap()
                .contains(&expected_code)
        })
    }
}

#[cfg(feature = "doh3")]
impl Drop for MockDoh3Server {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}
