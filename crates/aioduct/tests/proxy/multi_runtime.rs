use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use aioduct::cookie::CookieJar;
use aioduct::{
    CredentialResolver, NoProxy, ProxyConfig, ProxySettings, ResponseExt, RuntimeCompletion,
};
use aioduct_test_server::h1::{H1Server, hello};
use base64::engine::{Engine, general_purpose::STANDARD};
use bytes::Bytes;
#[cfg(feature = "rustls")]
use http::header::LOCATION;
use http::header::{
    AUTHORIZATION, COOKIE, HeaderMap, HeaderName, HeaderValue, PROXY_AUTHORIZATION, SET_COOKIE,
};
use http::{Response, StatusCode};
use http_body_util::Full;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub(crate) struct LoopbackThread {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl LoopbackThread {
    pub(crate) fn spawn<T: Send + 'static>(
        server: impl std::future::Future<Output = T> + Send + 'static,
    ) -> (Self, T) {
        let (ready, started) = std::sync::mpsc::channel();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    ready.send(server.await).unwrap();
                    let _ = stopped.await;
                });
        });
        let info = started.recv().unwrap();
        (
            Self {
                stop: Some(stop),
                thread: Some(thread),
            },
            info,
        )
    }
}

impl Drop for LoopbackThread {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecordedConnect {
    pub(crate) target: String,
    pub(crate) proxy_authorization: Option<String>,
    pub(crate) headers: Vec<(String, String)>,
}

impl RecordedConnect {
    fn header_value(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn has_header(&self, name: &str) -> bool {
        self.header_value(name).is_some()
    }
}

pub(crate) struct ConnectProxyFixture {
    pub(crate) addr: SocketAddr,
    pub(crate) connections: Arc<AtomicUsize>,
    pub(crate) connects: Arc<Mutex<Vec<RecordedConnect>>>,
    _thread: LoopbackThread,
}

impl ConnectProxyFixture {
    pub(crate) fn spawn() -> Self {
        Self::spawn_with_options(None, "HTTP/1.1")
    }

    pub(crate) fn spawn_http10() -> Self {
        Self::spawn_with_options(None, "HTTP/1.0")
    }

    fn spawn_requiring_auth(expected_authorization: String) -> Self {
        Self::spawn_with_options(Some(expected_authorization), "HTTP/1.1")
    }

    fn spawn_with_options(
        expected_authorization: Option<String>,
        response_version: &'static str,
    ) -> Self {
        let connections = Arc::new(AtomicUsize::new(0));
        let connects = Arc::new(Mutex::new(Vec::new()));
        let server_connections = Arc::clone(&connections);
        let server_connects = Arc::clone(&connects);

        let (thread, addr) = LoopbackThread::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let (mut client, _) = match listener.accept().await {
                        Ok(pair) => pair,
                        Err(_) => return,
                    };
                    let _ = client.set_nodelay(true);
                    server_connections.fetch_add(1, Ordering::SeqCst);
                    let recorded = Arc::clone(&server_connects);
                    let expected_auth = expected_authorization.clone();
                    tokio::spawn(async move {
                        handle_connect_tunnel(
                            &mut client,
                            &recorded,
                            expected_auth.as_deref(),
                            response_version,
                        )
                        .await;
                    });
                }
            });
            addr
        });

        Self {
            addr,
            connections,
            connects,
            _thread: thread,
        }
    }

    pub(crate) fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub(crate) fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    pub(crate) fn assert_single_connect(&self, expected_target: &str, expected_auth: Option<&str>) {
        let recorded = self.connects.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1, "expected 1 CONNECT, got: {recorded:?}");
        assert_eq!(recorded[0].target, expected_target);
        assert_eq!(recorded[0].proxy_authorization.as_deref(), expected_auth);
    }

    fn assert_unused(&self) {
        assert_eq!(
            self.connections.load(Ordering::SeqCst),
            0,
            "bypassed request must not open a proxy TCP connection"
        );
        assert!(
            self.connects.lock().unwrap().is_empty(),
            "bypassed request must not send CONNECT to proxy"
        );
    }

    fn recorded_connects(&self) -> Vec<RecordedConnect> {
        self.connects.lock().unwrap().clone()
    }
}

struct HostKeyedCredentialResolver {
    expected_prefix: String,
    username: String,
    password: String,
}

impl CredentialResolver for HostKeyedCredentialResolver {
    fn resolve(&self, key: &str) -> Option<(String, String)> {
        key.starts_with(&self.expected_prefix)
            .then(|| (self.username.clone(), self.password.clone()))
    }
}

struct HeaderCapturingHttpOrigin {
    server: H1Server,
    headers: Arc<Mutex<Vec<HeaderMap>>>,
}

impl HeaderCapturingHttpOrigin {
    fn spawn() -> Self {
        let headers = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&headers);
        let server = H1Server::spawn(move |req| {
            recorded.lock().unwrap().push(req.headers().clone());
            async {
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"origin-http-ok")))
                    .unwrap())
            }
        });
        Self { server, headers }
    }

    #[cfg(feature = "rustls")]
    fn spawn_redirect(location: String) -> Self {
        let headers = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&headers);
        let server = H1Server::spawn(move |req| {
            recorded.lock().unwrap().push(req.headers().clone());
            let loc = location.clone();
            async move {
                Ok(Response::builder()
                    .status(StatusCode::FOUND)
                    .header(LOCATION, HeaderValue::from_str(&loc).unwrap())
                    .body(Full::new(Bytes::new()))
                    .unwrap())
            }
        });
        Self { server, headers }
    }

    fn addr(&self) -> SocketAddr {
        self.server.addr
    }

    fn captured_headers(&self) -> Vec<HeaderMap> {
        self.headers.lock().unwrap().clone()
    }
}

async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> Option<String> {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 512];
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&buf).into_owned());
        }
        if buf.len() > 8192 {
            return None;
        }
    }
}

async fn handle_connect_tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    recorded: &Arc<Mutex<Vec<RecordedConnect>>>,
    expected_auth: Option<&str>,
    response_version: &'static str,
) {
    let Some(head) = read_http_head(client).await else {
        return;
    };
    let Some(first_line) = head.lines().next() else {
        return;
    };
    if !first_line.starts_with("CONNECT ") {
        return;
    }
    let target = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_owned();
    let headers: Vec<(String, String)> = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
        .collect();
    let proxy_authorization = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_, value)| value.clone());

    recorded.lock().unwrap().push(RecordedConnect {
        target: target.clone(),
        proxy_authorization: proxy_authorization.clone(),
        headers,
    });

    if let Some(expected) = expected_auth
        && proxy_authorization.as_deref() != Some(expected)
    {
        let _ = client
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            .await;
        return;
    }

    let Ok(mut upstream) = connect_loopback_target(&target).await else {
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            .await;
        return;
    };
    let _ = upstream.set_nodelay(true);
    if client
        .write_all(format!("{response_version} 200 Connection Established\r\n\r\n").as_bytes())
        .await
        .is_err()
    {
        return;
    }
    let _ = tokio::io::copy_bidirectional(client, &mut upstream).await;
}

async fn connect_loopback_target(target: &str) -> std::io::Result<TcpStream> {
    if let Ok(addr) = target.parse::<SocketAddr>() {
        return TcpStream::connect(addr).await;
    }
    if let Some((host, port_str)) = target.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
        && let Ok(port) = port_str.parse::<u16>()
    {
        return TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await;
    }
    TcpStream::connect(target).await
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedSocks5Connect {
    host: String,
    port: u16,
}

pub(crate) struct Socks5ProxyFixture {
    pub(crate) addr: SocketAddr,
    connects: Arc<Mutex<Vec<RecordedSocks5Connect>>>,
    _thread: LoopbackThread,
}

impl Socks5ProxyFixture {
    pub(crate) fn spawn() -> Self {
        let connects = Arc::new(Mutex::new(Vec::new()));
        let server_connects = Arc::clone(&connects);

        let (thread, addr) = LoopbackThread::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let (mut client, _) = match listener.accept().await {
                        Ok(pair) => pair,
                        Err(_) => return,
                    };
                    let _ = client.set_nodelay(true);
                    let recorded = Arc::clone(&server_connects);
                    tokio::spawn(async move {
                        let mut greeting = [0_u8; 2];
                        if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 5 {
                            return;
                        }
                        let mut methods = vec![0_u8; greeting[1] as usize];
                        if client.read_exact(&mut methods).await.is_err() {
                            return;
                        }
                        if client.write_all(&[5, 0]).await.is_err() {
                            return;
                        }

                        let mut header = [0_u8; 4];
                        if client.read_exact(&mut header).await.is_err() || header[..3] != [5, 1, 0]
                        {
                            return;
                        }
                        let host = match header[3] {
                            1 => {
                                let mut octets = [0_u8; 4];
                                if client.read_exact(&mut octets).await.is_err() {
                                    return;
                                }
                                Ipv4Addr::from(octets).to_string()
                            }
                            3 => {
                                let Ok(len) = client.read_u8().await else {
                                    return;
                                };
                                let mut name = vec![0_u8; len as usize];
                                if client.read_exact(&mut name).await.is_err() {
                                    return;
                                }
                                String::from_utf8_lossy(&name).into_owned()
                            }
                            4 => {
                                let mut octets = [0_u8; 16];
                                if client.read_exact(&mut octets).await.is_err() {
                                    return;
                                }
                                Ipv6Addr::from(octets).to_string()
                            }
                            _ => return,
                        };
                        let Ok(port) = client.read_u16().await else {
                            return;
                        };
                        recorded.lock().unwrap().push(RecordedSocks5Connect {
                            host: host.clone(),
                            port,
                        });

                        let target = format!("{host}:{port}");
                        let Ok(mut upstream) = connect_loopback_target(&target).await else {
                            let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                            return;
                        };
                        let _ = upstream.set_nodelay(true);
                        if client
                            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    });
                }
            });
            addr
        });

        Self {
            addr,
            connects,
            _thread: thread,
        }
    }

    fn url(&self) -> String {
        format!("socks5://{}", self.addr)
    }

    fn assert_single_connect(&self, expected_port: u16) {
        let recorded = self.connects.lock().unwrap().clone();
        assert_eq!(
            recorded.len(),
            1,
            "expected 1 SOCKS5 connect, got: {recorded:?}"
        );
        assert_eq!(recorded[0].port, expected_port);
    }
}

#[cfg(feature = "rustls")]
struct CustomCaTlsOrigin {
    addr: SocketAddr,
    ca_cert_der: Vec<u8>,
    requests: Arc<AtomicUsize>,
    headers: Arc<Mutex<Vec<HeaderMap>>>,
    _thread: LoopbackThread,
}

#[cfg(feature = "rustls")]
impl CustomCaTlsOrigin {
    fn spawn() -> Self {
        aioduct_test_server::tls::install_crypto_provider();

        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .key_usages
            .push(rcgen::KeyUsagePurpose::KeyCertSign);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_cert_der = ca_cert.der().to_vec();

        let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_cert_der = rustls::pki_types::CertificateDer::from(leaf_cert.der().to_vec());
        let leaf_key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());

        let mut server_config = rustls::ServerConfig::builder_with_provider(
            aioduct_test_server::tls::crypto_provider(),
        )
        .with_safe_default_protocol_versions()
        .expect("configured rustls provider does not support the default TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![leaf_cert_der], leaf_key_der)
        .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let requests = Arc::new(AtomicUsize::new(0));
        let headers = Arc::new(Mutex::new(Vec::new()));
        let server_requests = Arc::clone(&requests);
        let server_headers = Arc::clone(&headers);

        let (thread, addr) = LoopbackThread::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let (stream, _) = match listener.accept().await {
                        Ok(pair) => pair,
                        Err(_) => return,
                    };
                    let _ = stream.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let counter = Arc::clone(&server_requests);
                    let recorded_headers = Arc::clone(&server_headers);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let io = aioduct_test_server::TokioIo::new(tls_stream);
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                io,
                                hyper::service::service_fn(move |req| {
                                    counter.fetch_add(1, Ordering::SeqCst);
                                    recorded_headers.lock().unwrap().push(req.headers().clone());
                                    async {
                                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                            Bytes::from_static(b"hello proxied tls"),
                                        )))
                                    }
                                }),
                            )
                            .await;
                    });
                }
            });
            addr
        });

        Self {
            addr,
            ca_cert_der,
            requests,
            headers,
            _thread: thread,
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn ca_certificate(&self) -> aioduct::tls::Certificate {
        aioduct::tls::Certificate::from_der(self.ca_cert_der.clone())
    }

    fn assert_requests(&self, expected: usize) {
        assert_eq!(self.requests.load(Ordering::SeqCst), expected);
    }

    fn captured_headers(&self) -> Vec<HeaderMap> {
        self.headers.lock().unwrap().clone()
    }
}

#[cfg(feature = "rustls")]
struct HttpsConnectProxyFixture {
    addr: SocketAddr,
    ca_cert_der: Vec<u8>,
    connects: Arc<Mutex<Vec<RecordedConnect>>>,
    _thread: LoopbackThread,
}

#[cfg(feature = "rustls")]
impl HttpsConnectProxyFixture {
    fn spawn_requiring_auth(expected_authorization: String) -> Self {
        aioduct_test_server::tls::install_crypto_provider();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .key_usages
            .push(rcgen::KeyUsagePurpose::KeyCertSign);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_cert_der = ca_cert.der().to_vec();

        let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let mut server_config = rustls::ServerConfig::builder_with_provider(
            aioduct_test_server::tls::crypto_provider(),
        )
        .with_safe_default_protocol_versions()
        .expect("configured rustls provider does not support the default TLS versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(
                leaf_cert.der().to_vec(),
            )],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let connects = Arc::new(Mutex::new(Vec::new()));
        let server_connects = Arc::clone(&connects);

        let (thread, addr) = LoopbackThread::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let (tcp, _) = match listener.accept().await {
                        Ok(pair) => pair,
                        Err(_) => return,
                    };
                    let _ = tcp.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let recorded = Arc::clone(&server_connects);
                    let expected_auth = expected_authorization.clone();
                    tokio::spawn(async move {
                        let Ok(mut client) = acceptor.accept(tcp).await else {
                            return;
                        };
                        handle_connect_tunnel(
                            &mut client,
                            &recorded,
                            Some(expected_auth.as_str()),
                            "HTTP/1.1",
                        )
                        .await;
                    });
                }
            });
            addr
        });

        Self {
            addr,
            ca_cert_der,
            connects,
            _thread: thread,
        }
    }

    fn url(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }

    fn ca_certificate(&self) -> aioduct::tls::Certificate {
        aioduct::tls::Certificate::from_der(self.ca_cert_der.clone())
    }

    fn recorded_connects(&self) -> Vec<RecordedConnect> {
        self.connects.lock().unwrap().clone()
    }
}

fn spawn_body_server(body: &'static [u8]) -> H1Server {
    H1Server::spawn(move |_req| async move {
        Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(body)))
            .unwrap())
    })
}

async fn assert_ok_body(response: impl ResponseExt, expected_body: &str) {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), expected_body);
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! proxy_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;

                use super::super::super::{
                    AUTHORIZATION, COOKIE, ConnectProxyFixture, CookieJar, Engine, H1Server,
                    HeaderCapturingHttpOrigin, HeaderMap, HeaderName, HeaderValue,
                    HostKeyedCredentialResolver, NoProxy, PROXY_AUTHORIZATION, ProxyConfig,
                    ProxySettings, RuntimeCompletion, SET_COOKIE, STANDARD, Socks5ProxyFixture,
                    assert_ok_body, hello, spawn_body_server,
                };

                #[test]
                fn http_proxy_forwards_plain_http() {
                    let origin = H1Server::spawn(hello);
                    let proxy = ConnectProxyFixture::spawn();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/proxied", origin.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(response, "hello aioduct").await;
                    })
                    .unwrap();

                    proxy.assert_single_connect(&origin.addr.to_string(), None);
                    assert_eq!(origin.counter.requests(), 1);
                }

                #[test]
                fn http_proxy_basic_auth_sends_proxy_authorization() {
                    let origin = H1Server::spawn(hello);
                    let password = aioduct_test_support::random_password();
                    let expected_auth =
                        format!("Basic {}", STANDARD.encode(format!("alice:{password}")));
                    let proxy = ConnectProxyFixture::spawn_requiring_auth(expected_auth.clone());

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .proxy(
                                ProxyConfig::http(&proxy.url())
                                    .unwrap()
                                    .basic_auth("alice", &password),
                            )
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/authed", origin.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(response, "hello aioduct").await;
                    })
                    .unwrap();

                    proxy.assert_single_connect(&origin.addr.to_string(), Some(&expected_auth));
                    assert_eq!(origin.counter.requests(), 1);
                }

                #[test]
                fn no_proxy_bypasses_proxy_to_direct_origin() {
                    let direct_origin = spawn_body_server(b"direct-ok");
                    let proxied_origin = spawn_body_server(b"proxied-ok");
                    let proxy = ConnectProxyFixture::spawn();

                    $runtime::block_on(async {
                        let settings = ProxySettings::all(ProxyConfig::http(&proxy.url()).unwrap())
                            .no_proxy(NoProxy::new(&direct_origin.addr.to_string()));
                        let client = Client::builder().proxy_settings(settings).build().unwrap();

                        let direct_resp = client
                            .get(&format!("http://{}/direct", direct_origin.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(direct_resp, "direct-ok").await;
                        proxy.assert_unused();

                        let proxied_resp = client
                            .get(&format!("http://{}/via-proxy", proxied_origin.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(proxied_resp, "proxied-ok").await;
                    })
                    .unwrap();

                    assert_eq!(direct_origin.counter.requests(), 1);
                    assert_eq!(proxied_origin.counter.requests(), 1);
                    proxy.assert_single_connect(&proxied_origin.addr.to_string(), None);
                }

                #[test]
                fn socks5_proxy_forwards_plain_http() {
                    let origin = H1Server::spawn(hello);
                    let socks = Socks5ProxyFixture::spawn();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::socks5(&socks.url()).unwrap())
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/via-socks5", origin.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(response, "hello aioduct").await;
                    })
                    .unwrap();

                    socks.assert_single_connect(origin.addr.port());
                    assert_eq!(origin.counter.requests(), 1);
                }

                #[test]
                fn proxy_connect_and_origin_headers_are_bidirectionally_isolated_over_http_proxy() {
                    let origin = HeaderCapturingHttpOrigin::spawn();
                    let password = aioduct_test_support::random_password();
                    let expected_auth =
                        format!("Basic {}", STANDARD.encode(format!("alice:{password}")));
                    let proxy = ConnectProxyFixture::spawn_requiring_auth(expected_auth.clone());

                    let proxy_only_name = HeaderName::from_static("x-proxy-only");
                    let default_secret_name = HeaderName::from_static("x-default-secret");
                    let origin_custom_name = HeaderName::from_static("x-origin-custom");

                    // Exercise all three HTTP proxy credential sources: basic_auth,
                    // URI userinfo, and CredentialResolver (plus ProxyConfig::header).
                    let configs = [
                        (
                            "basic_auth",
                            ProxySettings::all(
                                ProxyConfig::http(&proxy.url())
                                    .unwrap()
                                    .basic_auth("alice", &password)
                                    .header(
                                        proxy_only_name.clone(),
                                        HeaderValue::from_static("proxy-hop-secret"),
                                    ),
                            ),
                        ),
                        (
                            "uri_userinfo",
                            ProxySettings::all(
                                ProxyConfig::http(&format!(
                                    "http://alice:{password}@{}",
                                    proxy.addr
                                ))
                                .unwrap()
                                .header(
                                    proxy_only_name.clone(),
                                    HeaderValue::from_static("proxy-hop-secret"),
                                ),
                            ),
                        ),
                        (
                            "credential_resolver",
                            ProxySettings::all(
                                ProxyConfig::http(&proxy.url()).unwrap().header(
                                    proxy_only_name.clone(),
                                    HeaderValue::from_static("proxy-hop-secret"),
                                ),
                            )
                            .proxy_credential_resolver(HostKeyedCredentialResolver {
                                expected_prefix: proxy.addr.to_string(),
                                username: "alice".to_owned(),
                                password: password.clone(),
                            }),
                        ),
                    ];

                    $runtime::block_on(async {
                        let url = format!("http://{}/isolated", origin.addr());
                        for (idx, (label, settings)) in configs.into_iter().enumerate() {
                            let jar = CookieJar::new();
                            let mut set_cookie = HeaderMap::new();
                            set_cookie.insert(
                                SET_COOKIE,
                                HeaderValue::from_static("jar_sid=jar-secret; Path=/"),
                            );
                            jar.store_from_response(
                                &origin.addr().ip().to_string(),
                                "/isolated",
                                &set_cookie,
                            );

                            let mut defaults = HeaderMap::new();
                            defaults.insert(
                                default_secret_name.clone(),
                                HeaderValue::from_static("origin-default-secret"),
                            );

                            let client = Client::builder()
                                .proxy_settings(settings)
                                .cookie_jar(jar)
                                .default_headers(defaults)
                                .build()
                                .unwrap();

                            let response = client
                                .get(&url)
                                .unwrap()
                                .header(
                                    AUTHORIZATION,
                                    HeaderValue::from_static("Bearer origin-token"),
                                )
                                .header(COOKIE, HeaderValue::from_static("req_sid=req-secret"))
                                .header(
                                    origin_custom_name.clone(),
                                    HeaderValue::from_static("origin-custom-secret"),
                                )
                                .send()
                                .await
                                .unwrap();
                            assert_ok_body(response, "origin-http-ok").await;

                            let all_connects = proxy.recorded_connects();
                            assert_eq!(all_connects.len(), idx + 1, "{label}: CONNECT count");
                            let connect = &all_connects[idx];
                            assert_eq!(
                                connect.proxy_authorization.as_deref(),
                                Some(expected_auth.as_str()),
                                "{label}: proxy CONNECT must carry Proxy-Authorization"
                            );
                            assert_eq!(
                                connect.header_value("x-proxy-only"),
                                Some("proxy-hop-secret"),
                                "{label}: proxy CONNECT must carry ProxyConfig::header"
                            );
                            for forbidden_on_proxy in [
                                "authorization",
                                "cookie",
                                "x-default-secret",
                                "x-origin-custom",
                            ] {
                                assert!(
                                    !connect.has_header(forbidden_on_proxy),
                                    "{label}: origin header `{forbidden_on_proxy}` leaked onto proxy CONNECT: {:?}",
                                    connect.headers
                                );
                            }

                            let all_origin_hdrs = origin.captured_headers();
                            assert_eq!(all_origin_hdrs.len(), idx + 1, "{label}: origin count");
                            let origin_hdrs = &all_origin_hdrs[idx];
                            assert!(
                                !origin_hdrs.contains_key(PROXY_AUTHORIZATION),
                                "{label}: Proxy-Authorization leaked to origin: {origin_hdrs:?}"
                            );
                            assert!(
                                !origin_hdrs.contains_key(&proxy_only_name),
                                "{label}: ProxyConfig::header leaked to origin: {origin_hdrs:?}"
                            );
                            assert_eq!(
                                origin_hdrs.get(AUTHORIZATION),
                                Some(&HeaderValue::from_static("Bearer origin-token")),
                                "{label}: origin must receive Authorization"
                            );
                            let cookie_joined: String = origin_hdrs
                                .get_all(COOKIE)
                                .iter()
                                .filter_map(|v| v.to_str().ok())
                                .collect::<Vec<_>>()
                                .join("; ");
                            assert!(
                                cookie_joined.contains("req_sid=req-secret")
                                    && cookie_joined.contains("jar_sid=jar-secret"),
                                "{label}: origin must receive request and jar cookies, got `{cookie_joined}`"
                            );
                            assert_eq!(
                                origin_hdrs.get(&default_secret_name),
                                Some(&HeaderValue::from_static("origin-default-secret")),
                                "{label}: origin must receive default_headers"
                            );
                            assert_eq!(
                                origin_hdrs.get(&origin_custom_name),
                                Some(&HeaderValue::from_static("origin-custom-secret")),
                                "{label}: origin must receive custom request header"
                            );
                        }
                    })
                    .unwrap();
                }
            }

            #[cfg(feature = "rustls")]
            mod tls {
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;
                use aioduct::{
                    AddressFamily, Netrc, NoProxy, ProxyConfig, ProxySettings, RuntimeCompletion,
                };

                use super::super::super::{
                    AUTHORIZATION, COOKIE, ConnectProxyFixture, CustomCaTlsOrigin, Engine,
                    HeaderCapturingHttpOrigin, HeaderMap, HeaderName, HeaderValue,
                    HostKeyedCredentialResolver, HttpsConnectProxyFixture, PROXY_AUTHORIZATION,
                    STANDARD, assert_ok_body,
                };

                #[test]
                fn https_connect_tunnel_to_custom_ca_tls_origin() {
                    let origin = CustomCaTlsOrigin::spawn();
                    let proxy = ConnectProxyFixture::spawn();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .proxy(ProxyConfig::http(&proxy.url()).unwrap())
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("https://localhost:{}/tunneled", origin.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(response, "hello proxied tls").await;
                    })
                    .unwrap();

                    proxy.assert_single_connect(&format!("localhost:{}", origin.port()), None);
                    origin.assert_requests(1);
                }

                #[test]
                fn proxy_connect_and_origin_headers_are_bidirectionally_isolated_over_https_proxy() {
                    let origin = CustomCaTlsOrigin::spawn();
                    let proxy_password = aioduct_test_support::random_password();
                    let expected_proxy_auth = format!(
                        "Basic {}",
                        STANDARD.encode(format!("proxy-user:{proxy_password}"))
                    );
                    let proxy =
                        HttpsConnectProxyFixture::spawn_requiring_auth(expected_proxy_auth.clone());

                    let origin_password = aioduct_test_support::random_password();
                    let expected_origin_auth = format!(
                        "Basic {}",
                        STANDARD.encode(format!("origin-user:{origin_password}"))
                    );

                    let proxy_only_name = HeaderName::from_static("x-https-proxy-only");
                    let default_secret_name = HeaderName::from_static("x-origin-default");

                    let configs = [
                        (
                            "https_basic_auth",
                            ProxySettings::all(
                                ProxyConfig::https(&proxy.url())
                                    .unwrap()
                                    .basic_auth("proxy-user", &proxy_password)
                                    .header(
                                        proxy_only_name.clone(),
                                        HeaderValue::from_static("https-proxy-token"),
                                    ),
                            ),
                        ),
                        (
                            "https_uri_userinfo",
                            ProxySettings::all(
                                ProxyConfig::https(&format!(
                                    "https://proxy-user:{proxy_password}@localhost:{}",
                                    proxy.addr.port()
                                ))
                                .unwrap()
                                .header(
                                    proxy_only_name.clone(),
                                    HeaderValue::from_static("https-proxy-token"),
                                ),
                            ),
                        ),
                        (
                            "https_credential_resolver",
                            ProxySettings::all(
                                ProxyConfig::https(&proxy.url()).unwrap().header(
                                    proxy_only_name.clone(),
                                    HeaderValue::from_static("https-proxy-token"),
                                ),
                            )
                            .proxy_credential_resolver(HostKeyedCredentialResolver {
                                expected_prefix: format!("localhost:{}", proxy.addr.port()),
                                username: "proxy-user".to_owned(),
                                password: proxy_password.clone(),
                            }),
                        ),
                    ];

                    $runtime::block_on(async {
                        for (label, settings) in configs {
                            let netrc = Netrc::parse(&format!(
                                "machine localhost login origin-user password {origin_password}\n"
                            ));
                            let mut defaults = HeaderMap::new();
                            defaults.insert(
                                default_secret_name.clone(),
                                HeaderValue::from_static("default-origin-val"),
                            );

                            let client = Client::builder()
                                .add_root_certificates(&[
                                    origin.ca_certificate(),
                                    proxy.ca_certificate(),
                                ])
                                .proxy_settings(settings)
                                .netrc(netrc)
                                .default_headers(defaults)
                                .address_family(AddressFamily::Ipv4Only)
                                .build()
                                .unwrap();

                            let response = client
                                .get(&format!("https://localhost:{}/secure", origin.port()))
                                .unwrap()
                                .header(COOKIE, HeaderValue::from_static("sess=top-secret"))
                                .send()
                                .await
                                .unwrap_or_else(|e| panic!("{label}: request failed: {e:?}"));
                            assert_ok_body(response, "hello proxied tls").await;
                        }
                    })
                    .unwrap();

                    let connects = proxy.recorded_connects();
                    assert_eq!(connects.len(), 3);
                    for c in &connects {
                        assert_eq!(
                            c.proxy_authorization.as_deref(),
                            Some(expected_proxy_auth.as_str())
                        );
                        assert_eq!(c.header_value("x-https-proxy-only"), Some("https-proxy-token"));
                        for forbidden in ["authorization", "cookie", "x-origin-default"] {
                            assert!(
                                !c.has_header(forbidden),
                                "origin header `{forbidden}` leaked onto HTTPS proxy CONNECT: {:?}",
                                c.headers
                            );
                        }
                    }

                    let origin_hdrs = origin.captured_headers();
                    assert_eq!(origin_hdrs.len(), 3);
                    for hdrs in &origin_hdrs {
                        assert!(!hdrs.contains_key(PROXY_AUTHORIZATION));
                        assert!(!hdrs.contains_key(&proxy_only_name));
                        assert_eq!(
                            hdrs.get(AUTHORIZATION),
                            Some(&HeaderValue::from_str(&expected_origin_auth).unwrap()),
                            "Netrc Authorization must reach HTTPS origin"
                        );
                        assert_eq!(
                            hdrs.get(COOKIE),
                            Some(&HeaderValue::from_static("sess=top-secret"))
                        );
                        assert_eq!(
                            hdrs.get(&default_secret_name),
                            Some(&HeaderValue::from_static("default-origin-val"))
                        );
                    }
                }

                #[test]
                fn scheme_changing_redirect_isolates_proxy_credentials_across_proxies_and_no_proxy()
                {
                    let tls_origin = CustomCaTlsOrigin::spawn();
                    let redirect_target = format!("https://localhost:{}/final", tls_origin.port());
                    let http_redirector =
                        HeaderCapturingHttpOrigin::spawn_redirect(redirect_target);

                    let password = aioduct_test_support::random_password();
                    let expected_auth_a =
                        format!("Basic {}", STANDARD.encode(format!("proxy-a:{password}")));
                    let proxy_a = ConnectProxyFixture::spawn_requiring_auth(expected_auth_a.clone());
                    let proxy_b = ConnectProxyFixture::spawn();
                    let proxy_b_unused = ConnectProxyFixture::spawn();
                    let proxy_a_header = HeaderName::from_static("x-proxy-a-secret");

                    $runtime::block_on(async {
                        // Case A: http:// via authed Proxy A -> 302 https:// via unauthed Proxy B.
                        let settings_two_proxies = ProxySettings::default()
                            .http(
                                ProxyConfig::http(&proxy_a.url())
                                    .unwrap()
                                    .basic_auth("proxy-a", &password)
                                    .header(
                                        proxy_a_header.clone(),
                                        HeaderValue::from_static("only-for-proxy-a"),
                                    ),
                            )
                            .https(ProxyConfig::http(&proxy_b.url()).unwrap());

                        let client_a = Client::builder()
                            .add_root_certificates(&[tls_origin.ca_certificate()])
                            .proxy_settings(settings_two_proxies)
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();

                        let resp_a = client_a
                            .get(&format!("http://{}/start", http_redirector.addr()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(resp_a, "hello proxied tls").await;

                        // Case B: http:// via authed Proxy A -> 302 https:// bypassed by NO_PROXY.
                        let settings_no_proxy = ProxySettings::default()
                            .http(
                                ProxyConfig::http(&proxy_a.url())
                                    .unwrap()
                                    .basic_auth("proxy-a", &password)
                                    .header(
                                        proxy_a_header.clone(),
                                        HeaderValue::from_static("only-for-proxy-a"),
                                    ),
                            )
                            .https(ProxyConfig::http(&proxy_b_unused.url()).unwrap())
                            .no_proxy(NoProxy::new(&format!("localhost:{}", tls_origin.port())));

                        let client_b = Client::builder()
                            .add_root_certificates(&[tls_origin.ca_certificate()])
                            .proxy_settings(settings_no_proxy)
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();

                        let resp_b = client_b
                            .get(&format!("http://{}/start-direct", http_redirector.addr()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(resp_b, "hello proxied tls").await;
                    })
                    .unwrap();

                    proxy_b_unused.assert_unused();

                    let proxy_a_connects = proxy_a.recorded_connects();
                    assert_eq!(proxy_a_connects.len(), 2);
                    for c in &proxy_a_connects {
                        assert_eq!(
                            c.proxy_authorization.as_deref(),
                            Some(expected_auth_a.as_str())
                        );
                        assert_eq!(c.header_value("x-proxy-a-secret"), Some("only-for-proxy-a"));
                    }

                    let proxy_b_connects = proxy_b.recorded_connects();
                    assert_eq!(proxy_b_connects.len(), 1);
                    assert_eq!(
                        proxy_b_connects[0].target,
                        format!("localhost:{}", tls_origin.port())
                    );
                    assert_eq!(
                        proxy_b_connects[0].proxy_authorization, None,
                        "Proxy A credentials must never leak to Proxy B on scheme-changing redirect"
                    );
                    assert!(
                        !proxy_b_connects[0].has_header("x-proxy-a-secret"),
                        "Proxy A connect headers must never leak to Proxy B"
                    );

                    let origin_hdrs = tls_origin.captured_headers();
                    assert_eq!(origin_hdrs.len(), 2);
                    for hdrs in &origin_hdrs {
                        assert!(!hdrs.contains_key(PROXY_AUTHORIZATION));
                        assert!(!hdrs.contains_key(&proxy_a_header));
                    }
                }

                #[test]
                fn sequential_requests_across_distinct_proxies_isolate_credentials_and_pool_tunnels()
                {
                    // Child-process entrypoint for isolated ProxySettings::from_env() verification.
                    const ENV_CHILD: &str = "AIODUCT_TEST_ENV_PROXY_ISOLATION_CHILD";
                    if std::env::var_os(ENV_CHILD).is_some() {
                        let http_url = std::env::var("AIODUCT_TEST_ENV_HTTP_URL").unwrap();
                        let https_url = std::env::var("AIODUCT_TEST_ENV_HTTPS_URL").unwrap();
                        let ca_b64 = std::env::var("AIODUCT_TEST_ENV_CA_B64").unwrap();
                        let ca_der = STANDARD.decode(&ca_b64).unwrap();
                        $runtime::block_on(async {
                            let client = Client::builder()
                                .add_root_certificates(&[aioduct::tls::Certificate::from_der(
                                    ca_der,
                                )])
                                .proxy_settings(ProxySettings::from_env())
                                .address_family(AddressFamily::Ipv4Only)
                                .build()
                                .unwrap();
                            let r1 = client.get(&http_url).unwrap().send().await.unwrap();
                            assert_ok_body(r1, "origin-http-ok").await;
                            let r2 = client.get(&https_url).unwrap().send().await.unwrap();
                            assert_ok_body(r2, "hello proxied tls").await;
                        })
                        .unwrap();
                        return;
                    }

                    let http_origin = HeaderCapturingHttpOrigin::spawn();
                    let tls_origin = CustomCaTlsOrigin::spawn();

                    let password = aioduct_test_support::random_password();
                    let expected_auth_a =
                        format!("Basic {}", STANDARD.encode(format!("seq-a:{password}")));

                    // Spawn all loopback fixtures BEFORE entering `$runtime::block_on` so
                    // `LoopbackThread::drop` (`thread.join()`) never blocks the client executor.
                    let proxy_a = ConnectProxyFixture::spawn_requiring_auth(expected_auth_a.clone());
                    let proxy_b = ConnectProxyFixture::spawn();
                    let proxy_same_origin_a =
                        ConnectProxyFixture::spawn_requiring_auth(expected_auth_a.clone());
                    let proxy_same_origin_b = ConnectProxyFixture::spawn();
                    let proxy_res_a =
                        ConnectProxyFixture::spawn_requiring_auth(expected_auth_a.clone());
                    let proxy_res_b = ConnectProxyFixture::spawn();
                    let proxy_env_a =
                        ConnectProxyFixture::spawn_requiring_auth(expected_auth_a.clone());
                    let proxy_env_b = ConnectProxyFixture::spawn();
                    let proxy_a_header = HeaderName::from_static("x-seq-proxy-a");

                    $runtime::block_on(async {
                        // Subcase A: single reused Client with authed HTTP proxy A + unauthed HTTPS proxy B.
                        let settings = ProxySettings::default()
                            .http(
                                ProxyConfig::http(&proxy_a.url())
                                    .unwrap()
                                    .basic_auth("seq-a", &password)
                                    .header(
                                        proxy_a_header.clone(),
                                        HeaderValue::from_static("proxy-a-only"),
                                    ),
                            )
                            .https(ProxyConfig::http(&proxy_b.url()).unwrap());

                        let client = Client::builder()
                            .add_root_certificates(&[tls_origin.ca_certificate()])
                            .proxy_settings(settings)
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();

                        let r1 = client
                            .get(&format!("http://{}/one", http_origin.addr()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(r1, "origin-http-ok").await;

                        let r2 = client
                            .get(&format!("https://localhost:{}/two", tls_origin.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(r2, "hello proxied tls").await;

                        let r3 = client
                            .get(&format!("http://{}/three", http_origin.addr()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(r3, "origin-http-ok").await;

                        // Subcase B: SAME origin routed sequentially through Proxy A (authed) then
                        // Proxy B (unauthed) via ProxySettings::custom — proves PoolKey isolates
                        // pooled tunnels by proxy_route even when scheme/host/port are identical.
                        let same_cfg_a = ProxyConfig::http(&proxy_same_origin_a.url())
                            .unwrap()
                            .basic_auth("seq-a", &password)
                            .header(
                                proxy_a_header.clone(),
                                HeaderValue::from_static("proxy-a-only"),
                            );
                        let same_cfg_b = ProxyConfig::http(&proxy_same_origin_b.url()).unwrap();
                        let same_origin_client = Client::builder()
                            .proxy_settings(ProxySettings::default().custom(move |uri| {
                                if uri.path() == "/via-a" {
                                    Some(same_cfg_a.clone())
                                } else {
                                    Some(same_cfg_b.clone())
                                }
                            }))
                            .build()
                            .unwrap();

                        let s1 = same_origin_client
                            .get(&format!("http://{}/via-a", http_origin.addr()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(s1, "origin-http-ok").await;

                        let s2 = same_origin_client
                            .get(&format!("http://{}/via-b", http_origin.addr()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(s2, "origin-http-ok").await;
                        assert_eq!(
                            same_origin_client.pool_stats().checkout_hits,
                            0,
                            "same-origin request routed to Proxy B must not reuse Proxy A's pooled tunnel"
                        );

                        // Subcase C: single reused Client with host-keyed CredentialResolver
                        // returning credentials ONLY for Proxy A's host:port.
                        let resolver_settings = ProxySettings::default()
                            .http(
                                ProxyConfig::http(&format!(
                                    "http://localhost:{}",
                                    proxy_res_a.addr.port()
                                ))
                                .unwrap(),
                            )
                            .https(ProxyConfig::http(&proxy_res_b.url()).unwrap())
                            .proxy_credential_resolver(HostKeyedCredentialResolver {
                                expected_prefix: "localhost:".to_owned(),
                                username: "seq-a".to_owned(),
                                password: password.clone(),
                            });

                        let resolver_client = Client::builder()
                            .add_root_certificates(&[tls_origin.ca_certificate()])
                            .proxy_settings(resolver_settings)
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();

                        let rr1 = resolver_client
                            .get(&format!("http://{}/res-one", http_origin.addr()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(rr1, "origin-http-ok").await;

                        let rr2 = resolver_client
                            .get(&format!("https://localhost:{}/res-two", tls_origin.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(rr2, "hello proxied tls").await;
                    })
                    .unwrap();

                    // Subcase D: isolated child process exercising real `ProxySettings::from_env()`
                    // with authed `HTTP_PROXY` followed by unauthed `HTTPS_PROXY`.
                    let test_name = format!(
                        "{}::sequential_requests_across_distinct_proxies_isolate_credentials_and_pool_tunnels",
                        module_path!().split_once("::").map_or("", |(_, rest)| rest)
                    );
                    let output = std::process::Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", &test_name, "--nocapture"])
                        .env(ENV_CHILD, "1")
                        .env(
                            "HTTP_PROXY",
                            format!("http://seq-a:{password}@{}", proxy_env_a.addr),
                        )
                        .env("HTTPS_PROXY", proxy_env_b.url())
                        .env_remove("http_proxy")
                        .env_remove("https_proxy")
                        .env_remove("NO_PROXY")
                        .env_remove("no_proxy")
                        .env(
                            "AIODUCT_TEST_ENV_HTTP_URL",
                            format!("http://{}/env-one", http_origin.addr()),
                        )
                        .env(
                            "AIODUCT_TEST_ENV_HTTPS_URL",
                            format!("https://localhost:{}/env-two", tls_origin.port()),
                        )
                        .env("AIODUCT_TEST_ENV_CA_B64", STANDARD.encode(&tls_origin.ca_cert_der))
                        .output()
                        .unwrap();
                    assert!(
                        output.status.success(),
                        "from_env() child process failed:\nstdout:\n{}\nstderr:\n{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    );

                    assert_eq!(proxy_a.connection_count(), 1);
                    assert_eq!(proxy_b.connection_count(), 1);
                    proxy_a.assert_single_connect(
                        &http_origin.addr().to_string(),
                        Some(&expected_auth_a),
                    );
                    let proxy_b_connects = proxy_b.recorded_connects();
                    assert_eq!(proxy_b_connects.len(), 1);
                    assert_eq!(
                        proxy_b_connects[0].proxy_authorization, None,
                        "sequential request through Proxy B must not inherit Proxy A auth"
                    );
                    assert!(
                        !proxy_b_connects[0].has_header("x-seq-proxy-a"),
                        "sequential request through Proxy B must not inherit Proxy A headers"
                    );

                    assert_eq!(proxy_same_origin_a.connection_count(), 1);
                    assert_eq!(proxy_same_origin_b.connection_count(), 1);
                    proxy_same_origin_a.assert_single_connect(
                        &http_origin.addr().to_string(),
                        Some(&expected_auth_a),
                    );
                    let same_b_connects = proxy_same_origin_b.recorded_connects();
                    assert_eq!(same_b_connects.len(), 1);
                    assert_eq!(same_b_connects[0].proxy_authorization, None);
                    assert!(!same_b_connects[0].has_header("x-seq-proxy-a"));

                    proxy_res_a.assert_single_connect(
                        &http_origin.addr().to_string(),
                        Some(&expected_auth_a),
                    );
                    proxy_res_b.assert_single_connect(
                        &format!("localhost:{}", tls_origin.port()),
                        None,
                    );

                    proxy_env_a.assert_single_connect(
                        &http_origin.addr().to_string(),
                        Some(&expected_auth_a),
                    );
                    proxy_env_b.assert_single_connect(
                        &format!("localhost:{}", tls_origin.port()),
                        None,
                    );

                    for hdrs in http_origin
                        .captured_headers()
                        .into_iter()
                        .chain(tls_origin.captured_headers())
                    {
                        assert!(!hdrs.contains_key(PROXY_AUTHORIZATION));
                        assert!(!hdrs.contains_key(&proxy_a_header));
                    }
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    proxy_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    proxy_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    proxy_contract!(compio, CompioRuntime, CompioClient);
}
