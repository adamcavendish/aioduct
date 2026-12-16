use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use aioduct::{NoProxy, ProxyConfig, ProxySettings, ResponseExt, RuntimeCompletion};
use aioduct_test_server::h1::{H1Server, hello};
use base64::engine::{Engine, general_purpose::STANDARD};
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
                        let Some(head) = read_http_head(&mut client).await else {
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
                        let proxy_authorization = head
                            .lines()
                            .skip(1)
                            .filter_map(|line| line.split_once(':'))
                            .find(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"))
                            .map(|(_, value)| value.trim().to_owned());

                        recorded.lock().unwrap().push(RecordedConnect {
                            target: target.clone(),
                            proxy_authorization: proxy_authorization.clone(),
                        });

                        if let Some(expected) = expected_auth.as_deref()
                            && proxy_authorization.as_deref() != Some(expected)
                        {
                            let _ = client
                                .write_all(
                                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                                )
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
                            .write_all(
                                format!("{response_version} 200 Connection Established\r\n\r\n")
                                    .as_bytes(),
                            )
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
}

async fn read_http_head(stream: &mut TcpStream) -> Option<String> {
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
        let server_requests = Arc::clone(&requests);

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
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let io = aioduct_test_server::TokioIo::new(tls_stream);
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                io,
                                hyper::service::service_fn(move |_req| {
                                    counter.fetch_add(1, Ordering::SeqCst);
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
                    ConnectProxyFixture, Engine, H1Server, NoProxy, ProxyConfig, ProxySettings,
                    RuntimeCompletion, STANDARD, Socks5ProxyFixture, assert_ok_body, hello,
                    spawn_body_server,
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
            }

            #[cfg(feature = "rustls")]
            mod tls {
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;
                use aioduct::{AddressFamily, ProxyConfig, RuntimeCompletion};

                use super::super::super::{ConnectProxyFixture, CustomCaTlsOrigin, assert_ok_body};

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
