use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use aioduct::hsts::HstsStore;
use aioduct::tls::{Certificate, Identity, RustlsConnector, TlsVersion};
use aioduct::{AddressFamily, AioductError, RuntimeCompletion};
use aioduct_test_server::TokioExec;
use aioduct_test_server::h1::H1Server;
use aioduct_test_server::tls::{crypto_provider, install_crypto_provider};
use bytes::Bytes;
use http::header::{
    AUTHORIZATION, COOKIE, HeaderMap, HeaderName, LOCATION, STRICT_TRANSPORT_SECURITY,
};
use http::{Method, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const X_TRACE: HeaderName = HeaderName::from_static("x-trace");

struct LoopbackThread {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl LoopbackThread {
    fn spawn<T: Send + 'static>(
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
struct RecordedRequest {
    method: Method,
    version: Version,
    path: String,
    authorization: Option<String>,
    cookie: Option<String>,
    x_trace: Option<String>,
    body: Bytes,
}

fn header_str(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    headers.get(name).map(|v| v.to_str().unwrap().to_owned())
}

struct TlsOriginFixture {
    addr: SocketAddr,
    ca_cert_der: Vec<u8>,
    client_identity_pem: Option<Vec<u8>>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    request_count: Arc<AtomicUsize>,
    connection_count: Arc<AtomicUsize>,
    _thread: LoopbackThread,
}

impl TlsOriginFixture {
    fn spawn(
        alpn: Vec<Vec<u8>>,
        responder: impl Fn(&RecordedRequest) -> Response<Full<Bytes>> + Send + Sync + 'static,
    ) -> Self {
        Self::spawn_with_options(
            vec!["localhost".into(), "127.0.0.1".into()],
            alpn,
            false,
            false,
            responder,
        )
    }

    fn spawn_with_options(
        leaf_domains: Vec<String>,
        alpn: Vec<Vec<u8>>,
        tls13_only: bool,
        require_client_auth: bool,
        responder: impl Fn(&RecordedRequest) -> Response<Full<Bytes>> + Send + Sync + 'static,
    ) -> Self {
        install_crypto_provider();

        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_cert_der = ca_cert.der().to_vec();

        let mut leaf_params = rcgen::CertificateParams::new(leaf_domains).unwrap();
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let leaf_key_der = PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());

        let client_identity_pem = if require_client_auth {
            let client_key = rcgen::KeyPair::generate().unwrap();
            let client_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();
            let mut pem = client_cert.pem().into_bytes();
            pem.extend_from_slice(client_key.serialize_pem().as_bytes());
            Some(pem)
        } else {
            None
        };

        let protocol_builder = rustls::ServerConfig::builder_with_provider(crypto_provider());
        let auth_builder = if tls13_only {
            protocol_builder
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("configured rustls provider does not support TLS 1.3")
        } else {
            protocol_builder
                .with_safe_default_protocol_versions()
                .expect("configured rustls provider does not support the default TLS versions")
        };

        let mut server_config = if require_client_auth {
            let mut root_store = rustls::RootCertStore::empty();
            root_store
                .add(CertificateDer::from(ca_cert_der.clone()))
                .unwrap();
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(root_store),
                crypto_provider(),
            )
            .build()
            .unwrap();
            auth_builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(vec![leaf_cert_der], leaf_key_der)
                .unwrap()
        } else {
            auth_builder
                .with_no_client_auth()
                .with_single_cert(vec![leaf_cert_der], leaf_key_der)
                .unwrap()
        };
        server_config.alpn_protocols = alpn;
        let acceptor = TlsAcceptor::from(Arc::new(server_config));

        let requests = Arc::new(Mutex::new(Vec::new()));
        let request_count = Arc::new(AtomicUsize::new(0));
        let connection_count = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::clone(&requests);
        let counter = Arc::clone(&request_count);
        let conn_counter = Arc::clone(&connection_count);
        let responder = Arc::new(responder);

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
                    let recorded = Arc::clone(&recorded);
                    let counter = Arc::clone(&counter);
                    let conn_counter = Arc::clone(&conn_counter);
                    let responder = Arc::clone(&responder);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        conn_counter.fetch_add(1, Ordering::SeqCst);
                        let use_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
                        let io = aioduct_test_server::TokioIo::new(tls_stream);
                        let service = hyper::service::service_fn(
                            move |req: hyper::Request<hyper::body::Incoming>| {
                                let recorded = Arc::clone(&recorded);
                                let counter = Arc::clone(&counter);
                                let responder = Arc::clone(&responder);
                                async move {
                                    let (parts, body) = req.into_parts();
                                    let body_bytes = body.collect().await.unwrap().to_bytes();
                                    let entry = RecordedRequest {
                                        method: parts.method,
                                        version: parts.version,
                                        path: parts.uri.path().to_owned(),
                                        authorization: header_str(&parts.headers, &AUTHORIZATION),
                                        cookie: header_str(&parts.headers, &COOKIE),
                                        x_trace: header_str(&parts.headers, &X_TRACE),
                                        body: body_bytes,
                                    };
                                    counter.fetch_add(1, Ordering::SeqCst);
                                    recorded.lock().unwrap().push(entry.clone());
                                    Ok::<_, Infallible>(responder(&entry))
                                }
                            },
                        );

                        if use_h2 {
                            let _ = hyper::server::conn::http2::Builder::new(TokioExec)
                                .serve_connection(io, service)
                                .await;
                        } else {
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, service)
                                .await;
                        }
                    });
                }
            });
            addr
        });

        Self {
            addr,
            ca_cert_der,
            client_identity_pem,
            requests,
            request_count,
            connection_count,
            _thread: thread,
        }
    }

    fn spawn_h1() -> Self {
        Self::spawn(vec![b"http/1.1".to_vec()], |_req| {
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"custom ca http1 ok")))
                .unwrap()
        })
    }

    fn spawn_tls13_only() -> Self {
        Self::spawn_with_options(
            vec!["localhost".into(), "127.0.0.1".into()],
            vec![b"http/1.1".to_vec()],
            true,
            false,
            |_req| {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"tls13 ok")))
                    .unwrap()
            },
        )
    }

    fn spawn_wrong_hostname() -> Self {
        Self::spawn_with_options(
            vec!["wrong-host.example.com".into()],
            vec![b"http/1.1".to_vec()],
            false,
            false,
            |_req| {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"wrong hostname ok")))
                    .unwrap()
            },
        )
    }

    fn spawn_mtls() -> Self {
        Self::spawn_with_options(
            vec!["127.0.0.1".into(), "localhost".into()],
            vec![b"http/1.1".to_vec()],
            false,
            true,
            |_req| {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"mtls ok")))
                    .unwrap()
            },
        )
    }

    fn spawn_hsts() -> Self {
        Self::spawn(vec![b"http/1.1".to_vec()], |_req| {
            Response::builder()
                .status(StatusCode::OK)
                .header(
                    STRICT_TRANSPORT_SECURITY,
                    "max-age=31536000; includeSubDomains",
                )
                .body(Full::new(Bytes::from_static(b"hsts ok")))
                .unwrap()
        })
    }

    fn spawn_post_echo() -> Self {
        Self::spawn(vec![b"http/1.1".to_vec()], |req| {
            let echoed = format!("{}:{}", req.method, String::from_utf8_lossy(&req.body));
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from(echoed)))
                .unwrap()
        })
    }

    fn spawn_h2() -> Self {
        Self::spawn(vec![b"h2".to_vec(), b"http/1.1".to_vec()], |req| {
            let body = format!("{:?}:{}", req.version, req.path);
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        })
    }

    fn spawn_redirect_to(location: String) -> Self {
        Self::spawn(vec![b"http/1.1".to_vec()], move |_req| {
            Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, location.as_str())
                .body(Full::new(Bytes::new()))
                .unwrap()
        })
    }

    fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.addr.port())
    }

    fn ip_url(&self, path: &str) -> String {
        format!("https://{}{path}", self.addr)
    }

    fn ca_certificate(&self) -> Certificate {
        Certificate::from_der(self.ca_cert_der.clone())
    }

    fn prebuilt_connector(&self, alpn: Vec<Vec<u8>>) -> RustlsConnector {
        let mut root_store = rustls::RootCertStore::empty();
        root_store
            .add(CertificateDer::from(self.ca_cert_der.clone()))
            .unwrap();
        let mut client_config = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        client_config.alpn_protocols = alpn;
        RustlsConnector::new(Arc::new(client_config))
    }

    fn client_identity(&self) -> Identity {
        Identity::from_pem(
            self.client_identity_pem
                .as_deref()
                .expect("client identity only generated for mTLS fixture"),
        )
        .unwrap()
    }

    fn request_count(&self) -> usize {
        self.request_count.load(Ordering::SeqCst)
    }

    fn connection_count(&self) -> usize {
        self.connection_count.load(Ordering::SeqCst)
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

struct UnknownAlpnPeer {
    addr: SocketAddr,
    ca_cert_der: Vec<u8>,
    bytes_read_rx: std::sync::mpsc::Receiver<usize>,
    _thread: LoopbackThread,
}

impl UnknownAlpnPeer {
    fn spawn() -> Self {
        install_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into(), "localhost".into()])
            .unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let ca_cert_der = cert.cert.der().to_vec();
        let key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

        let mut server_config = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_config.alpn_protocols = vec![b"custom-proto".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let (bytes_read_tx, bytes_read_rx) = std::sync::mpsc::channel();

        let (thread, addr) = LoopbackThread::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let _ = stream.set_nodelay(true);
                let Ok(mut tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut byte = [0_u8; 1];
                let read = tokio::time::timeout(Duration::from_secs(2), tls_stream.read(&mut byte))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or(0);
                let _ = bytes_read_tx.send(read);
            });
            addr
        });

        Self {
            addr,
            ca_cert_der,
            bytes_read_rx,
            _thread: thread,
        }
    }

    fn ip_url(&self) -> String {
        format!("https://{}/", self.addr)
    }

    fn connector(&self) -> RustlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.ca_cert_der.clone()))
            .unwrap();
        let mut client_config = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_config.alpn_protocols = vec![b"custom-proto".to_vec()];
        RustlsConnector::new(Arc::new(client_config))
    }

    fn bytes_read(&self) -> usize {
        self.bytes_read_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("unknown-ALPN peer did not observe client close")
    }
}

struct HttpLandingFixture {
    server: H1Server,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl HttpLandingFixture {
    fn spawn() -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let server = H1Server::spawn(move |req| {
            let recorded = Arc::clone(&recorded);
            async move {
                let (parts, body) = req.into_parts();
                let body_bytes = body.collect().await.unwrap().to_bytes();
                recorded.lock().unwrap().push(RecordedRequest {
                    method: parts.method,
                    version: parts.version,
                    path: parts.uri.path().to_owned(),
                    authorization: header_str(&parts.headers, &AUTHORIZATION),
                    cookie: header_str(&parts.headers, &COOKIE),
                    x_trace: header_str(&parts.headers, &X_TRACE),
                    body: body_bytes,
                });
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"landed")))
                    .unwrap())
            }
        });
        Self { server, requests }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.server.addr)
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

fn assert_untrusted_ca_error(error: &AioductError, origin: &TlsOriginFixture) {
    assert!(
        error.is_connect(),
        "untrusted CA must fail as a connect/TLS error, got: {error:?}"
    );
    assert!(
        matches!(error.inner().unwrap_or(error), AioductError::Tls(_)),
        "expected inner AioductError::Tls for untrusted CA, got: {error:?}"
    );
    assert_eq!(
        origin.request_count(),
        0,
        "untrusted CA handshake must fail before any HTTP request reaches origin"
    );
}

fn assert_downgrade_stripped_sensitive_headers(
    origin: &TlsOriginFixture,
    target: &HttpLandingFixture,
) {
    let origin_reqs = origin.requests();
    assert_eq!(origin_reqs.len(), 1);
    assert_eq!(origin_reqs[0].path, "/start");
    assert_eq!(
        origin_reqs[0].authorization.as_deref(),
        Some("Bearer top-secret-token")
    );
    assert_eq!(
        origin_reqs[0].cookie.as_deref(),
        Some("session=secret-cookie")
    );
    assert_eq!(origin_reqs[0].x_trace.as_deref(), Some("survive-downgrade"));

    let target_reqs = target.requests();
    assert_eq!(target_reqs.len(), 1);
    assert_eq!(target_reqs[0].path, "/landing");
    assert_eq!(
        target_reqs[0].authorization, None,
        "HTTPS->HTTP redirect must strip Authorization"
    );
    assert_eq!(
        target_reqs[0].cookie, None,
        "HTTPS->HTTP redirect must strip Cookie"
    );
    assert_eq!(
        target_reqs[0].x_trace.as_deref(),
        Some("survive-downgrade"),
        "non-sensitive header should survive HTTPS->HTTP redirect"
    );
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! tls_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            #[cfg(feature = "rustls")]
            mod tls {
                use std::time::Duration;

                use aioduct::Certificate;
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;
                use aioduct_test_server::tls::{tls_h2_before_settings, tls_server_with};
                use bytes::Bytes;
                use futures_util::future::try_join;
                use http::header::{AUTHORIZATION, COOKIE, HeaderValue};
                use http::{Request, Response, StatusCode, Version};
                use http_body_util::Full;
                use tokio::sync::oneshot;

                use super::super::super::{
                    AddressFamily, HstsStore, HttpLandingFixture, LoopbackThread,
                    RuntimeCompletion, TlsOriginFixture, TlsVersion, UnknownAlpnPeer, X_TRACE,
                    assert_downgrade_stripped_sensitive_headers, assert_untrusted_ca_error,
                };

                #[test]
                fn custom_ca_https_get_http1() {
                    let origin = TlsOriginFixture::spawn_h1();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();

                        let response = client
                            .get(&origin.url("/hello"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.version(), Version::HTTP_11);
                        assert_eq!(response.text().await.unwrap(), "custom ca http1 ok");
                    })
                    .unwrap();

                    assert_eq!(origin.request_count(), 1);
                }

                #[test]
                fn untrusted_ca_is_rejected() {
                    let origin = TlsOriginFixture::spawn_h1();

                    let error = $runtime::block_on(async {
                        let client = Client::builder()
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();

                        client
                            .get(&origin.url("/untrusted"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err()
                    })
                    .unwrap();

                    assert_untrusted_ca_error(&error, &origin);
                }

                #[test]
                fn https_post_echo() {
                    let origin = TlsOriginFixture::spawn_post_echo();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();

                        let response = client
                            .post(&origin.url("/echo"))
                            .unwrap()
                            .body("tls-echo-payload")
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.version(), Version::HTTP_11);
                        assert_eq!(response.text().await.unwrap(), "POST:tls-echo-payload");
                    })
                    .unwrap();

                    assert_eq!(origin.request_count(), 1);
                }

                #[test]
                fn adaptive_h2c_forward_reuses_alpn_h2_before_server_settings() {
                    let (first_headers, started) = oneshot::channel();
                    let (addr, cert, peer) = tls_h2_before_settings(first_headers);
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[Certificate::from_der(cert.to_vec())])
                            .resolve("localhost", addr)
                            .pool_max_connections_per_key(1)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let url = format!("https://localhost:{}/", addr.port());
                        let first = client.get(&url).unwrap().send();
                        let forward = async {
                            // ALPN has already selected h2. RFC 9113 §3.4 permits
                            // sending more frames before the server preface.
                            started.await.unwrap();
                            let request = Request::get("/forward")
                                .header("host", "downstream.test")
                                .body(Full::new(Bytes::new()))
                                .unwrap();
                            client
                                .forward(request)
                                .upstream(url.as_str())
                                .adaptive_h2c()
                                .send()
                                .await
                        };
                        let (direct, forwarded) = try_join(first, forward).await.unwrap();
                        assert_eq!(direct.version(), Version::HTTP_2);
                        assert_eq!(direct.status(), StatusCode::OK);
                        assert_eq!(forwarded.status(), StatusCode::OK);
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    })
                    .unwrap();
                    drop(peer.join().unwrap());
                }

                #[test]
                fn explicit_versions_reuse_compatible_senders_on_a_dual_alpn_origin() {
                    let (_server, (addr, cert, peer)) = LoopbackThread::spawn(tls_server_with(
                        &[b"h2", b"http/1.1"],
                        |req| async move {
                            Ok(Response::new(Full::new(Bytes::from(format!(
                                "{:?}",
                                req.version()
                            )))))
                        },
                    ));
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[Certificate::from_der(cert.to_vec())])
                            .resolve("localhost", addr)
                            .pool_max_connections_per_key(2)
                            .build()
                            .unwrap();
                        let url = format!("https://localhost:{}/", addr.port());
                        let get = || client.get(&url).unwrap();
                        for (request, wire) in [
                            (get(), "HTTP/2.0"),
                            (get().adaptive_h2c(true), "HTTP/2.0"),
                            (get().adaptive_h2c(false), "HTTP/2.0"),
                            (get().version(Version::HTTP_11), "HTTP/1.1"),
                            (get().version(Version::HTTP_2), "HTTP/2.0"),
                            (get().upgrade(), "HTTP/1.1"),
                        ] {
                            let response = request.send().await.unwrap();
                            assert_eq!(response.text().await.unwrap(), wire);
                        }
                    })
                    .unwrap();
                    assert_eq!((peer.connections(), peer.requests()), (2, 6));
                }

                #[test]
                fn http2_alpn_over_tls() {
                    let origin = TlsOriginFixture::spawn_h2();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();

                        let response = client
                            .get(&origin.url("/h2-check"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.version(), Version::HTTP_2);
                        assert_eq!(response.text().await.unwrap(), "HTTP/2.0:/h2-check");
                    })
                    .unwrap();

                    assert_eq!(origin.request_count(), 1);
                }

                #[test]
                fn https_to_http_redirect_strips_authorization_and_cookie() {
                    let target = HttpLandingFixture::spawn();
                    let origin = TlsOriginFixture::spawn_redirect_to(target.url("/landing"));

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .address_family(AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();

                        let response = client
                            .get(&origin.url("/start"))
                            .unwrap()
                            .header(
                                AUTHORIZATION,
                                HeaderValue::from_static("Bearer top-secret-token"),
                            )
                            .header(COOKIE, HeaderValue::from_static("session=secret-cookie"))
                            .header(X_TRACE, HeaderValue::from_static("survive-downgrade"))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "landed");
                    })
                    .unwrap();

                    assert_downgrade_stripped_sensitive_headers(&origin, &target);
                }

                #[test]
                fn unknown_selected_alpn_is_rejected_before_http_bytes() {
                    let peer = UnknownAlpnPeer::spawn();
                    let connector = peer.connector();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .tls(connector)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let error = client
                            .get(&peer.ip_url())
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            error.to_string().contains("custom-proto"),
                            "unexpected unknown-ALPN error: {error}"
                        );
                    })
                    .unwrap();

                    assert_eq!(
                        peer.bytes_read(),
                        0,
                        "client must not send HTTP bytes after negotiating an unknown ALPN"
                    );
                }

                #[test]
                fn prebuilt_rustls_connector_https_get() {
                    let origin = TlsOriginFixture::spawn_h1();
                    let connector = origin.prebuilt_connector(vec![b"http/1.1".to_vec()]);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .tls(connector)
                            .resolve("localhost", origin.addr)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&origin.url("/prebuilt"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "custom ca http1 ok");
                    })
                    .unwrap();

                    assert_eq!(origin.request_count(), 1);
                }

                #[test]
                fn tls_version_constraint_accepts_matching_version() {
                    let origin = TlsOriginFixture::spawn_tls13_only();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .min_tls_version(TlsVersion::Tls1_3)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&origin.ip_url("/tls13"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "tls13 ok");
                    })
                    .unwrap();

                    assert_eq!(origin.request_count(), 1);
                }

                #[test]
                fn tls_version_constraint_rejects_mismatch() {
                    let origin = TlsOriginFixture::spawn_tls13_only();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .max_tls_version(TlsVersion::Tls1_2)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let result = client
                            .get(&origin.ip_url("/mismatch"))
                            .unwrap()
                            .send()
                            .await;
                        assert!(result.is_err(), "TLS version mismatch must fail handshake");
                    })
                    .unwrap();

                    assert_eq!(origin.request_count(), 0);
                }

                #[test]
                fn tls_sni_disabled_completes_handshake() {
                    let origin = TlsOriginFixture::spawn_h1();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .tls_sni(false)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&origin.ip_url("/no-sni"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "custom ca http1 ok");
                    })
                    .unwrap();

                    assert_eq!(origin.request_count(), 1);
                }

                #[test]
                fn danger_accept_invalid_hostnames_allows_mismatched_cert() {
                    let origin = TlsOriginFixture::spawn_wrong_hostname();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .danger_accept_invalid_hostnames(true)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&origin.ip_url("/wrong-host"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "wrong hostname ok");
                    })
                    .unwrap();

                    assert_eq!(origin.request_count(), 1);
                }

                #[test]
                fn mtls_client_identity_authenticates_handshake() {
                    let origin = TlsOriginFixture::spawn_mtls();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .identity(origin.client_identity())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&origin.ip_url("/mtls"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "mtls ok");
                    })
                    .unwrap();

                    assert_eq!(origin.request_count(), 1);
                }

                #[test]
                fn hsts_store_records_https_strict_transport_security() {
                    let origin = TlsOriginFixture::spawn_hsts();

                    $runtime::block_on(async {
                        let hsts = HstsStore::for_runtime();
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .hsts(hsts.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&origin.url("/hsts"))
                            .unwrap()
                            .force_addr(origin.addr)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "hsts ok");
                        assert!(
                            hsts.should_upgrade("localhost"),
                            "HSTS should be recorded from HTTPS Strict-Transport-Security header"
                        );
                    })
                    .unwrap();

                    assert_eq!(origin.request_count(), 1);
                }

                #[test]
                fn https_keepalive_reuses_single_tls_connection() {
                    let origin = TlsOriginFixture::spawn_h1();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .pool_idle_timeout(Duration::from_secs(30))
                            .resolve("localhost", origin.addr)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let url = origin.url("/reuse");

                        for _ in 0..2 {
                            let response = client.get(&url).unwrap().send().await.unwrap();
                            assert_eq!(response.status(), StatusCode::OK);
                            assert_eq!(response.text().await.unwrap(), "custom ca http1 ok");
                        }

                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    })
                    .unwrap();

                    assert_eq!(origin.connection_count(), 1);
                    assert_eq!(origin.request_count(), 2);
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    tls_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    tls_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    tls_contract!(compio, CompioRuntime, CompioClient);
}
