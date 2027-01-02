use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use std::time::Duration;

use aioduct::body::StreamingBody;
use aioduct::cookie::CookieJar;
use aioduct::hsts::HstsStore;
use aioduct::tls::{
    Certificate, CertificateRevocationList, Identity, RustlsConnector, TlsError, TlsVersion,
};
use aioduct::{
    AddressFamily, AioductError, ConnectionAcquisitionEvent, Interest, Netrc,
    NoopConnectionObservation, Observer, PoolLookupResult, RequestInfo, RequestObservation,
    RetryConfig, RuntimeCompletion,
};
use aioduct_test_server::TokioExec;
use aioduct_test_server::h1::H1Server;
use aioduct_test_server::tls::{crypto_provider, install_crypto_provider};
use bytes::Bytes;
use http::header::{
    AUTHORIZATION, COOKIE, HeaderMap, HeaderName, LOCATION, SET_COOKIE, STRICT_TRANSPORT_SECURITY,
    WWW_AUTHENTICATE,
};
use http::{Method, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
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
        Self::spawn_with(|_index, _req| {
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"landed")))
                .unwrap()
        })
    }

    fn spawn_with(
        responder: impl Fn(usize, &RecordedRequest) -> Response<Full<Bytes>> + Send + Sync + 'static,
    ) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let responder = Arc::new(responder);
        let server = H1Server::spawn(move |req| {
            let recorded = Arc::clone(&recorded);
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
                let index = {
                    let mut guard = recorded.lock().unwrap();
                    let idx = guard.len();
                    guard.push(entry.clone());
                    idx
                };
                Ok(responder(index, &entry))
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

struct PoolLookupRecorder {
    lookups: Arc<Mutex<Vec<PoolLookupResult>>>,
}

impl PoolLookupRecorder {
    fn new() -> (Self, Arc<Mutex<Vec<PoolLookupResult>>>) {
        let lookups = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                lookups: Arc::clone(&lookups),
            },
            lookups,
        )
    }
}

struct PoolLookupAttempt {
    lookups: Arc<Mutex<Vec<PoolLookupResult>>>,
}

impl RequestObservation for PoolLookupAttempt {
    fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
        if let ConnectionAcquisitionEvent::PoolLookup { result, .. } = event {
            self.lookups.lock().unwrap().push(*result);
        }
    }
}

impl Observer for PoolLookupRecorder {
    type Context = ();
    type Observation = PoolLookupAttempt;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(
        &self,
        _info: RequestInfo<'_>,
        _: Option<Self::Context>,
    ) -> (Interest, Self::Observation) {
        (
            Interest::CONNECTION_ACQUISITION,
            PoolLookupAttempt {
                lookups: Arc::clone(&self.lookups),
            },
        )
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

#[derive(Clone, Debug)]
struct CoalescedH2Seen {
    connection: usize,
    host: String,
    body: Bytes,
    status: StatusCode,
}

struct CoalescingH2Fixture {
    addr: SocketAddr,
    ca_cert_der: Vec<u8>,
    seen: Arc<Mutex<Vec<CoalescedH2Seen>>>,
    connection_count: Arc<AtomicUsize>,
    _thread: LoopbackThread,
}

impl CoalescingH2Fixture {
    fn spawn(domains: &[&str], reject_mismatched_sni: bool) -> Self {
        install_crypto_provider();
        let domains: Vec<String> = domains.iter().map(|s| (*s).to_owned()).collect();
        let cert = rcgen::generate_simple_self_signed(domains).unwrap();
        let ca_cert_der = cert.cert.der().to_vec();
        let leaf_cert_der = CertificateDer::from(ca_cert_der.clone());
        let leaf_key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

        let mut server_config = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert_der], leaf_key_der)
            .unwrap();
        server_config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_config));

        let seen = Arc::new(Mutex::new(Vec::new()));
        let connection_count = Arc::new(AtomicUsize::new(0));
        let seen_srv = Arc::clone(&seen);
        let conn_count_srv = Arc::clone(&connection_count);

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
                    let seen_srv = Arc::clone(&seen_srv);
                    let conn_count_srv = Arc::clone(&conn_count_srv);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let conn_id = conn_count_srv.fetch_add(1, Ordering::SeqCst) + 1;
                        let sni = tls_stream
                            .get_ref()
                            .1
                            .server_name()
                            .unwrap_or_default()
                            .to_owned();
                        let io = aioduct_test_server::TokioIo::new(tls_stream);
                        let service = hyper::service::service_fn(
                            move |req: hyper::Request<hyper::body::Incoming>| {
                                let seen_srv = Arc::clone(&seen_srv);
                                let sni = sni.clone();
                                async move {
                                    let (parts, body) = req.into_parts();
                                    let host = parts.uri.host().unwrap_or_default().to_owned();
                                    let body_bytes = body.collect().await.unwrap().to_bytes();
                                    let status = if reject_mismatched_sni && sni != host {
                                        StatusCode::MISDIRECTED_REQUEST
                                    } else {
                                        StatusCode::OK
                                    };
                                    seen_srv.lock().unwrap().push(CoalescedH2Seen {
                                        connection: conn_id,
                                        host: host.clone(),
                                        body: body_bytes.clone(),
                                        status,
                                    });
                                    let reply = if status == StatusCode::MISDIRECTED_REQUEST {
                                        Bytes::from_static(b"misdirected")
                                    } else {
                                        Bytes::from(format!(
                                            "conn={conn_id};host={host};body={}",
                                            String::from_utf8_lossy(&body_bytes)
                                        ))
                                    };
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(status)
                                            .body(Full::new(reply))
                                            .unwrap(),
                                    )
                                }
                            },
                        );
                        let _ = hyper::server::conn::http2::Builder::new(TokioExec)
                            .serve_connection(io, service)
                            .await;
                    });
                }
            });
            addr
        });

        Self {
            addr,
            ca_cert_der,
            seen,
            connection_count,
            _thread: thread,
        }
    }

    fn url(&self, host: &str, path: &str) -> String {
        format!("https://{host}:{}{path}", self.addr.port())
    }

    fn ca_certificate(&self) -> Certificate {
        Certificate::from_der(self.ca_cert_der.clone())
    }

    fn connection_count(&self) -> usize {
        self.connection_count.load(Ordering::SeqCst)
    }

    fn seen(&self) -> Vec<CoalescedH2Seen> {
        self.seen.lock().unwrap().clone()
    }
}

struct PrefixedTcpStream {
    prefix: Bytes,
    inner: TcpStream,
}

impl AsyncRead for PrefixedTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix.split_to(take));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DualRecordedRequest {
    scheme: &'static str,
    method: Method,
    version: Version,
    path: String,
    cookie: Option<String>,
    body: Bytes,
}

/// Single-port loopback peer accepting both plaintext HTTP/1.1 / h2c and TLS HTTPS
/// (or rejecting TLS handshakes in `plaintext_only` mode) to verify RFC 6797 §8.3
/// HSTS upgrades on non-80 ports across retries.
struct DualHttpHttpsFixture {
    addr: SocketAddr,
    ca_cert_der: Vec<u8>,
    seen: Arc<Mutex<Vec<DualRecordedRequest>>>,
    _thread: LoopbackThread,
}

impl DualHttpHttpsFixture {
    fn spawn(
        domain: &str,
        plaintext_only: bool,
        attempt0_started: Option<tokio::sync::oneshot::Sender<()>>,
        release_503: Option<tokio::sync::oneshot::Receiver<()>>,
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

        let mut leaf_params = rcgen::CertificateParams::new(vec![domain.to_owned()]).unwrap();
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let leaf_key_der = PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());

        let mut server_config = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert_der], leaf_key_der)
            .unwrap();
        server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_config));

        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_srv = Arc::clone(&seen);
        let started_slot = Arc::new(Mutex::new(attempt0_started));
        let release_slot = Arc::new(Mutex::new(release_503));

        let (thread, addr) = LoopbackThread::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let (mut stream, _) = match listener.accept().await {
                        Ok(pair) => pair,
                        Err(_) => return,
                    };
                    let _ = stream.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let seen_conn = Arc::clone(&seen_srv);
                    let started_conn = Arc::clone(&started_slot);
                    let release_conn = Arc::clone(&release_slot);

                    tokio::spawn(async move {
                        let mut first = [0u8; 4];
                        let Ok(n1) = stream.read(&mut first[..1]).await else {
                            return;
                        };
                        if n1 == 0 {
                            return;
                        }
                        let is_tls = first[0] == 0x16;
                        if is_tls && plaintext_only {
                            let _ = stream
                                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                                .await;
                            return;
                        }
                        let mut prefix_len = 1usize;
                        if !is_tls && first[0] == b'P' {
                            while prefix_len < 4 {
                                match stream.read(&mut first[prefix_len..4]).await {
                                    Ok(0) => break,
                                    Ok(n) => prefix_len += n,
                                    Err(_) => return,
                                }
                            }
                        }
                        let is_h2c = !is_tls && prefix_len == 4 && &first[..4] == b"PRI ";
                        let prefixed = PrefixedTcpStream {
                            prefix: Bytes::copy_from_slice(&first[..prefix_len]),
                            inner: stream,
                        };

                        let make_service = move |scheme: &'static str| {
                            let seen_req = Arc::clone(&seen_conn);
                            let started_req = Arc::clone(&started_conn);
                            let release_req = Arc::clone(&release_conn);
                            hyper::service::service_fn(
                                move |req: hyper::Request<hyper::body::Incoming>| {
                                    let seen_req = Arc::clone(&seen_req);
                                    let started_req = Arc::clone(&started_req);
                                    let release_req = Arc::clone(&release_req);
                                    async move {
                                        let (parts, body) = req.into_parts();
                                        let body_bytes = body.collect().await.unwrap().to_bytes();
                                        let path = parts.uri.path().to_owned();
                                        seen_req.lock().unwrap().push(DualRecordedRequest {
                                            scheme,
                                            method: parts.method,
                                            version: parts.version,
                                            path: path.clone(),
                                            cookie: header_str(&parts.headers, &COOKIE),
                                            body: body_bytes,
                                        });
                                        let response = match (scheme, path.as_str()) {
                                            ("https", "/learn-hsts") => Response::builder()
                                                .status(StatusCode::OK)
                                                .header(STRICT_TRANSPORT_SECURITY, "max-age=3600")
                                                .header(SET_COOKIE, "sec=1; Secure; Path=/")
                                                .body(Full::new(Bytes::from_static(
                                                    b"hsts-learned",
                                                )))
                                                .unwrap(),
                                            ("http", "/retry") | ("http", "/upload") => {
                                                if let Some(tx) = started_req.lock().unwrap().take()
                                                {
                                                    let _ = tx.send(());
                                                }
                                                let gate = release_req.lock().unwrap().take();
                                                if let Some(rx) = gate {
                                                    let _ = rx.await;
                                                }
                                                Response::builder()
                                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                                    .body(Full::new(Bytes::from_static(
                                                        b"try-again",
                                                    )))
                                                    .unwrap()
                                            }
                                            ("https", "/retry") => Response::builder()
                                                .status(StatusCode::OK)
                                                .body(Full::new(Bytes::from_static(b"https-ok")))
                                                .unwrap(),
                                            _ => Response::builder()
                                                .status(StatusCode::NOT_FOUND)
                                                .body(Full::new(Bytes::from_static(b"not-found")))
                                                .unwrap(),
                                        };
                                        Ok::<_, Infallible>(response)
                                    }
                                },
                            )
                        };

                        if is_tls {
                            let Ok(tls_stream) = acceptor.accept(prefixed).await else {
                                return;
                            };
                            let use_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
                            let io = aioduct_test_server::TokioIo::new(tls_stream);
                            let service = make_service("https");
                            if use_h2 {
                                let _ = hyper::server::conn::http2::Builder::new(TokioExec)
                                    .serve_connection(io, service)
                                    .await;
                            } else {
                                let _ = hyper::server::conn::http1::Builder::new()
                                    .serve_connection(io, service)
                                    .await;
                            }
                        } else if is_h2c {
                            let io = aioduct_test_server::TokioIo::new(prefixed);
                            let _ = hyper::server::conn::http2::Builder::new(TokioExec)
                                .serve_connection(io, make_service("http"))
                                .await;
                        } else {
                            let io = aioduct_test_server::TokioIo::new(prefixed);
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, make_service("http"))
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
            seen,
            _thread: thread,
        }
    }

    fn http_url(&self, host: &str, path: &str) -> String {
        format!("http://{host}:{}{path}", self.addr.port())
    }

    fn https_url(&self, host: &str, path: &str) -> String {
        format!("https://{host}:{}{path}", self.addr.port())
    }

    fn ca_certificate(&self) -> Certificate {
        Certificate::from_der(self.ca_cert_der.clone())
    }

    fn seen(&self) -> Vec<DualRecordedRequest> {
        self.seen.lock().unwrap().clone()
    }
}

struct IpSanCrlTlsFixture {
    addr: SocketAddr,
    ca_cert_der: Vec<u8>,
    revoked_crl_der: Vec<u8>,
    _thread: LoopbackThread,
}

impl IpSanCrlTlsFixture {
    fn spawn(bind_addr: &str, sans: Vec<rcgen::SanType>) -> Option<Self> {
        install_crypto_provider();
        let std_listener = std::net::TcpListener::bind(bind_addr).ok()?;
        std_listener.set_nonblocking(true).unwrap();

        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_cert_der = ca_cert.der().to_vec();
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

        let serial = rcgen::SerialNumber::from(0x7777u64);
        let mut leaf_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        leaf_params.serial_number = Some(serial.clone());
        leaf_params.subject_alt_names = sans;
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let leaf_key_der = PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());

        let now = time::OffsetDateTime::now_utc();
        let crl_params = rcgen::CertificateRevocationListParams {
            this_update: now - time::Duration::hours(1),
            next_update: now + time::Duration::days(30),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![rcgen::RevokedCertParams {
                serial_number: serial,
                revocation_time: now - time::Duration::minutes(5),
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: None,
            }],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        let revoked_crl_der = crl_params.signed_by(&issuer).unwrap().der().to_vec();

        let mut server_config = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert_der], leaf_key_der)
            .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_config));

        let (thread, addr) = LoopbackThread::spawn(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let (stream, _) = match listener.accept().await {
                        Ok(pair) => pair,
                        Err(_) => return,
                    };
                    let _ = stream.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let io = aioduct_test_server::TokioIo::new(tls_stream);
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                io,
                                hyper::service::service_fn(|_req| async {
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .body(Full::new(Bytes::from_static(b"ip-ok")))
                                            .unwrap(),
                                    )
                                }),
                            )
                            .await;
                    });
                }
            });
            addr
        });

        Some(Self {
            addr,
            ca_cert_der,
            revoked_crl_der,
            _thread: thread,
        })
    }

    fn ca_certificate(&self) -> Certificate {
        Certificate::from_der(self.ca_cert_der.clone())
    }

    fn revoked_crl(&self) -> CertificateRevocationList {
        CertificateRevocationList::from_der(self.revoked_crl_der.clone())
    }

    fn url(&self, host: &str) -> String {
        format!("https://{host}:{}/check", self.addr.port())
    }
}

fn assert_tls_certificate_error(err: &AioductError, context: &str) {
    assert!(
        matches!(
            err.inner().unwrap_or(err),
            AioductError::Tls(TlsError::Certificate { .. })
        ),
        "{context}: expected TlsError::Certificate, got {err:?}"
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
                    AddressFamily, CoalescingH2Fixture, CookieJar, DualHttpHttpsFixture,
                    HstsStore, HttpLandingFixture, IpSanCrlTlsFixture, LoopbackThread, Netrc,
                    PoolLookupRecorder, PoolLookupResult, RetryConfig, RuntimeCompletion,
                    StreamingBody, TlsOriginFixture, TlsVersion, UnknownAlpnPeer, WWW_AUTHENTICATE,
                    X_TRACE, assert_downgrade_stripped_sensitive_headers,
                    assert_tls_certificate_error, assert_untrusted_ca_error,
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
                fn https_to_http_loopback_redirect_suppresses_netrc_and_digest_auth() {
                    let target = HttpLandingFixture::spawn_with(|index, _req| {
                        if index == 0 {
                            Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .body(Full::new(Bytes::from_static(b"retry-once")))
                                .unwrap()
                        } else {
                            Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .header(
                                    WWW_AUTHENTICATE,
                                    r#"Digest realm="downgraded@example.com", nonce="trap-n1", qop="auth", algorithm=SHA-256"#,
                                )
                                .body(Full::new(Bytes::from_static(b"downgraded-401")))
                                .unwrap()
                        }
                    });
                    let origin = TlsOriginFixture::spawn_redirect_to(target.url("/downgraded"));
                    let netrc = Netrc::parse(
                        "machine localhost login orig password opass\n\
                         machine 127.0.0.1 login local password lpass\n\
                         default login def password dpass\n",
                    );
                    let password = aioduct_test_support::random_password();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .address_family(AddressFamily::Ipv4Only)
                            .netrc(netrc)
                            .digest_auth("alice", &password)
                            .retry(
                                RetryConfig::default()
                                    .max_retries(2)
                                    .initial_backoff(Duration::ZERO),
                            )
                            .build()
                            .unwrap();

                        let response = client
                            .get(&origin.url("/start"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                        assert_eq!(response.text().await.unwrap(), "downgraded-401");
                    })
                    .unwrap();

                    let origin_reqs = origin.requests();
                    assert_eq!(origin_reqs.len(), 1);
                    assert_eq!(
                        origin_reqs[0].authorization.as_deref(),
                        Some("Basic b3JpZzpvcGFzcw==")
                    );

                    let target_reqs = target.requests();
                    assert_eq!(target_reqs.len(), 2);
                    assert_eq!(target_reqs[0].authorization, None);
                    assert_eq!(target_reqs[1].authorization, None);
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
                fn hsts_trailing_dot_symmetry_and_max_age_zero_eviction() {
                    let origin = TlsOriginFixture::spawn_with_options(
                        vec!["hsts-dot-a.test".into(), "hsts-dot-b.test".into()],
                        vec![b"http/1.1".to_vec()],
                        false,
                        false,
                        |req| match req.path.as_str() {
                            "/set" => Response::builder()
                                .status(StatusCode::OK)
                                .header("strict-transport-security", "max-age=3600")
                                .body(Full::new(Bytes::from_static(b"hsts-set")))
                                .unwrap(),
                            "/clear" => Response::builder()
                                .status(StatusCode::OK)
                                .header("strict-transport-security", "max-age=0")
                                .body(Full::new(Bytes::from_static(b"hsts-clear")))
                                .unwrap(),
                            _ => Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"https-upgraded")))
                                .unwrap(),
                        },
                    );
                    let addr = origin.addr;
                    let port = addr.port();

                    $runtime::block_on(async {
                        let hsts = HstsStore::for_runtime();
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .hsts(hsts.clone())
                            .resolver(
                                move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) },
                            )
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        // Exercise both directions:
                        // - Store without trailing dot -> HTTP request WITH trailing dot upgrades
                        //   and max-age=0 via trailing-dot spelling evicts both.
                        // - Store WITH trailing dot -> HTTP request without trailing dot upgrades
                        //   and max-age=0 via non-trailing-dot spelling evicts both.
                        for (store_host, opposite_host) in [
                            ("hsts-dot-a.test", "hsts-dot-a.test."),
                            ("hsts-dot-b.test.", "hsts-dot-b.test"),
                        ] {
                            let resp = client
                                .get(&format!("https://{store_host}:{port}/set"))
                                .unwrap()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(resp.status(), StatusCode::OK);
                            assert_eq!(resp.text().await.unwrap(), "hsts-set");

                            let upgraded = client
                                .get(&format!("http://{opposite_host}:{port}/check"))
                                .unwrap()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(upgraded.status(), StatusCode::OK);
                            assert_eq!(upgraded.url().scheme_str(), Some("https"));
                            assert_eq!(upgraded.text().await.unwrap(), "https-upgraded");

                            let clear = client
                                .get(&format!("https://{opposite_host}:{port}/clear"))
                                .unwrap()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(clear.status(), StatusCode::OK);
                            assert_eq!(clear.text().await.unwrap(), "hsts-clear");
                            assert!(!hsts.should_upgrade(store_host));
                            assert!(!hsts.should_upgrade(opposite_host));
                        }
                    })
                    .unwrap();

                    assert_eq!(origin.request_count(), 6);
                }

                #[test]
                fn ip_literal_rejects_wrong_ip_san_dns_only_san_and_revoked_crl() {
                    let valid_v4 = IpSanCrlTlsFixture::spawn(
                        "127.0.0.1:0",
                        vec![rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap())],
                    )
                    .expect("127.0.0.1 bind must succeed");
                    let wrong_v4 = IpSanCrlTlsFixture::spawn(
                        "127.0.0.1:0",
                        vec![rcgen::SanType::IpAddress("127.0.0.2".parse().unwrap())],
                    )
                    .expect("127.0.0.1 bind must succeed");
                    let dns_only_v4 = IpSanCrlTlsFixture::spawn(
                        "127.0.0.1:0",
                        vec![
                            rcgen::SanType::DnsName("localhost".try_into().unwrap()),
                            rcgen::SanType::DnsName("127.0.0.1".try_into().unwrap()),
                        ],
                    )
                    .expect("127.0.0.1 bind must succeed");

                    // Optional IPv6 loopback checks when the host supports ::1.
                    let valid_v6 = IpSanCrlTlsFixture::spawn(
                        "[::1]:0",
                        vec![rcgen::SanType::IpAddress("::1".parse().unwrap())],
                    );
                    let wrong_v6 = valid_v6.as_ref().and_then(|_| {
                        IpSanCrlTlsFixture::spawn(
                            "[::1]:0",
                            vec![rcgen::SanType::IpAddress("::2".parse().unwrap())],
                        )
                    });
                    let dns_only_v6 = valid_v6.as_ref().and_then(|_| {
                        IpSanCrlTlsFixture::spawn(
                            "[::1]:0",
                            vec![rcgen::SanType::DnsName("localhost".try_into().unwrap())],
                        )
                    });

                    $runtime::block_on(async {
                        // 1. Valid IPv4 SAN succeeds without CRL, and fails closed when revoked by CRL.
                        let ok_client = Client::builder()
                            .add_root_certificates(&[valid_v4.ca_certificate()])
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let resp = ok_client
                            .get(&valid_v4.url("127.0.0.1"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "ip-ok");

                        let revoked_client = Client::builder()
                            .add_root_certificates(&[valid_v4.ca_certificate()])
                            .add_crls([valid_v4.revoked_crl()])
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let revoked_err = revoked_client
                            .get(&valid_v4.url("127.0.0.1"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert_tls_certificate_error(&revoked_err, "revoked IPv4 leaf CRL");
                        assert!(
                            revoked_err.to_string().to_ascii_lowercase().contains("revok"),
                            "expected revocation detail in error, got: {revoked_err}"
                        );

                        // 2. CA-trusted cert with wrong IPv4 SAN or DNS-only SAN fails verification.
                        for (label, fixture) in
                            [("wrong IPv4 SAN", &wrong_v4), ("DNS-only SAN for IPv4", &dns_only_v4)]
                        {
                            let client = Client::builder()
                                .add_root_certificates(&[fixture.ca_certificate()])
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap();
                            let err = client
                                .get(&fixture.url("127.0.0.1"))
                                .unwrap()
                                .send()
                                .await
                                .unwrap_err();
                            assert_tls_certificate_error(&err, label);
                        }

                        // 3. IPv6 loopback parity when available on the test host.
                        if let (Some(v6_ok), Some(v6_wrong), Some(v6_dns)) =
                            (valid_v6.as_ref(), wrong_v6.as_ref(), dns_only_v6.as_ref())
                        {
                            let ok_v6_client = Client::builder()
                                .add_root_certificates(&[v6_ok.ca_certificate()])
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap();
                            let resp = ok_v6_client
                                .get(&v6_ok.url("[::1]"))
                                .unwrap()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(resp.status(), StatusCode::OK);
                            assert_eq!(resp.text().await.unwrap(), "ip-ok");

                            for (label, fixture) in [
                                ("wrong IPv6 SAN", v6_wrong),
                                ("DNS-only SAN for IPv6", v6_dns),
                            ] {
                                let client = Client::builder()
                                    .add_root_certificates(&[fixture.ca_certificate()])
                                    .timeout(Duration::from_secs(5))
                                    .build()
                                    .unwrap();
                                let err = client
                                    .get(&fixture.url("[::1]"))
                                    .unwrap()
                                    .send()
                                    .await
                                    .unwrap_err();
                                assert_tls_certificate_error(&err, label);
                            }
                        }
                    })
                    .unwrap();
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

                #[test]
                fn http2_connection_coalescing_reuses_san_and_respects_disable() {
                    let origin =
                        CoalescingH2Fixture::spawn(&["coal-a.example", "coal-b.example"], false);
                    let addr = origin.addr;

                    $runtime::block_on(async {
                        let (observer, lookups) = PoolLookupRecorder::new();
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .resolver(
                                move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) },
                            )
                            .observer(observer)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let ra = client
                            .get(&origin.url("coal-a.example", "/first"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(ra.status(), StatusCode::OK);
                        assert_eq!(ra.version(), Version::HTTP_2);
                        assert_eq!(ra.text().await.unwrap(), "conn=1;host=coal-a.example;body=");

                        let rb = client
                            .get(&origin.url("coal-b.example", "/second"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(rb.status(), StatusCode::OK);
                        assert_eq!(rb.version(), Version::HTTP_2);
                        assert_eq!(rb.text().await.unwrap(), "conn=1;host=coal-b.example;body=");

                        assert_eq!(origin.connection_count(), 1);
                        assert_eq!(client.pool_stats().checkout_coalesced_hits, 1);
                        assert!(
                            lookups
                                .lock()
                                .unwrap()
                                .contains(&PoolLookupResult::Coalesced),
                            "observer must record PoolLookupResult::Coalesced"
                        );

                        // Explicit opt-out opens separate connections per origin.
                        let no_coalesce = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .resolver(
                                move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) },
                            )
                            .connection_coalescing(false)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let rc = no_coalesce
                            .get(&origin.url("coal-a.example", "/separate-a"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(rc.text().await.unwrap(), "conn=2;host=coal-a.example;body=");

                        let rd = no_coalesce
                            .get(&origin.url("coal-b.example", "/separate-b"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(rd.text().await.unwrap(), "conn=3;host=coal-b.example;body=");

                        assert_eq!(origin.connection_count(), 3);
                        assert_eq!(no_coalesce.pool_stats().checkout_coalesced_hits, 0);
                    })
                    .unwrap();
                }

                #[test]
                fn http2_coalesced_421_excludes_alias_and_retries_buffered_post() {
                    let origin =
                        CoalescingH2Fixture::spawn(&["coal-a.example", "coal-b.example"], true);
                    let addr = origin.addr;

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .resolver(
                                move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) },
                            )
                            .retry(
                                RetryConfig::default()
                                    .max_retries(2)
                                    .initial_backoff(Duration::ZERO),
                            )
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let warm = client
                            .get(&origin.url("coal-a.example", "/warm"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(warm.status(), StatusCode::OK);
                        assert_eq!(warm.version(), Version::HTTP_2);
                        assert_eq!(
                            warm.text().await.unwrap(),
                            "conn=1;host=coal-a.example;body="
                        );

                        // Buffered POST hits conn 1 via SAN coalescing, receives 421,
                        // and retries cleanly on a dedicated connection for coal-b.example.
                        let post = client
                            .post(&origin.url("coal-b.example", "/upload"))
                            .unwrap()
                            .body("coalesced-post-body")
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(post.status(), StatusCode::OK);
                        assert_eq!(post.version(), Version::HTTP_2);
                        assert_eq!(
                            post.text().await.unwrap(),
                            "conn=2;host=coal-b.example;body=coalesced-post-body"
                        );

                        // Follow-up requests keep coal-b on conn 2 and coal-a on conn 1.
                        let b_again = client
                            .get(&origin.url("coal-b.example", "/after"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(
                            b_again.text().await.unwrap(),
                            "conn=2;host=coal-b.example;body="
                        );

                        let a_again = client
                            .get(&origin.url("coal-a.example", "/still-healthy"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(
                            a_again.text().await.unwrap(),
                            "conn=1;host=coal-a.example;body="
                        );

                        assert_eq!(origin.connection_count(), 2);
                        assert_eq!(client.pool_stats().checkout_coalesced_hits, 1);

                        let wire = origin.seen();
                        assert_eq!(wire.len(), 5, "{wire:?}");
                        assert_eq!(wire[0].connection, 1);
                        assert_eq!(wire[1].connection, 1);
                        assert_eq!(wire[1].host, "coal-b.example");
                        assert_eq!(wire[1].status, StatusCode::MISDIRECTED_REQUEST);
                        assert_eq!(wire[1].body, Bytes::from_static(b"coalesced-post-body"));
                        assert_eq!(wire[2].connection, 2);
                        assert_eq!(wire[2].host, "coal-b.example");
                        assert_eq!(wire[2].status, StatusCode::OK);
                        assert_eq!(wire[2].body, Bytes::from_static(b"coalesced-post-body"));
                        assert_eq!(wire[3].connection, 2);
                        assert_eq!(wire[4].connection, 1);

                        // Without retry configured, 421 is returned directly with its body
                        // while still excluding the alias for subsequent requests.
                        let no_retry = Client::builder()
                            .add_root_certificates(&[origin.ca_certificate()])
                            .resolver(
                                move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) },
                            )
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let ra = no_retry
                            .get(&origin.url("coal-a.example", "/no-retry-warm"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(ra.status(), StatusCode::OK);
                        let _ = ra.bytes().await.unwrap();

                        let rb_421 = no_retry
                            .get(&origin.url("coal-b.example", "/no-retry-421"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(rb_421.status(), StatusCode::MISDIRECTED_REQUEST);
                        assert_eq!(rb_421.text().await.unwrap(), "misdirected");

                        let rb_ok = no_retry
                            .get(&origin.url("coal-b.example", "/no-retry-ok"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(rb_ok.status(), StatusCode::OK);
                        assert_eq!(
                            rb_ok.text().await.unwrap(),
                            "conn=4;host=coal-b.example;body="
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn retry_backoff_learns_hsts_and_upgrades_with_and_without_adaptive_h2c() {
                    const DOMAIN: &str = "hsts-retry.test";
                    for adaptive_h2c in [false, true] {
                        let (started_tx, started_rx) = oneshot::channel();
                        let (release_tx, release_rx) = oneshot::channel();
                        let fixture = DualHttpHttpsFixture::spawn(
                            DOMAIN,
                            false,
                            Some(started_tx),
                            Some(release_rx),
                        );
                        let addr = fixture.addr;
                        let http_url = fixture.http_url(DOMAIN, "/retry");
                        let learn_url = fixture.https_url(DOMAIN, "/learn-hsts");

                        $runtime::block_on(async {
                            let hsts = HstsStore::new();
                            let jar = CookieJar::new();
                            let client = Client::builder()
                                .add_root_certificates(&[fixture.ca_certificate()])
                                .system_hsts(hsts.clone())
                                .cookie_jar(jar)
                                .adaptive_h2c(adaptive_h2c)
                                .resolver(
                                    move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) },
                                )
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap();
                            let learner = client.clone();
                            let hsts_check = hsts.clone();

                            let retry_fut = async {
                                client
                                    .get(&http_url)
                                    .unwrap()
                                    .retry(
                                        RetryConfig::default()
                                            .max_retries(2)
                                            .initial_backoff(Duration::from_millis(5)),
                                    )
                                    .send()
                                    .await
                            };
                            let learn_fut = async move {
                                started_rx.await.unwrap();
                                let resp = learner.get(&learn_url).unwrap().send().await.unwrap();
                                assert_eq!(resp.status(), StatusCode::OK);
                                assert_eq!(resp.text().await.unwrap(), "hsts-learned");
                                assert!(hsts_check.should_upgrade(DOMAIN));
                                let _ = release_tx.send(());
                            };

                            let (result, ()) = futures_util::future::join(retry_fut, learn_fut).await;
                            let resp = result.unwrap();
                            assert_eq!(resp.status(), StatusCode::OK);
                            assert_eq!(resp.url().scheme_str(), Some("https"));
                            assert_eq!(resp.text().await.unwrap(), "https-ok");
                        })
                        .unwrap();

                        let seen = fixture.seen();
                        let http_hits: Vec<_> =
                            seen.iter().filter(|entry| entry.scheme == "http").collect();
                        let https_hits: Vec<_> =
                            seen.iter().filter(|entry| entry.scheme == "https").collect();
                        assert_eq!(
                            http_hits.len(),
                            1,
                            "adaptive_h2c={adaptive_h2c}: retry must not contact cleartext origin again: {seen:?}"
                        );
                        if adaptive_h2c {
                            assert_eq!(http_hits[0].version, Version::HTTP_2);
                        } else {
                            assert_eq!(http_hits[0].version, Version::HTTP_11);
                        }
                        assert_eq!(https_hits.len(), 2, "{seen:?}");
                        let retry_https = https_hits
                            .iter()
                            .find(|entry| entry.path == "/retry")
                            .expect("expected upgraded HTTPS retry");
                        assert_eq!(
                            retry_https.cookie.as_deref(),
                            Some("sec=1"),
                            "upgraded HTTPS retry must carry Secure cookie learned with HSTS"
                        );
                    }
                }

                #[test]
                fn retry_backoff_hsts_fails_closed_on_plaintext_port_and_never_replays_one_shot() {
                    const DOMAIN: &str = "hsts-failclosed.test";

                    // 1. Plaintext-only non-80 port: HSTS preserves the port and TLS fails closed
                    //    without ever downgrading back to cleartext HTTP (RFC 6797 §§8.3-8.4).
                    {
                        let (started_tx, started_rx) = oneshot::channel();
                        let (release_tx, release_rx) = oneshot::channel();
                        let fixture = DualHttpHttpsFixture::spawn(
                            DOMAIN,
                            true,
                            Some(started_tx),
                            Some(release_rx),
                        );
                        let addr = fixture.addr;
                        let http_url = fixture.http_url(DOMAIN, "/retry");

                        $runtime::block_on(async {
                            let hsts = HstsStore::new();
                            let client = Client::builder()
                                .add_root_certificates(&[fixture.ca_certificate()])
                                .system_hsts(hsts.clone())
                                .resolver(
                                    move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) },
                                )
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap();

                            let retry_fut = async {
                                client
                                    .get(&http_url)
                                    .unwrap()
                                    .retry(
                                        RetryConfig::default()
                                            .max_retries(2)
                                            .initial_backoff(Duration::from_millis(5)),
                                    )
                                    .send()
                                    .await
                            };
                            let learn_fut = async move {
                                started_rx.await.unwrap();
                                let mut headers = http::HeaderMap::new();
                                headers.insert(
                                    http::header::STRICT_TRANSPORT_SECURITY,
                                    HeaderValue::from_static("max-age=3600"),
                                );
                                hsts.store_from_response(DOMAIN, &headers);
                                let _ = release_tx.send(());
                            };

                            let (result, ()) = futures_util::future::join(retry_fut, learn_fut).await;
                            let err = result.unwrap_err();
                            assert!(
                                err.is_tls(),
                                "upgraded HTTPS retry to plaintext-only port must fail closed with TLS error, got {err:?}"
                            );
                        })
                        .unwrap();

                        let seen = fixture.seen();
                        assert_eq!(
                            seen.len(),
                            1,
                            "cleartext origin must receive only attempt 0 before HSTS upgrade: {seen:?}"
                        );
                        assert_eq!(seen[0].scheme, "http");
                    }

                    // 2. One-shot streaming POST upload is never silently replayed even when HSTS
                    //    is learned after a retryable 503.
                    {
                        let (started_tx, started_rx) = oneshot::channel();
                        let (release_tx, release_rx) = oneshot::channel();
                        let fixture = DualHttpHttpsFixture::spawn(
                            DOMAIN,
                            false,
                            Some(started_tx),
                            Some(release_rx),
                        );
                        let addr = fixture.addr;
                        let http_url = fixture.http_url(DOMAIN, "/upload");
                        let learn_url = fixture.https_url(DOMAIN, "/learn-hsts");

                        $runtime::block_on(async {
                            let hsts = HstsStore::new();
                            let client = Client::builder()
                                .add_root_certificates(&[fixture.ca_certificate()])
                                .system_hsts(hsts.clone())
                                .resolver(
                                    move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) },
                                )
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap();
                            let learner = client.clone();

                            let upload_fut = async {
                                client
                                    .post(&http_url)
                                    .unwrap()
                                    .body_stream(StreamingBody::new(Full::new(Bytes::from_static(
                                        b"one-shot-payload",
                                    ))))
                                    .retry(
                                        RetryConfig::default()
                                            .max_retries(2)
                                            .initial_backoff(Duration::from_millis(5)),
                                    )
                                    .send()
                                    .await
                            };
                            let learn_fut = async move {
                                started_rx.await.unwrap();
                                let resp = learner.get(&learn_url).unwrap().send().await.unwrap();
                                assert_eq!(resp.status(), StatusCode::OK);
                                let _ = release_tx.send(());
                            };

                            let (result, ()) =
                                futures_util::future::join(upload_fut, learn_fut).await;
                            let resp = result.unwrap();
                            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
                        })
                        .unwrap();

                        let seen = fixture.seen();
                        assert!(
                            !seen.iter().any(|entry| entry.scheme == "https" && entry.path == "/upload"),
                            "one-shot streaming POST must never be replayed over HTTPS: {seen:?}"
                        );
                    }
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

#[cfg(feature = "blocking")]
macro_rules! blocking_hsts_retry_test {
    ($test_name:ident, $client:ident, $blocking:ident) => {
        #[test]
        fn $test_name() {
            const DOMAIN: &str = "hsts-blocking-retry.test";
            for adaptive_h2c in [false, true] {
                let (started_tx, started_rx) = tokio::sync::oneshot::channel();
                let (release_tx, release_rx) = tokio::sync::oneshot::channel();
                let fixture = DualHttpHttpsFixture::spawn(
                    DOMAIN,
                    false,
                    Some(started_tx),
                    Some(release_rx),
                );
                let addr = fixture.addr;
                let ca = fixture.ca_certificate();
                let http_url = fixture.http_url(DOMAIN, "/retry");
                let learn_url = fixture.https_url(DOMAIN, "/learn-hsts");

                let hsts = HstsStore::new();
                let jar = CookieJar::new();
                let main_client = aioduct::$blocking::new(
                    aioduct::$client::builder()
                        .add_root_certificates(std::slice::from_ref(&ca))
                        .system_hsts(hsts.clone())
                        .cookie_jar(jar.clone())
                        .adaptive_h2c(adaptive_h2c)
                        .retry(
                            RetryConfig::default()
                                .max_retries(2)
                                .initial_backoff(Duration::from_millis(5)),
                        )
                        .resolver(move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) })
                        .timeout(Duration::from_secs(5))
                        .build()
                        .unwrap(),
                )
                .unwrap();

                let learner_hsts = hsts.clone();
                let learner_jar = jar.clone();
                let learner_thread = std::thread::spawn(move || {
                    let learner = aioduct::$blocking::new(
                        aioduct::$client::builder()
                            .add_root_certificates(&[ca])
                            .system_hsts(learner_hsts.clone())
                            .cookie_jar(learner_jar)
                            .resolver(
                                move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) },
                            )
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                    started_rx.blocking_recv().unwrap();
                    let resp = learner.get(&learn_url).unwrap().send().unwrap();
                    assert_eq!(resp.status(), StatusCode::OK);
                    assert_eq!(resp.text().unwrap(), "hsts-learned");
                    assert!(learner_hsts.should_upgrade(DOMAIN));
                    let _ = release_tx.send(());
                });

                let resp = main_client.get(&http_url).unwrap().send().unwrap();
                learner_thread.join().unwrap();

                assert_eq!(resp.status(), StatusCode::OK);
                assert_eq!(resp.url().scheme_str(), Some("https"));
                assert_eq!(resp.text().unwrap(), "https-ok");

                let seen = fixture.seen();
                let http_hits: Vec<_> =
                    seen.iter().filter(|entry| entry.scheme == "http").collect();
                let https_hits: Vec<_> =
                    seen.iter().filter(|entry| entry.scheme == "https").collect();
                assert_eq!(
                    http_hits.len(),
                    1,
                    "adaptive_h2c={adaptive_h2c}: blocking retry must not revisit cleartext origin: {seen:?}"
                );
                assert_eq!(https_hits.len(), 2, "{seen:?}");
                let retry_https = https_hits
                    .iter()
                    .find(|entry| entry.path == "/retry")
                    .expect("expected upgraded HTTPS blocking retry");
                assert_eq!(retry_https.cookie.as_deref(), Some("sec=1"));
            }
        }
    };
}

#[cfg(all(feature = "tokio", feature = "blocking"))]
blocking_hsts_retry_test!(
    tokio_blocking_retry_backoff_learns_hsts_and_upgrades,
    TokioClient,
    BlockingTokioClient
);

#[cfg(all(feature = "smol", feature = "blocking"))]
blocking_hsts_retry_test!(
    smol_blocking_retry_backoff_learns_hsts_and_upgrades,
    SmolClient,
    BlockingSmolClient
);

#[cfg(all(feature = "compio", feature = "blocking"))]
blocking_hsts_retry_test!(
    compio_blocking_retry_backoff_learns_hsts_and_upgrades,
    CompioClient,
    BlockingCompioClient
);
