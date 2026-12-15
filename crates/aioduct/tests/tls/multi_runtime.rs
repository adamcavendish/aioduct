use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use aioduct::{AddressFamily, AioductError, RuntimeCompletion};
use aioduct_test_server::TokioExec;
use aioduct_test_server::h1::H1Server;
use aioduct_test_server::tls::{crypto_provider, install_crypto_provider};
use bytes::Bytes;
use http::header::{AUTHORIZATION, COOKIE, HeaderMap, HeaderName, LOCATION};
use http::{Method, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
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
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    request_count: Arc<AtomicUsize>,
    _thread: LoopbackThread,
}

impl TlsOriginFixture {
    fn spawn(
        alpn: Vec<Vec<u8>>,
        responder: impl Fn(&RecordedRequest) -> Response<Full<Bytes>> + Send + Sync + 'static,
    ) -> Self {
        install_crypto_provider();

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
        let leaf_cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let leaf_key_der = PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());

        let mut server_config = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("configured rustls provider does not support the default TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert_der], leaf_key_der)
            .unwrap();
        server_config.alpn_protocols = alpn;
        let acceptor = TlsAcceptor::from(Arc::new(server_config));

        let requests = Arc::new(Mutex::new(Vec::new()));
        let request_count = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::clone(&requests);
        let counter = Arc::clone(&request_count);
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
                    let responder = Arc::clone(&responder);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(stream).await else {
                            return;
                        };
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
            requests,
            request_count,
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

    fn ca_certificate(&self) -> aioduct::tls::Certificate {
        aioduct::tls::Certificate::from_der(self.ca_cert_der.clone())
    }

    fn request_count(&self) -> usize {
        self.request_count.load(Ordering::SeqCst)
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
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
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;
                use http::header::{AUTHORIZATION, COOKIE, HeaderValue};
                use http::{StatusCode, Version};

                use super::super::super::{
                    AddressFamily, HttpLandingFixture, RuntimeCompletion, TlsOriginFixture,
                    X_TRACE, assert_downgrade_stripped_sensitive_headers,
                    assert_untrusted_ca_error,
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
