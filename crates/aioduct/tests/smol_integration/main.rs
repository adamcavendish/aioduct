#![cfg(feature = "smol")]

mod connection_deadline;
mod forwarding_upgrades;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use smol::io::{AsyncReadExt, AsyncWriteExt};

use aioduct::runtime::smol_rt::{SmolIo, SmolRuntime, TcpConnector};
use aioduct::{HttpEngineSend, Probe, Validator};

#[test]
fn explicit_h3_without_a_smol_endpoint_returns_unsupported_before_dialing() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    smol::block_on(async {
        let client = aioduct::SmolClient::new();
        let error = client
            .get(&format!("https://{}/", listener.local_addr().unwrap()))
            .unwrap()
            .version(http::Version::HTTP_3)
            .send()
            .await
            .unwrap_err();
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                aioduct::AioductError::Unsupported(_)
            ),
            "{error:?}"
        );
    });
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

async fn hello(_req: Request<hyper::body::Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(Response::new(Full::new(Bytes::from("hello aioduct"))))
}

async fn start_server() -> SocketAddr {
    start_server_with(|req| async { hello(req).await }).await
}

async fn start_server_with<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<hyper::body::Incoming>) -> Fut + Send + Clone + 'static,
    Fut: std::future::Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send,
{
    let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    smol::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let io = SmolIo::new(stream);
            let handler = handler.clone();
            smol::spawn(async move {
                let _ = server_http1::Builder::new()
                    .serve_connection(io, service_fn(handler))
                    .await;
            })
            .detach();
        }
    })
    .detach();

    addr
}

#[test]
fn test_smol_get_request() {
    smol::block_on(async {
        let addr = start_server().await;
        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();

        let resp = client
            .get(&format!("http://{addr}/"))
            .unwrap()
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
        let body = resp.text().await.unwrap();
        assert_eq!(body, "hello aioduct");
    });
}

#[test]
fn test_smol_post_request() {
    smol::block_on(async {
        let addr = start_server().await;
        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();

        let resp = client
            .post(&format!("http://{addr}/"))
            .unwrap()
            .body("request body")
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
    });
}

#[test]
fn test_smol_connection_reuse() {
    smol::block_on(async {
        let addr = start_server().await;
        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();
        let url = format!("http://{addr}/");

        let resp1 = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(resp1.status(), http::StatusCode::OK);
        let _ = resp1.text().await.unwrap();

        let resp2 = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(resp2.status(), http::StatusCode::OK);
        let body = resp2.text().await.unwrap();
        assert_eq!(body, "hello aioduct");
    });
}

#[test]
fn test_smol_redirect_302() {
    smol::block_on(async {
        let final_addr = start_server().await;
        let redirect_addr = start_server_with(move |_req| {
            let target = format!("http://{final_addr}/");
            async move {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(302)
                        .header("location", target)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            }
        })
        .await;

        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();
        let resp = client
            .get(&format!("http://{redirect_addr}/"))
            .unwrap()
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
        let body = resp.text().await.unwrap();
        assert_eq!(body, "hello aioduct");
    });
}

#[test]
fn test_smol_timeout_triggers() {
    smol::block_on(async {
        let addr = start_server_with(|_req| async {
            smol::Timer::after(Duration::from_secs(5)).await;
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("slow"))))
        })
        .await;

        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();
        let result = client
            .get(&format!("http://{addr}/"))
            .unwrap()
            .timeout(Duration::from_millis(50))
            .send()
            .await;

        assert!(result.is_err());
        assert!(result.unwrap_err().is_timeout(), "expected Timeout error");
    });
}

#[test]
fn test_smol_custom_header() {
    smol::block_on(async {
        let addr = start_server_with(|req| async move {
            let custom = req
                .headers()
                .get("x-custom")
                .map(|v| v.to_str().unwrap_or(""))
                .unwrap_or("missing");
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(custom.to_string()))))
        })
        .await;

        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();
        let resp = client
            .get(&format!("http://{addr}/"))
            .unwrap()
            .header_str("x-custom", "smol-value")
            .unwrap()
            .send()
            .await
            .unwrap();

        let body = resp.text().await.unwrap();
        assert_eq!(body, "smol-value");
    });
}

#[derive(Clone)]
struct SmolExec;

impl<F> hyper::rt::Executor<F> for SmolExec
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        smol::spawn(fut).detach();
    }
}

async fn start_h2_server_with<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<hyper::body::Incoming>) -> Fut + Send + Clone + 'static,
    Fut: Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send + 'static,
{
    use hyper::server::conn::http2 as server_http2;

    let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    smol::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let io = SmolIo::new(stream);
            let handler = handler.clone();
            smol::spawn(async move {
                let _ = server_http2::Builder::new(SmolExec)
                    .serve_connection(io, service_fn(handler))
                    .await;
            })
            .detach();
        }
    })
    .detach();

    addr
}

#[test]
fn test_smol_h2_prior_knowledge() {
    smol::block_on(async {
        let addr = start_h2_server_with(|_req| async {
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("h2 smol"))))
        })
        .await;

        let client =
            HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::builder()
                .build()
                .unwrap();

        let resp = client
            .get(&format!("http://{addr}/"))
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "h2 smol");
    });
}

#[test]
fn test_smol_h2_multiple_requests() {
    smol::block_on(async {
        let addr = start_h2_server_with(|_req| async {
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("h2 ok"))))
        })
        .await;

        let client =
            HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::builder()
                .build()
                .unwrap();
        let url = format!("http://{addr}/");

        let resp1 = client
            .get(&url)
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await
            .unwrap();
        assert_eq!(resp1.status(), http::StatusCode::OK);
        assert_eq!(resp1.text().await.unwrap(), "h2 ok");

        let resp2 = client
            .get(&url)
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await
            .unwrap();
        assert_eq!(resp2.status(), http::StatusCode::OK);
        assert_eq!(resp2.text().await.unwrap(), "h2 ok");
    });
}

#[test]
fn test_smol_large_body() {
    smol::block_on(async {
        let addr = start_server_with(|req| async move {
            let body = req.collect().await.unwrap().to_bytes();
            let len = body.len();
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!("{len}")))))
        })
        .await;

        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();
        let payload = "x".repeat(1024 * 1024);
        let resp = client
            .post(&format!("http://{addr}/"))
            .unwrap()
            .body(payload)
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "1048576");
    });
}

#[test]
fn test_smol_h2_large_body() {
    smol::block_on(async {
        let addr = start_h2_server_with(|req| async move {
            let body = req.collect().await.unwrap().to_bytes();
            let len = body.len();
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!("{len}")))))
        })
        .await;

        let client =
            HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::builder()
                .build()
                .unwrap();
        let payload = "x".repeat(1024 * 1024);
        let resp = client
            .post(&format!("http://{addr}/"))
            .unwrap()
            .h2c_prior_knowledge()
            .body(payload)
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "1048576");
    });
}

#[test]
fn test_smol_large_response_body() {
    smol::block_on(async {
        let addr = start_server_with(|_req| async move {
            let body = "y".repeat(512 * 1024);
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
        })
        .await;

        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();
        let resp = client
            .get(&format!("http://{addr}/"))
            .unwrap()
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
        let body = resp.text().await.unwrap();
        assert_eq!(body.len(), 512 * 1024);
    });
}

#[test]
fn test_smol_connection_pool_reuse_after_body_consumed() {
    smol::block_on(async {
        let addr = start_server_with(|_req| async move {
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("pool test"))))
        })
        .await;

        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();
        let url = format!("http://{addr}/");

        for _ in 0..5 {
            let resp = client.get(&url).unwrap().send().await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);
            assert_eq!(resp.text().await.unwrap(), "pool test");
        }
    });
}

#[test]
fn test_smol_head_request() {
    smol::block_on(async {
        let addr = start_server_with(|_req| async move {
            Ok::<_, Infallible>(
                Response::builder()
                    .header("content-length", "1000")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        })
        .await;

        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();
        let resp = client
            .request(http::Method::HEAD, &format!("http://{addr}/"))
            .unwrap()
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-length")
                .unwrap()
                .to_str()
                .unwrap(),
            "1000"
        );
        assert_eq!(resp.text().await.unwrap(), "");
    });
}

#[test]
fn test_smol_multiple_headers_same_name() {
    smol::block_on(async {
        let addr = start_server_with(|req| async move {
            let vals: Vec<&str> = req
                .headers()
                .get_all("x-multi")
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect();
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(vals.join(",")))))
        })
        .await;

        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();
        let mut headers = http::HeaderMap::new();
        headers.append("x-multi", "a".parse().unwrap());
        headers.append("x-multi", "b".parse().unwrap());

        let resp = client
            .get(&format!("http://{addr}/"))
            .unwrap()
            .headers(headers)
            .send()
            .await
            .unwrap();

        let body = resp.text().await.unwrap();
        assert_eq!(body, "a,b");
    });
}

#[test]
fn test_smol_proxy_auth_for_plain_http() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    let auth_seen = Arc::new(AtomicBool::new(false));
    let auth_seen_clone = auth_seen.clone();

    // Build a CONNECT proxy on a background tokio thread
    let (tx, rx) = mpsc::channel();
    let auth = auth_seen_clone;
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            loop {
                let (mut client, _) = listener.accept().await.unwrap();
                let auth = auth.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = client.read(&mut buf).await.unwrap();
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    if !req_str.starts_with("CONNECT") {
                        return;
                    }
                    if req_str.contains("proxy-authorization:")
                        || req_str.contains("Proxy-Authorization:")
                    {
                        auth.store(true, Ordering::SeqCst);
                    }
                    let target = req_str.split_whitespace().nth(1).unwrap_or("");
                    let _ = client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let mut upstream = match tokio::net::TcpStream::connect(target).await {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
    });
    let proxy_addr = rx.recv().unwrap();

    smol::block_on(async {
        let target_addr = start_server().await;

        let client =
            HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::builder()
                .proxy(
                    aioduct::ProxyConfig::http(&format!("http://{proxy_addr}"))
                        .unwrap()
                        .basic_auth("user", "pass"),
                )
                .build()
                .unwrap();

        let resp = client
            .get(&format!("http://{target_addr}/test"))
            .unwrap()
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
        assert!(
            auth_seen.load(Ordering::SeqCst),
            "CONNECT request should include Proxy-Authorization header"
        );
    });
}

#[test]
fn test_smol_redirect_follows() {
    smol::block_on(async {
        let final_addr = start_server().await;

        let redirect_addr = start_server_with(move |_req| {
            let target = format!("http://{final_addr}/");
            async move {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(302)
                        .header("location", target)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            }
        })
        .await;

        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();

        let resp = client
            .get(&format!("http://{redirect_addr}/start"))
            .unwrap()
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "hello aioduct");
    });
}

#[test]
fn test_smol_default_headers() {
    smol::block_on(async {
        let addr = start_server_with(|req| async move {
            let val = req
                .headers()
                .get("x-custom-default")
                .map(|v| v.to_str().unwrap().to_owned())
                .unwrap_or_default();
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(val))))
        })
        .await;

        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::HeaderName::from_static("x-custom-default"),
            http::header::HeaderValue::from_static("smol-default"),
        );
        let client =
            HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::builder()
                .default_headers(headers)
                .build()
                .unwrap();

        let resp = client
            .get(&format!("http://{addr}/"))
            .unwrap()
            .send()
            .await
            .unwrap();

        assert_eq!(resp.text().await.unwrap(), "smol-default");
    });
}

#[test]
fn test_smol_tcp_keepalive_request() {
    smol::block_on(async {
        let addr = start_server().await;
        let client =
            HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::builder()
                .tcp_keepalive(Duration::from_secs(60))
                .tcp_keepalive_interval(Duration::from_secs(10))
                .tcp_keepalive_retries(3)
                .build()
                .unwrap();

        let resp = client
            .get(&format!("http://{addr}/"))
            .unwrap()
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "hello aioduct");
    });
}

// ── Smol TLS integration tests ─────────────────────────────────────
#[cfg(all(feature = "smol", feature = "tokio", feature = "rustls"))]
mod smol_tls_tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::Response;
    use hyper::service::service_fn;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    use aioduct::HttpEngineSend;
    use aioduct::runtime::smol_rt::{SmolRuntime, TcpConnector};

    use aioduct_test_server::tls::{crypto_provider, install_crypto_provider as install_crypto};

    struct CaBundle {
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
        cert_der: CertificateDer<'static>,
    }

    fn generate_ca() -> CaBundle {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let cert = params.self_signed(&key).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        CaBundle {
            params,
            key,
            cert_der,
        }
    }

    fn generate_signed_cert(
        ca: &CaBundle,
        domains: Vec<String>,
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(domains).unwrap();
        let issuer = rcgen::Issuer::from_params(&ca.params, &ca.key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        (cert_der, key_der)
    }

    fn start_tls_h1_server(
        cert_der: CertificateDer<'static>,
        key_der: PrivateKeyDer<'static>,
    ) -> SocketAddr {
        let mut config = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let acceptor = tokio_rustls::TlsAcceptor::from(config);
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tx.send(addr).unwrap();

                loop {
                    let (stream, _) = match listener.accept().await {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let tls_stream = match acceptor.accept(stream).await {
                            Ok(s) => s,
                            Err(_) => return,
                        };
                        let io = aioduct::runtime::tokio_rt::TokioIo::new(tls_stream);
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                io,
                                service_fn(|_req| async {
                                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                        Bytes::from("hello smol tls"),
                                    )))
                                }),
                            )
                            .await;
                    });
                }
            });
        });
        rx.recv().unwrap()
    }

    #[test]
    fn smol_tls_basic_h1_get() {
        install_crypto();
        let ca = generate_ca();
        let (cert, key) = generate_signed_cert(&ca, vec!["localhost".into()]);
        let addr = start_tls_h1_server(cert, key);

        smol::block_on(async {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.add(ca.cert_der.clone()).unwrap();
            let config = rustls::ClientConfig::builder_with_provider(crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let tls_config = aioduct::tls::RustlsConnector::new(Arc::new(config));

            let client = HttpEngineSend::<SmolRuntime, TcpConnector>::builder()
                .tls(tls_config)
                .timeout(std::time::Duration::from_secs(5))
                .resolve("localhost", addr)
                .build()
                .unwrap();

            let resp = client
                .get(&format!("https://localhost:{}/", addr.port()))
                .unwrap()
                .send()
                .await
                .unwrap();

            assert_eq!(resp.status(), 200);
            let body = resp.text().await.unwrap();
            assert_eq!(body, "hello smol tls");
        });
    }

    #[test]
    fn smol_tls_connection_reuse() {
        install_crypto();
        let ca = generate_ca();
        let (cert, key) = generate_signed_cert(&ca, vec!["localhost".into()]);
        let addr = start_tls_h1_server(cert, key);

        smol::block_on(async {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.add(ca.cert_der.clone()).unwrap();
            let config = rustls::ClientConfig::builder_with_provider(crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let tls_config = aioduct::tls::RustlsConnector::new(Arc::new(config));

            let client = HttpEngineSend::<SmolRuntime, TcpConnector>::builder()
                .tls(tls_config)
                .pool_idle_timeout(std::time::Duration::from_secs(30))
                .timeout(std::time::Duration::from_secs(5))
                .resolve("localhost", addr)
                .build()
                .unwrap();

            let url = format!("https://localhost:{}/", addr.port());

            let resp1 = client.get(&url).unwrap().send().await.unwrap();
            assert_eq!(resp1.status(), 200);
            let _ = resp1.text().await.unwrap();

            let resp2 = client.get(&url).unwrap().send().await.unwrap();
            assert_eq!(resp2.status(), 200);
            assert_eq!(resp2.text().await.unwrap(), "hello smol tls");
        });
    }
}

// ── Smol DNS / resolver tests ────────────────────────────────────────

#[test]
fn test_smol_force_addr_skips_dns() {
    smol::block_on(async {
        let addr = start_server().await;
        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();
        let resp = client
            .get(&format!("http://127.0.0.1:{}/", addr.port()))
            .unwrap()
            .force_addr(addr)
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
        let body = resp.text().await.unwrap();
        assert_eq!(body, "hello aioduct");
    });
}

#[test]
fn test_smol_force_addr_with_resolve_all_workflow() {
    smol::block_on(async {
        let addr = start_server().await;
        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();
        let addrs = client.resolve_all("127.0.0.1", addr.port()).await.unwrap();
        let chosen = addrs.into_iter().next().unwrap();

        let resp = client
            .get(&format!("http://127.0.0.1:{}/", addr.port()))
            .unwrap()
            .force_addr(chosen)
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
        let body = resp.text().await.unwrap();
        assert_eq!(body, "hello aioduct");
    });
}

#[test]
fn test_smol_system_resolver_resolves_localhost() {
    smol::block_on(async {
        let addr = start_server().await;
        let client =
            HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::builder()
                .resolver(aioduct::SystemResolver)
                .build()
                .unwrap();

        let resp = client
            .get(&format!("http://127.0.0.1:{}/", addr.port()))
            .unwrap()
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), http::StatusCode::OK);
        let body = resp.text().await.unwrap();
        assert_eq!(body, "hello aioduct");
    });
}

// ── Smol cancellation tests ────────────────────────────────────────────────

#[test]
fn drop_send_future_after_poll_evicts_connection_smol() {
    smol::block_on(async {
        use smol::io::{AsyncReadExt, AsyncWriteExt};

        let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_count2 = accept_count.clone();

        let _server = smol::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let n = accept_count2.fetch_add(1, Ordering::SeqCst);

                smol::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;

                    if n == 0 {
                        let _ = stream.read(&mut [0u8; 1]).await;
                    } else {
                        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                        let _ = stream.write_all(resp).await;
                    }
                })
                .detach();
            }
        });

        let client =
            HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::builder()
                .pool_idle_timeout(Duration::from_secs(60))
                .timeout(Duration::from_millis(200))
                .build()
                .unwrap();

        let url = format!("http://{addr}/");

        let result = client.get(&url).unwrap().send().await;
        assert!(result.is_err());
        assert!(result.unwrap_err().is_timeout());

        smol::Timer::after(Duration::from_millis(100)).await;

        let resp = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(resp.status(), 200);

        let count = accept_count.load(Ordering::SeqCst);
        assert!(
            count >= 2,
            "expected >= 2 accepted connections, got {count}"
        );
    });
}

#[test]
fn drop_body_stream_after_one_chunk_no_hang_smol() {
    smol::block_on(async {
        use smol::io::{AsyncReadExt, AsyncWriteExt};

        let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_count2 = accept_count.clone();

        let _server = smol::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let n = accept_count2.fetch_add(1, Ordering::SeqCst);

                smol::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;

                    if n == 0 {
                        let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwiki\r\n5\r\npedia\r\n";
                        let _ = stream.write_all(resp).await;
                        let _ = stream.read(&mut [0u8; 1]).await;
                    } else {
                        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                        let _ = stream.write_all(resp).await;
                    }
                })
                .detach();
            }
        });

        let client =
            HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::builder()
                .pool_idle_timeout(Duration::from_secs(60))
                .timeout(Duration::from_secs(3))
                .build()
                .unwrap();

        let url = format!("http://{addr}/");

        let resp = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(resp.status(), 200);

        let mut stream = resp.into_bytes_stream();
        let chunk = stream.next().await;
        assert!(chunk.is_some());
        let data = chunk.unwrap().unwrap();
        assert_eq!(&data[..], b"wiki");

        drop(stream);

        let resp2 = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(resp2.status(), 200);
        assert_eq!(resp2.text().await.unwrap(), "ok");

        let count = accept_count.load(Ordering::SeqCst);
        assert!(
            count >= 2,
            "expected >= 2 accepted connections, got {count}"
        );
    });
}

#[cfg(feature = "gzip")]
#[test]
fn smol_chunk_download_decodes_content_encoded_206_gzip() {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    let plain = b"AIODUCT-RANGE-REPRO-".repeat(40);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&plain).unwrap();
    let encoded = Arc::new(encoder.finish().unwrap());
    let encoded_server = encoded.clone();

    smol::block_on(async {
        let addr = start_server_with(move |req| {
            let encoded = encoded_server.clone();
            async move {
                if req.method() == http::Method::HEAD {
                    return Ok::<_, Infallible>(
                        Response::builder()
                            .header("accept-ranges", "bytes")
                            .header("content-length", encoded.len().to_string())
                            .header("etag", "\"v1\"")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    );
                }
                if let Some(range) = req.headers().get("range") {
                    let spec = range.to_str().unwrap().strip_prefix("bytes=").unwrap();
                    let (first, last) = spec.split_once('-').unwrap();
                    let first: usize = first.parse().unwrap();
                    let last: usize = last.parse().unwrap();
                    return Ok(Response::builder()
                        .status(206)
                        .header(
                            "content-range",
                            format!("bytes {first}-{last}/{}", encoded.len()),
                        )
                        .header("content-length", (last - first + 1).to_string())
                        .header("content-encoding", "gzip")
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                        .unwrap());
                }
                Ok(Response::builder()
                    .header("content-length", encoded.len().to_string())
                    .header("content-encoding", "gzip")
                    .body(Full::new(Bytes::copy_from_slice(&encoded)))
                    .unwrap())
            }
        })
        .await;

        let client = HttpEngineSend::<SmolRuntime, aioduct::runtime::smol_rt::TcpConnector>::new();
        let url = format!("http://{addr}/file");

        let result = client
            .chunk_download(&url)
            .chunks(NonZeroUsize::new(2).unwrap())
            .download()
            .await
            .unwrap();
        assert_eq!(result.total_size, plain.len() as u64);
        assert_eq!(result.data.as_ref(), plain.as_slice());

        let raw = client
            .chunk_download(&url)
            .chunks(NonZeroUsize::new(2).unwrap())
            .no_decompression()
            .download()
            .await
            .unwrap();
        assert_eq!(raw.total_size, encoded.len() as u64);
        assert_eq!(raw.data.as_ref(), encoded.as_slice());
    });
}

#[test]
fn smol_chunk_download_head_403_falls_back_to_get() {
    smol::block_on(async {
        let addr = start_server_with(|req| async move {
            if req.method() == http::Method::HEAD {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(403)
                        .body(Full::new(Bytes::from("head not allowed")))
                        .unwrap(),
                )
            } else {
                Ok(Response::builder()
                    .header("content-length", "5")
                    .body(Full::new(Bytes::from("video")))
                    .unwrap())
            }
        })
        .await;

        let client = HttpEngineSend::<SmolRuntime, TcpConnector>::new();
        let result = client
            .chunk_download(&format!("http://{addr}/file"))
            .chunks(NonZeroUsize::new(2).unwrap())
            .download()
            .await
            .unwrap();
        assert_eq!(result.total_size, 5);
        assert_eq!(result.data.as_ref(), b"video");
    });
}

#[test]
fn smol_chunk_download_rejects_mismatched_content_range() {
    const DATA: &[u8] = b"AAAABBBBCCCC";
    smol::block_on(async {
        let addr = start_server_with(|req| async move {
            if req.method() == http::Method::HEAD {
                Ok::<_, Infallible>(
                    Response::builder()
                        .header("accept-ranges", "bytes")
                        .header("content-length", DATA.len().to_string())
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            } else {
                Ok(Response::builder()
                    .status(206)
                    .header("content-range", format!("bytes 0-3/{}", DATA.len()))
                    .header("content-length", "4")
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::from_static(&DATA[0..4])))
                    .unwrap())
            }
        })
        .await;

        let client = HttpEngineSend::<SmolRuntime, TcpConnector>::new();
        let url = format!("http://{addr}/file");
        let err = client
            .chunk_download(&url)
            .chunks(NonZeroUsize::new(3).unwrap())
            .download()
            .await
            .unwrap_err();
        assert_eq!(err.url().map(|u| u.to_string()), Some(url));
        assert!(
            err.to_string().contains("Content-Range mismatch"),
            "expected Content-Range mismatch error, got: {err}"
        );
    });
}

#[test]
fn smol_chunk_download_probe_get_download_into_and_cancellation() {
    let payload = Arc::new(b"SMOL-RANGE-DATA-".repeat(64));
    let payload_srv = payload.clone();
    let head_count = Arc::new(AtomicUsize::new(0));
    let head_srv = head_count.clone();

    smol::block_on(async {
        let addr = start_server_with(move |req| {
            let payload = payload_srv.clone();
            let head_srv = head_srv.clone();
            async move {
                if req.method() == http::Method::HEAD {
                    head_srv.fetch_add(1, Ordering::SeqCst);
                    return Ok::<_, Infallible>(
                        Response::builder()
                            .status(405)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    );
                }
                let spec = req
                    .headers()
                    .get("range")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .strip_prefix("bytes=")
                    .unwrap();
                let (first, last) = spec.split_once('-').unwrap();
                let first: usize = first.parse().unwrap();
                let last: usize = last.parse::<usize>().unwrap().min(payload.len() - 1);
                Ok(Response::builder()
                    .status(206)
                    .header(
                        "content-range",
                        format!("bytes {first}-{last}/{}", payload.len()),
                    )
                    .header("content-length", (last - first + 1).to_string())
                    .header("etag", "\"smol-v1\"")
                    .body(Full::new(Bytes::copy_from_slice(&payload[first..=last])))
                    .unwrap())
            }
        })
        .await;

        let client = HttpEngineSend::<SmolRuntime, TcpConnector>::new();
        let mut out = b"PRE:".to_vec();
        let written = client
            .chunk_download(&format!("http://{addr}/file"))
            .probe(Probe::Get)
            .chunk_bytes(NonZeroU64::new(256).unwrap())
            .concurrency(NonZeroUsize::new(2).unwrap())
            .if_range(Validator::StrongEtag)
            .download_into(&mut out)
            .await
            .unwrap();
        assert_eq!(head_count.load(Ordering::SeqCst), 0);
        assert_eq!(written, payload.len() as u64);
        assert_eq!(&out[..4], b"PRE:");
        assert_eq!(&out[4..], payload.as_slice());

        // Structured cancellation on smol closes in-flight part connections promptly.
        let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cancel_addr = listener.local_addr().unwrap();
        let seen = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let seen_srv = seen.clone();
        let active_srv = active.clone();

        let _accept_task = smol::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen_srv = seen_srv.clone();
                let active_srv = active_srv.clone();
                smol::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let n = stream.read(&mut req_buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    if req.starts_with("HEAD ") {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 12\r\nETag: \"s1\"\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let span = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                        .and_then(|l| l.split_once("bytes="))
                        .map(|(_, s)| s.trim().to_owned())
                        .unwrap();
                    seen_srv.fetch_add(1, Ordering::SeqCst);
                    active_srv.fetch_add(1, Ordering::SeqCst);
                    struct DropCounter(Arc<AtomicUsize>);
                    impl Drop for DropCounter {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    let _guard = DropCounter(active_srv);
                    let headers = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {span}/12\r\nContent-Length: 4\r\nETag: \"s1\"\r\nConnection: close\r\n\r\nA"
                    );
                    if stream.write_all(headers.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut sink = [0u8; 16];
                    let _ = stream.read(&mut sink).await;
                })
                .detach();
            }
        });

        let mut cancel_buf = b"HOLD".to_vec();
        {
            let mut dl = std::pin::pin!(
                client
                    .chunk_download(&format!("http://{cancel_addr}/slow"))
                    .chunks(NonZeroUsize::new(3).unwrap())
                    .download_into(&mut cancel_buf)
            );
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while seen.load(Ordering::SeqCst) < 3 {
                assert!(std::time::Instant::now() < deadline);
                let _ = futures_util::future::select(
                    &mut dl,
                    smol::Timer::after(Duration::from_millis(10)),
                )
                .await;
            }
        }
        assert_eq!(cancel_buf, b"HOLD");

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while active.load(Ordering::SeqCst) > 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "smol in-flight parts leaked after future drop"
            );
            smol::Timer::after(Duration::from_millis(10)).await;
        }
    });
}
