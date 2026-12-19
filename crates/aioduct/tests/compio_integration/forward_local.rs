//! `CompioClient` / `LocalMode`-specific forwarding tests.
//!
//! Runtime-agnostic HTTP/1.1 forwarding contracts (routing, header/trailer
//! sanitization, timeouts, signatures, `Content-Digest`, observers, and
//! upgrades) live in `tests/forwarding/multi_runtime.rs` and
//! `tests/forwarding/multi_runtime_upgrades.rs` so they execute symmetrically
//! across Tokio, smol, and compio.
//!
//! This module retains tests that exercise `LocalMode`-only policy
//! (`ForwardH3Policy::Disabled`), `LocalMode` `execute_single` one-shot multipart
//! stale-pool bypass, `LocalMode` H2C / TLS-ALPN HTTP/2 negotiation, and
//! `LocalMode` CONNECT tunnel teardown (`connect_validation`).

use super::{
    BodyExt, Bytes, CompioClient, Duration, Full, Infallible, MessageSignatureComponent,
    MessageSignatureConfig, Request, Response, SocketAddr, server_http1, service_fn,
    valid_forward_request,
};

mod connect_validation;

fn start_stale_multipart_server_with_tokio()
-> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let connections2 = connections.clone();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tx.send(addr).unwrap();

            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let connection_index =
                    connections2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    if connection_index == 0 {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};

                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf).await;
                        stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nwarm",
                            )
                            .await
                            .unwrap();
                        stream.flush().await.unwrap();
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        let raw = stream.into_std().unwrap();
                        let sock = socket2::SockRef::from(&raw);
                        let _ = sock.set_linger(Some(Duration::from_secs(0)));
                        drop(raw);
                        return;
                    }

                    let io = aioduct_test_server::TokioIo::new(stream);
                    let _ = server_http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(|req: Request<hyper::body::Incoming>| async move {
                                let content_type = req
                                    .headers()
                                    .get(http::header::CONTENT_TYPE)
                                    .and_then(|value| value.to_str().ok())
                                    .unwrap_or_default()
                                    .to_owned();
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let ok = content_type.starts_with("multipart/form-data; boundary=")
                                    && body.windows(b"compio-file-bytes".len()).any(|window| {
                                        window == b"compio-file-bytes"
                                    });
                                let response = if ok {
                                    Response::new(Full::new(Bytes::from_static(b"fresh")))
                                } else {
                                    Response::builder()
                                        .status(http::StatusCode::BAD_REQUEST)
                                        .body(Full::new(Bytes::from_static(b"bad multipart")))
                                        .unwrap()
                                };
                                Ok::<_, Infallible>(response)
                            }),
                        )
                        .await;
                });
            }
        });
    });

    (rx.recv().unwrap(), connections)
}

fn start_h2_options_server_with_tokio() -> SocketAddr {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async move {
            let (addr, _) = aioduct_test_server::h2::h2_server_with(|request| async move {
                let authority = request
                    .uri()
                    .authority()
                    .map(http::uri::Authority::as_str)
                    .unwrap_or("missing");
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                    "method={};version={:?};scheme={};authority={authority};path={}",
                    request.method(),
                    request.version(),
                    request.uri().scheme_str().unwrap_or("missing"),
                    request.uri().path(),
                )))))
            })
            .await;
            tx.send(addr).unwrap();
            std::future::pending::<()>().await;
        });
    });
    rx.recv().unwrap()
}

fn start_h2_trailer_server_with_tokio() -> SocketAddr {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(listener.local_addr().unwrap()).unwrap();
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    tokio::spawn(async move {
                        let io = aioduct_test_server::TokioIo::new(stream);
                        let _ = hyper::server::conn::http2::Builder::new(
                            aioduct_test_server::TokioExec,
                        )
                        .serve_connection(
                            io,
                            service_fn(|_request| async move {
                                let mut trailers = http::HeaderMap::new();
                                trailers.insert("x-result-checksum", "sum".parse().unwrap());
                                let frames = futures_util::stream::iter([
                                    Ok::<_, Infallible>(http_body::Frame::data(
                                        Bytes::from_static(b"data"),
                                    )),
                                    Ok(http_body::Frame::trailers(trailers)),
                                ]);
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .header(http::header::CONTENT_LENGTH, "4")
                                        .header(http::header::TRAILER, "x-result-checksum")
                                        .body(http_body_util::StreamBody::new(frames))
                                        .unwrap(),
                                )
                            }),
                        )
                        .await;
                    });
                }
            });
    });
    rx.recv().unwrap()
}

fn start_h2_bodyless_trailer_server_with_tokio(status: http::StatusCode) -> SocketAddr {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(listener.local_addr().unwrap()).unwrap();
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    tokio::spawn(async move {
                        let io = aioduct_test_server::TokioIo::new(stream);
                        let _ = hyper::server::conn::http2::Builder::new(
                            aioduct_test_server::TokioExec,
                        )
                        .serve_connection(
                            io,
                            service_fn(move |_request| async move {
                                let mut trailers = http::HeaderMap::new();
                                trailers.insert("x-result", "must-reject".parse().unwrap());
                                let frames = futures_util::stream::iter([Ok::<_, Infallible>(
                                    http_body::Frame::<Bytes>::trailers(trailers),
                                )]);
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(status)
                                        .body(http_body_util::StreamBody::new(frames))
                                        .unwrap(),
                                )
                            }),
                        )
                        .await;
                    });
                }
            });
    });
    rx.recv().unwrap()
}

fn start_h2_forbidden_payload_server_with_tokio(status: http::StatusCode) -> SocketAddr {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(listener.local_addr().unwrap()).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let mut connection = h2::server::handshake(stream).await.unwrap();
                let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
                let mut body = respond
                    .send_response(Response::builder().status(status).body(()).unwrap(), false)
                    .unwrap();
                body.send_data(Bytes::from_static(b"forbidden"), true)
                    .unwrap();
                let _ = tokio::time::timeout(Duration::from_secs(1), connection.accept()).await;
            });
    });
    rx.recv().unwrap()
}

#[cfg(feature = "rustls")]
fn start_tls_h2_authority_server_with_tokio() -> (
    SocketAddr,
    rustls::pki_types::CertificateDer<'static>,
    aioduct_test_server::ConnectionCounter,
) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async move {
            let (addr, cert, counter) =
                aioduct_test_server::tls::tls_h2_server_with(|request| async move {
                    let authority = request
                        .uri()
                        .authority()
                        .map(http::uri::Authority::as_str)
                        .unwrap_or("missing");
                    let host = request
                        .headers()
                        .get(http::header::HOST)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("missing");
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                        "authority={authority};host={host}"
                    )))))
                })
                .await;
            tx.send((addr, cert, counter)).unwrap();
            std::future::pending::<()>().await;
        });
    });
    rx.recv().unwrap()
}

#[cfg(feature = "rustls")]
fn start_tls_options_server_with_tokio() -> (
    SocketAddr,
    rustls::pki_types::CertificateDer<'static>,
    aioduct_test_server::ConnectionCounter,
) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                let (addr, cert, counter) = aioduct_test_server::tls::tls_server_with(
                    &[b"h2", b"http/1.1"],
                    |request| async move {
                        let authority = request
                            .uri()
                            .authority()
                            .map(http::uri::Authority::as_str)
                            .unwrap_or("missing");
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                            "version={:?};authority={authority};path={}",
                            request.version(),
                            request.uri().path()
                        )))))
                    },
                )
                .await;
                tx.send((addr, cert, counter)).unwrap();
                std::future::pending::<()>().await;
            });
    });
    rx.recv().unwrap()
}

// ── Forward local: H2C / TLS OPTIONS * and exact-H3 rejection ─────────

#[test]
fn test_compio_forward_h2c_options_asterisk() {
    let upstream_addr = start_h2_options_server_with_tokio();

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let request = http::Request::builder()
            .method(http::Method::OPTIONS)
            .uri("*")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = CompioClient::new()
            .forward(valid_forward_request(request))
            .upstream(
                format!("http://{upstream_addr}")
                    .parse::<http::Uri>()
                    .unwrap(),
            )
            .h2c()
            .send()
            .await
            .unwrap();

        assert_eq!(
            response.text().await.unwrap(),
            // h2's server-side URI cannot retain `:scheme` without an
            // authority. The missing URI authority proves that the literal
            // asterisk-form target did not gain `:authority` while forwarding.
            "method=OPTIONS;version=HTTP/2.0;scheme=missing;authority=missing;path=*"
        );
    });
}

#[cfg(feature = "rustls")]
#[test]
fn test_compio_forward_local_https_options_uses_h1_and_rejects_exact_h2() {
    let (addr, cert, counter) = start_tls_options_server_with_tokio();

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let connector =
            aioduct::tls::RustlsConnector::new(aioduct_test_server::tls::make_client_config(&cert));
        let client: CompioClient = CompioClient::builder()
            .tls(connector)
            .build()
            .unwrap();
        let request = http::Request::builder()
            .method(http::Method::OPTIONS)
            .uri("*")
            .version(http::Version::HTTP_11)
            .header(http::header::HOST, "downstream.test")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = client
            .forward(request)
            .upstream(format!("https://localhost:{}", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.text().await.unwrap(),
            "version=HTTP/1.1;authority=missing;path=*"
        );

        let request = http::Request::builder()
            .method(http::Method::OPTIONS)
            .uri("*")
            .version(http::Version::HTTP_11)
            .header(http::header::HOST, "downstream.test")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let error = client
            .forward(request)
            .upstream(format!("https://localhost:{}", addr.port()))
            .on_request(|parts| parts.version = http::Version::HTTP_2)
            .send()
            .await
            .unwrap_err();
        assert!(
            matches!(error, aioduct::AioductError::Unsupported(ref message) if message.contains("cannot be represented by the HTTP/2 transport")),
            "{error}"
        );
    });

    assert_eq!(counter.requests(), 1);
}

#[test]
fn test_compio_forward_h2c_options_signature_uses_asterisk_semantics() {
    let upstream_addr = start_h2_options_server_with_tokio();
    let bases = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let signer_bases = bases.clone();

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let config = MessageSignatureConfig::new("sig1")
            .unwrap()
            .component(MessageSignatureComponent::target_uri())
            .component(MessageSignatureComponent::request_target());
        let signer = move |base: &[u8]| -> Result<Vec<u8>, aioduct::AioductError> {
            signer_bases
                .lock()
                .unwrap()
                .push(std::str::from_utf8(base).unwrap().to_owned());
            Ok(b"compio-options".to_vec())
        };
        let client = CompioClient::builder()
            .message_signature(config, signer)
            .build()
            .unwrap();
        let request = http::Request::builder()
            .method(http::Method::OPTIONS)
            .uri("*")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = client
            .forward(valid_forward_request(request))
            .upstream(
                format!("http://{upstream_addr}/proxy/base")
                    .parse::<http::Uri>()
                    .unwrap(),
            )
            .h2c()
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), http::StatusCode::OK);
    });

    let bases = bases.lock().unwrap();
    assert_eq!(bases.len(), 1);
    assert!(
        bases[0].contains(&format!(r#""@target-uri": http://{upstream_addr}"#)),
        "{}",
        bases[0]
    );
    assert!(bases[0].contains(r#""@request-target": *"#), "{}", bases[0]);
    assert!(!bases[0].contains("/proxy/base"), "{}", bases[0]);
}

#[test]
fn test_compio_forward_rejects_exact_http3_before_io() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = CompioClient::new();
        let incoming = http::Request::builder()
            .method("GET")
            .uri("/ingress")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let error = client
            .forward(super::valid_forward_request(incoming))
            .upstream(format!("http://{addr}").parse::<http::Uri>().unwrap())
            .on_request(|parts| parts.version = http::Version::HTTP_3)
            .send()
            .await
            .unwrap_err();

        assert!(matches!(error, aioduct::AioductError::Unsupported(_)));
    });

    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

// ── Forward local: one-shot multipart skips stale pooled connection ───

#[test]
fn test_compio_forward_local_non_replayable_multipart_skips_stale_pool() {
    let (upstream_addr, counter) = start_stale_multipart_server_with_tokio();

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = CompioClient::builder()
            .pool_idle_timeout(Duration::from_secs(60))
            .build()
            .unwrap();
        let upstream = format!("http://127.0.0.1:{}", upstream_addr.port());

        let warm = client
            .get(&format!("{upstream}/warm"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(warm.text().await.unwrap(), "warm");
        std::thread::sleep(Duration::from_millis(75));

        let body = Bytes::from_static(
            b"--compioBoundary\r\n\
Content-Disposition: form-data; name=\"file\"; filename=\"upload.bin\"\r\n\
Content-Type: application/octet-stream\r\n\r\n\
compio-file-bytes\r\n\
--compioBoundary--\r\n",
        );
        let incoming = http::Request::builder()
            .method("POST")
            .uri("/upload")
            .header(
                http::header::CONTENT_TYPE,
                "multipart/form-data; boundary=compioBoundary",
            )
            .body(Full::new(body))
            .unwrap();

        let response = client
            .forward(super::valid_forward_request(incoming))
            .upstream(upstream.parse::<http::Uri>().unwrap())
            .send()
            .await
            .expect("a forwarded one-shot body should start on a fresh connection");

        assert_eq!(response.text().await.unwrap(), "fresh");
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            counter.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the forwarded one-shot body must bypass the stale pooled connection"
        );
    });
}

// ── Forward local: TLS-ALPN H2 negotiation & H2C response validation ──

#[cfg(feature = "rustls")]
#[test]
fn test_compio_forward_local_preserve_host_sets_negotiated_h2_authority() {
    const ORIGINAL_AUTHORITY: &str = "local-original.example:8443";
    let (addr, cert, _counter) = start_tls_h2_authority_server_with_tokio();

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let connector =
            aioduct::tls::RustlsConnector::new(aioduct_test_server::tls::make_client_config(&cert));
        let client: CompioClient = CompioClient::builder().tls(connector).build().unwrap();
        let incoming = http::Request::builder()
            .method("GET")
            .uri("/resource")
            .header(http::header::HOST, ORIGINAL_AUTHORITY)
            .body(Full::new(Bytes::new()))
            .unwrap();

        let response = client
            .forward(super::valid_forward_request(incoming))
            .upstream(format!("https://localhost:{}", addr.port()))
            .preserve_host()
            .send()
            .await
            .unwrap();

        assert_eq!(
            response.text().await.unwrap(),
            format!("authority={ORIGINAL_AUTHORITY};host={ORIGINAL_AUTHORITY}")
        );
    });
}

#[cfg(feature = "rustls")]
#[test]
fn test_compio_forward_local_rejects_invalid_te_after_h2_negotiation() {
    let (addr, cert, counter) = start_tls_h2_authority_server_with_tokio();

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let connector =
            aioduct::tls::RustlsConnector::new(aioduct_test_server::tls::make_client_config(&cert));
        let client: CompioClient = CompioClient::builder().tls(connector).build().unwrap();
        let incoming = http::Request::builder()
            .uri("/resource")
            .header(http::header::TE, "gzip")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let error = client
            .forward(super::valid_forward_request(incoming))
            .upstream(format!("https://localhost:{}", addr.port()))
            .send()
            .await
            .unwrap_err();

        assert!(matches!(error, aioduct::AioductError::InvalidHeader(_)));
        assert_eq!(counter.requests(), 0);
    });
}

#[cfg(feature = "rustls")]
#[test]
fn test_compio_forward_local_rejects_invalid_header_value_after_h2_negotiation() {
    let (addr, cert, counter) = start_tls_h2_authority_server_with_tokio();

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let connector =
            aioduct::tls::RustlsConnector::new(aioduct_test_server::tls::make_client_config(&cert));
        let client: CompioClient = CompioClient::builder().tls(connector).build().unwrap();
        let incoming = http::Request::builder()
            .uri("/resource")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let error = client
            .forward(super::valid_forward_request(incoming))
            .upstream(format!("https://localhost:{}", addr.port()))
            .on_request(|parts| {
                parts.headers.insert(
                    "x-invalid",
                    http::HeaderValue::from_bytes(b" leading-space").unwrap(),
                );
            })
            .send()
            .await
            .unwrap_err();

        assert!(
            matches!(error, aioduct::AioductError::InvalidHeader(_)),
            "{error}"
        );
        assert_eq!(counter.requests(), 0);
    });
}

#[cfg(feature = "rustls")]
#[test]
fn test_compio_forward_local_rejects_post_hook_content_length_mismatch() {
    let (addr, cert, counter) = start_tls_h2_authority_server_with_tokio();

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let connector =
            aioduct::tls::RustlsConnector::new(aioduct_test_server::tls::make_client_config(&cert));
        let client: CompioClient = CompioClient::builder().tls(connector).build().unwrap();
        let incoming = http::Request::builder()
            .method(http::Method::POST)
            .uri("/upload")
            .body(Full::new(Bytes::from_static(b"data")))
            .unwrap();

        let error = client
            .forward(super::valid_forward_request(incoming))
            .upstream(format!("https://localhost:{}", addr.port()))
            .on_request(|parts| {
                parts
                    .headers
                    .insert(http::header::CONTENT_LENGTH, "3".parse().unwrap());
            })
            .send()
            .await
            .unwrap_err();

        assert!(
            matches!(error, aioduct::AioductError::InvalidHeader(_)),
            "{error}"
        );
        assert_eq!(counter.requests(), 0);
    });
}

#[test]
fn test_compio_forward_local_translates_h2_trailers_for_http10() {
    let addr = start_h2_trailer_server_with_tokio();

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = CompioClient::new();
        let incoming = http::Request::builder()
            .method(http::Method::GET)
            .uri("/result")
            .version(http::Version::HTTP_10)
            .body(Full::new(Bytes::new()))
            .unwrap();

        let response = client
            .forward(incoming)
            .upstream(format!("http://{addr}"))
            .h2c()
            .send()
            .await
            .unwrap();

        assert_eq!(response.version(), http::Version::HTTP_10);
        assert_eq!(response.headers()[http::header::CONTENT_LENGTH], "4");
        assert!(
            !response
                .headers()
                .contains_key(http::header::TRANSFER_ENCODING)
        );
        assert!(!response.headers().contains_key(http::header::TRAILER));
        let collected = response
            .into_http_response()
            .into_body()
            .collect()
            .await
            .unwrap();
        assert!(collected.trailers().is_none());
        assert_eq!(collected.to_bytes(), Bytes::from_static(b"data"));
    });
}

#[test]
fn test_compio_forward_local_rejects_h2_204_and_304_trailers_before_handoff() {
    for status in [http::StatusCode::NO_CONTENT, http::StatusCode::NOT_MODIFIED] {
        let addr = start_h2_bodyless_trailer_server_with_tokio(status);
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let client = CompioClient::new();
            let incoming = http::Request::builder()
                .method(http::Method::GET)
                .uri("/bodyless-trailers")
                .version(http::Version::HTTP_11)
                .header(http::header::HOST, "downstream.test")
                .body(Full::new(Bytes::new()))
                .unwrap();

            let error = client
                .forward(incoming)
                .upstream(format!("http://{addr}"))
                .h2c()
                .send()
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("must not contain trailers"),
                "unexpected {status} error: {error}"
            );
        });
    }
}

#[test]
fn test_compio_forward_local_rejects_h2_head_and_205_payloads_before_handoff() {
    for (method, status) in [
        (http::Method::HEAD, http::StatusCode::OK),
        (http::Method::GET, http::StatusCode::RESET_CONTENT),
    ] {
        let addr = start_h2_forbidden_payload_server_with_tokio(status);
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let request = http::Request::builder()
                .method(method.clone())
                .uri("/forbidden-payload")
                .version(http::Version::HTTP_11)
                .header(http::header::HOST, "downstream.test")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let error = CompioClient::new()
                .forward(request)
                .upstream(format!("http://{addr}").parse::<http::Uri>().unwrap())
                .h2c()
                .send()
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    aioduct::AioductError::HttpProtocol(_)
                        | aioduct::AioductError::InvalidHeader(_)
                ),
                "unexpected Local {method} {status} error: {error}"
            );
        });
    }
}
