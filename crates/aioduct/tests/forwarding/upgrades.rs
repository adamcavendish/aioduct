mod incoming;

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use aioduct::HttpEngine;
use aioduct::runtime::tokio_rt::TcpConnector;
use aioduct::runtime::{ConnectorSend, TokioRuntime};
use aioduct_test_server::TokioExec;
use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
#[cfg(all(feature = "rustls", feature = "http3"))]
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

#[derive(Clone)]
struct ForbiddenIoConnector {
    attempts: tokio::sync::mpsc::UnboundedSender<SocketAddr>,
}

impl ConnectorSend for ForbiddenIoConnector {
    type Stream = <TcpConnector as ConnectorSend>::Stream;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: aioduct::runtime::TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let _ = self.attempts.send(addr);
        async move {
            lifetime.finish(Ok(()));
            Err(io::Error::other("pre-I/O validation reached the connector"))
        }
    }

    fn connect_bound(
        &self,
        addr: SocketAddr,
        _local: IpAddr,
        lifetime: aioduct::runtime::TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let _ = self.attempts.send(addr);
        async move {
            lifetime.finish(Ok(()));
            Err(io::Error::other("pre-I/O validation reached the connector"))
        }
    }
}

async fn raw_switching_protocols_upstream(response_headers: &'static str) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await.unwrap();
            if read == 0 {
                return;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        stream
            .write_all(
                format!("HTTP/1.1 101 Switching Protocols\r\n{response_headers}\r\n").as_bytes(),
            )
            .await
            .unwrap();
    });
    addr
}

async fn raw_echo_switching_protocols_upstream(
    response_headers: &'static str,
) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await.unwrap();
            if read == 0 {
                return;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        stream
            .write_all(
                format!("HTTP/1.1 101 Switching Protocols\r\n{response_headers}\r\n").as_bytes(),
            )
            .await
            .unwrap();
        loop {
            let read = stream.read(&mut buffer).await.unwrap();
            if read == 0 {
                return;
            }
            stream.write_all(&buffer[..read]).await.unwrap();
        }
    });
    addr
}

#[tokio::test]
async fn forward_h1_upgrade_restores_host_after_connection_option_sanitization() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (request_tx, request_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0);
            request.extend_from_slice(&buffer[..read]);
        }
        request_tx.send(request).unwrap();
        stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
    });

    let request = Request::builder()
        .method(http::Method::GET)
        .uri("/chat")
        .version(http::Version::HTTP_11)
        .header(http::header::HOST, "broker.test")
        .header(http::header::CONNECTION, "upgrade, host")
        .header(http::header::UPGRADE, "websocket")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = HttpEngine::<TokioRuntime, TcpConnector>::new()
        .forward(request)
        .upstream(format!("http://{addr}").parse::<http::Uri>().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);

    let request = String::from_utf8(request_rx.await.unwrap()).unwrap();
    let lower = request.to_ascii_lowercase();
    assert!(
        lower.contains(&format!("\r\nhost: {addr}\r\n")),
        "{request}"
    );
    assert!(lower.contains("\r\nconnection: upgrade\r\n"), "{request}");
    assert!(!lower.contains("connection: upgrade, host"), "{request}");
}

#[tokio::test]
async fn forward_forced_h1_upgrade_rejects_missing_required_headers_before_io() {
    let (attempt_tx, mut attempt_rx) = tokio::sync::mpsc::unbounded_channel();
    let client = HttpEngine::<TokioRuntime, ForbiddenIoConnector>::builder_with_connector(
        ForbiddenIoConnector {
            attempts: attempt_tx,
        },
    )
    .build()
    .unwrap();
    let upstream = "http://127.0.0.1:9".parse::<http::Uri>().unwrap();

    let missing_upgrade = Request::builder()
        .method(http::Method::GET)
        .uri("/upgrade")
        .header(http::header::CONNECTION, "upgrade")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let error = client
        .forward(crate::forwarding::common::valid_forward_request(
            missing_upgrade,
        ))
        .upstream(upstream.clone())
        .upgrade()
        .send()
        .await
        .unwrap_err();
    assert!(matches!(error, aioduct::AioductError::InvalidHeader(_)));

    let missing_connection = Request::builder()
        .method(http::Method::GET)
        .uri("/upgrade")
        .header(http::header::UPGRADE, "websocket")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let error = client
        .forward(crate::forwarding::common::valid_forward_request(
            missing_connection,
        ))
        .upstream(upstream)
        .upgrade()
        .send()
        .await
        .unwrap_err();
    assert!(matches!(error, aioduct::AioductError::InvalidHeader(_)));

    assert!(
        matches!(
            attempt_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ),
        "invalid upgrade metadata reached the upstream connector"
    );
}

#[tokio::test]
async fn forward_h1_upgrade_rejects_hook_created_or_disjoint_offers_before_io() {
    let (attempt_tx, mut attempt_rx) = tokio::sync::mpsc::unbounded_channel();
    let client = HttpEngine::<TokioRuntime, ForbiddenIoConnector>::builder_with_connector(
        ForbiddenIoConnector {
            attempts: attempt_tx,
        },
    )
    .build()
    .unwrap();
    let upstream = "http://127.0.0.1:9".parse::<http::Uri>().unwrap();

    for (downstream_offer, hook_offer) in
        [(None, "websocket"), (Some("websocket"), "upstream-chat")]
    {
        let mut request = Request::builder().method(http::Method::GET).uri("/upgrade");
        if let Some(downstream_offer) = downstream_offer {
            request = request
                .header(http::header::CONNECTION, "upgrade")
                .header(http::header::UPGRADE, downstream_offer);
        }
        let request = request.body(Full::new(Bytes::new())).unwrap();

        let error = client
            .forward(crate::forwarding::common::valid_forward_request(request))
            .upstream(upstream.clone())
            .on_request(move |parts| {
                parts.headers.insert(
                    http::header::CONNECTION,
                    http::HeaderValue::from_static("upgrade"),
                );
                parts.headers.insert(
                    http::header::UPGRADE,
                    http::HeaderValue::from_static(hook_offer),
                );
            })
            .send()
            .await
            .unwrap_err();

        assert!(
            matches!(error, aioduct::AioductError::InvalidHeader(_)),
            "{error}"
        );
    }

    assert!(
        matches!(
            attempt_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ),
        "hook-created or disjoint upgrade metadata reached the upstream connector"
    );
}

#[tokio::test]
async fn forward_h1_upgrade_constrains_an_expanded_hook_offer() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = upstream.accept().await.unwrap();
        let io = aioduct::runtime::tokio_rt::TokioIo::new(stream);
        server_http1::Builder::new()
            .serve_connection(
                io,
                service_fn(|request: Request<hyper::body::Incoming>| async move {
                    let connection = request
                        .headers()
                        .get(http::header::CONNECTION)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default();
                    let upgrade = request
                        .headers()
                        .get_all(http::header::UPGRADE)
                        .iter()
                        .filter_map(|value| value.to_str().ok())
                        .collect::<Vec<_>>()
                        .join(", ");
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                        "{connection}|{upgrade}"
                    )))))
                }),
            )
            .await
            .unwrap();
    });

    let request = Request::builder()
        .method(http::Method::GET)
        .uri("/upgrade")
        .header(http::header::CONNECTION, "upgrade")
        .header(http::header::UPGRADE, "websocket")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = HttpEngine::<TokioRuntime, TcpConnector>::new()
        .forward(crate::forwarding::common::valid_forward_request(request))
        .upstream(
            format!("http://{upstream_addr}")
                .parse::<http::Uri>()
                .unwrap(),
        )
        .on_request(|parts| {
            parts.headers.insert(
                http::header::UPGRADE,
                http::HeaderValue::from_static("websocket, upstream-chat"),
            );
        })
        .send()
        .await
        .unwrap();

    assert_eq!(response.text().await.unwrap(), "upgrade|websocket");
}

#[tokio::test]
async fn forward_h1_upgrade_accepts_and_preserves_multiple_protocol_layers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let addr = raw_echo_switching_protocols_upstream(
        "Connection: Upgrade\r\nUpgrade: transport/1, application/2\r\n",
    )
    .await;
    let request = Request::builder()
        .method(http::Method::GET)
        .uri("/upgrade")
        .header(http::header::CONNECTION, "upgrade")
        .header(http::header::UPGRADE, "transport/1, application/2")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let response = HttpEngine::<TokioRuntime, TcpConnector>::new()
        .forward(crate::forwarding::common::valid_forward_request(request))
        .upstream(format!("http://{addr}").parse::<http::Uri>().unwrap())
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), http::StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        response.headers().get(http::header::UPGRADE).unwrap(),
        "transport/1, application/2"
    );
    let mut upgraded = tokio::time::timeout(Duration::from_secs(2), response.upgrade())
        .await
        .expect("multi-layer upgrade handoff timed out")
        .unwrap();
    upgraded.write_all(b"layered").await.unwrap();
    upgraded.flush().await.unwrap();
    let mut echoed = [0_u8; 7];
    upgraded.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"layered");
}

#[tokio::test]
async fn forward_h1_upgrade_rejects_an_unoffered_protocol_layer() {
    let addr = raw_switching_protocols_upstream(
        "Connection: Upgrade\r\nUpgrade: transport/1, unoffered/2\r\n",
    )
    .await;
    let request = Request::builder()
        .method(http::Method::GET)
        .uri("/upgrade")
        .header(http::header::CONNECTION, "upgrade")
        .header(http::header::UPGRADE, "transport/1, application/2")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let error = HttpEngine::<TokioRuntime, TcpConnector>::new()
        .forward(crate::forwarding::common::valid_forward_request(request))
        .upstream(format!("http://{addr}").parse::<http::Uri>().unwrap())
        .send()
        .await
        .unwrap_err();

    assert!(
        matches!(error, aioduct::AioductError::InvalidHeader(_)),
        "{error}"
    );
    assert!(error.to_string().contains("unoffered/2"), "{error}");
}

#[tokio::test]
async fn forward_rejects_unsolicited_incomplete_and_mismatched_h1_switches() {
    for (request_upgrade, response_headers) in [
        (None, "Connection: Upgrade\r\nUpgrade: websocket\r\n"),
        (Some("websocket"), "Connection: Upgrade\r\nUpgrade: h2c\r\n"),
        (Some("websocket"), "Upgrade: websocket\r\n"),
        (Some("websocket"), "Connection: Upgrade\r\n"),
        (
            Some("websocket"),
            "Connection: Upgrade\r\nUpgrade: websocket, h2c\r\n",
        ),
    ] {
        let addr = raw_switching_protocols_upstream(response_headers).await;
        let mut request = Request::builder().method(http::Method::GET).uri("/upgrade");
        if let Some(upgrade) = request_upgrade {
            request = request
                .header(http::header::CONNECTION, "upgrade")
                .header(http::header::UPGRADE, upgrade);
        }
        let request = request.body(Full::new(Bytes::new())).unwrap();

        let error = HttpEngine::<TokioRuntime, TcpConnector>::new()
            .forward(crate::forwarding::common::valid_forward_request(request))
            .upstream(format!("http://{addr}").parse::<http::Uri>().unwrap())
            .send()
            .await
            .unwrap_err();

        assert!(
            matches!(
                error,
                aioduct::AioductError::InvalidHeader(_) | aioduct::AioductError::HttpProtocol(_)
            ),
            "unexpected error for {response_headers:?}: {error}"
        );
    }
}

#[tokio::test]
async fn forward_validates_switch_against_the_constrained_upstream_offer() {
    let addr =
        raw_switching_protocols_upstream("Connection: Upgrade\r\nUpgrade: upstream-chat\r\n").await;
    let request = Request::builder()
        .method(http::Method::GET)
        .uri("/upgrade")
        .header(http::header::CONNECTION, "upgrade")
        .header(http::header::UPGRADE, "websocket, upstream-chat")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let error = HttpEngine::<TokioRuntime, TcpConnector>::new()
        .forward(crate::forwarding::common::valid_forward_request(request))
        .upstream(format!("http://{addr}").parse::<http::Uri>().unwrap())
        .on_request(|parts| {
            parts.headers.insert(
                http::header::UPGRADE,
                http::HeaderValue::from_static("websocket"),
            );
        })
        .send()
        .await
        .unwrap_err();

    assert!(
        matches!(error, aioduct::AioductError::InvalidHeader(_)),
        "{error}"
    );
    assert!(error.to_string().contains("unoffered"), "{error}");
}

#[tokio::test]
async fn forward_h1_upgrade_preserves_headers() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream.accept().await.unwrap();
        let io = aioduct::runtime::tokio_rt::TokioIo::new(stream);
        server_http1::Builder::new()
            .serve_connection(
                io,
                service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let has_connection = req.headers().contains_key("connection");
                    let has_upgrade = req.headers().contains_key("upgrade");
                    let upgrade_val = req
                        .headers()
                        .get("upgrade")
                        .map(|v| v.to_str().unwrap().to_owned())
                        .unwrap_or_default();
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                        "conn={},upgrade={},val={}",
                        has_connection, has_upgrade, upgrade_val
                    )))))
                }),
            )
            .await
            .unwrap();
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let incoming_req = http::Request::builder()
        .method("GET")
        .uri("/ws")
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(crate::forwarding::common::valid_forward_request(
            incoming_req,
        ))
        .upstream(
            format!("http://127.0.0.1:{}", upstream_addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .send()
        .await
        .unwrap();

    let body = resp.text().await.unwrap();
    assert_eq!(body, "conn=true,upgrade=true,val=websocket");
}

#[tokio::test]
async fn forward_h2c_upgrade_preserves_http2_settings_handshake() {
    let (upstream_addr, _) = aioduct_test_server::h1::h1_server_with(|req| async move {
        let value = |name| {
            req.headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("missing")
                .to_owned()
        };
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
            "{}|{}|{}",
            value("connection"),
            value("upgrade"),
            value("http2-settings")
        )))))
    })
    .await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let request = Request::builder()
        .method(http::Method::GET)
        .uri("/h2c")
        .version(http::Version::HTTP_11)
        .header("connection", "keep-alive, Upgrade, HTTP2-Settings")
        .header("upgrade", "h2c")
        .header("http2-settings", "AAEAAAAA")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let response = client
        .forward(crate::forwarding::common::valid_forward_request(request))
        .upstream(
            format!("http://127.0.0.1:{}", upstream_addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(
        response.text().await.unwrap(),
        "upgrade, http2-settings|h2c|AAEAAAAA"
    );
}

#[cfg(all(feature = "rustls", feature = "http3"))]
#[tokio::test]
async fn forward_h3_to_h2_extended_connect_tunnels_data() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((stream, _)) = upstream.accept().await else {
            return;
        };
        let mut conn = h2::server::Builder::new()
            .enable_connect_protocol()
            .handshake::<_, Bytes>(stream)
            .await
            .unwrap();
        while let Some(Ok((request, mut respond))) = conn.accept().await {
            assert_eq!(request.method(), http::Method::CONNECT);
            assert_eq!(
                request
                    .extensions()
                    .get::<h2::ext::Protocol>()
                    .map(h2::ext::Protocol::as_str),
                Some("websocket")
            );
            tokio::spawn(async move {
                let mut send = respond
                    .send_response(
                        Response::builder()
                            .status(http::StatusCode::OK)
                            .body(())
                            .unwrap(),
                        false,
                    )
                    .unwrap();
                let mut recv = request.into_body();
                while let Some(Ok(chunk)) = recv.data().await {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    if send.send_data(chunk, false).is_err() {
                        break;
                    }
                }
                let _ = send.send_data(Bytes::new(), true);
            });
        }
    });

    let mut request = Request::builder()
        .method(http::Method::CONNECT)
        .uri("https://downstream.test/ws")
        .version(http::Version::HTTP_3)
        .body(Full::new(Bytes::new()))
        .unwrap();
    request
        .extensions_mut()
        .insert(aioduct::Protocol::from_static("websocket"));

    let response = HttpEngine::<TokioRuntime, TcpConnector>::new()
        .forward(request)
        .upstream(
            format!("http://{upstream_addr}")
                .parse::<http::Uri>()
                .unwrap(),
        )
        .h2c()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let mut tunnel = response.upgrade().await.unwrap();
    tunnel.write_all(b"h3-to-h2-echo").await.unwrap();
    tunnel.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    tunnel.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"h3-to-h2-echo");
}

#[tokio::test]
async fn forward_h2_connect_supports_non_200_success_tunnels() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut conn = h2::server::Builder::new()
                    .enable_connect_protocol()
                    .handshake::<_, Bytes>(stream)
                    .await
                    .unwrap();
                while let Some(Ok((request, mut respond))) = conn.accept().await {
                    assert_eq!(request.method(), http::Method::CONNECT);
                    let mut send = respond
                        .send_response(
                            Response::builder()
                                .status(http::StatusCode::CREATED)
                                .body(())
                                .unwrap(),
                            false,
                        )
                        .unwrap();
                    let mut recv = request.into_body();
                    tokio::spawn(async move {
                        while let Some(Ok(chunk)) = recv.data().await {
                            let _ = recv.flow_control().release_capacity(chunk.len());
                            if send.send_data(chunk, false).is_err() {
                                break;
                            }
                        }
                        let _ = send.send_data(Bytes::new(), true);
                    });
                }
            });
        }
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();

    // Ordinary CONNECT returning 201 Created establishes a working tunnel.
    let ordinary = Request::builder()
        .method(http::Method::CONNECT)
        .uri("target.example:443")
        .version(http::Version::HTTP_2)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client
        .forward(ordinary)
        .upstream(
            format!("http://{upstream_addr}")
                .parse::<http::Uri>()
                .unwrap(),
        )
        .h2c()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::CREATED);
    let mut tunnel = response.upgrade().await.unwrap();
    tunnel.write_all(b"ordinary-201").await.unwrap();
    tunnel.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    tunnel.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"ordinary-201");
    drop(tunnel);

    // Extended CONNECT (:protocol: websocket) returning 201 Created also works.
    let mut extended = Request::builder()
        .method(http::Method::CONNECT)
        .uri("http://downstream.test/ws")
        .version(http::Version::HTTP_2)
        .body(Full::new(Bytes::new()))
        .unwrap();
    extended
        .extensions_mut()
        .insert(aioduct::Protocol::from_static("websocket"));
    let response = client
        .forward(extended)
        .upstream(
            format!("http://{upstream_addr}")
                .parse::<http::Uri>()
                .unwrap(),
        )
        .h2c()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::CREATED);
    let mut tunnel = response.upgrade().await.unwrap();
    tunnel.write_all(b"extended-201").await.unwrap();
    tunnel.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    tunnel.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"extended-201");
    drop(tunnel);
}

//= references/rfc/rfc8441.txt#section-3
//# Upon receipt of SETTINGS_ENABLE_CONNECT_PROTOCOL with a value of 1, a
//# client MAY use the Extended CONNECT as defined in this document when
//# creating new streams.
#[tokio::test]
async fn forward_h2_extended_connect_rejected_when_peer_omits_enable_connect_protocol() {
    use hyper::server::conn::http2 as server_http2;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let received_connect = Arc::new(AtomicUsize::new(0));
    let server_connects = received_connect.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream.accept().await else {
                break;
            };
            let io = aioduct::runtime::tokio_rt::TokioIo::new(stream);
            let server_connects = server_connects.clone();
            tokio::spawn(async move {
                // Intentionally omit `.enable_connect_protocol()` so SETTINGS does not opt in.
                let _ = server_http2::Builder::new(TokioExec)
                    .serve_connection(
                        io,
                        service_fn(move |request: Request<hyper::body::Incoming>| {
                            let server_connects = server_connects.clone();
                            async move {
                                if request.method() == http::Method::CONNECT {
                                    server_connects.fetch_add(1, Ordering::SeqCst);
                                }
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                                    b"ok",
                                ))))
                            }
                        }),
                    )
                    .await;
            });
        }
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let mut extended = Request::builder()
        .method(http::Method::CONNECT)
        .uri("http://downstream.test/ws")
        .version(http::Version::HTTP_2)
        .body(Full::new(Bytes::new()))
        .unwrap();
    extended
        .extensions_mut()
        .insert(aioduct::Protocol::from_static("websocket"));

    let error = client
        .forward(extended)
        .upstream(
            format!("http://{upstream_addr}")
                .parse::<http::Uri>()
                .unwrap(),
        )
        .h2c()
        .send()
        .await
        .unwrap_err();
    assert!(
        matches!(error, aioduct::AioductError::Unsupported(ref msg) if msg.contains("SETTINGS_ENABLE_CONNECT_PROTOCOL")),
        "{error:?}"
    );
    assert_eq!(
        received_connect.load(Ordering::SeqCst),
        0,
        "client must not send :protocol before peer advertises SETTINGS_ENABLE_CONNECT_PROTOCOL=1"
    );

    // The healthy HTTP/2 connection remains usable for ordinary requests.
    let follow_up = client
        .get(&format!("http://{upstream_addr}/ok"))
        .unwrap()
        .h2c_prior_knowledge()
        .send()
        .await
        .unwrap();
    assert_eq!(follow_up.status(), http::StatusCode::OK);
    assert_eq!(follow_up.text().await.unwrap(), "ok");
}
