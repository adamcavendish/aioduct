use super::*;
use crate::body::BoxBodySend;

type Core = HttpEngineCore<BoxBodySend>;

#[test]
fn is_stale_io_connection_reset() {
    let err = AioductError::Io(crate::IoError::new(
        std::io::ErrorKind::ConnectionReset,
        "reset by peer",
    ));
    assert!(Core::is_stale_connection_error_pub(&err));
}

#[test]
fn is_stale_io_broken_pipe() {
    let err = AioductError::Io(crate::IoError::new(
        std::io::ErrorKind::BrokenPipe,
        "broken pipe",
    ));
    assert!(Core::is_stale_connection_error_pub(&err));
}

#[test]
fn is_stale_io_connection_aborted() {
    let err = AioductError::Io(crate::IoError::new(
        std::io::ErrorKind::ConnectionAborted,
        "connection aborted",
    ));
    assert!(Core::is_stale_connection_error_pub(&err));
}

#[test]
fn is_stale_io_other_kind_not_stale() {
    let err = AioductError::Io(crate::IoError::new(
        std::io::ErrorKind::TimedOut,
        "timed out",
    ));
    assert!(!Core::is_stale_connection_error_pub(&err));
}

#[test]
fn is_stale_io_permission_denied_not_stale() {
    let err = AioductError::Io(crate::IoError::new(
        std::io::ErrorKind::PermissionDenied,
        "permission denied",
    ));
    assert!(!Core::is_stale_connection_error_pub(&err));
}

#[test]
fn is_stale_timeout_not_stale() {
    let err = AioductError::Timeout;
    assert!(!Core::is_stale_connection_error_pub(&err));
}

#[test]
fn is_stale_connect_timeout_not_stale() {
    let err = AioductError::ConnectTimeout;
    assert!(!Core::is_stale_connection_error_pub(&err));
}

#[test]
fn is_stale_status_not_stale() {
    let err = AioductError::Status(http::StatusCode::NOT_FOUND);
    assert!(!Core::is_stale_connection_error_pub(&err));
}

#[test]
fn is_stale_invalid_url_not_stale() {
    let err = AioductError::InvalidUrl("bad url".into());
    assert!(!Core::is_stale_connection_error_pub(&err));
}

#[test]
fn is_stale_redirect_not_stale() {
    let err = AioductError::Redirect("missing location".into());
    assert!(!Core::is_stale_connection_error_pub(&err));
}

#[test]
fn is_stale_too_many_redirects_not_stale() {
    let err = AioductError::TooManyRedirects(10);
    assert!(!Core::is_stale_connection_error_pub(&err));
}

#[test]
fn is_stale_tls_not_stale() {
    let err = AioductError::Tls(crate::tls::TlsError::Certificate {
        message: "bad cert".to_owned(),
    });
    assert!(!Core::is_stale_connection_error_pub(&err));
}

#[test]
fn is_stale_body_stream_not_stale() {
    let err = AioductError::BodyStream {
        message: "misc error".into(),
    };
    assert!(!Core::is_stale_connection_error_pub(&err));
}

/// A hyper parse error (e.g., malformed response) is not a stale connection error.
/// This exercises the path where a Hyper error is not canceled/closed/incomplete
/// and has no IO source, returning false (dispatch.rs line ~110).
#[cfg(feature = "tokio")]
#[tokio::test]
async fn is_stale_hyper_parse_error_not_stale() {
    use tokio::io::AsyncWriteExt;
    // Create a duplex stream and send garbage HTTP response data
    let (client_io, mut server_io) = tokio::io::duplex(1024);
    let io = crate::runtime::tokio_rt::TokioIo::new(client_io);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("handshake");

    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Send garbage that will cause a parse error
    tokio::spawn(async move {
        server_io.write_all(b"NOT HTTP AT ALL\r\n\r\n").await.ok();
        server_io.shutdown().await.ok();
    });

    let req = http::Request::builder()
        .uri("http://example.com/")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();

    let result = sender.send_request(req).await;
    if let Err(hyper_err) = result {
        let err = AioductError::from(hyper_err);
        // Parse errors should NOT be treated as stale connection errors
        assert!(
            !Core::is_stale_connection_error_pub(&err),
            "hyper parse error should not be considered stale; error: {err:?}"
        );
    }
}

// --- connection_protocol tests ---

#[cfg(feature = "tokio")]
#[tokio::test]
async fn connection_protocol_returns_h1_for_h1_connection() {
    use crate::pool::PooledConnection;
    use crate::runtime::tokio_rt::TokioIo;

    let (client_io, mut server_io) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 1024];
        loop {
            match server_io.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                _ => {}
            }
        }
    });

    let io = TokioIo::new(client_io);
    let (sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let pooled: PooledConnection<BoxBodySend> = PooledConnection::new_h1(sender);
    assert_eq!(pooled.version(), http::Version::HTTP_11,);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn connection_protocol_returns_h2_for_h2_connection() {
    use crate::pool::PooledConnection;
    use crate::runtime::tokio_rt::{TokioIo, TokioRuntime};

    let (client_io, server_io) = tokio::io::duplex(65536);
    tokio::spawn(async move {
        let io = TokioIo::new(server_io);
        let builder =
            hyper::server::conn::http2::Builder::new(crate::runtime::executor::poll_executor::<
                TokioRuntime,
            >());
        let _ = builder
            .serve_connection(
                io,
                hyper::service::service_fn(|_req| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::Empty::<bytes::Bytes>::new(),
                    ))
                }),
            )
            .await;
    });

    let io = TokioIo::new(client_io);
    let (sender, conn) = hyper::client::conn::http2::handshake(
        crate::runtime::executor::poll_executor::<TokioRuntime>(),
        io,
    )
    .await
    .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let pooled: PooledConnection<BoxBodySend> = PooledConnection::new_h2(sender);
    assert_eq!(pooled.version(), http::Version::HTTP_2,);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn checkin_connection_multiplex_clone_skips_pool() {
    use crate::client::HttpEngineSend;
    use crate::pool::{PoolKey, PooledConnection};
    use crate::runtime::tokio_rt::{TcpConnector, TokioIo, TokioRuntime};
    let engine = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .build()
        .unwrap();

    let (client_io, server_io) = tokio::io::duplex(65536);
    tokio::spawn(async move {
        let io = TokioIo::new(server_io);
        let builder =
            hyper::server::conn::http2::Builder::new(crate::runtime::executor::poll_executor::<
                TokioRuntime,
            >());
        let _ = builder
            .serve_connection(
                io,
                hyper::service::service_fn(|_req| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::Empty::<bytes::Bytes>::new(),
                    ))
                }),
            )
            .await;
    });

    let io = TokioIo::new(client_io);
    let (sender, conn) = hyper::client::conn::http2::handshake(
        crate::runtime::executor::poll_executor::<TokioRuntime>(),
        io,
    )
    .await
    .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut pooled = PooledConnection::new_h2(sender);
    pooled.remote_addr = Some(std::net::SocketAddr::from(([127, 0, 0, 1], 443)));

    // Clone for multiplex
    let cloned = pooled.clone_for_multiplex().expect("h2 should clone");
    assert!(cloned.is_multiplex_clone);

    let pool_key = PoolKey::new(http::uri::Scheme::HTTPS, "example.com:443".parse().unwrap());

    // A multiplex clone must not add another physical transport to the pool
    engine.core.checkin_connection(pool_key.clone(), cloned);

    // Pool should be empty since multiplex clones are not checked in
    assert!(engine.core.pool.checkout(&pool_key).is_none());
}

/// A hyper error whose source is an IO error with ConnectionReset is a stale connection error.
/// This exercises the path where a Hyper error has an io::Error source (dispatch.rs lines ~103-107).
#[cfg(feature = "tokio")]
#[tokio::test]
async fn is_stale_hyper_with_io_source_connection_reset() {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// A mock IO stream that returns ConnectionReset on reads.
    struct ResetOnRead;

    impl AsyncRead for ResetOnRead {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "connection reset",
            )))
        }
    }

    impl AsyncWrite for ResetOnRead {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Unpin for ResetOnRead {}

    let io = crate::runtime::tokio_rt::TokioIo::new(ResetOnRead);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("handshake");

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .uri("http://example.com/")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();

    let result = sender.send_request(req).await;
    if let Err(hyper_err) = result {
        let err = AioductError::from(hyper_err);
        // Check that the error IS stale (connection reset wrapped in hyper)
        // OR the hyper error manifests as canceled/closed (implementation detail).
        // Either way, it should be detected as stale.
        assert!(
            Core::is_stale_connection_error_pub(&err),
            "hyper error with IO ConnectionReset source should be stale; error: {err:?}"
        );
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn bytes_sent_uses_content_length_header_for_streaming_body() {
    use crate::pool::PooledConnection;
    use crate::runtime::tokio_rt::TokioIo;

    let (client_io, server_io) = tokio::io::duplex(65536);
    tokio::spawn(async move {
        let io = TokioIo::new(server_io);
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(
                io,
                hyper::service::service_fn(|_req| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::Empty::<bytes::Bytes>::new(),
                    ))
                }),
            )
            .await;
    });

    let io = TokioIo::new(client_io);
    let (sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut pooled = PooledConnection::new_h1(sender);

    let stream_body = futures_util::stream::iter(vec![Ok::<_, crate::error::AioductError>(
        hyper::body::Frame::data(bytes::Bytes::from("hello streaming world")),
    )]);
    let body: BoxBodySend =
        crate::body::box_send_body(http_body_util::StreamBody::new(stream_body));

    assert!(
        http_body::Body::size_hint(&body).exact().is_none(),
        "streaming body should not have exact size hint"
    );

    let request = http::Request::post("/upload")
        .header("content-length", "21")
        .header("host", "example.com")
        .body(body)
        .unwrap();

    let uri: http::Uri = "http://example.com/upload".parse().unwrap();
    let _ = Core::send_on_connection::<crate::mode::SendMode>(&mut pooled, request, uri).await;

    assert_eq!(
        pooled.bytes_sent(),
        21,
        "bytes_sent should use Content-Length header value for streaming bodies"
    );
}

fn empty_response(status: u16, headers: &[(&str, &str)]) -> Response {
    use http_body_util::BodyExt;
    let mut builder = http::Response::builder().status(status);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let body: crate::body::BoxBodySend =
        crate::body::box_send_body(http_body_util::Empty::new().map_err(|never| match never {}));
    let inner = builder
        .body(crate::response::ResponseBody::from_boxed(body))
        .unwrap();
    Response::new(inner, "http://example.com/".parse().unwrap())
}

//= references/rfc/rfc9110.txt#section-15.2.2
//= type=test
//# The 101 (Switching Protocols) status code indicates that the server
//# understands and is willing to comply with the client's request, via
//# the Upgrade header field (Section 7.8), for a change in the
//# application protocol being used on this connection.  The server MUST
//# generate an Upgrade header field in the response that indicates which
//# protocol(s) will be in effect after this response.
#[test]
fn should_skip_checkin_switching_protocols() {
    let resp = empty_response(101, &[]);
    assert!(Core::should_skip_checkin(&resp, &http::Method::GET));
}

//= references/rfc/rfc9110.txt#section-15.5.22
//= type=test
//# The 426 (Upgrade Required) status code indicates that the server
//# refuses to perform the request using the current protocol but might
//# be willing to do so after the client upgrades to a different
//# protocol.  The server MUST send an Upgrade header field in a 426
//# response to indicate the required protocol(s) (Section 7.8).
#[test]
fn should_not_skip_checkin_upgrade_required_426() {
    let resp = empty_response(426, &[("upgrade", "TLS/1.2"), ("connection", "Upgrade")]);
    assert!(!Core::should_skip_checkin(&resp, &http::Method::GET));
}

#[test]
fn should_skip_checkin_connection_close() {
    let resp = empty_response(200, &[("connection", "close")]);
    assert!(Core::should_skip_checkin(&resp, &http::Method::GET));
}

#[test]
fn should_skip_checkin_connection_close_case_insensitive() {
    let resp = empty_response(200, &[("connection", "Close")]);
    assert!(Core::should_skip_checkin(&resp, &http::Method::GET));
}

#[test]
fn should_not_skip_checkin_normal_response() {
    let resp = empty_response(200, &[]);
    assert!(!Core::should_skip_checkin(&resp, &http::Method::GET));
}

#[test]
fn should_not_skip_checkin_keepalive() {
    let resp = empty_response(200, &[("connection", "keep-alive")]);
    assert!(!Core::should_skip_checkin(&resp, &http::Method::GET));
}

#[test]
fn should_skip_checkin_successful_connect() {
    let resp = empty_response(200, &[]);
    assert!(Core::should_skip_checkin(&resp, &http::Method::CONNECT));
}

#[test]
fn should_checkin_successful_h2_connect() {
    let mut resp = empty_response(200, &[]);
    resp.set_version(http::Version::HTTP_2);
    assert!(!Core::should_skip_checkin(&resp, &http::Method::CONNECT));
}

#[test]
fn recovered_request_recomputes_automatic_host_for_its_protocol() {
    use http_body_util::Full;

    let uri: Uri = "https://example.com:8443/path".parse().unwrap();
    let mut request = http::Request::builder()
        .uri("/path")
        .body(Full::new(bytes::Bytes::new()))
        .unwrap();
    let automatic_host = prepare_automatic_host(&mut request, &uri, true).unwrap();
    assert_eq!(automatic_host, AutomaticHost::Synthesized);
    assert_eq!(request.headers()["host"], "example.com:8443");
    assert!(
        request.extensions().is_empty(),
        "synthesizing an H1 Host header must not allocate request Extensions"
    );

    // Stripping the synthesized Host on recovery ensures both the recovered
    // request and any subsequent replay omit the H1-only Host on H2/H3.
    strip_automatic_host(&mut request, &uri, automatic_host);
    let head = crate::client::request_replay::ReplayableRequestHead::capture(&request);
    let mut replay = head.into_request(Full::new(bytes::Bytes::new()));
    assert_eq!(
        prepare_automatic_host(&mut request, &uri, false).unwrap(),
        AutomaticHost::None
    );
    assert_eq!(
        prepare_automatic_host(&mut replay, &uri, false).unwrap(),
        AutomaticHost::None
    );
    assert!(!request.headers().contains_key("host"));
    assert!(!replay.headers().contains_key("host"));

    // A subsequent H1 attempt must synthesize Host again.
    assert_eq!(
        prepare_automatic_host(&mut replay, &uri, true).unwrap(),
        AutomaticHost::Synthesized
    );
    assert_eq!(replay.headers()["host"], "example.com:8443");
}

#[test]
fn automatic_host_cleanup_preserves_a_replaced_field() {
    let uri: Uri = "https://example.com/".parse().unwrap();
    let mut request = http::Request::new(());
    let automatic_host = prepare_automatic_host(&mut request, &uri, true).unwrap();
    assert_eq!(automatic_host, AutomaticHost::Synthesized);
    request
        .headers_mut()
        .insert("host", "explicit.test".parse().unwrap());
    strip_automatic_host(&mut request, &uri, automatic_host);
    assert_eq!(request.headers()["host"], "explicit.test");
}

//= references/rfc/rfc9113.txt#section-8.3.1
//= type=test
//# Clients MUST NOT generate a request with a Host header field that
//# differs from the ":authority" pseudo-header field.
#[test]
fn h2_request_target_validates_authority_and_host_consistency() {
    let full_uri: Uri = "https://example.com/resource".parse().unwrap();

    // Absent Host is valid (authority conveyed via :authority).
    let mut no_host = http::Request::builder().uri("/resource").body(()).unwrap();
    prepare_h2_or_h3_request_target(&mut no_host, &full_uri, http::Version::HTTP_2).unwrap();

    // Equivalent Host (case + default port) is accepted.
    let mut matching_host = http::Request::builder()
        .uri("/resource")
        .header(http::header::HOST, "EXAMPLE.COM:443")
        .body(())
        .unwrap();
    prepare_h2_or_h3_request_target(&mut matching_host, &full_uri, http::Version::HTTP_2).unwrap();

    // Differing Host is rejected.
    let mut mismatched = http::Request::builder()
        .uri("/resource")
        .header(http::header::HOST, "other.example")
        .body(())
        .unwrap();
    let err = prepare_h2_or_h3_request_target(&mut mismatched, &full_uri, http::Version::HTTP_2)
        .unwrap_err();
    assert!(
        matches!(err, AioductError::InvalidHeader(ref msg) if msg.contains("authority and Host")),
        "{err:?}"
    );

    // Empty Host alongside :authority is rejected.
    let mut empty_host = http::Request::builder()
        .uri("/resource")
        .header(http::header::HOST, "")
        .body(())
        .unwrap();
    assert!(
        prepare_h2_or_h3_request_target(&mut empty_host, &full_uri, http::Version::HTTP_2).is_err()
    );

    // Duplicate Host headers are rejected.
    let mut dup_host = http::Request::builder()
        .uri("/resource")
        .header(http::header::HOST, "example.com")
        .header(http::header::HOST, "example.com")
        .body(())
        .unwrap();
    assert!(
        prepare_h2_or_h3_request_target(&mut dup_host, &full_uri, http::Version::HTTP_2).is_err()
    );
}

//= references/rfc/rfc9113.txt#section-8.3.1
//= type=test
//# ":authority" MUST NOT include the deprecated userinfo subcomponent
//# for "http" or "https" schemed URIs.
#[test]
fn h2_request_target_rejects_userinfo_in_authority() {
    for raw in [
        "http://user:pass@example.com/resource",
        "https://user@example.com/resource",
    ] {
        let full_uri: Uri = raw.parse().unwrap();
        let mut req = http::Request::builder()
            .uri(full_uri.clone())
            .body(())
            .unwrap();
        let err = prepare_h2_or_h3_request_target(&mut req, &full_uri, http::Version::HTTP_2)
            .unwrap_err();
        assert!(
            matches!(err, AioductError::InvalidUrl(ref msg) if msg.contains("userinfo")),
            "{raw}: {err:?}"
        );
    }
}

//= references/rfc/rfc9110.txt#section-9.3.6
//= type=test
//# CONNECT uses a special form of request target, unique to this method,
//# consisting of only the host and port number of the tunnel
//# destination, separated by a colon.  There is no default port; a
//# client MUST send the port number even if the CONNECT request is based
//# on a URI reference that contains an authority component with an
//# elided port (Section 4.1).
#[test]
fn h1_connect_target_uses_authority_form_with_required_port_and_rejects_extended_connect() {
    for (full_uri, expected) in [
        ("http://example.com/", "example.com:80"),
        ("https://example.com/ignored", "example.com:443"),
        ("https://example.com:8443/", "example.com:8443"),
        ("https://[2001:db8::1]/", "[2001:db8::1]:443"),
    ] {
        let full_uri: Uri = full_uri.parse().unwrap();
        let mut req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("/")
            .body(())
            .unwrap();
        prepare_h1_request_target(&mut req, &full_uri).unwrap();
        assert_eq!(req.uri(), expected);
        assert!(req.uri().scheme().is_none());
        assert!(req.uri().path_and_query().is_none());
    }

    // Authority-form target without an explicit port must be rejected.
    let no_port = Uri::builder().authority("example.com").build().unwrap();
    let mut missing_port = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(no_port.clone())
        .body(())
        .unwrap();
    assert!(matches!(
        prepare_h1_request_target(&mut missing_port, &no_port),
        Err(AioductError::InvalidUrl(_))
    ));

    // Extended CONNECT (:protocol) is rejected on HTTP/1.1.
    let full_uri: Uri = "https://example.com/ws".parse().unwrap();
    let mut extended = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(full_uri.clone())
        .body(())
        .unwrap();
    extended
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    assert!(matches!(
        prepare_h1_request_target(&mut extended, &full_uri),
        Err(AioductError::Unsupported(_))
    ));
}

//= references/rfc/rfc9113.txt#section-8.5
//= type=test
//# *  The ":method" pseudo-header field is set to CONNECT.
//#
//# *  The ":scheme" and ":path" pseudo-header fields MUST be omitted.
//#
//# *  The ":authority" pseudo-header field contains the host and port to
//#    connect to (equivalent to the authority-form of the request-target
//#    of CONNECT requests; see Section 3.2.3 of [HTTP/1.1]).
//
//= references/rfc/rfc9113.txt#section-8.5
//= type=test
//# A CONNECT request that does not conform to these restrictions is
//# malformed (Section 8.1.1).
#[test]
fn h2_connect_target_omits_scheme_and_path_and_includes_port() {
    for (full_uri, expected) in [
        ("https://example.com/path", "example.com:443"),
        ("http://example.com/path", "example.com:80"),
        ("https://[::1]/", "[::1]:443"),
        ("https://example.com:8443/path", "example.com:8443"),
    ] {
        let full_uri: Uri = full_uri.parse().unwrap();
        let mut req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("/path")
            .body(())
            .unwrap();
        prepare_h2_or_h3_request_target(&mut req, &full_uri, http::Version::HTTP_2).unwrap();
        assert!(req.uri().scheme().is_none());
        assert!(req.uri().path_and_query().is_none());
        assert_eq!(req.uri().authority().unwrap().as_str(), expected);
    }

    let missing_port = Uri::builder().authority("example.com").build().unwrap();
    let mut req = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(missing_port.clone())
        .body(())
        .unwrap();
    assert!(matches!(
        prepare_h2_or_h3_request_target(&mut req, &missing_port, http::Version::HTTP_2),
        Err(AioductError::InvalidUrl(_))
    ));
}

//= references/rfc/rfc8441.txt#section-4
//= type=test
//# o  A new pseudo-header field :protocol MAY be included on request
//#    HEADERS indicating the desired protocol to be spoken on the tunnel
//#    created by CONNECT.  The pseudo-header field is single valued and
//#    contains a value from the "Hypertext Transfer Protocol (HTTP)
//#    Upgrade Token Registry" located at
//#    <https://www.iana.org/assignments/http-upgrade-tokens/>
//
//= references/rfc/rfc8441.txt#section-4
//= type=test
//# o  On requests that contain the :protocol pseudo-header field, the
//#    :scheme and :path pseudo-header fields of the target URI (see
//#    Section 5) MUST also be included.
#[test]
fn h2_extended_connect_retains_scheme_and_path_and_validates_protocol() {
    let full_uri: Uri = "https://example.com/chat".parse().unwrap();
    let mut valid = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(full_uri.clone())
        .body(())
        .unwrap();
    valid
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    prepare_h2_or_h3_request_target(&mut valid, &full_uri, http::Version::HTTP_2).unwrap();
    assert_eq!(valid.uri().scheme_str(), Some("https"));
    assert_eq!(valid.uri().authority().unwrap().as_str(), "example.com");
    assert_eq!(valid.uri().path(), "/chat");

    // Authority-form target omits :scheme and :path -> must be rejected.
    let authority_only = Uri::builder().authority("example.com:443").build().unwrap();
    let mut missing_scheme_and_path = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(authority_only)
        .body(())
        .unwrap();
    missing_scheme_and_path
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    assert!(matches!(
        prepare_h2_or_h3_request_target(
            &mut missing_scheme_and_path,
            &full_uri,
            http::Version::HTTP_2,
        ),
        Err(AioductError::InvalidUrl(_))
    ));

    // Empty-path URI (`https://example.com?q=1`) lacks a valid `:path` -> must be rejected.
    let empty_path: Uri = "https://example.com?q=1".parse().unwrap();
    let mut missing_path = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(empty_path.clone())
        .body(())
        .unwrap();
    missing_path
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    assert!(matches!(
        prepare_h2_or_h3_request_target(&mut missing_path, &empty_path, http::Version::HTTP_2),
        Err(AioductError::InvalidUrl(_))
    ));

    // Invalid :protocol token -> must be rejected.
    for invalid_protocol in ["", "two words"] {
        let mut bad_proto = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(full_uri.clone())
            .body(())
            .unwrap();
        bad_proto
            .extensions_mut()
            .insert(hyper::ext::Protocol::from_static(invalid_protocol));
        assert!(matches!(
            prepare_h2_or_h3_request_target(&mut bad_proto, &full_uri, http::Version::HTTP_2),
            Err(AioductError::InvalidHeader(_))
        ));
    }

    // HTTP/3 extended CONNECT is rejected.
    let mut h3_req = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(full_uri.clone())
        .body(())
        .unwrap();
    h3_req
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    assert!(matches!(
        prepare_h2_or_h3_request_target(&mut h3_req, &full_uri, http::Version::HTTP_3),
        Err(AioductError::Unsupported(_))
    ));
}

mod observer_helpers {
    use std::any::Any;
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    use futures_util::FutureExt;
    use http::{Method, Uri};

    use crate::body::BoxBodySend;
    use crate::error::AioductError;
    use crate::observer::{
        AttemptEvent, AttemptObserver, ConnectionAcquisitionEvent, Interest,
        NoopConnectionObservation, Observer, RequestInfo, RequestObservation,
        RequestObservationHandle,
    };
    use crate::pool::{H2Body, PooledConnection};

    use super::{
        ConnectionSource, ReplayReason, observe_connection_acquired, observe_pool_lookup_result,
        observe_pool_lookup_start, observe_transport_retry,
    };

    struct NullIo;

    impl hyper::rt::Read for NullIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl hyper::rt::Write for NullIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Clone, Copy)]
    struct NoopExecutor;

    impl<F: Future + 'static> hyper::rt::Executor<F> for NoopExecutor {
        fn execute(&self, _fut: F) {}
    }

    fn sync_h1_conn() -> (PooledConnection<BoxBodySend>, Box<dyn Any>) {
        let (sender, driver) = hyper::client::conn::http1::handshake::<_, BoxBodySend>(NullIo)
            .now_or_never()
            .expect("http1 handshake resolves immediately")
            .expect("http1 handshake succeeds");
        (PooledConnection::new_h1(sender), Box::new(driver))
    }

    fn sync_h2_conn() -> (PooledConnection<BoxBodySend>, Box<dyn Any>) {
        let (sender, driver) = hyper::client::conn::http2::handshake::<_, _, H2Body<BoxBodySend>>(
            NoopExecutor,
            NullIo,
        )
        .now_or_never()
        .expect("http2 handshake resolves immediately")
        .expect("http2 handshake succeeds");
        (PooledConnection::new_h2(sender), Box::new(driver))
    }

    struct LifecycleRecorder {
        interest: Interest,
        events: Arc<Mutex<Vec<String>>>,
    }

    struct LifecycleObservation(Arc<Mutex<Vec<String>>>);

    impl Observer for LifecycleRecorder {
        type Context = ();
        type Observation = LifecycleObservation;
        type ConnectionObservation = NoopConnectionObservation;

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::EMPTY, NoopConnectionObservation)
        }

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
            (self.interest, LifecycleObservation(self.events.clone()))
        }
    }

    impl RequestObservation for LifecycleObservation {
        fn on_attempt(&self, event: &AttemptEvent<'_>) {
            let entry = match event {
                AttemptEvent::Failed { attempt, .. } => format!("failed:{attempt}"),
                AttemptEvent::RetryScheduled {
                    attempt,
                    next_attempt,
                    reason,
                    ..
                } => format!("retry:{attempt}->{next_attempt}:{reason:?}"),
                _ => return,
            };
            self.0.lock().unwrap().push(entry);
        }

        fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
            let entry = match event {
                ConnectionAcquisitionEvent::PhaseStarted { phase, .. } => {
                    format!("start:{phase:?}")
                }
                ConnectionAcquisitionEvent::PhaseCompleted { phase, .. } => {
                    format!("complete:{phase:?}")
                }
                ConnectionAcquisitionEvent::PhaseSkipped { phase, reason, .. } => {
                    format!("skip:{phase:?}:{reason:?}")
                }
                ConnectionAcquisitionEvent::PoolLookup { result, .. } => {
                    format!("lookup:{result:?}")
                }
                ConnectionAcquisitionEvent::ConnectionAcquired {
                    resource, version, ..
                } => format!("acquired:{resource:?}:{version:?}"),
                _ => return,
            };
            self.0.lock().unwrap().push(entry);
        }
    }

    fn make_attempt_observer(
        interest: Interest,
    ) -> (
        RequestObservationHandle,
        AttemptObserver,
        Arc<Mutex<Vec<String>>>,
    ) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let recorder = LifecycleRecorder {
            interest,
            events: events.clone(),
        };
        let uri = Uri::from_static("https://example.com/resource");
        let handle = RequestObservationHandle::new(
            &recorder,
            RequestInfo {
                method: &Method::GET,
                initial_uri: &uri,
            },
            None,
        )
        .expect("interest must create observation handle");
        let observer = handle
            .attempt_observer()
            .expect("interest must create attempt observer");
        (handle, observer, events)
    }

    #[test]
    fn pool_lookup_helpers_emit_expected_events_and_respect_interest() {
        let (_handle, observer, events) = make_attempt_observer(Interest::CONNECTION_ACQUISITION);
        observe_pool_lookup_start(false, Some(&observer));
        observe_pool_lookup_result(false, false, Some(&observer));
        observe_pool_lookup_start(true, Some(&observer));
        observe_pool_lookup_result(true, true, Some(&observer));
        observe_pool_lookup_start(true, Some(&observer));
        observe_pool_lookup_result(true, false, Some(&observer));
        observe_pool_lookup_start(true, None);
        observe_pool_lookup_result(true, true, None);

        let (_disabled_handle, disabled, disabled_events) =
            make_attempt_observer(Interest::ATTEMPT);
        observe_pool_lookup_start(false, Some(&disabled));
        observe_pool_lookup_start(true, Some(&disabled));
        observe_pool_lookup_result(true, true, Some(&disabled));
        assert!(disabled_events.lock().unwrap().is_empty());

        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "skip:PoolLookup:BypassedByConfiguration",
                "start:PoolLookup",
                "complete:PoolLookup",
                "lookup:Hit",
                "start:PoolLookup",
                "complete:PoolLookup",
                "lookup:Miss",
            ]
        );
    }

    #[test]
    fn observe_connection_acquired_and_stale_retry_emit_expected_events() {
        let (h1_conn, _h1_driver) = sync_h1_conn();
        let (h2_conn, _h2_driver) = sync_h2_conn();
        let (_handle, observer, events) = make_attempt_observer(Interest::CONNECTION_ACQUISITION);
        let (_disabled_handle, disabled, disabled_events) =
            make_attempt_observer(Interest::ATTEMPT);
        observe_connection_acquired(&h1_conn, ConnectionSource::Fresh, Some(&observer));
        observe_connection_acquired(&h2_conn, ConnectionSource::Reused, Some(&observer));
        observe_connection_acquired(&h1_conn, ConnectionSource::Fresh, Some(&disabled));
        observe_connection_acquired(&h2_conn, ConnectionSource::Reused, None);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["acquired:Connection:HTTP/1.1", "acquired:Stream:HTTP/2.0"]
        );
        assert!(disabled_events.lock().unwrap().is_empty());

        let (attempt_handle, attempt_observer, attempt_events) =
            make_attempt_observer(Interest::ATTEMPT);
        let counter = attempt_handle.attempt_counter().unwrap();
        assert_eq!(counter.started(), 1);
        let stale_err =
            AioductError::Io(crate::IoError::new(io::ErrorKind::ConnectionReset, "stale"));
        observe_transport_retry(
            &stale_err,
            Some(ReplayReason::AmbiguousTransportFailure),
            Some(&attempt_observer),
        );
        observe_transport_retry(
            &stale_err,
            Some(ReplayReason::AmbiguousTransportFailure),
            None,
        );
        assert_eq!(
            *attempt_events.lock().unwrap(),
            vec!["failed:1", "retry:1->2:StaleConnection"]
        );

        let (_acq_handle, acq_observer, acq_events) =
            make_attempt_observer(Interest::CONNECTION_ACQUISITION);
        observe_transport_retry(
            &stale_err,
            Some(ReplayReason::AmbiguousTransportFailure),
            Some(&acq_observer),
        );
        assert!(acq_events.lock().unwrap().is_empty());
    }
}
