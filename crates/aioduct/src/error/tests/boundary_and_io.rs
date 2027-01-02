use super::super::*;

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
#[test]
fn from_io_error_routes_wrapped_rustls_error_to_tls() {
    use std::io;
    use std::sync::Arc;

    let plain = AioductError::from(io::Error::new(
        io::ErrorKind::ConnectionReset,
        "plain socket reset",
    ));
    assert!(matches!(plain, AioductError::Io(_)));

    for wrapped in [
        io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(rustls::AlertDescription::CertificateRequired),
        ),
        io::Error::new(
            io::ErrorKind::InvalidData,
            Box::new(rustls::Error::AlertReceived(
                rustls::AlertDescription::CertificateRequired,
            )),
        ),
        io::Error::new(
            io::ErrorKind::InvalidData,
            Arc::new(rustls::Error::AlertReceived(
                rustls::AlertDescription::CertificateRequired,
            )),
        ),
        io::Error::new(
            io::ErrorKind::InvalidData,
            io::Error::other(rustls::Error::AlertReceived(
                rustls::AlertDescription::CertificateRequired,
            )),
        ),
    ] {
        let err = AioductError::from(wrapped);
        assert!(
            matches!(
                err.tls(),
                Some(crate::tls::TlsError::PeerAlert {
                    alert_id: Some(116),
                    ..
                })
            ),
            "expected wrapped rustls CertificateRequired alert -> TlsError::PeerAlert(116), got {err:?}"
        );
    }
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
#[tokio::test]
async fn from_hyper_error_extracts_transport_rustls_but_preserves_user_body_errors() {
    use std::io;
    use std::task::{Context, Poll};

    use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
    use crate::runtime::hyper_io::HyperIo;

    struct FailingTlsReadIo;

    impl PollRead for FailingTlsReadIo {
        fn poll_read(
            &mut self,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate),
            )))
        }
    }

    impl PollWrite for FailingTlsReadIo {
        fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    // 1. Transport I/O error carrying rustls::Error -> AioductError::Tls(PeerAlert(42)).
    let (mut sender, conn) = hyper::client::conn::http1::handshake(HyperIo::new(FailingTlsReadIo))
        .await
        .expect("handshake should succeed");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .uri("http://example.com/")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .expect("request");
    let hyper_err = sender
        .send_request(req)
        .await
        .expect_err("transport TLS read error must fail request");
    assert!(!hyper_err.is_user());
    let err = AioductError::from(hyper_err);
    assert!(
        matches!(
            err.tls(),
            Some(crate::tls::TlsError::PeerAlert {
                alert_id: Some(42),
                ..
            })
        ),
        "expected transport rustls alert -> TlsError::PeerAlert(42), got {err:?}"
    );

    // 2. User request-body error wrapping rustls::Error must stay RequestBody (not Tls).
    struct PendingReadOkWriteIo;

    impl PollRead for PendingReadOkWriteIo {
        fn poll_read(
            &mut self,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            Poll::Pending
        }
    }

    impl PollWrite for PendingReadOkWriteIo {
        fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(HyperIo::new(PendingReadOkWriteIo))
            .await
            .expect("handshake should succeed");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let failing_body = http_body_util::StreamBody::new(futures_util::stream::once(async {
        Err::<http_body::Frame<bytes::Bytes>, io::Error>(io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate),
        ))
    }));
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri("http://example.com/")
        .body(failing_body)
        .expect("request");
    let hyper_err = sender
        .send_request(req)
        .await
        .expect_err("user body error must fail request");
    assert!(hyper_err.is_user());
    let err = AioductError::from(hyper_err);
    assert!(
        matches!(
            err.http_protocol(),
            Some(HttpProtocolError::RequestBody { .. })
        ),
        "user body error wrapping rustls::Error must map to HttpProtocolError::RequestBody, got {err:?}"
    );
    assert!(!err.is_tls());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn is_closed_hyper_canceled() {
    // Create a duplex connection and drop server side to trigger a canceled hyper error
    use aioduct_test_server::TokioIo;

    let (client_io, server_io) = tokio::io::duplex(1024);
    let io = TokioIo::new(client_io);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("handshake");

    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Drop server side to close the connection
    drop(server_io);
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let req = http::Request::builder()
        .uri("http://example.com/")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();

    let result = sender.send_request(req).await;
    assert!(result.is_err(), "request should fail after server drops");
    let hyper_err = result.unwrap_err();
    // The hyper error should be canceled or closed or incomplete
    assert!(
        hyper_err.is_canceled() || hyper_err.is_closed() || hyper_err.is_incomplete_message(),
        "expected canceled/closed/incomplete, got: {hyper_err:?}"
    );

    let err = AioductError::from(hyper_err);
    assert!(err.is_http_protocol());
    assert!(
        err.is_closed(),
        "AioductError::HttpProtocol with canceled/closed should return true from is_closed()"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn is_closed_hyper_non_canceled_returns_false() {
    // Create a hyper error that is NOT canceled/closed/incomplete
    // A parse error (sending garbage) is neither canceled nor closed
    use aioduct_test_server::TokioIo;
    use tokio::io::AsyncWriteExt;

    let (client_io, mut server_io) = tokio::io::duplex(1024);
    let io = TokioIo::new(client_io);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("handshake");

    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Write garbage HTTP response to trigger a parse error
    let _ = server_io.write_all(b"NOT HTTP/1.1\r\n\r\n").await;

    let req = http::Request::builder()
        .uri("http://example.com/")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();

    let result = sender.send_request(req).await;
    if let Err(hyper_err) = result {
        // If it's a parse error, it should NOT be is_closed
        if !hyper_err.is_canceled() && !hyper_err.is_closed() && !hyper_err.is_incomplete_message()
        {
            let err = AioductError::from(hyper_err);
            // Check that the io source path returns false for non-matching io errors
            assert!(
                !err.is_closed(),
                "parse error should not be considered closed"
            );
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn is_connect_for_hyper_connection_error() {
    // Create a custom IO that fails with ConnectionRefused on read/write.
    // The handshake itself returns immediately; the error surfaces when we
    // drive the connection or send a request.
    use aioduct_test_server::TokioIo;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct FailingIo;

    impl tokio::io::AsyncRead for FailingIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "connection refused",
            )))
        }
    }

    impl tokio::io::AsyncWrite for FailingIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "connection refused",
            )))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let io = TokioIo::new(FailingIo);
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, http_body_util::Empty<bytes::Bytes>>(io)
            .await
            .expect("handshake future should succeed (lazy)");

    // Drive the connection. The first read/write will hit our failing IO
    // and produce a hyper error wrapping ConnectionRefused.
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .uri("http://example.com/")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();

    let result = sender.send_request(req).await;
    match result {
        Err(hyper_err) => {
            let err = AioductError::from(hyper_err);
            assert!(
                matches!(
                    err.http_protocol(),
                    Some(HttpProtocolError::Io {
                        kind: io::ErrorKind::ConnectionRefused,
                        ..
                    })
                ),
                "expected HttpProtocolError::Io(ConnectionRefused), got {err:?}"
            );
            assert!(
                err.is_connect(),
                "AioductError::HttpProtocol wrapping a connection error should return true from is_connect()"
            );
        }
        Ok(_) => panic!("expected send_request to fail on failing IO"),
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn from_hyper_error_user_body_passes_through_upload_local_and_isolates_transport_errors() {
    use std::task::{Context, Poll};

    use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
    use crate::runtime::hyper_io::HyperIo;

    struct PendingReadOkWriteIo;

    impl PollRead for PendingReadOkWriteIo {
        fn poll_read(
            &mut self,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<std::io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            Poll::Pending
        }
    }

    impl PollWrite for PendingReadOkWriteIo {
        fn poll_write(
            &mut self,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn send_body_error(body_err: AioductError) -> AioductError {
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(HyperIo::new(PendingReadOkWriteIo))
                .await
                .expect("handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let body = http_body_util::StreamBody::new(futures_util::stream::once(async move {
            Err::<http_body::Frame<bytes::Bytes>, AioductError>(body_err)
        }));
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("http://example.com/")
            .body(body)
            .expect("request");
        AioductError::from(sender.send_request(req).await.expect_err("body error"))
    }

    // Upload-local errors pass through directly.
    assert!(matches!(
        send_body_error(AioductError::WriteTimeout).await,
        AioductError::WriteTimeout
    ));
    assert!(matches!(
        send_body_error(AioductError::InvalidHeader("bad cl".to_owned())).await,
        AioductError::InvalidHeader(ref m) if m == "bad cl"
    ));
    assert!(matches!(
        send_body_error(AioductError::Unsupported("trailers".to_owned())).await,
        AioductError::Unsupported(ref m) if m == "trailers"
    ));

    // Upstream transport errors yielded by a forwarding body MUST stay isolated
    // as RequestBody so they cannot trigger stale-connection eviction or H2 replay.
    let reset_body = send_body_error(AioductError::Io(IoError::new(
        std::io::ErrorKind::ConnectionReset,
        "upstream reset",
    )))
    .await;
    assert!(
        matches!(
            reset_body.http_protocol(),
            Some(HttpProtocolError::RequestBody { .. })
        ),
        "expected RequestBody isolation for Io(ConnectionReset), got {reset_body:?}"
    );
    assert!(!reset_body.is_closed());

    let refused_body = send_body_error(AioductError::HttpProtocol(HttpProtocolError::Http2Reset {
        origin: PeerOrigin::Remote,
        reason_code: HttpProtocolError::H2_REFUSED_STREAM,
        message: "upstream refused".to_owned(),
    }))
    .await;
    assert!(
        matches!(
            refused_body.http_protocol(),
            Some(HttpProtocolError::RequestBody { .. })
        ),
        "expected RequestBody isolation for upstream H2 REFUSED_STREAM, got {refused_body:?}"
    );
    assert!(
        !refused_body
            .http_protocol()
            .is_some_and(HttpProtocolError::is_remote_h2_refused_stream)
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn from_hyper_error_canceled_with_unexpected_eof_remains_closed_and_stale() {
    use std::task::{Context, Poll};

    use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
    use crate::runtime::hyper_io::HyperIo;

    struct UnexpectedEofReadIo;

    impl PollRead for UnexpectedEofReadIo {
        fn poll_read(
            &mut self,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<std::io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "idle eof",
            )))
        }
    }

    impl PollWrite for UnexpectedEofReadIo {
        fn poll_write(
            &mut self,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(HyperIo::new(UnexpectedEofReadIo))
            .await
            .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    tokio::task::yield_now().await;
    let req = http::Request::builder()
        .uri("http://example.com/")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .expect("request");
    let hyper_err = sender
        .send_request(req)
        .await
        .expect_err("idle UnexpectedEof must fail queued request");
    assert!(
        hyper_err.is_canceled() || hyper_err.is_closed(),
        "expected canceled/closed hyper error, got {hyper_err:?}"
    );
    let err = AioductError::from(hyper_err);
    assert!(
        err.is_closed(),
        "canceled/closed hyper error wrapping UnexpectedEof must report is_closed(): {err:?}"
    );
    assert!(
        crate::client::HttpEngineCore::<crate::body::BoxBodySend>::is_stale_connection_error_pub(
            &err
        ),
        "canceled/closed hyper error wrapping UnexpectedEof must remain stale-retryable: {err:?}"
    );
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
#[test]
fn classify_proxy_handshake_io_error_routes_wrapped_rustls_to_tls() {
    use std::io;
    use std::sync::Arc;

    let plain = classify_proxy_handshake_io_error(
        crate::proxy::ProxyProtocol::Https,
        io::Error::new(io::ErrorKind::ConnectionReset, "proxy tcp reset"),
    );
    assert_eq!(
        plain.proxy(),
        Some(&crate::proxy::ProxyError::Io {
            protocol: crate::proxy::ProxyProtocol::Https,
            kind: io::ErrorKind::ConnectionReset,
            os_code: None,
            message: "proxy tcp reset".to_owned(),
        })
    );
    assert!(!plain.is_tls());

    for wrapped in [
        io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate),
        ),
        io::Error::new(
            io::ErrorKind::InvalidData,
            Box::new(rustls::Error::AlertReceived(
                rustls::AlertDescription::BadCertificate,
            )),
        ),
        io::Error::new(
            io::ErrorKind::InvalidData,
            Arc::new(rustls::Error::AlertReceived(
                rustls::AlertDescription::BadCertificate,
            )),
        ),
        io::Error::new(
            io::ErrorKind::InvalidData,
            io::Error::other(rustls::Error::AlertReceived(
                rustls::AlertDescription::BadCertificate,
            )),
        ),
    ] {
        let err = classify_proxy_handshake_io_error(crate::proxy::ProxyProtocol::Https, wrapped);
        assert!(
            matches!(
                err.tls(),
                Some(crate::tls::TlsError::PeerAlert {
                    alert_id: Some(42),
                    ..
                })
            ),
            "expected wrapped rustls error to route to TlsError::PeerAlert(42), got {err:?}"
        );
        assert!(!err.is_proxy());
    }
}

#[test]
fn io_error_value_semantics_and_constructors() {
    use std::error::Error as StdError;

    let err = IoError::new(std::io::ErrorKind::ConnectionRefused, "refused").with_os_code(61);
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(err.raw_os_error(), Some(61));
    assert_eq!(err.message(), "refused");
    assert_eq!(err.to_string(), "refused");
    assert!(err.source().is_none());
    assert_eq!(err.clone(), err);
    assert_ne!(
        err,
        IoError::new(std::io::ErrorKind::ConnectionRefused, "refused")
    );

    // Empty message normalizes to ErrorKind Display so PartialEq and message() agree.
    let empty = IoError::new(std::io::ErrorKind::BrokenPipe, "");
    let from_broken_pipe = IoError::from(std::io::ErrorKind::BrokenPipe);
    let from_std_empty = IoError::from(std::io::Error::new(std::io::ErrorKind::BrokenPipe, ""));
    assert_eq!(empty.message(), std::io::ErrorKind::BrokenPipe.to_string());
    assert_eq!(
        empty.to_string(),
        std::io::ErrorKind::BrokenPipe.to_string()
    );
    assert_eq!(empty, from_broken_pipe);
    assert_eq!(from_std_empty, from_broken_pipe);

    // From<ErrorKind> matches From<std::io::Error::from(kind)>.
    let from_kind = IoError::from(std::io::ErrorKind::TimedOut);
    let from_std = IoError::from(std::io::Error::from(std::io::ErrorKind::TimedOut));
    assert_eq!(from_kind, from_std);

    // from_raw_os_error captures OS code and kind.
    let os = IoError::from_raw_os_error(13);
    assert_eq!(os.raw_os_error(), Some(13));
    assert_eq!(os, IoError::from(std::io::Error::from_raw_os_error(13)));

    // Nested Error::source() causes inside std::io::Error are preserved.
    #[derive(Debug, thiserror::Error)]
    #[error("inner cause")]
    struct InnerCause;

    #[derive(Debug, thiserror::Error)]
    #[error("outer wrapper")]
    struct OuterWrapper(#[source] InnerCause);

    #[derive(Debug, thiserror::Error)]
    #[error("")]
    struct EmptyWrapper(#[source] InnerCause);

    let wrapped = IoError::from(std::io::Error::other(OuterWrapper(InnerCause)));
    assert_eq!(wrapped.message(), "outer wrapper: inner cause");
    assert_eq!(wrapped.to_string(), "outer wrapper: inner cause");

    let empty_wrapped = IoError::from(std::io::Error::other(EmptyWrapper(InnerCause)));
    assert_eq!(empty_wrapped.message(), "inner cause");

    // Nested Context preserves inner url and remote_addr without duplicating Display clauses.
    let inner_url: Uri = "https://inner.example/path".parse().unwrap();
    let outer_url: Uri = "https://outer.example/other".parse().unwrap();
    let inner_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let outer_addr: SocketAddr = "127.0.0.2:8443".parse().unwrap();
    let nested = AioductError::Context {
        url: None,
        remote_addr: None,
        source: Box::new(
            AioductError::Timeout
                .with_url(inner_url.clone())
                .with_remote_addr(inner_addr),
        ),
    }
    .with_url(outer_url)
    .with_remote_addr(outer_addr);
    assert_eq!(nested.url(), Some(&inner_url));
    assert_eq!(nested.remote_addr(), Some(inner_addr));
    let rendered = nested.to_string();
    assert_eq!(rendered.matches("for url (").count(), 1, "{rendered}");
    assert_eq!(
        rendered.matches("(remote address:").count(),
        1,
        "{rendered}"
    );
}
