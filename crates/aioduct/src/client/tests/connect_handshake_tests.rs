#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::{Pin, pin};
    use std::task::{Context, Poll, Waker};

    use crate::client::proxy_connect::do_connect_handshake;
    use crate::error::AioductError;
    use crate::proxy::connect_proto::parse_connect_response;
    use crate::proxy::{ProxyConfig, ProxyError};

    struct PendingAfterBytesStream {
        response: Vec<u8>,
        read_pos: usize,
        eof_at_end: bool,
    }

    impl PendingAfterBytesStream {
        fn new(response: &[u8], eof_at_end: bool) -> Self {
            Self {
                response: response.to_vec(),
                read_pos: 0,
                eof_at_end,
            }
        }
    }

    impl hyper::rt::Write for PendingAfterBytesStream {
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

    impl hyper::rt::Read for PendingAfterBytesStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            if this.read_pos < this.response.len() {
                let remaining = &this.response[this.read_pos..];
                let to_copy = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..to_copy]);
                this.read_pos += to_copy;
                return Poll::Ready(Ok(()));
            }
            if this.eof_at_end {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        pin!(future).poll(&mut cx)
    }

    #[test]
    fn parses_http10_and_http11_responses() {
        for version in ["HTTP/1.0", "HTTP/1.1"] {
            let response = format!("{version} 200 Connection Established\r\nX-Proxy: yes\r\n\r\n");
            assert_eq!(parse_connect_response(response.as_bytes()).unwrap(), 200);
        }
        // Empty reason phrase with or without trailing SP, and obs-text in reason phrase.
        assert_eq!(
            parse_connect_response(b"HTTP/1.1 200 \r\n\r\n").unwrap(),
            200
        );
        assert_eq!(
            parse_connect_response(b"HTTP/1.1 200\r\n\r\n").unwrap(),
            200
        );
        assert_eq!(
            parse_connect_response(b"HTTP/1.1 200 O\xff\xfe\r\n\r\n").unwrap(),
            200
        );
    }

    //= references/rfc/rfc9112.txt#section-4
    //= type=test
    //# The first line of a response message is the status-line, consisting
    //# of the protocol version, a space (SP), the status code, and another
    //# space and ending with an OPTIONAL textual phrase describing the
    //# status code.
    //#
    //#   status-line = HTTP-version SP status-code SP [ reason-phrase ]
    #[test]
    fn rejects_leading_crlf_and_malformed_status_line_prefixes() {
        for response in [
            // Leading CRLF(s) before status-line (fuzz crash regression):
            // RFC 9112 §2.2 leading-CRLF tolerance applies only to servers
            // reading request-lines, never to clients reading status-lines.
            &b"\r\nHTTP/1.1 200 OK\r\n\r\n"[..],
            &b"\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"[..],
            &b"\r\nHTTP/1.0 200 Connection Established\r\n\r\n"[..],
            &b"\r\nHTTP/1.1 200 O\xff\xfe\r\n\r\n"[..],
            &b"\r\n\r\n"[..],
            // Leading whitespace before status-line.
            &b" HTTP/1.1 200 OK\r\n\r\n"[..],
            &b"\tHTTP/1.1 200 OK\r\n\r\n"[..],
            // Malformed version / status-code delimiters and status codes.
            &b"HTTP/1.1  200 OK\r\n\r\n"[..],
            &b"HTTP/1.1\t200 OK\r\n\r\n"[..],
            &b"HTTP/1.1200 OK\r\n\r\n"[..],
            &b"HTTP/1.1 200\tOK\r\n\r\n"[..],
            &b"HTTP/1.1 200OK\r\n\r\n"[..],
            &b"HTTP/1.1 20 OK\r\n\r\n"[..],
            &b"HTTP/1.1 2000 OK\r\n\r\n"[..],
            &b"HTTP/1.1 abc Forbidden\r\n\r\n"[..],
            &b"HTTP/1.1 \xc2\xb200 OK\r\n\r\n"[..],
            // Unsupported or wrong-case HTTP versions.
            &b"http/1.1 200 OK\r\n\r\n"[..],
            &b"HTTP/0.9 200 OK\r\n\r\n"[..],
            &b"HTTP/1.2 200 OK\r\n\r\n"[..],
            &b"HTTP/2.0 200 OK\r\n\r\n"[..],
            &b"ICY/1.1 200 OK\r\n\r\n"[..],
            // Forbidden CTL bytes in reason-phrase.
            &b"HTTP/1.1 200 OK\x00\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\x0b\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\x0c\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\x1f\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\x7f\r\n\r\n"[..],
        ] {
            assert!(
                parse_connect_response(response).is_err(),
                "accepted malformed status-line response: {response:?}",
            );
        }
    }

    //= references/rfc/rfc9112.txt#section-2.2
    //= type=test
    //# A sender MUST NOT generate a bare CR (a CR character not immediately
    //# followed by LF) within any protocol elements other than the content.
    //# A recipient of such a bare CR MUST consider that element to be
    //# invalid or replace each bare CR with SP before processing the element
    //# or forwarding the message.
    #[test]
    fn rejects_bare_cr_and_bare_lf_framing() {
        for response in [
            &b"HTTP/1.1 200 OK\n\n"[..],
            &b"\nHTTP/1.1 200 OK\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\rBAD\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: a\rb\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: 1\n\r\n"[..],
        ] {
            assert!(
                parse_connect_response(response).is_err(),
                "accepted bare CR/LF response: {response:?}",
            );
        }
    }

    //= references/rfc/rfc9112.txt#section-2.2
    //= type=test
    //# A recipient that receives whitespace between the start-line and the
    //# first header field MUST either reject the message as invalid or
    //# consume each whitespace-preceded line without further processing of
    //# it (i.e., ignore the entire line, along with any subsequent lines
    //# preceded by whitespace, until a properly formed header field is
    //# received or the header section is terminated).
    #[test]
    fn rejects_malformed_status_and_header_framing() {
        for response in [
            &b""[..],
            &b"garbage\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\n X-Test: value\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\n\tX-Test: value\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: a\r\n b\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: a\r\n\tb\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\ninvalid header\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nBad Header: value\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test : value\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test\t: value\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: a\x00b\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: a\x7fb\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: value\r\n"[..],
            &b"HTTP/1.1 200 OK\r\n\r\nextra"[..],
            &b"HTTP/1.1 200 OK\r\n\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"[..],
        ] {
            assert!(
                parse_connect_response(response).is_err(),
                "accepted malformed response: {:?}",
                String::from_utf8_lossy(response)
            );
        }
    }

    #[test]
    fn do_connect_handshake_rejects_leading_crlf_and_bare_line_endings_without_hanging() {
        let proxy = ProxyConfig::http("http://proxy:8080").unwrap();

        for malformed in [
            &b"\r\nHTTP/1.1 200 OK\r\n\r\n"[..],
            &b"\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"[..],
            &b"HTTP/1.1 100 Continue\r\n\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"[..],
            // Stalled peers that send bare LF/CR without closing must fail immediately.
            &b"HTTP/1.1 200 OK\n\n"[..],
            &b"HTTP/1.1 200 OK\rBAD"[..],
        ] {
            let stream = PendingAfterBytesStream::new(malformed, false);
            let outcome = poll_once(do_connect_handshake(
                stream,
                &proxy,
                "target.example.com:443",
            ));
            match outcome {
                Poll::Ready(Err(_)) => {}
                Poll::Ready(Ok(_)) => {
                    panic!("accepted malformed CONNECT handshake bytes: {malformed:?}")
                }
                Poll::Pending => {
                    panic!("CONNECT handshake stalled on malformed bytes: {malformed:?}")
                }
            }
        }
    }

    #[test]
    fn do_connect_handshake_rejects_control_char_targets_without_writing_bytes() {
        #[derive(Debug)]
        struct PanicOnIoStream;

        impl hyper::rt::Write for PanicOnIoStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                panic!("malformed CONNECT target must be rejected before writing to proxy stream");
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                panic!("malformed CONNECT target must not flush proxy stream");
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl hyper::rt::Read for PanicOnIoStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<std::io::Result<()>> {
                panic!("malformed CONNECT target must not read from proxy stream");
            }
        }

        let proxy = ProxyConfig::http("http://proxy:8080").unwrap();
        for bad_target in [
            "",
            "target.example:443\r\nX-Injected: 1",
            "target.example:443\n",
            "target.example:443\t",
            "target.example:443\0",
            "target.example:443\x7f",
            "target.example:443 HTTP/1.1",
            "target.\u{00e9}xample:443",
        ] {
            let outcome = poll_once(do_connect_handshake(PanicOnIoStream, &proxy, bad_target));
            match outcome {
                Poll::Ready(Err(AioductError::Proxy(ProxyError::InvalidUrl { .. }))) => {}
                other => {
                    panic!("expected ProxyError::InvalidUrl for {bad_target:?}, got {other:?}")
                }
            }
        }
    }
}

#[cfg(test)]
mod tokio_tests {
    use std::cell::Cell;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use crate::client::proxy_connect::{PrefixedIo, do_connect_handshake};

    async fn read_exact_hyper<S: hyper::rt::Read + Unpin>(
        stream: &mut S,
        buf: &mut [u8],
    ) -> std::io::Result<()> {
        let mut read = 0;
        while read < buf.len() {
            let mut rbuf = hyper::rt::ReadBuf::new(&mut buf[read..]);
            std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_read(cx, rbuf.unfilled()))
                .await?;
            let n = rbuf.filled().len();
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected eof",
                ));
            }
            read += n;
        }
        Ok(())
    }

    async fn handshake_with_response(response: Vec<u8>) -> Result<(), crate::AioductError> {
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let mut request = [0u8; 4096];
            let _ = server_io.read(&mut request).await.unwrap();
            server_io.write_all(&response).await.unwrap();
        });

        let proxy = crate::proxy::ProxyConfig::http("http://proxy:8080").unwrap();
        let stream = aioduct_test_server::TokioIo::new(client_io);
        do_connect_handshake(stream, &proxy, "target.example.com:443")
            .await
            .map(|_| ())
    }

    // ── do_connect_handshake integration tests ──────────────────────────────

    #[tokio::test]
    async fn do_connect_handshake_succeeds_with_200() {
        let (client_io, mut server_io) = tokio::io::duplex(8192);
        let target = "target.example.com:443".to_string();

        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 4096];
            let n = server_io.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.starts_with("CONNECT target.example.com:443"),
                "got: {req}"
            );
            assert!(req.contains("Host: target.example.com:443"), "got: {req}");
            server_io
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        });

        let proxy = crate::proxy::ProxyConfig::http("http://proxy:8080").unwrap();
        let stream = aioduct_test_server::TokioIo::new(client_io);
        let result = do_connect_handshake(stream, &proxy, &target).await;
        assert!(result.is_ok(), "handshake should succeed");
    }

    #[tokio::test]
    async fn do_connect_handshake_accepts_every_2xx_boundary() {
        for status in [200, 201, 204, 299] {
            let response = format!("HTTP/1.1 {status} Established\r\n\r\n").into_bytes();
            let result = handshake_with_response(response).await;
            assert!(result.is_ok(), "status {status} should establish a tunnel");
        }
    }

    #[tokio::test]
    async fn do_connect_handshake_consumes_informational_responses_before_success() {
        let response = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\nHTTP/1.1 199 Informational Boundary\r\n\r\nHTTP/1.1 201 Established\r\n\r\n".to_vec();

        handshake_with_response(response).await.unwrap();
    }

    #[tokio::test]
    async fn do_connect_handshake_bounds_informational_responses() {
        let mut response = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(17);
        response.extend_from_slice(b"HTTP/1.1 200 Established\r\n\r\n");

        let error = handshake_with_response(response).await.unwrap_err();
        assert!(
            error.to_string().contains("too many informational"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn do_connect_handshake_rejects_101_without_waiting_for_another_response() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_io, mut server_io) = tokio::io::duplex(8192);
        tokio::spawn(async move {
            let mut request = [0u8; 4096];
            let _ = server_io.read(&mut request).await.unwrap();
            server_io
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: proxy-tunnel\r\n\r\n",
                )
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });

        let proxy = crate::proxy::ProxyConfig::http("http://proxy:8080").unwrap();
        let stream = aioduct_test_server::TokioIo::new(client_io);
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            do_connect_handshake(stream, &proxy, "target.example.com:443"),
        )
        .await
        .expect("101 must be rejected without waiting for another response");
        let error = match result {
            Ok(_) => panic!("101 unexpectedly established a CONNECT tunnel"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("101"), "{error}");
    }

    #[tokio::test]
    async fn informational_connect_responses_leave_tunnel_bytes_unread() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_io, mut server_io) = tokio::io::duplex(8192);
        tokio::spawn(async move {
            let mut request = [0u8; 4096];
            let _ = server_io.read(&mut request).await.unwrap();
            server_io
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 Established\r\n\r\nX")
                .await
                .unwrap();
        });

        let proxy = crate::proxy::ProxyConfig::http("http://proxy:8080").unwrap();
        let stream = aioduct_test_server::TokioIo::new(client_io);
        let (stream, leftover) = do_connect_handshake(stream, &proxy, "target.example.com:443")
            .await
            .unwrap();
        let mut tunneled = PrefixedIo::new(leftover, stream);
        let mut tunnel_byte = [0u8; 1];
        read_exact_hyper(&mut tunneled, &mut tunnel_byte)
            .await
            .unwrap();

        assert_eq!(tunnel_byte, *b"X");
    }

    #[tokio::test]
    async fn do_connect_handshake_accepts_http10_success() {
        let result =
            handshake_with_response(b"HTTP/1.0 200 Connection Established\r\n\r\n".to_vec()).await;

        assert!(
            result.is_ok(),
            "HTTP/1.0 proxies may establish CONNECT tunnels"
        );
    }

    //= references/rfc/rfc9110.txt#section-9.3.6
    //= type=test
    //# Any 2xx (Successful) response indicates that the sender (and all
    //# inbound proxies) will switch to tunnel mode immediately after the
    //# response header section; data received after that header section is
    //# from the server identified by the request target.  Any response other
    //# than a successful response indicates that the tunnel has not yet been
    //# formed.
    #[tokio::test]
    async fn do_connect_handshake_rejects_non_2xx_boundaries() {
        for status in [300, 407, 500] {
            let response = format!("HTTP/1.1 {status} Rejected\r\n\r\n").into_bytes();
            let error = handshake_with_response(response).await.unwrap_err();
            assert!(
                error.to_string().contains(&status.to_string()),
                "status {status} was not preserved in {error}"
            );
        }
    }

    //= references/rfc/rfc9110.txt#section-9.3.6
    //= type=test
    //# Any 2xx (Successful) response indicates that the sender (and all
    //# inbound proxies) will switch to tunnel mode immediately after the
    //# response header section; data received after that header section is
    //# from the server identified by the request target.  Any response other
    //# than a successful response indicates that the tunnel has not yet been
    //# formed.
    #[tokio::test]
    async fn do_connect_handshake_leaves_first_tunnel_byte_unread() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_io, mut server_io) = tokio::io::duplex(8192);
        tokio::spawn(async move {
            let mut request = [0u8; 4096];
            let _ = server_io.read(&mut request).await.unwrap();
            server_io
                .write_all(b"HTTP/1.1 200 Established\r\n\r\nX")
                .await
                .unwrap();
        });

        let proxy = crate::proxy::ProxyConfig::http("http://proxy:8080").unwrap();
        let stream = aioduct_test_server::TokioIo::new(client_io);
        let (stream, leftover) = do_connect_handshake(stream, &proxy, "target.example.com:443")
            .await
            .unwrap();
        let mut tunneled = PrefixedIo::new(leftover, stream);
        let mut tunnel_byte = [0u8; 1];
        read_exact_hyper(&mut tunneled, &mut tunnel_byte)
            .await
            .unwrap();

        assert_eq!(tunnel_byte, *b"X");
    }

    //= references/rfc/rfc9110.txt#section-9.3.6
    //= type=test
    //# A server MUST NOT send any Transfer-Encoding or Content-Length header
    //# fields in a 2xx (Successful) response to CONNECT.  A client MUST
    //# ignore any Content-Length or Transfer-Encoding header fields received
    //# in a successful response to CONNECT.
    #[tokio::test]
    async fn do_connect_handshake_ignores_content_length_and_transfer_encoding_on_2xx() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for framing_header in [
            "Content-Length: 100\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Content-Length: 42\r\nTransfer-Encoding: chunked\r\n",
        ] {
            let (client_io, mut server_io) = tokio::io::duplex(8192);
            let response =
                format!("HTTP/1.1 200 Connection Established\r\n{framing_header}\r\nTUNNEL");
            tokio::spawn(async move {
                let mut request = [0u8; 4096];
                let _ = server_io.read(&mut request).await.unwrap();
                server_io.write_all(response.as_bytes()).await.unwrap();
            });

            let proxy = crate::proxy::ProxyConfig::http("http://proxy:8080").unwrap();
            let stream = aioduct_test_server::TokioIo::new(client_io);
            let (stream, leftover) = do_connect_handshake(stream, &proxy, "target.example.com:443")
                .await
                .unwrap();
            let mut tunneled = PrefixedIo::new(leftover, stream);
            let mut tunnel_bytes = [0u8; 6];
            read_exact_hyper(&mut tunneled, &mut tunnel_bytes)
                .await
                .unwrap();
            assert_eq!(&tunnel_bytes, b"TUNNEL");
        }
    }

    #[tokio::test]
    async fn do_connect_handshake_rejects_excessive_response_head() {
        let response =
            format!("HTTP/1.1 200 OK\r\nX-Padding: {}\r\n\r\n", "a".repeat(8192)).into_bytes();
        let error = handshake_with_response(response).await.unwrap_err();

        assert!(error.to_string().contains("too large"), "{error}");
    }

    #[tokio::test]
    async fn do_connect_handshake_rejects_excessive_header_count() {
        let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
        for index in 0..65 {
            response.extend_from_slice(format!("X-{index}: value\r\n").as_bytes());
        }
        response.extend_from_slice(b"\r\n");

        let error = handshake_with_response(response).await.unwrap_err();
        assert!(error.to_string().contains("too many headers"), "{error}");
    }

    #[tokio::test]
    async fn do_connect_handshake_fails_on_407() {
        let (client_io, mut server_io) = tokio::io::duplex(8192);
        let target = "target.example.com:443".to_string();

        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 4096];
            let _ = server_io.read(&mut buf).await.unwrap();
            server_io
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let proxy = crate::proxy::ProxyConfig::http("http://proxy:8080").unwrap();
        let stream = aioduct_test_server::TokioIo::new(client_io);
        let result = do_connect_handshake(stream, &proxy, &target).await;
        assert!(result.is_err());
        let err = format!("{}", result.err().unwrap());
        assert!(err.contains("407"), "error should contain 407, got: {err}");
    }

    #[tokio::test]
    async fn do_connect_handshake_fails_on_malformed_response() {
        let (client_io, mut server_io) = tokio::io::duplex(8192);
        let target = "target.example.com:443".to_string();

        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            server_io
                .write_all(b"garbage without status\r\n\r\n")
                .await
                .unwrap();
        });

        let proxy = crate::proxy::ProxyConfig::http("http://proxy:8080").unwrap();
        let stream = aioduct_test_server::TokioIo::new(client_io);
        let result = do_connect_handshake(stream, &proxy, &target).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn do_connect_handshake_includes_proxy_auth() {
        let (client_io, mut server_io) = tokio::io::duplex(8192);
        let target = "target.example.com:443".to_string();

        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 4096];
            let n = server_io.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.contains("Proxy-Authorization:"),
                "should include auth header, got: {req}"
            );
            server_io
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        });

        let proxy = crate::proxy::ProxyConfig::http("http://proxy:8080")
            .unwrap()
            .basic_auth("user", "pass");
        let stream = aioduct_test_server::TokioIo::new(client_io);
        let result = do_connect_handshake(stream, &proxy, &target).await;
        assert!(result.is_ok());
    }

    // ── poll_flush ordering tests ───────────────────────────────────────────

    /// Mock stream that records whether poll_flush was called before poll_read.
    struct FlushTrackingStream {
        response: Vec<u8>,
        read_pos: usize,
        flushed: Cell<bool>,
    }

    impl FlushTrackingStream {
        fn new(response: &[u8]) -> Self {
            Self {
                response: response.to_vec(),
                read_pos: 0,
                flushed: Cell::new(false),
            }
        }

        fn was_flushed(&self) -> bool {
            self.flushed.get()
        }
    }

    impl hyper::rt::Write for FlushTrackingStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.flushed.set(true);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Read for FlushTrackingStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            // Assert flush was called before any read
            assert!(
                this.flushed.get(),
                "poll_flush must be called before poll_read"
            );
            if this.read_pos < this.response.len() {
                let remaining = &this.response[this.read_pos..];
                let to_copy = remaining.len().min(buf.remaining());
                let dest = unsafe { buf.as_mut() };
                // Manually copy from initialized bytes into MaybeUninit buffer
                for (i, &byte) in remaining[..to_copy].iter().enumerate() {
                    dest[i].write(byte);
                }
                unsafe { buf.advance(to_copy) };
                this.read_pos += to_copy;
            }
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn connect_handshake_flushes_before_read() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let proxy = crate::proxy::ProxyConfig::http("http://proxy:8080").unwrap();
            let response = b"HTTP/1.1 200 Connection Established\r\n\r\n";
            let stream = FlushTrackingStream::new(response);

            let (stream, leftover) = do_connect_handshake(stream, &proxy, "example.com:80")
                .await
                .expect("handshake should succeed");
            assert!(leftover.is_empty(), "no trailing tunnel bytes were sent");
            assert!(stream.was_flushed(), "stream should have been flushed");
        });
    }

    #[test]
    fn connect_handshake_flush_failure_propagates() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let proxy = crate::proxy::ProxyConfig::http("http://proxy:8080").unwrap();

            // Stream that fails on flush
            #[derive(Debug)]
            struct FlushFailingStream;
            impl hyper::rt::Write for FlushFailingStream {
                fn poll_write(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<std::io::Result<usize>> {
                    Poll::Ready(Ok(buf.len()))
                }

                fn poll_flush(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                ) -> Poll<std::io::Result<()>> {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "flush failed",
                    )))
                }

                fn poll_shutdown(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                ) -> Poll<std::io::Result<()>> {
                    Poll::Ready(Ok(()))
                }
            }

            impl hyper::rt::Read for FlushFailingStream {
                fn poll_read(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                    _buf: hyper::rt::ReadBufCursor<'_>,
                ) -> Poll<std::io::Result<()>> {
                    Poll::Ready(Ok(()))
                }
            }

            let result = do_connect_handshake(FlushFailingStream, &proxy, "example.com:80").await;
            assert!(result.is_err());
            assert!(
                format!("{}", result.unwrap_err()).contains("flush"),
                "error should mention flush failure"
            );
        });
    }

    #[tokio::test]
    async fn do_connect_handshake_407_preserves_proxy_authenticate_without_leaking_in_display() {
        let raw = concat!(
            "HTTP/1.1 407 Proxy Authentication Required\r\n",
            "Proxy-Authenticate: Basic realm=\"corp-secret-realm\"\r\n",
            "Proxy-Authenticate: Bearer realm=\"edge-gateway\"\r\n",
            "\r\n"
        );
        let error = handshake_with_response(raw.as_bytes().to_vec())
            .await
            .unwrap_err();
        assert_eq!(
            error.proxy(),
            Some(&crate::proxy::ProxyError::ConnectRejected {
                status: http::StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                proxy_authenticate: vec![
                    "Basic realm=\"corp-secret-realm\"".to_owned(),
                    "Bearer realm=\"edge-gateway\"".to_owned(),
                ],
            })
        );
        let rendered = error.to_string();
        let debug = format!("{error:?}");
        assert!(rendered.contains("407"), "{rendered}");
        assert!(
            !rendered.contains("corp-secret-realm") && !rendered.contains("edge-gateway"),
            "Display must not dump raw Proxy-Authenticate headers: {rendered}"
        );
        assert!(
            !debug.contains("corp-secret-realm")
                && !debug.contains("edge-gateway")
                && debug.contains("[redacted; 2 challenge(s)]"),
            "Debug must redact Proxy-Authenticate headers: {debug}"
        );

        let forbidden = concat!(
            "HTTP/1.1 403 Forbidden\r\n",
            "Proxy-Authenticate: Basic realm=\"ignored\"\r\n",
            "\r\n"
        );
        let error = handshake_with_response(forbidden.as_bytes().to_vec())
            .await
            .unwrap_err();
        assert_eq!(
            error.proxy(),
            Some(&crate::proxy::ProxyError::ConnectRejected {
                status: http::StatusCode::FORBIDDEN,
                proxy_authenticate: Vec::new(),
            })
        );
    }

    #[test]
    fn parse_connect_response_details_distinguishes_all_framing_error_kinds_and_ows() {
        use crate::proxy::connect_proto::parse_connect_response_details;
        use crate::proxy::{ProxyConnectResponseKind, ProxyError};

        assert_eq!(
            parse_connect_response_details(b"HTTP/1.1 200 OK\n\n").unwrap_err(),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::NonCrlfLineEnding)
        );
        assert_eq!(
            parse_connect_response_details(b"HTTP/2.0 200 OK\r\n\r\n").unwrap_err(),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::UnsupportedHttpVersion)
        );
        assert_eq!(
            parse_connect_response_details(b"HTTP/1.2 200 OK\r\n\r\n").unwrap_err(),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::UnsupportedHttpVersion)
        );
        assert_eq!(
            parse_connect_response_details(b"HTTP/0.9 200 OK\r\n\r\n").unwrap_err(),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::UnsupportedHttpVersion)
        );
        assert_eq!(
            parse_connect_response_details(b"HTTP/1.1 200 OK\r\nX-Test: 1\r\n").unwrap_err(),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::IncompleteResponse)
        );
        assert_eq!(
            parse_connect_response_details(b"HTTP/1.1").unwrap_err(),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::IncompleteResponse)
        );
        assert_eq!(
            parse_connect_response_details(b"HTTP/1.1 200 OK\r\n\r\nextra").unwrap_err(),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::TrailingBytes)
        );
        assert_eq!(
            parse_connect_response_details(b"\r\nHTTP/1.1 200 OK\r\n\r\n").unwrap_err(),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::InvalidStatusLine)
        );
        assert_eq!(
            parse_connect_response_details(b"HTTP/1.1 200 OK\r\nBad Header: 1\r\n\r\n")
                .unwrap_err(),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::MalformedHeaders)
        );

        let mut too_many = b"HTTP/1.1 200 OK\r\n".to_vec();
        for i in 0..65 {
            too_many.extend_from_slice(format!("X-H-{i}: v\r\n").as_bytes());
        }
        too_many.extend_from_slice(b"\r\n");
        assert_eq!(
            parse_connect_response_details(&too_many).unwrap_err(),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::TooManyHeaders)
        );

        // RFC 9110 §5.6.3 OWS trimming (SP/HTAB only), empty values ignored,
        // and non-UTF-8 obs-text Proxy-Authenticate values omitted cleanly.
        let mut raw_407 = b"HTTP/1.1 407 Proxy Authentication Required\r\n".to_vec();
        raw_407.extend_from_slice(b"Proxy-Authenticate: \t  Basic realm=\"a\"  \t\r\n");
        raw_407.extend_from_slice(b"Proxy-Authenticate:   \t  \r\n");
        raw_407.extend_from_slice(b"Proxy-Authenticate: Basic realm=\"bad\xff\"\r\n");
        raw_407.extend_from_slice(b"\r\n");
        let parsed = parse_connect_response_details(&raw_407).unwrap();
        assert_eq!(
            parsed.status,
            http::StatusCode::PROXY_AUTHENTICATION_REQUIRED
        );
        assert_eq!(parsed.proxy_authenticate, vec!["Basic realm=\"a\""]);
    }
}
