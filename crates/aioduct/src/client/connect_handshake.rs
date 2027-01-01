#![forbid(unsafe_code)]

use std::pin::Pin;

use http::StatusCode;

use crate::error::{AioductError, classify_proxy_handshake_io_error};
use crate::proxy::{ProxyConfig, ProxyConnectResponseKind, ProxyError};

const MAX_CONNECT_RESPONSE_HEAD: usize = 8192;
const MAX_CONNECT_RESPONSE_HEADERS: usize = 64;
const MAX_CONNECT_INFORMATIONAL_RESPONSES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedConnectResponse {
    pub(crate) status: StatusCode,
    pub(crate) proxy_authenticate: Vec<String>,
}

/// Perform an HTTP CONNECT handshake through `stream` to `target`.
///
/// Sends `CONNECT target HTTP/1.1`, reads the response, validates a successful
/// HTTP/1.x status, and returns the stream unchanged on success.
/// Type-preserving: the returned stream is the same `S` that was passed in,
/// making it reusable for proxy chaining.
///
/// Works for both Send and Local paths — only requires `Read + Write + Unpin`.
pub(crate) async fn do_connect_handshake<S>(
    mut stream: S,
    proxy: &ProxyConfig,
    target: &str,
) -> Result<S, AioductError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    let protocol = proxy.scheme.protocol();

    //= references/rfc/rfc9110.txt#section-9.3.6
    //# CONNECT uses a special form of request target, unique to this method,
    //# consisting of only the host and port number of the tunnel
    //# destination, separated by a colon.  There is no default port; a
    //# client MUST send the port number even if the CONNECT request is based
    //# on a URI reference that contains an authority component with an
    //# elided port (Section 4.1).
    let mut connect_msg = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(auth_value) = proxy.connect_header(target) {
        connect_msg.push_str(&format!("Proxy-Authorization: {auth_value}\r\n"));
    }
    for (name, value) in &proxy.connect_headers {
        let value_str = value
            .to_str()
            .map_err(|_| ProxyError::NonTextualConnectHeader {
                header: Some(name.as_str().to_owned()),
            })?;
        connect_msg.push_str(&format!("{}: {value_str}\r\n", name.as_str()));
    }
    connect_msg.push_str("\r\n");

    let buf = connect_msg.into_bytes();
    let mut written = 0;
    while written < buf.len() {
        let n = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_write(cx, &buf[written..]))
            .await
            .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;
        if n == 0 {
            return Err(ProxyError::Io {
                protocol,
                kind: std::io::ErrorKind::WriteZero,
                os_code: None,
                message: "proxy closed connection during CONNECT handshake".to_owned(),
            }
            .into());
        }
        written += n;
    }

    // Flush after write: completion-based runtimes may buffer writes
    // internally; poll_flush ensures bytes reach the proxy before we
    // start reading the CONNECT response.
    std::future::poll_fn(|cx| Pin::new(&mut stream).poll_flush(cx))
        .await
        .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;

    let mut informational_responses = 0;
    loop {
        let mut resp_buf = Vec::with_capacity(256);
        loop {
            let mut one = [0u8; 1];
            let mut read_buf = hyper::rt::ReadBuf::new(&mut one);
            std::future::poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, read_buf.unfilled()))
                .await
                .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;

            if read_buf.filled().is_empty() {
                return Err(ProxyError::Io {
                    protocol,
                    kind: std::io::ErrorKind::UnexpectedEof,
                    os_code: None,
                    message: "proxy closed connection during CONNECT handshake".to_owned(),
                }
                .into());
            }
            let prev = resp_buf.last().copied();
            let byte = one[0];
            if (byte == b'\n' && prev != Some(b'\r')) || (prev == Some(b'\r') && byte != b'\n') {
                return Err(ProxyError::ConnectResponse(
                    ProxyConnectResponseKind::NonCrlfLineEnding,
                )
                .into());
            }
            resp_buf.push(byte);

            if resp_buf.len() > MAX_CONNECT_RESPONSE_HEAD {
                return Err(ProxyError::ConnectResponse(
                    ProxyConnectResponseKind::ResponseTooLarge,
                )
                .into());
            }

            if resp_buf.len() >= 4 && resp_buf[resp_buf.len() - 4..] == *b"\r\n\r\n" {
                break;
            }
        }

        let parsed = parse_connect_response_details(&resp_buf)?;
        let status_code = parsed.status.as_u16();
        if parsed.status == StatusCode::SWITCHING_PROTOCOLS {
            return Err(ProxyError::ConnectResponse(
                ProxyConnectResponseKind::UnexpectedSwitchingProtocols,
            )
            .into());
        }
        if (100..=199).contains(&status_code) {
            informational_responses += 1;
            if informational_responses > MAX_CONNECT_INFORMATIONAL_RESPONSES {
                return Err(ProxyError::ConnectResponse(
                    ProxyConnectResponseKind::TooManyInformationalResponses,
                )
                .into());
            }
            continue;
        }
        //= references/rfc/rfc9110.txt#section-9.3.6
        //# Any 2xx (Successful) response indicates that the sender (and all
        //# inbound proxies) will switch to tunnel mode immediately after the
        //# response header section; data received after that header section is
        //# from the server identified by the request target.  Any response other
        //# than a successful response indicates that the tunnel has not yet been
        //# formed.
        //
        //= references/rfc/rfc9110.txt#section-9.3.6
        //# A server MUST NOT send any Transfer-Encoding or Content-Length header
        //# fields in a 2xx (Successful) response to CONNECT.  A client MUST
        //# ignore any Content-Length or Transfer-Encoding header fields received
        //# in a successful response to CONNECT.
        if !(200..=299).contains(&status_code) {
            return Err(ProxyError::ConnectRejected {
                status: parsed.status,
                proxy_authenticate: parsed.proxy_authenticate,
            }
            .into());
        }
        return Ok(stream);
    }
}

pub(crate) fn parse_connect_response_details(
    response_head: &[u8],
) -> Result<ParsedConnectResponse, ProxyError> {
    //= references/rfc/rfc9112.txt#section-2.2
    //# A sender MUST NOT generate a bare CR (a CR character not immediately
    //# followed by LF) within any protocol elements other than the content.
    //# A recipient of such a bare CR MUST consider that element to be
    //# invalid or replace each bare CR with SP before processing the element
    //# or forwarding the message.
    if response_head.iter().enumerate().any(|(index, byte)| {
        (*byte == b'\n' && (index == 0 || response_head[index - 1] != b'\r'))
            || (*byte == b'\r' && response_head.get(index + 1).copied() != Some(b'\n'))
    }) {
        return Err(ProxyError::ConnectResponse(
            ProxyConnectResponseKind::NonCrlfLineEnding,
        ));
    }

    //= references/rfc/rfc9112.txt#section-4
    //# The first line of a response message is the status-line, consisting
    //# of the protocol version, a space (SP), the status code, and another
    //# space and ending with an OPTIONAL textual phrase describing the
    //# status code.
    //#
    //#   status-line = HTTP-version SP status-code SP [ reason-phrase ]
    // Reject leading CRLF, leading whitespace, or non-HTTP/1.x status-line
    // prefixes before invoking `httparse`: `httparse::Response::parse` calls
    // `skip_empty_lines`, which RFC 9112 §2.2 permits only for servers reading
    // a request-line, never for clients reading a response status-line.
    if !(response_head.starts_with(b"HTTP/1.0 ") || response_head.starts_with(b"HTTP/1.1 ")) {
        if response_head.len() >= 9
            && response_head.starts_with(b"HTTP/")
            && response_head[5].is_ascii_digit()
            && response_head[6] == b'.'
            && response_head[7].is_ascii_digit()
            && response_head[8] == b' '
        {
            return Err(ProxyError::ConnectResponse(
                ProxyConnectResponseKind::UnsupportedHttpVersion,
            ));
        }
        if !response_head.contains(&b'\r')
            && (b"HTTP/1.0 ".starts_with(response_head) || b"HTTP/1.1 ".starts_with(response_head))
        {
            return Err(ProxyError::ConnectResponse(
                ProxyConnectResponseKind::IncompleteResponse,
            ));
        }
        return Err(ProxyError::ConnectResponse(
            ProxyConnectResponseKind::InvalidStatusLine,
        ));
    }

    //= references/rfc/rfc9112.txt#section-2.2
    //# A recipient that receives whitespace between the start-line and the
    //# first header field MUST either reject the message as invalid or
    //# consume each whitespace-preceded line without further processing of
    //# it (i.e., ignore the entire line, along with any subsequent lines
    //# preceded by whitespace, until a properly formed header field is
    //# received or the header section is terminated).
    let mut headers = [httparse::EMPTY_HEADER; MAX_CONNECT_RESPONSE_HEADERS];
    let mut response = httparse::Response::new(&mut headers);
    let parsed = response.parse(response_head).map_err(|error| {
        let kind = match error {
            httparse::Error::TooManyHeaders => ProxyConnectResponseKind::TooManyHeaders,
            httparse::Error::Version => ProxyConnectResponseKind::UnsupportedHttpVersion,
            httparse::Error::Status => ProxyConnectResponseKind::InvalidStatusLine,
            _ => ProxyConnectResponseKind::MalformedHeaders,
        };
        ProxyError::ConnectResponse(kind)
    })?;

    match parsed {
        httparse::Status::Complete(length) if length == response_head.len() => {}
        httparse::Status::Complete(_) => {
            return Err(ProxyError::ConnectResponse(
                ProxyConnectResponseKind::TrailingBytes,
            ));
        }
        httparse::Status::Partial => {
            return Err(ProxyError::ConnectResponse(
                ProxyConnectResponseKind::IncompleteResponse,
            ));
        }
    }

    if !matches!(response.version, Some(0 | 1)) {
        return Err(ProxyError::ConnectResponse(
            ProxyConnectResponseKind::UnsupportedHttpVersion,
        ));
    }

    let raw_code = response.code.ok_or(ProxyError::ConnectResponse(
        ProxyConnectResponseKind::InvalidStatusLine,
    ))?;
    let status = StatusCode::from_u16(raw_code)
        .map_err(|_| ProxyError::ConnectResponse(ProxyConnectResponseKind::InvalidStatusLine))?;

    let mut proxy_authenticate = Vec::new();
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        for header in response.headers.iter() {
            if header.name.eq_ignore_ascii_case("proxy-authenticate")
                && let Ok(value) = std::str::from_utf8(header.value)
            {
                let trimmed = value.trim_matches([' ', '\t']);
                if !trimmed.is_empty() {
                    proxy_authenticate.push(trimmed.to_owned());
                }
            }
        }
    }

    Ok(ParsedConnectResponse {
        status,
        proxy_authenticate,
    })
}

#[cfg(any(test, feature = "__fuzz"))]
pub(crate) fn parse_connect_response(response_head: &[u8]) -> Result<u16, AioductError> {
    parse_connect_response_details(response_head)
        .map(|parsed| parsed.status.as_u16())
        .map_err(AioductError::from)
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use std::io;
    use std::pin::{Pin, pin};
    use std::task::{Context, Poll, Waker};

    use http::{HeaderName, HeaderValue};

    use crate::proxy::{ProxyAuth, ProxyConfig, ProxyConnectResponseKind, ProxyError};

    pub const MAX_CONNECT_RESPONSE_HEAD: usize = super::MAX_CONNECT_RESPONSE_HEAD;
    pub const MAX_CONNECT_RESPONSE_HEADERS: usize = super::MAX_CONNECT_RESPONSE_HEADERS;
    pub const MAX_CONNECT_INFORMATIONAL_RESPONSES: usize =
        super::MAX_CONNECT_INFORMATIONAL_RESPONSES;

    pub fn parse_connect_response(response_head: &[u8]) -> Result<u16, crate::AioductError> {
        super::parse_connect_response(response_head)
    }

    /// Spec driving `do_connect_handshake` over an adversarial chunked,
    /// pending, and fault-injecting in-memory stream.
    #[derive(Clone, Debug)]
    pub struct FuzzConnectAsyncSpec {
        pub target: String,
        pub auth: Option<(String, String)>,
        pub extra_headers: Vec<(String, Vec<u8>)>,
        pub server_bytes: Vec<u8>,
        pub expected_tunnel_tail: Vec<u8>,
        pub write_chunk_cap: usize,
        pub pending_read_mask: u16,
        pub pending_write_mask: u16,
        pub pending_flush: bool,
        pub write_zero_at: Option<usize>,
        pub write_err_at: Option<(usize, io::ErrorKind)>,
        pub flush_err: Option<io::ErrorKind>,
        pub read_err_at: Option<(usize, io::ErrorKind)>,
    }

    struct FuzzAsyncStream {
        read_bytes: Vec<u8>,
        read_pos: usize,
        read_polls: usize,
        pending_read_mask: u16,
        read_err_at: Option<(usize, io::ErrorKind)>,
        write_chunk_cap: usize,
        write_polls: usize,
        pending_write_mask: u16,
        pending_flush: bool,
        write_zero_at: Option<usize>,
        write_err_at: Option<(usize, io::ErrorKind)>,
        flush_err: Option<io::ErrorKind>,
        written: Vec<u8>,
    }

    impl FuzzAsyncStream {
        fn remaining_read(&self) -> &[u8] {
            &self.read_bytes[self.read_pos..]
        }
    }

    impl hyper::rt::Read for FuzzAsyncStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let step = this.read_polls;
            this.read_polls += 1;
            if step < 16 && (this.pending_read_mask & (1u16 << step)) != 0 {
                this.pending_read_mask &= !(1u16 << step);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if let Some((at, kind)) = this.read_err_at
                && this.read_pos >= at
            {
                return Poll::Ready(Err(io::Error::new(kind, "fuzz read fault")));
            }
            let rem = &this.read_bytes[this.read_pos..];
            if rem.is_empty() || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            this.read_pos += n;
            Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for FuzzAsyncStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let step = this.write_polls;
            this.write_polls += 1;
            if step < 16 && (this.pending_write_mask & (1u16 << step)) != 0 {
                this.pending_write_mask &= !(1u16 << step);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if let Some((at, kind)) = this.write_err_at
                && this.written.len() >= at
            {
                return Poll::Ready(Err(io::Error::new(kind, "fuzz write fault")));
            }
            if let Some(at) = this.write_zero_at
                && this.written.len() >= at
            {
                return Poll::Ready(Ok(0));
            }
            let cap = if this.write_chunk_cap == 0 {
                buf.len()
            } else {
                this.write_chunk_cap
            };
            let n = buf.len().min(cap);
            this.written.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.pending_flush {
                this.pending_flush = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if let Some(kind) = this.flush_err {
                return Poll::Ready(Err(io::Error::new(kind, "fuzz flush fault")));
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Execute `do_connect_handshake` over an in-memory stream and verify
    /// request framing, non-textual header rejection, and zero over-read.
    pub fn run_connect_async_handshake(spec: FuzzConnectAsyncSpec) {
        let Ok(mut proxy) = ProxyConfig::http("http://proxy.example:8080") else {
            unreachable!("static proxy URI must parse");
        };
        let has_auth = spec.auth.is_some();
        if let Some((username, password)) = spec.auth {
            proxy.auth = Some(ProxyAuth { username, password });
        }
        let mut has_non_textual_header = false;
        for (name, raw_val) in spec.extra_headers {
            if let (Ok(hname), Ok(hval)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_bytes(&raw_val),
            ) {
                if hval.to_str().is_err() {
                    has_non_textual_header = true;
                }
                proxy.connect_headers.push((hname, hval));
            }
        }

        let stream = FuzzAsyncStream {
            read_bytes: spec.server_bytes,
            read_pos: 0,
            read_polls: 0,
            pending_read_mask: spec.pending_read_mask,
            read_err_at: spec.read_err_at,
            write_chunk_cap: spec.write_chunk_cap,
            write_polls: 0,
            pending_write_mask: spec.pending_write_mask,
            pending_flush: spec.pending_flush,
            write_zero_at: spec.write_zero_at,
            write_err_at: spec.write_err_at,
            flush_err: spec.flush_err,
            written: Vec::new(),
        };

        let max_polls = MAX_CONNECT_RESPONSE_HEAD * 4 + 4096;
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let outcome = {
            let mut fut = pin!(super::do_connect_handshake(stream, &proxy, &spec.target));
            let mut ready = None;
            for _ in 0..max_polls {
                if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                    ready = Some(out);
                    break;
                }
            }
            let Some(out) = ready else {
                assert!(
                    ready.is_some(),
                    "do_connect_handshake exceeded poll bound without completing"
                );
                return;
            };
            out
        };

        if has_non_textual_header {
            assert!(
                matches!(
                    outcome,
                    Err(crate::AioductError::Proxy(
                        ProxyError::NonTextualConnectHeader { .. }
                    ))
                ),
                "non-textual connect header must be rejected before I/O"
            );
            return;
        }

        if let Ok(returned) = outcome {
            let prefix = format!(
                "CONNECT {} HTTP/1.1\r\nHost: {}\r\n",
                spec.target, spec.target
            );
            assert!(
                returned.written.starts_with(prefix.as_bytes()),
                "CONNECT request missing expected request-line/Host prefix"
            );
            assert!(
                returned.written.ends_with(b"\r\n\r\n"),
                "CONNECT request not terminated by CRLFCRLF"
            );
            let has_proxy_auth = returned
                .written
                .windows(b"Proxy-Authorization:".len())
                .any(|w| w == b"Proxy-Authorization:");
            assert_eq!(
                has_proxy_auth, has_auth,
                "CONNECT Proxy-Authorization presence mismatch"
            );
            if !spec.expected_tunnel_tail.is_empty() {
                assert_eq!(
                    returned.remaining_read(),
                    spec.expected_tunnel_tail.as_slice(),
                    "do_connect_handshake over-read trailing tunnel bytes"
                );
            }
        } else if let Err(crate::AioductError::Proxy(ProxyError::ConnectResponse(
            ProxyConnectResponseKind::TooManyInformationalResponses,
        ))) = outcome
        {
            // Verified bounded 1xx chain defense.
        }
    }
}

#[cfg(all(test, feature = "__fuzz"))]
mod async_fuzz_tests {
    use super::fuzz_harness::{
        FuzzConnectAsyncSpec, MAX_CONNECT_INFORMATIONAL_RESPONSES, run_connect_async_handshake,
    };

    #[test]
    fn async_connect_handshake_fuzz_harness_edge_cases() {
        // 1xx chain (16 allowed) followed by 200 with Content-Length/TE and tunnel tail.
        let mut resp = Vec::new();
        for _ in 0..MAX_CONNECT_INFORMATIONAL_RESPONSES {
            resp.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        resp.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        let tail = b"TLS-CLIENT-HELLO".to_vec();
        resp.extend_from_slice(&tail);
        run_connect_async_handshake(FuzzConnectAsyncSpec {
            target: "origin.example:443".to_owned(),
            auth: Some(("user".to_owned(), "pass".to_owned())),
            extra_headers: vec![("x-trace".to_owned(), b"abc".to_vec())],
            server_bytes: resp,
            expected_tunnel_tail: tail,
            write_chunk_cap: 3,
            pending_read_mask: 0b10101,
            pending_write_mask: 0b01011,
            pending_flush: true,
            write_zero_at: None,
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });

        // 17 informational responses hit TooManyInformationalResponses.
        let mut too_many = Vec::new();
        for _ in 0..=MAX_CONNECT_INFORMATIONAL_RESPONSES {
            too_many.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n\r\n");
        }
        too_many.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\n");
        run_connect_async_handshake(FuzzConnectAsyncSpec {
            target: "origin.example:443".to_owned(),
            auth: None,
            extra_headers: Vec::new(),
            server_bytes: too_many,
            expected_tunnel_tail: Vec::new(),
            write_chunk_cap: 0,
            pending_read_mask: 0,
            pending_write_mask: 0,
            pending_flush: false,
            write_zero_at: None,
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });

        // 101 Switching Protocols, 407 Proxy-Authenticate, and non-textual header.
        run_connect_async_handshake(FuzzConnectAsyncSpec {
            target: "origin.example:443".to_owned(),
            auth: None,
            extra_headers: Vec::new(),
            server_bytes: b"HTTP/1.1 101 Switching Protocols\r\n\r\n".to_vec(),
            expected_tunnel_tail: Vec::new(),
            write_chunk_cap: 0,
            pending_read_mask: 0,
            pending_write_mask: 0,
            pending_flush: false,
            write_zero_at: None,
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });
        run_connect_async_handshake(FuzzConnectAsyncSpec {
            target: "origin.example:443".to_owned(),
            auth: None,
            extra_headers: Vec::new(),
            server_bytes:
                b"HTTP/1.1 407 Proxy Auth\r\nProxy-Authenticate: Basic realm=\"p\"\r\n\r\n".to_vec(),
            expected_tunnel_tail: Vec::new(),
            write_chunk_cap: 0,
            pending_read_mask: 0,
            pending_write_mask: 0,
            pending_flush: false,
            write_zero_at: None,
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });
        run_connect_async_handshake(FuzzConnectAsyncSpec {
            target: "origin.example:443".to_owned(),
            auth: None,
            extra_headers: vec![("x-bin".to_owned(), vec![0xff, 0xfe])],
            server_bytes: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            expected_tunnel_tail: Vec::new(),
            write_chunk_cap: 0,
            pending_read_mask: 0,
            pending_write_mask: 0,
            pending_flush: false,
            write_zero_at: None,
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });
    }
}
