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
    pub const MAX_CONNECT_RESPONSE_HEAD: usize = super::MAX_CONNECT_RESPONSE_HEAD;
    pub const MAX_CONNECT_RESPONSE_HEADERS: usize = super::MAX_CONNECT_RESPONSE_HEADERS;

    pub fn parse_connect_response(response_head: &[u8]) -> Result<u16, crate::AioductError> {
        super::parse_connect_response(response_head)
    }
}
