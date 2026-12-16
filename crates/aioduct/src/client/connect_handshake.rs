use std::pin::Pin;

use crate::error::AioductError;
use crate::proxy::ProxyConfig;

const MAX_CONNECT_RESPONSE_HEAD: usize = 8192;
const MAX_CONNECT_RESPONSE_HEADERS: usize = 64;
const MAX_CONNECT_INFORMATIONAL_RESPONSES: usize = 16;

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
        let value_str = value.to_str().map_err(|e| {
            AioductError::InvalidHeader(format!(
                "proxy CONNECT header `{}` is not valid HTTP/1 text: {e}",
                name.as_str()
            ))
        })?;
        connect_msg.push_str(&format!("{}: {value_str}\r\n", name.as_str()));
    }
    connect_msg.push_str("\r\n");

    let buf = connect_msg.into_bytes();
    let mut written = 0;
    while written < buf.len() {
        let n = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_write(cx, &buf[written..]))
            .await
            .map_err(AioductError::Io)?;
        if n == 0 {
            return Err(AioductError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "proxy closed connection during CONNECT handshake",
            )));
        }
        written += n;
    }

    // Flush after write: completion-based runtimes may buffer writes
    // internally; poll_flush ensures bytes reach the proxy before we
    // start reading the CONNECT response.
    std::future::poll_fn(|cx| Pin::new(&mut stream).poll_flush(cx))
        .await
        .map_err(AioductError::Io)?;

    let mut informational_responses = 0;
    loop {
        let mut resp_buf = Vec::with_capacity(256);
        loop {
            let mut one = [0u8; 1];
            let mut read_buf = hyper::rt::ReadBuf::new(&mut one);
            std::future::poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, read_buf.unfilled()))
                .await
                .map_err(AioductError::Io)?;

            if read_buf.filled().is_empty() {
                return Err(AioductError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "proxy closed connection during CONNECT handshake",
                )));
            }
            resp_buf.push(one[0]);

            if resp_buf.len() > MAX_CONNECT_RESPONSE_HEAD {
                return Err(AioductError::Other("CONNECT response too large".into()));
            }

            if resp_buf.len() >= 4 && resp_buf[resp_buf.len() - 4..] == *b"\r\n\r\n" {
                break;
            }
        }

        let status_code = parse_connect_response(&resp_buf)?;
        if status_code == 101 {
            return Err(AioductError::Other(
                "CONNECT proxy switched protocols with status 101 before establishing a tunnel"
                    .into(),
            ));
        }
        if (100..=199).contains(&status_code) {
            informational_responses += 1;
            if informational_responses > MAX_CONNECT_INFORMATIONAL_RESPONSES {
                return Err(AioductError::Other(
                    "too many informational CONNECT responses".into(),
                ));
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
            return Err(AioductError::Other(
                format!("CONNECT tunnel failed with status {status_code}").into(),
            ));
        }
        return Ok(stream);
    }
}

pub(crate) fn parse_connect_response(response_head: &[u8]) -> Result<u16, AioductError> {
    if !response_head.ends_with(b"\r\n\r\n")
        || response_head.iter().enumerate().any(|(index, byte)| {
            (*byte == b'\n' && (index == 0 || response_head[index - 1] != b'\r'))
                || (*byte == b'\r' && response_head.get(index + 1).copied() != Some(b'\n'))
        })
    {
        return Err(AioductError::Other(
            "malformed CONNECT response: lines must use CRLF framing".into(),
        ));
    }

    let mut headers = [httparse::EMPTY_HEADER; MAX_CONNECT_RESPONSE_HEADERS];
    let mut response = httparse::Response::new(&mut headers);
    let parsed = response.parse(response_head).map_err(|error| {
        AioductError::Other(format!("malformed CONNECT response: {error}").into())
    })?;

    match parsed {
        httparse::Status::Complete(length) if length == response_head.len() => {}
        httparse::Status::Complete(_) => {
            return Err(AioductError::Other(
                "malformed CONNECT response: bytes follow the header section".into(),
            ));
        }
        httparse::Status::Partial => {
            return Err(AioductError::Other("incomplete CONNECT response".into()));
        }
    }

    if !matches!(response.version, Some(0 | 1)) {
        return Err(AioductError::Other(
            "CONNECT proxy must respond with HTTP/1.0 or HTTP/1.1".into(),
        ));
    }

    response
        .code
        .ok_or_else(|| AioductError::Other("CONNECT response is missing a status code".into()))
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
