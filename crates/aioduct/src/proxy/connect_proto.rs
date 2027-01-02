//! Pure Sans-IO HTTP `CONNECT` tunnel handshake state machine and incremental
//! RFC 9110 §9.3.6 / RFC 9112 §§2.2, 4 response head parser.
//!
//! Runtime-free, socket-free, clock-free, and `#![forbid(unsafe_code)]` so every
//! outbound request encoding check, flush ordering invariant, CRLF-framing
//! rejection, `1xx` interim response bound, `101` rejection, `407`
//! `Proxy-Authenticate` extraction, and lossless leftover tunnel-byte boundary
//! is deterministically verifiable under unit tests, libFuzzer, and Miri.

#![forbid(unsafe_code)]

use std::io;
use std::str;

use http::StatusCode;

#[cfg(any(test, feature = "__fuzz"))]
use crate::AioductError;
use crate::proxy::{ProxyConfig, ProxyConnectResponseKind, ProxyError, ProxyProtocol};
use crate::proxy_credential::validate_basic_credentials_message;

/// Maximum byte length of a single HTTP `CONNECT` response head (including `\r\n\r\n`).
pub(crate) const MAX_CONNECT_RESPONSE_HEAD: usize = 8192;
/// Maximum number of header fields permitted in a single `CONNECT` response head.
pub(crate) const MAX_CONNECT_RESPONSE_HEADERS: usize = 64;
/// Maximum number of `1xx` informational responses permitted before a final `CONNECT` response.
pub(crate) const MAX_CONNECT_INFORMATIONAL_RESPONSES: usize = 16;

/// Parsed status code and optional `407` `Proxy-Authenticate` challenges from
/// an HTTP `CONNECT` response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedConnectResponse {
    /// Parsed HTTP status code.
    pub(crate) status: StatusCode,
    /// Trimmed UTF-8 `Proxy-Authenticate` values (populated only when `status == 407`).
    pub(crate) proxy_authenticate: Vec<String>,
}

/// Next I/O operation required to advance [`ConnectHandshake`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectAction<'a> {
    /// Write a non-empty prefix of these request bytes, then call
    /// [`ConnectHandshake::advance_tx`].
    Write(&'a [u8]),
    /// Flush the outbound transport before reading the proxy response, then
    /// call [`ConnectHandshake::on_flushed`].
    Flush,
    /// Read an arbitrary chunk from the peer and pass it to
    /// [`ConnectHandshake::feed`] (or call [`ConnectHandshake::on_eof`] on 0
    /// bytes).
    Read,
    /// Handshake succeeded with a `2xx` response; any unconsumed suffix
    /// `&input[consumed..]` from the final [`ConnectHandshake::feed`] call
    /// belongs to the tunneled stream.
    #[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
    Complete(&'a ParsedConnectResponse),
}

enum State {
    Writing {
        tx: Vec<u8>,
        written: usize,
    },
    Flushing,
    Reading {
        head_buf: Vec<u8>,
        informational_responses: usize,
    },
    Complete(ParsedConnectResponse),
    Failed,
}

/// Pure Sans-IO byte-buffered state machine for an HTTP/1.1 `CONNECT` tunnel
/// handshake (RFC 9110 §9.3.6 / RFC 9112 §§2.2, 4).
pub(crate) struct ConnectHandshake {
    protocol: ProxyProtocol,
    state: State,
}

impl ConnectHandshake {
    /// Validate `proxy`'s custom `CONNECT` headers and build a new HTTP
    /// `CONNECT` handshake state machine for `target` (`host:port`).
    ///
    /// Rejects non-textual `CONNECT` header values upfront before any I/O.
    pub(crate) fn new(proxy: &ProxyConfig, target: &str) -> Result<Self, ProxyError> {
        let tx = encode_connect_request(proxy, target)?;
        Ok(Self {
            protocol: proxy.scheme.protocol(),
            state: State::Writing { tx, written: 0 },
        })
    }

    /// Proxy protocol (`Http` or `Https`) associated with this handshake.
    pub(crate) const fn protocol(&self) -> ProxyProtocol {
        self.protocol
    }

    /// Inspect the next required I/O action for the driving transport.
    pub(crate) fn action(&self) -> Result<ConnectAction<'_>, ProxyError> {
        match &self.state {
            State::Writing { tx, written } => Ok(ConnectAction::Write(&tx[*written..])),
            State::Flushing => Ok(ConnectAction::Flush),
            State::Reading { .. } => Ok(ConnectAction::Read),
            State::Complete(parsed) => Ok(ConnectAction::Complete(parsed)),
            State::Failed => Err(ProxyError::Internal {
                message: "HTTP CONNECT handshake state machine already failed",
            }),
        }
    }

    /// Record that `n` outbound request bytes were written to the peer.
    pub(crate) fn advance_tx(&mut self, n: usize) -> Result<(), ProxyError> {
        let State::Writing { tx, written } = &mut self.state else {
            self.state = State::Failed;
            return Err(ProxyError::Internal {
                message: "HTTP CONNECT advance_tx called outside Writing state",
            });
        };
        let remaining = tx.len().saturating_sub(*written);
        if n == 0 || n > remaining {
            self.state = State::Failed;
            return Err(ProxyError::Internal {
                message: "HTTP CONNECT advance_tx byte count out of bounds",
            });
        }
        *written += n;
        if *written == tx.len() {
            self.state = State::Flushing;
        }
        Ok(())
    }

    /// Record that the outbound transport was flushed after writing the request.
    pub(crate) fn on_flushed(&mut self) -> Result<(), ProxyError> {
        if !matches!(self.state, State::Flushing) {
            self.state = State::Failed;
            return Err(ProxyError::Internal {
                message: "HTTP CONNECT on_flushed called outside Flushing state",
            });
        }
        self.state = State::Reading {
            head_buf: Vec::with_capacity(256),
            informational_responses: 0,
        };
        Ok(())
    }

    /// Incrementally feed response bytes from the peer and return the exact
    /// number of bytes consumed from `input`.
    ///
    /// Processes arbitrarily chunked or coalesced input — including multiple
    /// `1xx` interim responses, the final `2xx` header block, and pipelined
    /// tunnel bytes in a single call — and stops immediately after the final
    /// `2xx` `\r\n\r\n` terminator so `&input[consumed..]` is preserved
    /// losslessly as tunneled application data.
    pub(crate) fn feed(&mut self, input: &[u8]) -> Result<usize, ProxyError> {
        let State::Reading {
            head_buf,
            informational_responses,
        } = &mut self.state
        else {
            self.state = State::Failed;
            return Err(ProxyError::Internal {
                message: "HTTP CONNECT feed called outside Reading state",
            });
        };

        for (index, &byte) in input.iter().enumerate() {
            let prev = head_buf.last().copied();
            if (byte == b'\n' && prev != Some(b'\r')) || (prev == Some(b'\r') && byte != b'\n') {
                self.state = State::Failed;
                return Err(ProxyError::ConnectResponse(
                    ProxyConnectResponseKind::NonCrlfLineEnding,
                ));
            }
            if head_buf.len() >= MAX_CONNECT_RESPONSE_HEAD {
                self.state = State::Failed;
                return Err(ProxyError::ConnectResponse(
                    ProxyConnectResponseKind::ResponseTooLarge,
                ));
            }
            head_buf.push(byte);

            if head_buf.len() >= 4 && head_buf[head_buf.len() - 4..] == *b"\r\n\r\n" {
                let parsed = match parse_connect_response_details(head_buf) {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        self.state = State::Failed;
                        return Err(err);
                    }
                };
                let status_code = parsed.status.as_u16();
                if parsed.status == StatusCode::SWITCHING_PROTOCOLS {
                    self.state = State::Failed;
                    return Err(ProxyError::ConnectResponse(
                        ProxyConnectResponseKind::UnexpectedSwitchingProtocols,
                    ));
                }
                if (100..=199).contains(&status_code) {
                    *informational_responses += 1;
                    if *informational_responses > MAX_CONNECT_INFORMATIONAL_RESPONSES {
                        self.state = State::Failed;
                        return Err(ProxyError::ConnectResponse(
                            ProxyConnectResponseKind::TooManyInformationalResponses,
                        ));
                    }
                    head_buf.clear();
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
                    self.state = State::Failed;
                    return Err(ProxyError::ConnectRejected {
                        status: parsed.status,
                        proxy_authenticate: parsed.proxy_authenticate,
                    });
                }
                self.state = State::Complete(parsed);
                return Ok(index + 1);
            }
        }

        Ok(input.len())
    }

    /// Report an unexpected EOF from the peer before handshake completion.
    ///
    /// Valid only in the reading phase; calling `on_eof` out of phase or after
    /// completion poisons the state machine and returns [`ProxyError::Internal`].
    pub(crate) fn on_eof(&mut self) -> ProxyError {
        let in_reading = matches!(self.state, State::Reading { .. });
        self.state = State::Failed;
        if in_reading {
            ProxyError::Io {
                protocol: self.protocol,
                kind: io::ErrorKind::UnexpectedEof,
                os_code: None,
                message: "proxy closed connection during CONNECT handshake".to_owned(),
            }
        } else {
            ProxyError::Internal {
                message: "HTTP CONNECT on_eof called outside Reading state",
            }
        }
    }

    /// Report a zero-byte write (`WriteZero`) from the peer transport.
    ///
    /// Valid only in the writing phase; calling `on_write_zero` out of phase
    /// or after completion poisons the state machine and returns
    /// [`ProxyError::Internal`].
    pub(crate) fn on_write_zero(&mut self) -> ProxyError {
        let in_writing = matches!(self.state, State::Writing { .. });
        self.state = State::Failed;
        if in_writing {
            ProxyError::Io {
                protocol: self.protocol,
                kind: io::ErrorKind::WriteZero,
                os_code: None,
                message: "proxy closed connection during CONNECT handshake".to_owned(),
            }
        } else {
            ProxyError::Internal {
                message: "HTTP CONNECT on_write_zero called outside Writing state",
            }
        }
    }
}

/// Encode an HTTP/1.1 `CONNECT target HTTP/1.1` request head with optional
/// `Proxy-Authorization` and validated textual custom headers.
pub(crate) fn encode_connect_request(
    proxy: &ProxyConfig,
    target: &str,
) -> Result<Vec<u8>, ProxyError> {
    if target.is_empty() || target.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(ProxyError::InvalidUrl {
            message:
                "HTTP CONNECT target must be a non-empty ASCII authority without whitespace or control characters"
                    .to_owned(),
        });
    }

    //= references/rfc/rfc9110.txt#section-9.3.6
    //# CONNECT uses a special form of request target, unique to this method,
    //# consisting of only the host and port number of the tunnel
    //# destination, separated by a colon.  There is no default port; a
    //# client MUST send the port number even if the CONNECT request is based
    //# on a URI reference that contains an authority component with an
    //# elided port (Section 4.1).
    let mut connect_msg = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(auth) = proxy.auth.as_ref() {
        validate_basic_credentials_message(&auth.username, &auth.password)
            .map_err(|message| ProxyError::InvalidBasicCredentials { message })?;
        if let Some(auth_value) = proxy.connect_header(target) {
            connect_msg.push_str(&format!("Proxy-Authorization: {auth_value}\r\n"));
        }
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
    Ok(connect_msg.into_bytes())
}

/// Strictly parse a single CRLF-terminated HTTP/1.x `CONNECT` response head.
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
                && let Ok(value) = str::from_utf8(header.value)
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
    use http::{HeaderName, HeaderValue};

    use crate::AioductError;
    use crate::proxy::{ProxyAuth, ProxyConfig, ProxyError};
    use crate::proxy_credential::validate_basic_credentials_message;

    use super::{ConnectAction, ConnectHandshake, ParsedConnectResponse};

    pub const MAX_CONNECT_RESPONSE_HEAD: usize = super::MAX_CONNECT_RESPONSE_HEAD;
    pub const MAX_CONNECT_RESPONSE_HEADERS: usize = super::MAX_CONNECT_RESPONSE_HEADERS;
    pub const MAX_CONNECT_INFORMATIONAL_RESPONSES: usize =
        super::MAX_CONNECT_INFORMATIONAL_RESPONSES;

    pub fn parse_connect_response(response_head: &[u8]) -> Result<u16, AioductError> {
        super::parse_connect_response(response_head)
    }

    type DriveOutcome = (Vec<u8>, Result<(ParsedConnectResponse, usize), ProxyError>);

    fn drive_with_splits(
        mut machine: ConnectHandshake,
        server_bytes: &[u8],
        write_step: usize,
        read_splits: &[usize],
    ) -> DriveOutcome {
        let mut written = Vec::new();
        let mut flushed = false;
        let mut pos = 0usize;
        let mut split_idx = 0usize;

        loop {
            match machine.action() {
                Ok(ConnectAction::Write(pending)) => {
                    assert!(!flushed, "CONNECT wrote bytes after flushing");
                    let take = if write_step == 0 {
                        pending.len()
                    } else {
                        pending.len().min(write_step)
                    };
                    written.extend_from_slice(&pending[..take]);
                    if let Err(err) = machine.advance_tx(take) {
                        return (written, Err(err));
                    }
                }
                Ok(ConnectAction::Flush) => {
                    assert!(!flushed, "CONNECT requested duplicate flush");
                    flushed = true;
                    if let Err(err) = machine.on_flushed() {
                        return (written, Err(err));
                    }
                }
                Ok(ConnectAction::Read) => {
                    assert!(flushed, "CONNECT read before flush");
                    if pos >= server_bytes.len() {
                        let err = machine.on_eof();
                        return (written, Err(err));
                    }
                    let chunk_len = match read_splits.get(split_idx).copied() {
                        Some(0) | None => server_bytes.len() - pos,
                        Some(n) => (server_bytes.len() - pos).min(n),
                    };
                    split_idx += 1;
                    let chunk = &server_bytes[pos..pos + chunk_len];
                    match machine.feed(chunk) {
                        Ok(consumed) => {
                            assert!(consumed <= chunk.len());
                            pos += consumed;
                        }
                        Err(err) => return (written, Err(err)),
                    }
                }
                Ok(ConnectAction::Complete(parsed)) => {
                    return (written, Ok((parsed.clone(), pos)));
                }
                Err(err) => return (written, Err(err)),
            }
        }
    }

    /// Verify strict chunk-boundary invariance for [`ConnectHandshake`] across
    /// whole-buffer, 1-byte, and arbitrary fuzz-driven splits.
    pub fn check_connect_state_machine_chunk_invariance(
        target: &str,
        auth: Option<(&str, &str)>,
        extra_headers: &[(&str, &[u8])],
        server_bytes: &[u8],
        read_splits: &[usize],
    ) {
        let Ok(mut proxy) = ProxyConfig::http("http://proxy.example:8080") else {
            return;
        };
        if let Some((username, password)) = auth {
            proxy.auth = Some(ProxyAuth {
                username: username.to_owned(),
                password: password.to_owned(),
            });
        }
        let mut has_non_textual = false;
        for &(name, val) in extra_headers {
            if let (Ok(hname), Ok(hval)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_bytes(val),
            ) {
                if hval.to_str().is_err() {
                    has_non_textual = true;
                }
                proxy.connect_headers.push((hname, hval));
            }
        }

        let target_invalid = target.is_empty() || target.bytes().any(|b| b <= 0x20 || b >= 0x7f);
        let auth_invalid = proxy
            .auth
            .as_ref()
            .is_some_and(|a| validate_basic_credentials_message(&a.username, &a.password).is_err());

        let m_whole = ConnectHandshake::new(&proxy, target);
        if target_invalid {
            assert!(
                matches!(m_whole, Err(ProxyError::InvalidUrl { .. })),
                "invalid target must fail with InvalidUrl, got {:?}",
                m_whole.err()
            );
            return;
        }
        if auth_invalid {
            assert!(
                matches!(m_whole, Err(ProxyError::InvalidBasicCredentials { .. })),
                "invalid Basic auth must fail with InvalidBasicCredentials, got {:?}",
                m_whole.err()
            );
            return;
        }
        if has_non_textual {
            assert!(
                matches!(m_whole, Err(ProxyError::NonTextualConnectHeader { .. })),
                "non-textual connect header must fail with NonTextualConnectHeader, got {:?}",
                m_whole.err()
            );
            return;
        }
        assert!(
            m_whole.is_ok(),
            "ConnectHandshake::new failed on valid textual inputs: {:?}",
            m_whole.err()
        );
        let Ok(m_whole) = m_whole else {
            return;
        };
        let m_one = ConnectHandshake::new(&proxy, target);
        assert!(m_one.is_ok(), "ConnectHandshake::new must be deterministic");
        let Ok(m_one) = m_one else {
            return;
        };
        let m_split = ConnectHandshake::new(&proxy, target);
        assert!(
            m_split.is_ok(),
            "ConnectHandshake::new must be deterministic"
        );
        let Ok(m_split) = m_split else {
            return;
        };

        let one_splits = vec![1usize; server_bytes.len().saturating_add(1)];
        let (tx_whole, res_whole) = drive_with_splits(m_whole, server_bytes, 0, &[]);
        let (tx_one, res_one) = drive_with_splits(m_one, server_bytes, 1, &one_splits);
        let (tx_split, res_split) = drive_with_splits(m_split, server_bytes, 5, read_splits);

        assert_eq!(tx_whole, tx_one, "CONNECT outbound bytes diverged");
        assert_eq!(tx_whole, tx_split, "CONNECT outbound bytes diverged");
        assert_eq!(
            res_whole, res_one,
            "CONNECT whole vs 1-byte result diverged"
        );
        assert_eq!(
            res_whole, res_split,
            "CONNECT whole vs arbitrary-split result diverged"
        );

        match &res_whole {
            Ok((parsed, consumed)) => {
                assert!(parsed.status.is_success());
                assert!(*consumed <= server_bytes.len());
                assert!(server_bytes[..*consumed].ends_with(b"\r\n\r\n"));
            }
            Err(err) => {
                assert!(
                    !matches!(err, ProxyError::Internal { .. }),
                    "valid CONNECT state-machine drive produced internal error: {err:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use http::{HeaderName, HeaderValue};

    use super::*;

    fn http_proxy() -> ProxyConfig {
        ProxyConfig::http("http://proxy.example:8080").unwrap()
    }

    fn drive_sync(
        mut machine: ConnectHandshake,
        server_bytes: &[u8],
        write_chunk: usize,
        read_chunk: usize,
    ) -> (
        Vec<u8>,
        bool,
        usize,
        Result<ParsedConnectResponse, ProxyError>,
    ) {
        let mut written = Vec::new();
        let mut flushed = false;
        let mut pos = 0usize;

        loop {
            match machine.action() {
                Ok(ConnectAction::Write(pending)) => {
                    assert!(!flushed, "write after flush");
                    let n = if write_chunk == 0 {
                        pending.len()
                    } else {
                        pending.len().min(write_chunk)
                    };
                    written.extend_from_slice(&pending[..n]);
                    machine.advance_tx(n).unwrap();
                }
                Ok(ConnectAction::Flush) => {
                    assert!(!flushed, "duplicate flush");
                    flushed = true;
                    machine.on_flushed().unwrap();
                }
                Ok(ConnectAction::Read) => {
                    assert!(flushed, "read before flush");
                    if pos >= server_bytes.len() {
                        let err = machine.on_eof();
                        return (written, flushed, pos, Err(err));
                    }
                    let n = if read_chunk == 0 {
                        server_bytes.len() - pos
                    } else {
                        (server_bytes.len() - pos).min(read_chunk)
                    };
                    match machine.feed(&server_bytes[pos..pos + n]) {
                        Ok(consumed) => pos += consumed,
                        Err(err) => return (written, flushed, pos, Err(err)),
                    }
                }
                Ok(ConnectAction::Complete(parsed)) => {
                    return (written, flushed, pos, Ok(parsed.clone()));
                }
                Err(err) => return (written, flushed, pos, Err(err)),
            }
        }
    }

    #[test]
    fn encodes_connect_request_with_auth_and_headers_and_rejects_non_textual() {
        let mut proxy = http_proxy().basic_auth("user", "pass");
        proxy.connect_headers.push((
            HeaderName::from_static("x-trace"),
            HeaderValue::from_static("abc-123"),
        ));

        let machine = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        assert_eq!(machine.protocol(), ProxyProtocol::Http);
        let (tx, flushed, consumed, res) = drive_sync(
            machine,
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            3,
            5,
        );
        assert!(flushed);
        assert_eq!(consumed, 39);
        assert_eq!(res.unwrap().status, StatusCode::OK);
        let tx_str = str::from_utf8(&tx).unwrap();
        assert!(
            tx_str
                .starts_with("CONNECT origin.example:443 HTTP/1.1\r\nHost: origin.example:443\r\n")
        );
        assert!(tx_str.contains("Proxy-Authorization: Basic "));
        assert!(tx_str.contains("x-trace: abc-123\r\n"));
        assert!(tx_str.ends_with("\r\n\r\n"));

        // Non-textual custom CONNECT header rejected before any I/O.
        let mut bad_proxy = http_proxy();
        bad_proxy.connect_headers.push((
            HeaderName::from_static("x-bin"),
            HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        ));
        assert_eq!(
            ConnectHandshake::new(&bad_proxy, "origin.example:443").err(),
            Some(ProxyError::NonTextualConnectHeader {
                header: Some("x-bin".to_owned()),
            })
        );
    }

    #[test]
    fn processes_multi_1xx_and_2xx_and_trailing_binary_tunnel_bytes_in_one_pass() {
        let proxy = http_proxy();
        let mut response = Vec::new();
        for _ in 0..MAX_CONNECT_INFORMATIONAL_RESPONSES {
            response.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        response.extend_from_slice(
            b"HTTP/1.1 200 Established\r\nContent-Length: 99\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        let head_end = response.len();
        // Trailing binary tunnel data deliberately includes bare `\n` and `\r`.
        let tail = b"\x16\x03\x03\x00\x05\n\rBINARY-TUNNEL";
        response.extend_from_slice(tail);

        for chunk in [0usize, 1, 2, 7, 64] {
            let machine = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
            let (_, flushed, consumed, res) = drive_sync(machine, &response, 0, chunk);
            assert!(flushed);
            assert_eq!(res.unwrap().status, StatusCode::OK);
            assert_eq!(consumed, head_end);
            assert_eq!(&response[consumed..], tail);
        }
    }

    #[test]
    fn enforces_101_1xx_cap_head_size_and_crlf_invariants_across_splits() {
        let proxy = http_proxy();

        // 17 informational responses rejected.
        let mut too_many_1xx = b"HTTP/1.1 103 Early Hints\r\n\r\n".repeat(17);
        too_many_1xx.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\n");
        for chunk in [0, 1, 11] {
            let m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
            let (_, _, _, res) = drive_sync(m, &too_many_1xx, 0, chunk);
            assert_eq!(
                res.unwrap_err(),
                ProxyError::ConnectResponse(
                    ProxyConnectResponseKind::TooManyInformationalResponses
                )
            );
        }

        // 101 Switching Protocols rejected immediately.
        let m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        let (_, _, _, res) = drive_sync(
            m,
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n",
            0,
            0,
        );
        assert_eq!(
            res.unwrap_err(),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::UnexpectedSwitchingProtocols)
        );

        // Bare `\r` split across chunk boundary triggers NonCrlfLineEnding immediately.
        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        let tx_len = match m.action().unwrap() {
            ConnectAction::Write(b) => b.len(),
            other => panic!("expected Write, got {other:?}"),
        };
        m.advance_tx(tx_len).unwrap();
        m.on_flushed().unwrap();
        assert_eq!(m.feed(b"HTTP/1.1 200 OK\r").unwrap(), 16);
        assert_eq!(
            m.feed(b"BAD"),
            Err(ProxyError::ConnectResponse(
                ProxyConnectResponseKind::NonCrlfLineEnding
            ))
        );

        // Exact MAX_CONNECT_RESPONSE_HEAD succeeds; MAX + 1 fails with ResponseTooLarge.
        let prefix = b"HTTP/1.1 200 OK\r\nX-Pad: ";
        let suffix = b"\r\n\r\n";
        let exact_pad = MAX_CONNECT_RESPONSE_HEAD - prefix.len() - suffix.len();
        let mut exact_max = Vec::with_capacity(MAX_CONNECT_RESPONSE_HEAD);
        exact_max.extend_from_slice(prefix);
        exact_max.extend(std::iter::repeat_n(b'a', exact_pad));
        exact_max.extend_from_slice(suffix);
        assert_eq!(exact_max.len(), MAX_CONNECT_RESPONSE_HEAD);

        let m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        let (_, _, consumed, res) = drive_sync(m, &exact_max, 0, 128);
        assert_eq!(res.unwrap().status, StatusCode::OK);
        assert_eq!(consumed, MAX_CONNECT_RESPONSE_HEAD);

        let mut too_large = Vec::with_capacity(MAX_CONNECT_RESPONSE_HEAD + 1);
        too_large.extend_from_slice(prefix);
        too_large.extend(std::iter::repeat_n(b'a', exact_pad + 1));
        too_large.extend_from_slice(suffix);
        for chunk in [0, 1, 1024] {
            let m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
            let (_, _, _, res) = drive_sync(m, &too_large, 0, chunk);
            assert_eq!(
                res.unwrap_err(),
                ProxyError::ConnectResponse(ProxyConnectResponseKind::ResponseTooLarge)
            );
        }
    }

    #[test]
    fn extracts_proxy_authenticate_only_on_407_and_handles_eof_and_write_zero() {
        let proxy = http_proxy();
        let resp_407 = concat!(
            "HTTP/1.1 407 Proxy Authentication Required\r\n",
            "Proxy-Authenticate: \t Basic realm=\"corp\" \t\r\n",
            "Proxy-Authenticate:   \t \r\n",
            "\r\n"
        );
        let m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        let (_, _, _, res) = drive_sync(m, resp_407.as_bytes(), 0, 9);
        assert_eq!(
            res.unwrap_err(),
            ProxyError::ConnectRejected {
                status: StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                proxy_authenticate: vec!["Basic realm=\"corp\"".to_owned()],
            }
        );

        let resp_403 = concat!(
            "HTTP/1.1 403 Forbidden\r\n",
            "Proxy-Authenticate: Basic realm=\"ignored\"\r\n",
            "\r\n"
        );
        let m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        let (_, _, _, res) = drive_sync(m, resp_403.as_bytes(), 0, 0);
        assert_eq!(
            res.unwrap_err(),
            ProxyError::ConnectRejected {
                status: StatusCode::FORBIDDEN,
                proxy_authenticate: Vec::new(),
            }
        );

        // EOF mid-response.
        let m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        let (_, _, _, res) = drive_sync(m, b"HTTP/1.1 200 OK\r\n", 0, 4);
        assert_eq!(
            res.unwrap_err().io_kind(),
            Some(io::ErrorKind::UnexpectedEof)
        );

        // WriteZero in Writing state, then post-Failed calls stay poisoned.
        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        assert_eq!(m.on_write_zero().io_kind(), Some(io::ErrorKind::WriteZero));
        assert!(matches!(m.action(), Err(ProxyError::Internal { .. })));
        assert!(matches!(m.on_eof(), ProxyError::Internal { .. }));
        assert!(matches!(m.on_write_zero(), ProxyError::Internal { .. }));

        // Out-of-phase feed, on_eof, on_flushed, advance_tx(0), advance_tx(rem + 1).
        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        assert!(matches!(m.feed(b"x"), Err(ProxyError::Internal { .. })));

        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        assert!(matches!(m.on_eof(), ProxyError::Internal { .. }));

        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        assert!(matches!(m.on_flushed(), Err(ProxyError::Internal { .. })));

        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        assert!(matches!(m.advance_tx(0), Err(ProxyError::Internal { .. })));

        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        let rem = match m.action().unwrap() {
            ConnectAction::Write(b) => b.len(),
            other => panic!("expected Write, got {other:?}"),
        };
        assert!(matches!(
            m.advance_tx(rem + 1),
            Err(ProxyError::Internal { .. })
        ));

        // Out-of-phase on_eof / on_write_zero in Flushing, Reading, and Complete states.
        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        m.advance_tx(rem).unwrap();
        assert!(matches!(m.on_eof(), ProxyError::Internal { .. }));

        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        m.advance_tx(rem).unwrap();
        assert!(matches!(m.on_write_zero(), ProxyError::Internal { .. }));

        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        m.advance_tx(rem).unwrap();
        m.on_flushed().unwrap();
        assert!(matches!(m.on_write_zero(), ProxyError::Internal { .. }));

        // Post-Complete calls poison to Failed with Internal.
        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        m.advance_tx(rem).unwrap();
        m.on_flushed().unwrap();
        assert_eq!(m.feed(b"HTTP/1.1 200 OK\r\n\r\n").unwrap(), 19);
        assert!(matches!(m.on_eof(), ProxyError::Internal { .. }));
        assert!(matches!(m.action(), Err(ProxyError::Internal { .. })));
    }

    #[test]
    fn handles_interim_101_empty_feed_split_terminator_407_body_and_defensive_target_validation() {
        let proxy = http_proxy();

        // (a) 100 + 101 in the same chunk, and 16x 100 + 101 -> UnexpectedSwitchingProtocols.
        let m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        let (_, _, _, res) = drive_sync(
            m,
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 Switching Protocols\r\n\r\n",
            0,
            0,
        );
        assert_eq!(
            res.unwrap_err(),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::UnexpectedSwitchingProtocols)
        );

        let mut sixteen_then_101 = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(16);
        sixteen_then_101.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n\r\n");
        let m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        let (_, _, _, res) = drive_sync(m, &sixteen_then_101, 0, 0);
        assert_eq!(
            res.unwrap_err(),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::UnexpectedSwitchingProtocols)
        );

        // (b) feed(&[]) right after '\r' preserves CRLF pairing (both valid '\n' and invalid 'X').
        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        let tx_len = match m.action().unwrap() {
            ConnectAction::Write(b) => b.len(),
            other => panic!("expected Write, got {other:?}"),
        };
        m.advance_tx(tx_len).unwrap();
        m.on_flushed().unwrap();
        assert_eq!(m.feed(b"HTTP/1.1 200 OK\r").unwrap(), 16);
        assert_eq!(m.feed(&[]).unwrap(), 0);
        assert_eq!(m.feed(b"\n\r\nTAIL").unwrap(), 3);
        assert!(matches!(m.action().unwrap(), ConnectAction::Complete(_)));

        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        m.advance_tx(tx_len).unwrap();
        m.on_flushed().unwrap();
        assert_eq!(m.feed(b"HTTP/1.1 200 OK\r").unwrap(), 16);
        assert_eq!(m.feed(&[]).unwrap(), 0);
        assert_eq!(
            m.feed(b"X"),
            Err(ProxyError::ConnectResponse(
                ProxyConnectResponseKind::NonCrlfLineEnding
            ))
        );

        // (c) "\r\n\r" split across chunks before final "\nTAIL".
        let mut m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
        m.advance_tx(tx_len).unwrap();
        m.on_flushed().unwrap();
        assert_eq!(m.feed(b"HTTP/1.1 200 OK\r\n\r").unwrap(), 18);
        assert_eq!(m.action().unwrap(), ConnectAction::Read);
        assert_eq!(m.feed(b"\nTAIL").unwrap(), 1);
        assert!(matches!(
            m.action().unwrap(),
            ConnectAction::Complete(parsed) if parsed.status == StatusCode::OK
        ));

        // (d) 407 followed by HTML body containing bare '\n' in the same chunk must yield
        // ConnectRejected (not NonCrlfLineEnding from inspecting post-header body bytes).
        let resp_407_with_lf_body = concat!(
            "HTTP/1.1 407 Proxy Auth\r\n",
            "Proxy-Authenticate: Basic realm=\"p\"\r\n",
            "\r\n",
            "<html>\n<body>auth required</body>\n</html>"
        );
        for chunk in [0usize, 1, 13] {
            let m = ConnectHandshake::new(&proxy, "origin.example:443").unwrap();
            let (_, _, _, res) = drive_sync(m, resp_407_with_lf_body.as_bytes(), 0, chunk);
            assert_eq!(
                res.unwrap_err(),
                ProxyError::ConnectRejected {
                    status: StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                    proxy_authenticate: vec!["Basic realm=\"p\"".to_owned()],
                }
            );
        }

        // (e) Defensive request-target & Basic credential validation in encode_connect_request.
        for bad_target in [
            "",
            "origin.example:443 HTTP/1.1",
            "origin.example:443\r\nX-Injected: 1",
            "origin.example:443\n",
            "origin.example:443\t",
            "origin.example:443\0",
            "origin.example:443\x7f",
            "origin.\u{00e9}xample:443",
        ] {
            assert!(
                matches!(
                    encode_connect_request(&proxy, bad_target),
                    Err(ProxyError::InvalidUrl { .. })
                ),
                "expected InvalidUrl for target {bad_target:?}"
            );
        }

        let bad_user_proxy = http_proxy().basic_auth("bad:user", "pass");
        assert!(matches!(
            encode_connect_request(&bad_user_proxy, "origin.example:443"),
            Err(ProxyError::InvalidBasicCredentials { .. })
        ));
        let bad_pw_proxy = http_proxy().basic_auth("user", "bad\r\npass");
        assert!(matches!(
            encode_connect_request(&bad_pw_proxy, "origin.example:443"),
            Err(ProxyError::InvalidBasicCredentials { .. })
        ));
    }

    #[cfg(feature = "__fuzz")]
    #[test]
    fn fuzz_harness_chunk_invariance_smoke() {
        use super::fuzz_harness::check_connect_state_machine_chunk_invariance;

        let resp = concat!(
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n",
            "TUNNEL\n\rBYTES"
        );
        check_connect_state_machine_chunk_invariance(
            "origin.example:443",
            Some(("user", "pass")),
            &[("x-trace", b"abc")],
            resp.as_bytes(),
            &[3, 5, 2, 7, 11, 4],
        );
    }
}
