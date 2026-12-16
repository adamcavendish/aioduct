//! Runtime-agnostic DNS-over-HTTPS (RFC 8484) single-exchange driver.
//!
//! Supports both HTTP/2 (RFC 8484 §5.2, negotiated via `h2` ALPN) and HTTP/1.1
//! fallback completely inline over [`DnsTransport::TcpStream`] + `rustls` with
//! `#![forbid(unsafe_code)]`, zero detached background tasks, strict `https://`
//! validation, strict `200 OK` and `application/dns-message` enforcement,
//! incremental 65,535-byte response caps, RFC 8484 §5.1 `Age` extraction, and
//! RFC 8484 §8.2 cookie/header privacy hygiene.

#![forbid(unsafe_code)]

use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::Body as _;
use http_body_util::Full;

use super::tls::{DnsTlsConfig, DohHttpVersion, connect_dns_tls, verify_doh_alpn};
use super::transport::{DnsTransport, InlineH2Executor};
use crate::dns::config::{ValidatedDohEndpoint, parse_doh_endpoint_url};
use crate::dns::machine::exchange::ExchangeTransportError;
use crate::tls::TlsStream;

/// RFC 8484 §6 media type for binary DNS wire messages.
pub(super) const DOH_MEDIA_TYPE: &str = "application/dns-message";

/// RFC 8484 §6 maximum size of a DNS wire message carried in
/// `application/dns-message`.
pub(super) const MAX_DOH_RESPONSE_BYTES: usize = u16::MAX as usize;

/// Bounded HTTP/2 flow-control window for a single-stream RFC 8484 DoH
/// exchange: fits a full 65,535-byte DNS reply plus one overflow detection byte
/// in a single RTT while bounding pre-head `DATA` buffering and `h2`'s empty
/// `DATA` frame budget.
const DOH_HTTP2_WINDOW_BYTES: u32 = 65_536;

/// Bounded HTTP/2 outbound write buffer for a single DNS query (<= 65,535 B).
const DOH_HTTP2_MAX_SEND_BUF_BYTES: usize = 65_536;

/// Bounded HTTP/1.1 response header block cap matching HTTP/2's 16 KiB default
/// `SETTINGS_MAX_HEADER_LIST_SIZE`.
const DOH_HTTP1_MAX_HEADER_BYTES: usize = 16 * 1024;

/// Bounded HTTP/1.1 read buffer cap (16 KiB headers + 64 KiB DNS payload).
const DOH_HTTP1_MAX_BUF_BYTES: usize = 80 * 1024;

/// Maximum consecutive body frames processed before yielding cooperatively to
/// the executor so 1-byte-chunk floods cannot starve `RaceDeadline` or sibling
/// tasks on single-threaded executors (`CompioRuntime`, `SmolRuntime`,
/// `AsyncIoTransport`).
const MAX_CONSECUTIVE_DOH_BODY_FRAMES: usize = 64;

const MAX_INLINE_DRIVE_PASSES: usize = 8;

/// Validated DNS-over-HTTPS response payload paired with the parsed HTTP `Age`
/// delta-seconds (RFC 8484 §5.1).
#[derive(Debug)]
pub(super) struct DohExchangeReply {
    pub(super) packet: Vec<u8>,
    pub(super) age_secs: u32,
}

fn parse_doh_endpoint(endpoint_url: &str) -> Result<ValidatedDohEndpoint, ExchangeTransportError> {
    parse_doh_endpoint_url(endpoint_url).map_err(|err| ExchangeTransportError::Http {
        status: None,
        message: err.to_string(),
    })
}

/// Execute one RFC 8484 DNS-over-HTTPS exchange over transport `T`.
///
/// The caller (`engine.rs`) wraps this future in `race_until_deadline` so TCP
/// connect, TLS handshake, HTTP handshake, request transmission, response head,
/// and bounded body reading are all strictly bounded by the attempt deadline.
pub(super) async fn exchange_doh<T: DnsTransport>(
    server_addr: SocketAddr,
    endpoint_url: &str,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<DohExchangeReply, ExchangeTransportError> {
    let endpoint = parse_doh_endpoint(endpoint_url)?;

    if packet.len() > MAX_DOH_RESPONSE_BYTES {
        return Err(ExchangeTransportError::Framing {
            message: format!(
                "DoH DNS query payload ({} bytes) exceeds 65535-byte limit",
                packet.len()
            ),
        });
    }

    let tls_stream = connect_dns_tls::<T>(
        server_addr,
        &endpoint.tls_server_name,
        tls_config.doh_client_config(),
    )
    .await?;

    let version = verify_doh_alpn(tls_stream.tls_connection().alpn_protocol())?;
    let request = build_doh_request(&endpoint, version, packet)?;

    match version {
        DohHttpVersion::Http1 => execute_doh_http1(tls_stream, request).await,
        DohHttpVersion::Http2 => execute_doh_http2::<T>(tls_stream, request).await,
    }
}

fn build_doh_request(
    endpoint: &ValidatedDohEndpoint,
    version: DohHttpVersion,
    packet: &[u8],
) -> Result<http::Request<Full<Bytes>>, ExchangeTransportError> {
    let uri = match version {
        DohHttpVersion::Http1 => endpoint.http1_uri.clone(),
        DohHttpVersion::Http2 => endpoint.http2_uri.clone(),
    };

    //= references/rfc/rfc8484.txt#section-4.1
    //# When using the POST method, the DNS query is included as the message
    //# body of the HTTP request, and the Content-Type request header field
    //# indicates the media type of the message.
    //= references/rfc/rfc8484.txt#section-4.1
    //# The DoH client SHOULD include an HTTP Accept request header field to
    //# indicate what type of content can be understood in response.
    //= references/rfc/rfc8484.txt#section-6
    //# When using the POST method, the data payload for this media type MUST
    //# NOT be encoded and is used directly as the HTTP message body.
    let mut builder = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header(http::header::CONTENT_TYPE, DOH_MEDIA_TYPE)
        .header(http::header::ACCEPT, DOH_MEDIA_TYPE)
        .header(http::header::CONTENT_LENGTH, packet.len().to_string());
    if version == DohHttpVersion::Http1 {
        builder = builder.header(http::header::HOST, &endpoint.authority);
    }

    // RFC 8484 §8.2: omit Cookie, User-Agent, Accept-Language, and other
    // identifying HTTP headers from DoH queries.
    builder
        .body(Full::new(Bytes::copy_from_slice(packet)))
        .map_err(|err| ExchangeTransportError::Http {
            status: None,
            message: format!("failed to construct DoH HTTP request: {err}"),
        })
}

#[derive(Default)]
struct ConnDriveState {
    done: bool,
    err: Option<ExchangeTransportError>,
}

async fn execute_doh_http1<S>(
    tls_stream: S,
    request: http::Request<Full<Bytes>>,
) -> Result<DohExchangeReply, ExchangeTransportError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_header_size(DOH_HTTP1_MAX_HEADER_BYTES)
        .max_buf_size(DOH_HTTP1_MAX_BUF_BYTES)
        .handshake::<_, Full<Bytes>>(tls_stream)
        .await
        .map_err(map_hyper_error)?;

    let mut conn = std::pin::pin!(conn);
    let mut conn_state = ConnDriveState::default();

    let response = drive_connection_step(
        conn.as_mut(),
        &mut conn_state,
        |_cx| false,
        || true,
        map_hyper_error,
        async { sender.send_request(request).await.map_err(map_hyper_error) },
    )
    .await?;

    collect_doh_response_body(
        conn.as_mut(),
        &mut conn_state,
        |_cx| false,
        || true,
        response,
    )
    .await
}

struct ClearH2ExecOnDrop<'a, S, E>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    E: InlineH2Executor<S>,
{
    exec: &'a E,
    _stream: std::marker::PhantomData<fn() -> S>,
}

impl<S, E> Drop for ClearH2ExecOnDrop<'_, S, E>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    E: InlineH2Executor<S>,
{
    fn drop(&mut self) {
        self.exec.clear();
    }
}

async fn execute_doh_http2<T: DnsTransport>(
    tls_stream: TlsStream<T::TcpStream>,
    request: http::Request<Full<Bytes>>,
) -> Result<DohExchangeReply, ExchangeTransportError> {
    let exec = T::H2Exec::new();
    let _clear_on_drop = ClearH2ExecOnDrop {
        exec: &exec,
        _stream: std::marker::PhantomData::<fn() -> TlsStream<T::TcpStream>>,
    };
    //= references/rfc/rfc8484.txt#section-3
    //# A DoH client MUST NOT use a different URI simply because it was
    //# discovered outside of the client's configuration (such as through
    //# HTTP/2 server push) or because a server offers an unsolicited
    //# response that appears to be a valid answer to a DNS query.
    // hyper's HTTP/2 client advertises SETTINGS_ENABLE_PUSH=0 and never accepts
    // server-pushed streams.
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(exec.clone())
        .initial_stream_window_size(DOH_HTTP2_WINDOW_BYTES)
        .initial_connection_window_size(DOH_HTTP2_WINDOW_BYTES)
        .max_send_buf_size(DOH_HTTP2_MAX_SEND_BUF_BYTES)
        .handshake::<_, Full<Bytes>>(tls_stream)
        .await
        .map_err(map_hyper_error)?;

    let mut conn = std::pin::pin!(conn);
    let mut conn_state = ConnDriveState::default();

    let response = drive_connection_step(
        conn.as_mut(),
        &mut conn_state,
        |cx| exec.poll_tasks(cx),
        || exec.is_empty(),
        map_hyper_error,
        async { sender.send_request(request).await.map_err(map_hyper_error) },
    )
    .await?;

    collect_doh_response_body(
        conn.as_mut(),
        &mut conn_state,
        |cx| exec.poll_tasks(cx),
        || exec.is_empty(),
        response,
    )
    .await
}

async fn collect_doh_response_body<C, P, E>(
    mut conn: Pin<&mut C>,
    conn_state: &mut ConnDriveState,
    mut poll_background: P,
    mut background_empty: E,
    response: http::Response<hyper::body::Incoming>,
) -> Result<DohExchangeReply, ExchangeTransportError>
where
    C: Future<Output = Result<(), hyper::Error>>,
    P: FnMut(&mut Context<'_>) -> bool,
    E: FnMut() -> bool,
{
    let (parts, mut body) = response.into_parts();
    let age_secs = validate_doh_response_head(parts.status, &parts.headers)?;

    let mut wire = Vec::new();
    let mut frames_since_yield = 0usize;
    loop {
        let next_frame = drive_connection_step(
            conn.as_mut(),
            conn_state,
            &mut poll_background,
            &mut background_empty,
            map_hyper_error,
            async {
                poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
                    .await
                    .transpose()
                    .map_err(map_hyper_error)
            },
        )
        .await?;

        let Some(frame) = next_frame else {
            break;
        };
        if let Ok(chunk) = frame.into_data() {
            append_bounded_dns_chunk(&mut wire, &chunk)?;
        }
        frames_since_yield += 1;
        if frames_since_yield >= MAX_CONSECUTIVE_DOH_BODY_FRAMES {
            frames_since_yield = 0;
            crate::runtime::executor::yield_once().await;
        }
    }

    finalize_doh_reply(wire, age_secs)
}

async fn drive_connection_step<C, ConnErr, F, O, P, E, M>(
    mut conn: Pin<&mut C>,
    conn_state: &mut ConnDriveState,
    mut poll_background: P,
    mut background_empty: E,
    map_conn_err: M,
    foreground: F,
) -> Result<O, ExchangeTransportError>
where
    C: Future<Output = Result<(), ConnErr>>,
    F: Future<Output = Result<O, ExchangeTransportError>>,
    P: FnMut(&mut Context<'_>) -> bool,
    E: FnMut() -> bool,
    M: FnOnce(ConnErr) -> ExchangeTransportError,
{
    let mut foreground = std::pin::pin!(foreground);
    let mut map_conn_err = Some(map_conn_err);
    poll_fn(|cx| {
        for pass in 0..MAX_INLINE_DRIVE_PASSES {
            if let Poll::Ready(res) = foreground.as_mut().poll(cx) {
                return Poll::Ready(res);
            }
            let mut progressed = false;
            if !conn_state.done {
                match conn.as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => {
                        conn_state.done = true;
                        progressed = true;
                    }
                    Poll::Ready(Err(err)) => {
                        // Record the connection error across steps and keep driving any
                        // active background H2 connection tasks (RFC 9113 §6.8: after a
                        // GOAWAY on the stream dispatcher, ConnTask may still finish
                        // delivering an already-accepted stream). For H1
                        // (`background_empty() == true`), this surfaces the error
                        // immediately on the same poll if `foreground` is still pending.
                        conn_state.done = true;
                        progressed = true;
                        if let Some(mapper) = map_conn_err.take() {
                            conn_state.err = Some(mapper(err));
                        }
                    }
                    Poll::Pending => {}
                }
            }
            if poll_background(cx) {
                progressed = true;
            }
            if let Poll::Ready(res) = foreground.as_mut().poll(cx) {
                return Poll::Ready(res);
            }
            if conn_state.done && background_empty() {
                return Poll::Ready(Err(conn_state
                    .err
                    .take()
                    .unwrap_or(ExchangeTransportError::UnexpectedEof)));
            }
            if !progressed {
                return Poll::Pending;
            }
            if pass + 1 == MAX_INLINE_DRIVE_PASSES {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        Poll::Pending
    })
    .await
}

/// Validate the HTTP response status and headers for an RFC 8484 DoH reply,
/// returning the parsed HTTP `Age` delta-seconds (RFC 8484 §5.1).
///
/// Rejects non-200 status codes (including redirects — DoH never follows 3xx
/// to unconfigured URIs), missing/duplicate/non-`application/dns-message`
/// `Content-Type`, unsupported `Content-Encoding` (anything other than
/// `identity`), malformed/conflicting `Content-Length`, and declared
/// `Content-Length` of `0` or `> 65535`. Ignores `Set-Cookie` headers per
/// RFC 8484 §8.2.
pub(super) fn validate_doh_response_head(
    status: http::StatusCode,
    headers: &http::HeaderMap,
) -> Result<u32, ExchangeTransportError> {
    //= references/rfc/rfc8484.txt#section-3
    //# A DoH client MUST NOT use a different URI simply because it was
    //# discovered outside of the client's configuration (such as through
    //# HTTP/2 server push) or because a server offers an unsolicited
    //# response that appears to be a valid answer to a DNS query.
    if status != http::StatusCode::OK {
        return Err(ExchangeTransportError::Http {
            status: Some(status.as_u16()),
            message: format!(
                "DoH server returned non-200 HTTP status {}",
                status.as_u16()
            ),
        });
    }

    //= references/rfc/rfc8484.txt#section-5.4
    //# In order to maximize interoperability, DoH clients and DoH servers
    //# MUST support the "application/dns-message" media type.
    if !has_valid_dns_message_content_type(headers) {
        return Err(ExchangeTransportError::Http {
            status: Some(status.as_u16()),
            message: format!(
                "DoH response missing or unexpected Content-Type (expected `{DOH_MEDIA_TYPE}`)"
            ),
        });
    }

    validate_doh_content_encoding(status, headers)?;
    validate_doh_content_length(status, headers)?;

    //= references/rfc/rfc8484.txt#section-8.2
    //# HTTP cookies SHOULD
    //# NOT be accepted by DOH clients unless they are explicitly required by
    //# a use case.
    // Any `Set-Cookie` response headers are intentionally ignored here.

    //= references/rfc/rfc8484.txt#section-5.1
    //# DoH clients MUST account for the Age response header field's value
    //# [RFC7234] when calculating the DNS TTL of a response.
    Ok(parse_http_age_secs(headers))
}

fn validate_doh_content_encoding(
    status: http::StatusCode,
    headers: &http::HeaderMap,
) -> Result<(), ExchangeTransportError> {
    for val in headers.get_all(http::header::CONTENT_ENCODING) {
        let Ok(text) = val.to_str() else {
            return Err(ExchangeTransportError::Http {
                status: Some(status.as_u16()),
                message: "DoH response carried non-UTF-8 Content-Encoding".to_owned(),
            });
        };
        for token in text.split(',') {
            let coding = token.trim();
            if coding.is_empty() || coding.eq_ignore_ascii_case("identity") {
                continue;
            }
            return Err(ExchangeTransportError::Http {
                status: Some(status.as_u16()),
                message: format!("DoH response used unsupported Content-Encoding `{coding}`"),
            });
        }
    }
    Ok(())
}

fn validate_doh_content_length(
    status: http::StatusCode,
    headers: &http::HeaderMap,
) -> Result<(), ExchangeTransportError> {
    let mut expected: Option<u64> = None;
    for val in headers.get_all(http::header::CONTENT_LENGTH) {
        let Ok(text) = val.to_str() else {
            return Err(ExchangeTransportError::Http {
                status: Some(status.as_u16()),
                message: "DoH response carried non-UTF-8 Content-Length".to_owned(),
            });
        };
        for member in text.split(',') {
            let trimmed = member.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ExchangeTransportError::Http {
                    status: Some(status.as_u16()),
                    message: format!("DoH response carried malformed Content-Length `{text}`"),
                });
            }
            // Digit-only u64 overflow strictly exceeds MAX_DOH_RESPONSE_BYTES.
            let parsed = trimmed.parse::<u64>().unwrap_or(u64::MAX);
            if let Some(prev) = expected
                && prev != parsed
            {
                return Err(ExchangeTransportError::Http {
                    status: Some(status.as_u16()),
                    message: "DoH response carried conflicting Content-Length values".to_owned(),
                });
            }
            expected = Some(parsed);
        }
    }
    if let Some(cl) = expected {
        if cl == 0 {
            return Err(ExchangeTransportError::Http {
                status: Some(status.as_u16()),
                message: "DoH response declared zero-byte Content-Length".to_owned(),
            });
        }
        if cl > MAX_DOH_RESPONSE_BYTES as u64 {
            return Err(ExchangeTransportError::Http {
                status: Some(status.as_u16()),
                message: format!(
                    "DoH response Content-Length ({cl}) exceeds {MAX_DOH_RESPONSE_BYTES}-byte DNS message limit"
                ),
            });
        }
    }
    Ok(())
}

fn has_valid_dns_message_content_type(headers: &http::HeaderMap) -> bool {
    let mut values = headers.get_all(http::header::CONTENT_TYPE).iter();
    let Some(first) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(text) = first.to_str() else {
        return false;
    };
    is_dns_message_content_type(text)
}

fn is_http_tchar(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

fn is_http_ows(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// Returns `true` if `header_value` has media type essence
/// `application/dns-message` (case-insensitive) and strictly valid RFC 9110
/// §5.6.6 `;`-delimited parameters (rejecting proxy-folded multi-value headers
/// with unquoted commas or malformed parameters).
pub(super) fn is_dns_message_content_type(header_value: &str) -> bool {
    let bytes = header_value.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() && is_http_ows(bytes[idx]) {
        idx += 1;
    }
    let essence_start = idx;
    while idx < bytes.len() && bytes[idx] != b';' && !is_http_ows(bytes[idx]) {
        idx += 1;
    }
    let essence = &header_value[essence_start..idx];
    if !essence.eq_ignore_ascii_case(DOH_MEDIA_TYPE) {
        return false;
    }

    while idx < bytes.len() {
        while idx < bytes.len() && is_http_ows(bytes[idx]) {
            idx += 1;
        }
        if idx == bytes.len() {
            return true;
        }
        if bytes[idx] != b';' {
            return false;
        }
        idx += 1;
        while idx < bytes.len() && is_http_ows(bytes[idx]) {
            idx += 1;
        }
        if idx == bytes.len() || bytes[idx] == b';' {
            // RFC 9110 §5.6.6 allows empty parameters: `*( OWS ";" OWS [ parameter ] )`.
            continue;
        }

        // parameter-name = token
        let name_start = idx;
        while idx < bytes.len() && is_http_tchar(bytes[idx]) {
            idx += 1;
        }
        if idx == name_start || idx >= bytes.len() || bytes[idx] != b'=' {
            return false;
        }
        idx += 1; // skip '='
        if idx >= bytes.len() {
            return false;
        }

        // parameter-value = token / quoted-string
        if bytes[idx] == b'"' {
            idx += 1;
            let mut closed = false;
            while idx < bytes.len() {
                let b = bytes[idx];
                if b == b'\\' {
                    idx += 1;
                    if idx >= bytes.len() {
                        return false;
                    }
                    let esc = bytes[idx];
                    if !(esc == b'\t' || (0x20..=0x7E).contains(&esc) || esc >= 0x80) {
                        return false;
                    }
                    idx += 1;
                } else if b == b'"' {
                    idx += 1;
                    closed = true;
                    break;
                } else if b == b'\t'
                    || b == b' '
                    || b == 0x21
                    || (0x23..=0x5B).contains(&b)
                    || (0x5D..=0x7E).contains(&b)
                    || b >= 0x80
                {
                    idx += 1;
                } else {
                    return false;
                }
            }
            if !closed {
                return false;
            }
        } else {
            let val_start = idx;
            while idx < bytes.len() && is_http_tchar(bytes[idx]) {
                idx += 1;
            }
            if idx == val_start {
                return false;
            }
        }
    }
    true
}

/// Parse the HTTP `Age` response header (RFC 9111 §5.1 / RFC 8484 §5.1) as
/// delta-seconds, clamping large numeric values at `u32::MAX`.
///
/// Per RFC 9111 §5.1, if a response carries a list-based or repeated `Age`
/// field value (for example proxy-folded `Age: 40, 10`), the first member is
/// used and subsequent members are discarded; if that member is not a valid
/// non-negative integer, the field is ignored (`0`).
pub(super) fn parse_http_age_secs(headers: &http::HeaderMap) -> u32 {
    let Some(first_header) = headers.get(http::header::AGE) else {
        return 0;
    };
    let Ok(text) = first_header.to_str() else {
        return 0;
    };
    let Some(first_member) = text.split(',').next() else {
        return 0;
    };
    let trimmed = first_member.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    let parsed = trimmed.parse::<u64>().unwrap_or(u64::MAX);
    u32::try_from(parsed).unwrap_or(u32::MAX)
}

fn append_bounded_dns_chunk(
    wire: &mut Vec<u8>,
    chunk: &[u8],
) -> Result<(), ExchangeTransportError> {
    //= references/rfc/rfc8484.txt#section-6
    //# This media type
    //# restricts the maximum size of the DNS message to 65535 bytes.
    if wire.len().saturating_add(chunk.len()) > MAX_DOH_RESPONSE_BYTES {
        return Err(ExchangeTransportError::Http {
            status: Some(http::StatusCode::OK.as_u16()),
            message: format!(
                "DoH response body exceeds {MAX_DOH_RESPONSE_BYTES}-byte DNS message limit (RFC 8484 §6)"
            ),
        });
    }
    wire.extend_from_slice(chunk);
    Ok(())
}

fn finalize_doh_reply(
    wire: Vec<u8>,
    age_secs: u32,
) -> Result<DohExchangeReply, ExchangeTransportError> {
    if wire.is_empty() {
        return Err(ExchangeTransportError::Http {
            status: Some(http::StatusCode::OK.as_u16()),
            message: "DoH server returned empty response body".to_owned(),
        });
    }
    Ok(DohExchangeReply {
        packet: wire,
        age_secs,
    })
}

fn has_io_error_source(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur = err.source();
    while let Some(source) = cur {
        if source.is::<std::io::Error>() {
            return true;
        }
        cur = source.source();
    }
    false
}

fn map_hyper_error(err: hyper::Error) -> ExchangeTransportError {
    if err.is_incomplete_message() || err.is_closed() || err.is_shutdown() {
        ExchangeTransportError::UnexpectedEof
    } else if has_io_error_source(&err)
        || err.is_canceled()
        || err.is_body_write_aborted()
        || (!err.is_parse() && !err.is_user())
    {
        // Includes HTTP/2 stream resets (`RST_STREAM`), `GOAWAY`, and
        // connection/body transport aborts so endpoint discovery treats them
        // as transient rather than permanently failing the name.
        ExchangeTransportError::Io {
            message: err.to_string(),
        }
    } else {
        ExchangeTransportError::Http {
            status: None,
            message: err.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue, StatusCode};

    use super::*;
    use crate::dns::driver::transport::AsyncIoTransport;

    #[test]
    fn parsed_doh_endpoint_derives_sni_authority_and_h1_h2_uris() {
        let std_port = parse_doh_endpoint("https://dns.example.test:443/dns-query").unwrap();
        assert_eq!(std_port.tls_server_name, "dns.example.test");
        assert_eq!(std_port.authority, "dns.example.test");
        assert_eq!(std_port.http1_uri.to_string(), "/dns-query");
        assert_eq!(
            std_port.http2_uri.to_string(),
            "https://dns.example.test/dns-query"
        );

        let custom =
            parse_doh_endpoint("https://[2001:db8::53]:8443/custom/doh?profile=strict").unwrap();
        assert_eq!(custom.tls_server_name, "2001:db8::53");
        assert_eq!(custom.authority, "[2001:db8::53]:8443");
        assert_eq!(custom.http1_uri.to_string(), "/custom/doh?profile=strict");
        assert_eq!(
            custom.http2_uri.to_string(),
            "https://[2001:db8::53]:8443/custom/doh?profile=strict"
        );

        // Non-https scheme rejected.
        assert!(parse_doh_endpoint("http://dns.example.test/dns-query").is_err());
    }

    #[test]
    fn build_doh_request_sets_rfc8484_headers_and_omits_tracking_headers() {
        let ep = parse_doh_endpoint("https://dns.example.test:8443/dns-query").unwrap();
        let wire = [0u8, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];

        let h1 = build_doh_request(&ep, DohHttpVersion::Http1, &wire).unwrap();
        assert_eq!(h1.method(), http::Method::POST);
        assert_eq!(h1.uri(), "/dns-query");
        assert_eq!(h1.headers()[http::header::HOST], "dns.example.test:8443");
        assert_eq!(h1.headers()[http::header::CONTENT_TYPE], DOH_MEDIA_TYPE);
        assert_eq!(h1.headers()[http::header::ACCEPT], DOH_MEDIA_TYPE);
        assert_eq!(h1.headers()[http::header::CONTENT_LENGTH], "12");
        assert!(!h1.headers().contains_key(http::header::COOKIE));
        assert!(!h1.headers().contains_key(http::header::USER_AGENT));
        assert!(!h1.headers().contains_key(http::header::ACCEPT_LANGUAGE));

        let h2 = build_doh_request(&ep, DohHttpVersion::Http2, &wire).unwrap();
        assert_eq!(h2.method(), http::Method::POST);
        assert_eq!(h2.uri(), "https://dns.example.test:8443/dns-query");
        assert!(!h2.headers().contains_key(http::header::HOST));
        assert_eq!(h2.headers()[http::header::CONTENT_TYPE], DOH_MEDIA_TYPE);
        assert_eq!(h2.headers()[http::header::ACCEPT], DOH_MEDIA_TYPE);
        assert_eq!(h2.headers()[http::header::CONTENT_LENGTH], "12");
    }

    #[test]
    fn validate_doh_response_head_enforces_status_content_type_length_and_age() {
        // 1. Valid 200 OK with mixed-case Content-Type + parameter + Age + ignored Set-Cookie.
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("Application/DNS-Message; charset=binary"),
        );
        ok_headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("48"));
        ok_headers.insert(http::header::AGE, HeaderValue::from_static(" 120 "));
        ok_headers.insert(
            http::header::SET_COOKIE,
            HeaderValue::from_static("session=abc; Path=/"),
        );
        assert_eq!(
            validate_doh_response_head(StatusCode::OK, &ok_headers).unwrap(),
            120
        );

        // 2. Non-200 status (including 302 redirect and 503) rejected with status preserved.
        for bad_status in [
            StatusCode::FOUND,
            StatusCode::NO_CONTENT,
            StatusCode::BAD_REQUEST,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let err = validate_doh_response_head(bad_status, &ok_headers).unwrap_err();
            assert!(matches!(
                err,
                ExchangeTransportError::Http { status: Some(code), .. }
                    if code == bad_status.as_u16()
            ));
        }

        // 3. Missing, wrong, or duplicate Content-Type rejected.
        let empty_headers = HeaderMap::new();
        assert!(validate_doh_response_head(StatusCode::OK, &empty_headers).is_err());

        let mut wrong_ct = HeaderMap::new();
        wrong_ct.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/dns-json"),
        );
        assert!(validate_doh_response_head(StatusCode::OK, &wrong_ct).is_err());

        let mut dup_ct = HeaderMap::new();
        dup_ct.append(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/dns-message"),
        );
        dup_ct.append(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/dns-message"),
        );
        assert!(validate_doh_response_head(StatusCode::OK, &dup_ct).is_err());

        // 4. Content-Length 0 or > 65535 rejected immediately.
        let mut zero_cl = HeaderMap::new();
        zero_cl.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/dns-message"),
        );
        zero_cl.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        assert!(validate_doh_response_head(StatusCode::OK, &zero_cl).is_err());

        let mut huge_cl = HeaderMap::new();
        huge_cl.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/dns-message"),
        );
        huge_cl.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_static("65536"),
        );
        assert!(validate_doh_response_head(StatusCode::OK, &huge_cl).is_err());

        // 5. Age header parsing per RFC 9111 §5.1: first member of list-based /
        //    repeated values wins, invalid first member is ignored as 0, overflow clamps to u32::MAX.
        let mut comma_folded = HeaderMap::new();
        comma_folded.insert(http::header::AGE, HeaderValue::from_static("10, 45"));
        assert_eq!(parse_http_age_secs(&comma_folded), 10);

        let mut comma_folded_desc = HeaderMap::new();
        comma_folded_desc.insert(http::header::AGE, HeaderValue::from_static(" 40 , 10 "));
        assert_eq!(parse_http_age_secs(&comma_folded_desc), 40);

        let mut repeated_headers = HeaderMap::new();
        repeated_headers.append(http::header::AGE, HeaderValue::from_static("45"));
        repeated_headers.append(http::header::AGE, HeaderValue::from_static("90"));
        assert_eq!(parse_http_age_secs(&repeated_headers), 45);

        for invalid_age in ["-10", "abc", "abc, 45", ""] {
            let mut bad = HeaderMap::new();
            bad.insert(http::header::AGE, HeaderValue::from_static(invalid_age));
            assert_eq!(parse_http_age_secs(&bad), 0);
        }

        let mut huge_age = HeaderMap::new();
        huge_age.insert(
            http::header::AGE,
            HeaderValue::from_static("9999999999999999999999999999"),
        );
        assert_eq!(parse_http_age_secs(&huge_age), u32::MAX);

        // 6. Non-UTF-8 Content-Type is rejected and non-UTF-8 Age is ignored.
        let mut bad_utf8_ct = HeaderMap::new();
        bad_utf8_ct.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        assert!(validate_doh_response_head(StatusCode::OK, &bad_utf8_ct).is_err());

        let mut bad_utf8_age = HeaderMap::new();
        bad_utf8_age.insert(http::header::AGE, HeaderValue::from_bytes(b"\xff").unwrap());
        assert_eq!(parse_http_age_secs(&bad_utf8_age), 0);

        // 7. Strict Content-Type parameter validation (RFC 9110 §5.6.6).
        for valid_ct in [
            "application/dns-message",
            " \tapplication/dns-message",
            "application/dns-message \t",
            "Application/DNS-Message; charset=binary",
            "application/dns-message; param=\"a,b;c\"",
            "application/dns-message; a=\"escaped\\\"q\"; b=1;",
            "application/dns-message; ; b=1",
        ] {
            assert!(
                is_dns_message_content_type(valid_ct),
                "expected valid DoH Content-Type `{valid_ct}`"
            );
        }
        for bad_ct in [
            "application/dns-message, text/plain",
            "application/dns-message; charset=binary, text/plain",
            "application/dns-message; bogus",
            "application/dns-message; =val",
            "application/dns-message; a=",
            "application/dns-message; a= 1",
            "application/dns-message; a=;",
            "application/dns-message; a=\"unclosed",
            "application/dns-message; a=\"bad\\\"",
            "application/dns-message; a=\"bad\\",
            "application/dns-message; a=\"bad\\\x01\"",
            "application/dns-message; a=\"bad\x01\"",
        ] {
            assert!(
                !is_dns_message_content_type(bad_ct),
                "expected invalid DoH Content-Type `{bad_ct}`"
            );
        }

        // 8. Content-Encoding validation: allow absent or identity; reject gzip/br/non-UTF-8.
        for ok_ce in ["identity", "IDENTITY", "identity, identity"] {
            let mut h = HeaderMap::new();
            h.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/dns-message"),
            );
            h.insert(
                http::header::CONTENT_ENCODING,
                HeaderValue::from_static(ok_ce),
            );
            assert!(validate_doh_response_head(StatusCode::OK, &h).is_ok());
        }
        for bad_ce in ["gzip", "br", "identity, gzip"] {
            let mut h = HeaderMap::new();
            h.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/dns-message"),
            );
            h.insert(
                http::header::CONTENT_ENCODING,
                HeaderValue::from_static(bad_ce),
            );
            let err = validate_doh_response_head(StatusCode::OK, &h).unwrap_err();
            assert!(matches!(
                err,
                ExchangeTransportError::Http { status: Some(200), ref message }
                    if message.contains("Content-Encoding")
            ));
        }
        let mut bad_utf8_ce = HeaderMap::new();
        bad_utf8_ce.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/dns-message"),
        );
        bad_utf8_ce.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        assert!(validate_doh_response_head(StatusCode::OK, &bad_utf8_ce).is_err());

        // 9. Strict Content-Length validation: identical lists allowed; 0/oversized/overflow/signed/conflicting rejected.
        let mut dup_ok_cl = HeaderMap::new();
        dup_ok_cl.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/dns-message"),
        );
        dup_ok_cl.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_static("48, 48"),
        );
        assert!(validate_doh_response_head(StatusCode::OK, &dup_ok_cl).is_ok());

        for bad_cl in [
            "65536, 65536",
            "0, 0",
            "48, 49",
            "+48",
            "-1",
            "",
            "99999999999999999999999999",
        ] {
            let mut h = HeaderMap::new();
            h.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/dns-message"),
            );
            h.insert(
                http::header::CONTENT_LENGTH,
                HeaderValue::from_static(bad_cl),
            );
            assert!(
                validate_doh_response_head(StatusCode::OK, &h).is_err(),
                "expected Content-Length `{bad_cl}` to be rejected"
            );
        }
        let mut conflicting_cl = HeaderMap::new();
        conflicting_cl.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/dns-message"),
        );
        conflicting_cl.append(http::header::CONTENT_LENGTH, HeaderValue::from_static("48"));
        conflicting_cl.append(http::header::CONTENT_LENGTH, HeaderValue::from_static("49"));
        assert!(validate_doh_response_head(StatusCode::OK, &conflicting_cl).is_err());

        let mut bad_utf8_cl = HeaderMap::new();
        bad_utf8_cl.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/dns-message"),
        );
        bad_utf8_cl.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        assert!(validate_doh_response_head(StatusCode::OK, &bad_utf8_cl).is_err());
    }

    #[test]
    fn bounded_body_accumulation_rejects_empty_and_over_65535_bytes() {
        assert!(finalize_doh_reply(Vec::new(), 0).is_err());

        let mut buf = Vec::new();
        append_bounded_dns_chunk(&mut buf, &[0xAB; 65_535]).unwrap();
        assert_eq!(buf.len(), 65_535);
        assert!(append_bounded_dns_chunk(&mut buf, &[0xCD]).is_err());
        // Oversized chunk was rejected without expanding `buf`.
        assert_eq!(buf.len(), 65_535);
    }

    #[test]
    fn exchange_doh_rejects_invalid_url_and_oversized_query_before_connecting() {
        let tls = DnsTlsConfig::default_lazy();
        smol::block_on(async {
            let err_url = exchange_doh::<AsyncIoTransport>(
                "127.0.0.1:443".parse().unwrap(),
                "http://insecure.example/dns-query",
                &[0u8; 12],
                &tls,
            )
            .await
            .unwrap_err();
            assert!(matches!(err_url, ExchangeTransportError::Http { .. }));

            let err_size = exchange_doh::<AsyncIoTransport>(
                "127.0.0.1:443".parse().unwrap(),
                "https://dns.example.test/dns-query",
                &vec![0u8; MAX_DOH_RESPONSE_BYTES + 1],
                &tls,
            )
            .await
            .unwrap_err();
            assert!(matches!(err_size, ExchangeTransportError::Framing { .. }));
        });
    }

    #[test]
    fn drive_connection_step_handles_completion_errors_eof_and_pass_cap() {
        use std::cell::Cell;
        use std::rc::Rc;

        smol::block_on(async {
            // 1. Connection finishes Ok(()) while foreground stays pending -> UnexpectedEof.
            let mut conn = std::pin::pin!(async { Ok::<(), &'static str>(()) });
            let mut conn_state = ConnDriveState::default();
            let err = drive_connection_step(
                conn.as_mut(),
                &mut conn_state,
                |_| false,
                || true,
                |e| ExchangeTransportError::Http {
                    status: None,
                    message: e.to_owned(),
                },
                std::future::pending::<Result<u8, ExchangeTransportError>>(),
            )
            .await
            .unwrap_err();
            assert!(matches!(err, ExchangeTransportError::UnexpectedEof));
            assert!(conn_state.done);

            // 2. Connection errors while foreground stays pending -> mapped error.
            let mut conn = std::pin::pin!(async { Err::<(), &'static str>("boom") });
            let mut conn_state = ConnDriveState::default();
            let err = drive_connection_step(
                conn.as_mut(),
                &mut conn_state,
                |_| false,
                || true,
                |e| ExchangeTransportError::Http {
                    status: None,
                    message: e.to_owned(),
                },
                std::future::pending::<Result<u8, ExchangeTransportError>>(),
            )
            .await
            .unwrap_err();
            assert!(matches!(
                err,
                ExchangeTransportError::Http { status: None, ref message } if message == "boom"
            ));

            // 3. Connection errors after background delivers foreground result -> foreground wins.
            let delivered = Rc::new(Cell::new(false));
            let delivered_bg = Rc::clone(&delivered);
            let delivered_fg = Rc::clone(&delivered);
            let mut conn = std::pin::pin!(async { Err::<(), &'static str>("closed") });
            let mut conn_state = ConnDriveState::default();
            let out = drive_connection_step(
                conn.as_mut(),
                &mut conn_state,
                |_| {
                    delivered_bg.set(true);
                    true
                },
                || false,
                |e| ExchangeTransportError::Http {
                    status: None,
                    message: e.to_owned(),
                },
                poll_fn(move |_| {
                    if delivered_fg.get() {
                        Poll::Ready(Ok(42u8))
                    } else {
                        Poll::Pending
                    }
                }),
            )
            .await
            .unwrap();
            assert_eq!(out, 42);

            // 4. Background keeps progressing past MAX_INLINE_DRIVE_PASSES -> re-wakes and finishes.
            let ticks = Rc::new(Cell::new(0usize));
            let ticks_bg = Rc::clone(&ticks);
            let ticks_fg = Rc::clone(&ticks);
            let mut conn = std::pin::pin!(std::future::pending::<Result<(), &'static str>>());
            let mut conn_state = ConnDriveState::default();
            let out = drive_connection_step(
                conn.as_mut(),
                &mut conn_state,
                |_| {
                    ticks_bg.set(ticks_bg.get() + 1);
                    true
                },
                || false,
                |_| ExchangeTransportError::UnexpectedEof,
                poll_fn(move |_| {
                    if ticks_fg.get() > MAX_INLINE_DRIVE_PASSES + 2 {
                        Poll::Ready(Ok(99u8))
                    } else {
                        Poll::Pending
                    }
                }),
            )
            .await
            .unwrap();
            assert_eq!(out, 99);

            // 5. RFC 9113 §6.8: `conn` returns Err (e.g. non-NO_ERROR GOAWAY on dispatcher)
            //    while background ConnTask keeps draining stream 1 over multiple passes and
            //    delivers `foreground` -> succeeds without premature abort.
            let drain_steps = Rc::new(Cell::new(0usize));
            let drain_bg = Rc::clone(&drain_steps);
            let drain_fg = Rc::clone(&drain_steps);
            let mut conn = std::pin::pin!(async { Err::<(), &'static str>("goaway-calm") });
            let mut conn_state = ConnDriveState::default();
            let drained = drive_connection_step(
                conn.as_mut(),
                &mut conn_state,
                |_| {
                    drain_bg.set(drain_bg.get() + 1);
                    true
                },
                || false,
                |e| ExchangeTransportError::Io {
                    message: e.to_owned(),
                },
                poll_fn(move |_| {
                    if drain_fg.get() >= 3 {
                        Poll::Ready(Ok(77u8))
                    } else {
                        Poll::Pending
                    }
                }),
            )
            .await
            .unwrap();
            assert_eq!(drained, 77);
            assert!(conn_state.done);

            // 6. `conn` returns Err while background drains for 2 steps then empties without
            //    delivering `foreground` -> surfaces the saved `conn_err`.
            let empty_steps = Rc::new(Cell::new(0usize));
            let empty_bg = Rc::clone(&empty_steps);
            let empty_check = Rc::clone(&empty_steps);
            let mut conn = std::pin::pin!(async { Err::<(), &'static str>("goaway-fatal") });
            let mut conn_state = ConnDriveState::default();
            let saved_err = drive_connection_step(
                conn.as_mut(),
                &mut conn_state,
                |_| {
                    if empty_bg.get() < 2 {
                        empty_bg.set(empty_bg.get() + 1);
                        true
                    } else {
                        false
                    }
                },
                || empty_check.get() >= 2,
                |e| ExchangeTransportError::Io {
                    message: e.to_owned(),
                },
                std::future::pending::<Result<u8, ExchangeTransportError>>(),
            )
            .await
            .unwrap_err();
            assert!(matches!(
                saved_err,
                ExchangeTransportError::Io { ref message } if message == "goaway-fatal"
            ));

            // 7. Multi-step preservation: `conn` fails during step 1 (`send_request` still
            //    succeeds while background drains), then step 2 (`body.poll_frame`) sees
            //    background empty without completing -> preserves step 1's `conn_err` instead
            //    of downgrading to `UnexpectedEof`.
            let step1_ready = Rc::new(Cell::new(false));
            let step1_bg = Rc::clone(&step1_ready);
            let step1_fg = Rc::clone(&step1_ready);
            let mut conn = std::pin::pin!(async { Err::<(), &'static str>("goaway-step1") });
            let mut conn_state = ConnDriveState::default();
            let headers_ok = drive_connection_step(
                conn.as_mut(),
                &mut conn_state,
                |_| {
                    step1_bg.set(true);
                    true
                },
                || false,
                |e| ExchangeTransportError::Io {
                    message: e.to_owned(),
                },
                poll_fn(move |_| {
                    if step1_fg.get() {
                        Poll::Ready(Ok(10u8))
                    } else {
                        Poll::Pending
                    }
                }),
            )
            .await
            .unwrap();
            assert_eq!(headers_ok, 10);
            assert!(conn_state.done);
            assert!(conn_state.err.is_some());

            let step2_err = drive_connection_step(
                conn.as_mut(),
                &mut conn_state,
                |_| false,
                || true,
                |_| unreachable!("conn is already done and must not be polled again"),
                std::future::pending::<Result<u8, ExchangeTransportError>>(),
            )
            .await
            .unwrap_err();
            assert!(matches!(
                step2_err,
                ExchangeTransportError::Io { ref message } if message == "goaway-step1"
            ));
        });
    }

    #[test]
    fn execute_doh_http1_maps_protocol_eof_io_errors_and_ignores_trailers() {
        use std::io::{self, Read as _, Write as _};
        use std::time::{Duration, Instant};

        fn spawn_raw_http_once(reply: Vec<u8>) -> (SocketAddr, std::thread::JoinHandle<()>) {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut sock = loop {
                    match listener.accept() {
                        Ok((sock, _)) => break sock,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            if Instant::now() >= deadline {
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => return,
                    }
                };
                let _ = sock.set_nonblocking(false);
                let _ = sock.set_nodelay(true);
                let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf);
                let _ = sock.write_all(&reply);
                let _ = sock.flush();
            });
            (addr, handle)
        }

        struct ResetAfterWriteStream {
            wrote_request: bool,
        }

        impl hyper::rt::Read for ResetAfterWriteStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<io::Result<()>> {
                if self.wrote_request {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "reset by peer",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }

        impl hyper::rt::Write for ResetAfterWriteStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if !self.wrote_request {
                    self.wrote_request = true;
                    cx.waker().wake_by_ref();
                }
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let ep = parse_doh_endpoint("https://dns.example.test/dns-query").unwrap();
        let query_wire = [0u8, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];

        // 1. Chunked 200 OK with HTTP trailers ignores trailer frame and returns DNS bytes.
        let mut chunked_with_trailers = Vec::new();
        chunked_with_trailers.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nc\r\n",
        );
        chunked_with_trailers.extend_from_slice(&[0x00, 0x00, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
        chunked_with_trailers.extend_from_slice(b"\r\n0\r\nX-Dns-Trailer: ignored\r\n\r\n");
        let (chunked_addr, chunked_peer) = spawn_raw_http_once(chunked_with_trailers);
        let reply = smol::block_on(async {
            let stream = AsyncIoTransport::tcp_connect(chunked_addr).await.unwrap();
            let req = build_doh_request(&ep, DohHttpVersion::Http1, &query_wire).unwrap();
            execute_doh_http1(stream, req).await.unwrap()
        });
        chunked_peer.join().unwrap();
        assert_eq!(reply.packet.len(), 12);

        // 2. Malformed non-HTTP server bytes map to ExchangeTransportError::Http.
        let (garbage_addr, garbage_peer) =
            spawn_raw_http_once(b"NOT-HTTP-GARBAGE\r\n\r\n".to_vec());
        let err = smol::block_on(async {
            let stream = AsyncIoTransport::tcp_connect(garbage_addr).await.unwrap();
            let req = build_doh_request(&ep, DohHttpVersion::Http1, &query_wire).unwrap();
            execute_doh_http1(stream, req).await.unwrap_err()
        });
        garbage_peer.join().unwrap();
        assert!(matches!(
            err,
            ExchangeTransportError::Http { status: None, .. }
        ));

        // 3. Abrupt EOF mid-headers maps to ExchangeTransportError::UnexpectedEof.
        let (eof_addr, eof_peer) = spawn_raw_http_once(b"HTTP/1.1 200 OK\r\n".to_vec());
        let err = smol::block_on(async {
            let stream = AsyncIoTransport::tcp_connect(eof_addr).await.unwrap();
            let req = build_doh_request(&ep, DohHttpVersion::Http1, &query_wire).unwrap();
            execute_doh_http1(stream, req).await.unwrap_err()
        });
        eof_peer.join().unwrap();
        assert!(matches!(err, ExchangeTransportError::UnexpectedEof));

        // 4. Underlying I/O error maps to ExchangeTransportError::Io via has_io_error_source.
        let err = smol::block_on(async {
            let req = build_doh_request(&ep, DohHttpVersion::Http1, &query_wire).unwrap();
            execute_doh_http1(
                ResetAfterWriteStream {
                    wrote_request: false,
                },
                req,
            )
            .await
            .unwrap_err()
        });
        assert!(matches!(err, ExchangeTransportError::Io { .. }));

        // 5. Oversized HTTP/1.1 response headers (> 16 KiB) are rejected cleanly.
        let mut huge_header_reply =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nX-Pad: ".to_vec();
        huge_header_reply.resize(
            huge_header_reply.len() + DOH_HTTP1_MAX_HEADER_BYTES + 1024,
            b'a',
        );
        huge_header_reply.extend_from_slice(b"\r\nContent-Length: 12\r\n\r\n");
        huge_header_reply.extend_from_slice(&[0x00, 0x00, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
        let (huge_hdr_addr, huge_hdr_peer) = spawn_raw_http_once(huge_header_reply);
        let huge_hdr_err = smol::block_on(async {
            let stream = AsyncIoTransport::tcp_connect(huge_hdr_addr).await.unwrap();
            let req = build_doh_request(&ep, DohHttpVersion::Http1, &query_wire).unwrap();
            execute_doh_http1(stream, req).await.unwrap_err()
        });
        huge_hdr_peer.join().unwrap();
        assert!(matches!(
            huge_hdr_err,
            ExchangeTransportError::Http { status: None, .. }
        ));

        // 6. Many consecutive 1-byte HTTP/1.1 chunks trigger cooperative yielding and still
        //    assemble the complete DNS payload cleanly.
        let expected_payload: Vec<u8> = (0..(MAX_CONSECUTIVE_DOH_BODY_FRAMES + 6))
            .map(|i| (i & 0xFF) as u8)
            .collect();
        let mut tiny_chunks_reply = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for &byte in &expected_payload {
            tiny_chunks_reply.extend_from_slice(b"1\r\n");
            tiny_chunks_reply.push(byte);
            tiny_chunks_reply.extend_from_slice(b"\r\n");
        }
        tiny_chunks_reply.extend_from_slice(b"0\r\n\r\n");
        let (tiny_addr, tiny_peer) = spawn_raw_http_once(tiny_chunks_reply);
        let tiny_reply = smol::block_on(async {
            let stream = AsyncIoTransport::tcp_connect(tiny_addr).await.unwrap();
            let req = build_doh_request(&ep, DohHttpVersion::Http1, &query_wire).unwrap();
            execute_doh_http1(stream, req).await.unwrap()
        });
        tiny_peer.join().unwrap();
        assert_eq!(tiny_reply.packet, expected_payload);

        // 7. HTTP/2 stream reset (`RST_STREAM`) maps to transient ExchangeTransportError::Io.
        let (h2_reset_addr, h2_reset_peer) = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let Ok(Ok((tcp, _))) =
                        tokio::time::timeout(Duration::from_secs(5), listener.accept()).await
                    else {
                        return;
                    };
                    let _ = tcp.set_nodelay(true);
                    let io = aioduct_test_server::TokioIo::new(tcp);
                    let svc = hyper::service::service_fn(
                        |_req: http::Request<hyper::body::Incoming>| async {
                            Err::<http::Response<Full<Bytes>>, io::Error>(io::Error::other(
                                "simulated H2 stream reset",
                            ))
                        },
                    );
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        hyper::server::conn::http2::Builder::new(aioduct_test_server::TokioExec)
                            .serve_connection(io, svc),
                    )
                    .await;
                });
            });
            (addr, handle)
        };
        let h2_err = smol::block_on(async {
            let exec = <super::super::transport::SendInlineExecutor as InlineH2Executor<
                super::super::transport::AsyncIoTcpStream,
            >>::new();
            let _clear = ClearH2ExecOnDrop {
                exec: &exec,
                _stream: std::marker::PhantomData::<
                    fn() -> super::super::transport::AsyncIoTcpStream,
                >,
            };
            let h2_stream = AsyncIoTransport::tcp_connect(h2_reset_addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http2::Builder::new(exec.clone())
                .handshake::<_, Full<Bytes>>(h2_stream)
                .await
                .unwrap();
            let mut conn = std::pin::pin!(conn);
            let mut conn_state = ConnDriveState::default();
            let req = build_doh_request(&ep, DohHttpVersion::Http2, &query_wire).unwrap();
            drive_connection_step(
                conn.as_mut(),
                &mut conn_state,
                |cx| {
                    <super::super::transport::SendInlineExecutor as InlineH2Executor<
                        super::super::transport::AsyncIoTcpStream,
                    >>::poll_tasks(&exec, cx)
                },
                || {
                    <super::super::transport::SendInlineExecutor as InlineH2Executor<
                        super::super::transport::AsyncIoTcpStream,
                    >>::is_empty(&exec)
                },
                map_hyper_error,
                async { sender.send_request(req).await.map_err(map_hyper_error) },
            )
            .await
            .unwrap_err()
        });
        h2_reset_peer.join().unwrap();
        assert!(
            matches!(
                h2_err,
                ExchangeTransportError::Io { .. } | ExchangeTransportError::UnexpectedEof
            ),
            "expected H2 stream reset to classify as transient Io/UnexpectedEof, got {h2_err:?}"
        );
    }
}
