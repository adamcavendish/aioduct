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
use crate::dns::config::ValidatedDohEndpoint;
#[cfg(test)]
use crate::dns::config::parse_doh_endpoint_url;
pub(super) use crate::dns::doh_response::{
    DOH_MEDIA_TYPE, DohExchangeReply, MAX_DOH_RESPONSE_BYTES, append_bounded_dns_chunk,
    finalize_doh_reply, validate_doh_response_head,
};
#[cfg(test)]
use crate::dns::doh_response::{is_dns_message_content_type, parse_http_age_secs};
use crate::dns::{DnsError, DnsHttpKind, DnsWireKind};
use crate::tls::TlsStream;

/// Bounded HTTP/2 flow-control window for a single-stream RFC 8484 DoH
/// exchange: fits a full 65,535-byte DNS reply plus one overflow detection byte
/// in a single RTT while bounding pre-head `DATA` buffering and `h2`'s empty
/// `DATA` frame budget.
pub(super) const DOH_HTTP2_WINDOW_BYTES: u32 = 65_536;

/// Bounded HTTP/2 outbound write buffer for a single DNS query (<= 65,535 B).
pub(super) const DOH_HTTP2_MAX_SEND_BUF_BYTES: usize = 65_536;

/// Bounded HTTP/1.1 response header block cap matching HTTP/2's 16 KiB default
/// `SETTINGS_MAX_HEADER_LIST_SIZE`.
pub(super) const DOH_HTTP1_MAX_HEADER_BYTES: usize = 16 * 1024;

/// Bounded HTTP/1.1 read buffer cap (16 KiB headers + 64 KiB DNS payload).
pub(super) const DOH_HTTP1_MAX_BUF_BYTES: usize = 80 * 1024;

/// Maximum consecutive body frames processed before yielding cooperatively to
/// the executor so 1-byte-chunk floods cannot starve `RaceDeadline` or sibling
/// tasks on single-threaded executors (`CompioRuntime`, `SmolRuntime`,
/// `AsyncIoTransport`).
pub(super) const MAX_CONSECUTIVE_DOH_BODY_FRAMES: usize = 64;

pub(super) const MAX_INLINE_DRIVE_PASSES: usize = 8;

/// Execute one RFC 8484 DNS-over-HTTPS exchange over transport `T` using a
/// pre-validated [`ValidatedDohEndpoint`].
///
/// The caller (`engine.rs`) wraps this future in `race_until_deadline` so TCP
/// connect, TLS handshake, HTTP handshake, request transmission, response head,
/// and bounded body reading are all strictly bounded by the attempt deadline.
pub(super) async fn exchange_doh<T: DnsTransport>(
    server_addr: SocketAddr,
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<DohExchangeReply, DnsError> {
    if packet.len() > MAX_DOH_RESPONSE_BYTES {
        return Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: packet.len(),
            max: MAX_DOH_RESPONSE_BYTES,
        }));
    }

    let tls_stream = connect_dns_tls::<T>(
        server_addr,
        endpoint.tls_server_name.to_pki_server_name(),
        tls_config.doh_client_config(),
    )
    .await?;

    let version = verify_doh_alpn(tls_stream.tls_connection().alpn_protocol())?;
    let request = build_doh_request(endpoint, version, packet)?;

    match version {
        DohHttpVersion::Http1 => execute_doh_http1(tls_stream, request).await,
        DohHttpVersion::Http2 => execute_doh_http2::<T>(tls_stream, request).await,
    }
}

pub(super) fn build_doh_request(
    endpoint: &ValidatedDohEndpoint,
    version: DohHttpVersion,
    packet: &[u8],
) -> Result<http::Request<Full<Bytes>>, DnsError> {
    if packet.len() > MAX_DOH_RESPONSE_BYTES {
        return Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: packet.len(),
            max: MAX_DOH_RESPONSE_BYTES,
        }));
    }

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
        builder = builder.header(http::header::HOST, endpoint.host_header.clone());
    }

    // RFC 8484 §8.2: omit Cookie, User-Agent, Accept-Language, and other
    // identifying HTTP headers from DoH queries.
    builder
        .body(Full::new(Bytes::copy_from_slice(packet)))
        .map_err(|err| DnsError::Http {
            kind: DnsHttpKind::RequestBuild,
            message: format!("failed to construct DoH HTTP request: {err}"),
        })
}

#[derive(Default)]
pub(super) struct ConnDriveState {
    pub(super) done: bool,
    pub(super) err: Option<DnsError>,
}

async fn execute_doh_http1<S>(
    tls_stream: S,
    request: http::Request<Full<Bytes>>,
) -> Result<DohExchangeReply, DnsError>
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
) -> Result<DohExchangeReply, DnsError> {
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

pub(super) async fn collect_doh_response_body<C, P, E>(
    mut conn: Pin<&mut C>,
    conn_state: &mut ConnDriveState,
    mut poll_background: P,
    mut background_empty: E,
    response: http::Response<hyper::body::Incoming>,
) -> Result<DohExchangeReply, DnsError>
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

pub(super) async fn drive_connection_step<C, ConnErr, F, O, P, E, M>(
    mut conn: Pin<&mut C>,
    conn_state: &mut ConnDriveState,
    mut poll_background: P,
    mut background_empty: E,
    map_conn_err: M,
    foreground: F,
) -> Result<O, DnsError>
where
    C: Future<Output = Result<(), ConnErr>>,
    F: Future<Output = Result<O, DnsError>>,
    P: FnMut(&mut Context<'_>) -> bool,
    E: FnMut() -> bool,
    M: FnOnce(ConnErr) -> DnsError,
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
                    .unwrap_or(DnsError::UnexpectedEof)));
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

fn downcast_h2_error<'a>(source: &'a (dyn std::error::Error + 'static)) -> Option<&'a h2::Error> {
    source
        .downcast_ref::<h2::Error>()
        .or_else(|| source.downcast_ref::<Box<h2::Error>>().map(Box::as_ref))
        .or_else(|| {
            source
                .downcast_ref::<std::sync::Arc<h2::Error>>()
                .map(std::sync::Arc::as_ref)
        })
}

pub(super) fn find_io_error_source<'a>(
    err: &'a (dyn std::error::Error + 'static),
) -> Option<&'a std::io::Error> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(source) = cur {
        if let Some(io_err) = source
            .downcast_ref::<std::io::Error>()
            .or_else(|| {
                source
                    .downcast_ref::<Box<std::io::Error>>()
                    .map(Box::as_ref)
            })
            .or_else(|| {
                source
                    .downcast_ref::<std::sync::Arc<std::io::Error>>()
                    .map(std::sync::Arc::as_ref)
            })
        {
            return Some(io_err);
        }
        if let Some(h2_err) = downcast_h2_error(source)
            && let Some(io_err) = h2_err.get_io()
        {
            return Some(io_err);
        }
        if let Some(shared) =
            source.downcast_ref::<std::sync::Arc<dyn std::error::Error + Send + Sync>>()
        {
            cur = Some(shared.as_ref());
            continue;
        }
        cur = source.source();
    }
    None
}

pub(super) fn find_h2_error_source<'a>(
    err: &'a (dyn std::error::Error + 'static),
) -> Option<&'a h2::Error> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(source) = cur {
        if let Some(h2_err) = downcast_h2_error(source) {
            return Some(h2_err);
        }
        if let Some(shared) =
            source.downcast_ref::<std::sync::Arc<dyn std::error::Error + Send + Sync>>()
        {
            cur = Some(shared.as_ref());
            continue;
        }
        cur = source.source();
    }
    None
}

fn classify_h2_http_kind(h2_err: &h2::Error) -> Option<DnsHttpKind> {
    if h2_err.is_go_away() {
        // RFC 9113 §6.8: only remote peer GOAWAY represents graceful server
        // shutdown; library-initiated GOAWAY signals a peer HTTP/2 protocol
        // violation (permanent).
        return Some(if h2_err.is_remote() {
            DnsHttpKind::GoAway {
                reason: h2_err.reason().map(u32::from),
            }
        } else {
            DnsHttpKind::Protocol
        });
    }
    if h2_err.is_reset() {
        // RFC 9113 §8.7: only remote peer RST_STREAM represents a server-side
        // stream reset; local/library-initiated resets signal a permanent
        // protocol error.
        return Some(if h2_err.is_remote() {
            DnsHttpKind::StreamReset {
                reason: h2_err.reason().map(u32::from),
            }
        } else {
            DnsHttpKind::Protocol
        });
    }
    if let Some(reason) = h2_err.reason() {
        // Bare `h2::Error::from(reason)` (`Kind::Reason`) carries no initiator
        // (for example when hyper strips `GoAway` on parked client requests).
        // Only `REFUSED_STREAM` preserves a retryable unprocessed-stream
        // signal; all other bare reasons are permanent HTTP/2 protocol errors.
        return Some(
            if !h2_err.is_library() && reason == h2::Reason::REFUSED_STREAM {
                DnsHttpKind::StreamReset {
                    reason: Some(u32::from(reason)),
                }
            } else {
                DnsHttpKind::Protocol
            },
        );
    }
    None
}

fn format_hyper_cause(err: &hyper::Error, cause: &dyn std::error::Error) -> String {
    let outer = err.to_string();
    let inner = cause.to_string();
    if inner.is_empty() || outer.contains(&inner) {
        outer
    } else {
        format!("{outer}: {inner}")
    }
}

fn format_hyper_error(err: &hyper::Error) -> String {
    match std::error::Error::source(err) {
        Some(cause) => format_hyper_cause(err, cause),
        None => err.to_string(),
    }
}

pub(super) fn map_hyper_error(err: hyper::Error) -> DnsError {
    let io_source = find_io_error_source(&err);
    if let Some(io_err) = io_source
        && let Some(tls_kind) = super::tls::classify_rustls_in_io(io_err)
    {
        return DnsError::Tls {
            kind: tls_kind,
            message: format_hyper_cause(&err, io_err),
        };
    }

    if let Some(h2_err) = find_h2_error_source(&err)
        && let Some(kind) = classify_h2_http_kind(h2_err)
    {
        return DnsError::Http {
            kind,
            message: format_hyper_cause(&err, h2_err),
        };
    }

    if err.is_incomplete_message() || err.is_closed() {
        DnsError::UnexpectedEof
    } else if let Some(io_err) = io_source {
        if io_err.kind() == std::io::ErrorKind::UnexpectedEof {
            DnsError::UnexpectedEof
        } else {
            DnsError::Io {
                kind: io_err.kind(),
                os_code: io_err.raw_os_error(),
                message: format_hyper_cause(&err, io_err),
            }
        }
    } else if err.is_shutdown() {
        DnsError::UnexpectedEof
    } else if err.is_canceled() || err.is_body_write_aborted() {
        DnsError::Http {
            kind: DnsHttpKind::Canceled,
            message: format_hyper_error(&err),
        }
    } else if !err.is_parse() && !err.is_user() {
        DnsError::Http {
            kind: DnsHttpKind::Transport,
            message: format_hyper_error(&err),
        }
    } else {
        DnsError::Http {
            kind: DnsHttpKind::Protocol,
            message: format_hyper_error(&err),
        }
    }
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue, StatusCode};

    use super::*;
    use crate::dns::driver::transport::TestAsyncIoTransport;

    #[test]
    fn parsed_doh_endpoint_derives_sni_authority_and_h1_h2_uris() {
        let std_port = parse_doh_endpoint_url("https://dns.example.test:443/dns-query").unwrap();
        assert_eq!(std_port.tls_server_name.as_str(), "dns.example.test");
        assert_eq!(std_port.authority, "dns.example.test");
        assert_eq!(std_port.host_header, "dns.example.test");
        assert_eq!(std_port.http1_uri.to_string(), "/dns-query");
        assert_eq!(
            std_port.http2_uri.to_string(),
            "https://dns.example.test/dns-query"
        );

        let custom =
            parse_doh_endpoint_url("https://[2001:db8::53]:8443/custom/doh?profile=strict")
                .unwrap();
        assert_eq!(custom.tls_server_name.as_str(), "2001:db8::53");
        assert_eq!(custom.authority, "[2001:db8::53]:8443");
        assert_eq!(custom.host_header, "[2001:db8::53]:8443");
        assert_eq!(custom.http1_uri.to_string(), "/custom/doh?profile=strict");
        assert_eq!(
            custom.http2_uri.to_string(),
            "https://[2001:db8::53]:8443/custom/doh?profile=strict"
        );

        // Non-https scheme rejected.
        assert!(parse_doh_endpoint_url("http://dns.example.test/dns-query").is_err());
    }

    #[test]
    fn build_doh_request_sets_rfc8484_headers_and_omits_tracking_headers() {
        let ep = parse_doh_endpoint_url("https://dns.example.test:8443/dns-query").unwrap();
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
            assert_eq!(err.http_status(), Some(bad_status.as_u16()));
            assert!(matches!(
                err,
                DnsError::Http {
                    kind: DnsHttpKind::UnexpectedStatus { status: code },
                    ..
                } if code == bad_status.as_u16()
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
        let err = validate_doh_response_head(StatusCode::OK, &zero_cl).unwrap_err();
        assert!(matches!(
            err,
            DnsError::Http {
                kind: DnsHttpKind::EmptyResponseBody,
                ..
            }
        ));

        let mut huge_cl = HeaderMap::new();
        huge_cl.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/dns-message"),
        );
        huge_cl.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_static("65536"),
        );
        let err = validate_doh_response_head(StatusCode::OK, &huge_cl).unwrap_err();
        assert!(matches!(
            err,
            DnsError::Http {
                kind: DnsHttpKind::ResponseTooLarge {
                    max: MAX_DOH_RESPONSE_BYTES
                },
                ..
            }
        ));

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
            assert_eq!(err.http_status(), None);
            assert!(matches!(
                err,
                DnsError::Http {
                    kind: DnsHttpKind::UnsupportedContentEncoding,
                    ..
                }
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
        // Non-https endpoint URLs are rejected at construction time before any exchange can start.
        assert!(parse_doh_endpoint_url("http://insecure.example/dns-query").is_err());

        let endpoint = parse_doh_endpoint_url("https://dns.example.test/dns-query").unwrap();
        let tls = DnsTlsConfig::default_lazy();
        smol::block_on(async {
            let err_size = exchange_doh::<TestAsyncIoTransport>(
                "127.0.0.1:443".parse().unwrap(),
                &endpoint,
                &vec![0u8; MAX_DOH_RESPONSE_BYTES + 1],
                &tls,
            )
            .await
            .unwrap_err();
            assert_eq!(
                err_size,
                DnsError::Wire(DnsWireKind::MessageTooLarge {
                    len: MAX_DOH_RESPONSE_BYTES + 1,
                    max: MAX_DOH_RESPONSE_BYTES,
                })
            );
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
                |e| DnsError::Http {
                    kind: DnsHttpKind::Protocol,
                    message: e.to_owned(),
                },
                std::future::pending::<Result<u8, DnsError>>(),
            )
            .await
            .unwrap_err();
            assert!(matches!(err, DnsError::UnexpectedEof));
            assert!(conn_state.done);

            // 2. Connection errors while foreground stays pending -> mapped error.
            let mut conn = std::pin::pin!(async { Err::<(), &'static str>("boom") });
            let mut conn_state = ConnDriveState::default();
            let err = drive_connection_step(
                conn.as_mut(),
                &mut conn_state,
                |_| false,
                || true,
                |e| DnsError::Http {
                    kind: DnsHttpKind::Protocol,
                    message: e.to_owned(),
                },
                std::future::pending::<Result<u8, DnsError>>(),
            )
            .await
            .unwrap_err();
            assert!(matches!(
                err,
                DnsError::Http {
                    kind: DnsHttpKind::Protocol,
                    ref message,
                } if message == "boom"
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
                |e| DnsError::Http {
                    kind: DnsHttpKind::Protocol,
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
                |_| DnsError::UnexpectedEof,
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
                |e| DnsError::Http {
                    kind: DnsHttpKind::GoAway { reason: Some(0) },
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
                |e| DnsError::Http {
                    kind: DnsHttpKind::GoAway { reason: Some(0) },
                    message: e.to_owned(),
                },
                std::future::pending::<Result<u8, DnsError>>(),
            )
            .await
            .unwrap_err();
            assert!(matches!(
                saved_err,
                DnsError::Http {
                    kind: DnsHttpKind::GoAway { reason: Some(0) },
                    ref message,
                } if message == "goaway-fatal"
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
                |e| DnsError::Http {
                    kind: DnsHttpKind::GoAway { reason: Some(0) },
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
                std::future::pending::<Result<u8, DnsError>>(),
            )
            .await
            .unwrap_err();
            assert!(matches!(
                step2_err,
                DnsError::Http {
                    kind: DnsHttpKind::GoAway { reason: Some(0) },
                    ref message,
                } if message == "goaway-step1"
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

        let ep = parse_doh_endpoint_url("https://dns.example.test/dns-query").unwrap();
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
            let stream = TestAsyncIoTransport::tcp_connect(chunked_addr)
                .await
                .unwrap();
            let req = build_doh_request(&ep, DohHttpVersion::Http1, &query_wire).unwrap();
            execute_doh_http1(stream, req).await.unwrap()
        });
        chunked_peer.join().unwrap();
        assert_eq!(reply.packet.len(), 12);

        // 2. Malformed non-HTTP server bytes map to DnsError::Http.
        let (garbage_addr, garbage_peer) =
            spawn_raw_http_once(b"NOT-HTTP-GARBAGE\r\n\r\n".to_vec());
        let err = smol::block_on(async {
            let stream = TestAsyncIoTransport::tcp_connect(garbage_addr)
                .await
                .unwrap();
            let req = build_doh_request(&ep, DohHttpVersion::Http1, &query_wire).unwrap();
            execute_doh_http1(stream, req).await.unwrap_err()
        });
        garbage_peer.join().unwrap();
        assert!(matches!(
            err,
            DnsError::Http {
                kind: DnsHttpKind::Protocol,
                ..
            }
        ));

        // 3. Abrupt EOF mid-headers maps to DnsError::UnexpectedEof.
        let (eof_addr, eof_peer) = spawn_raw_http_once(b"HTTP/1.1 200 OK\r\n".to_vec());
        let err = smol::block_on(async {
            let stream = TestAsyncIoTransport::tcp_connect(eof_addr).await.unwrap();
            let req = build_doh_request(&ep, DohHttpVersion::Http1, &query_wire).unwrap();
            execute_doh_http1(stream, req).await.unwrap_err()
        });
        eof_peer.join().unwrap();
        assert!(matches!(err, DnsError::UnexpectedEof));

        // 4. Underlying I/O error maps to DnsError::Io via find_io_error_source.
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
        assert!(matches!(
            err,
            DnsError::Io {
                kind: io::ErrorKind::ConnectionReset,
                ..
            }
        ));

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
            let stream = TestAsyncIoTransport::tcp_connect(huge_hdr_addr)
                .await
                .unwrap();
            let req = build_doh_request(&ep, DohHttpVersion::Http1, &query_wire).unwrap();
            execute_doh_http1(stream, req).await.unwrap_err()
        });
        huge_hdr_peer.join().unwrap();
        assert!(matches!(
            huge_hdr_err,
            DnsError::Http {
                kind: DnsHttpKind::Protocol,
                ..
            }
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
            let stream = TestAsyncIoTransport::tcp_connect(tiny_addr).await.unwrap();
            let req = build_doh_request(&ep, DohHttpVersion::Http1, &query_wire).unwrap();
            execute_doh_http1(stream, req).await.unwrap()
        });
        tiny_peer.join().unwrap();
        assert_eq!(tiny_reply.packet, expected_payload);

        // 7. HTTP/2 stream reset (`RST_STREAM`) maps to transient DnsError::Http(StreamReset).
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
            let h2_stream = TestAsyncIoTransport::tcp_connect(h2_reset_addr)
                .await
                .unwrap();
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
                DnsError::Http {
                    kind: DnsHttpKind::StreamReset { .. }
                        | DnsHttpKind::GoAway { .. }
                        | DnsHttpKind::Canceled
                        | DnsHttpKind::Transport,
                    ..
                } | DnsError::UnexpectedEof
            ),
            "expected H2 stream reset to classify as transient HTTP/2 or UnexpectedEof, got {h2_err:?}"
        );
    }

    #[test]
    fn find_io_error_source_unwraps_h2_io_and_map_hyper_error_preserves_tls_and_io_causes() {
        use std::io;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        use crate::dns::DnsTlsKind;

        // 1. Real h2::Error wrapping io::Error has source() == None; find_io_error_source
        //    must reach it via h2::Error::get_io().
        struct FailingReadIo {
            kind: io::ErrorKind,
            msg: &'static str,
        }
        impl tokio::io::AsyncRead for FailingReadIo {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::Error::new(self.kind, self.msg)))
            }
        }
        impl tokio::io::AsyncWrite for FailingReadIo {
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

        for (kind, msg) in [
            (io::ErrorKind::TimedOut, "h2 socket timed out"),
            (io::ErrorKind::InvalidData, "peer TLS alert during H2 read"),
        ] {
            let h2_err = smol::block_on(async {
                let (_client, conn) = h2::client::handshake(FailingReadIo { kind, msg })
                    .await
                    .expect("handshake yields connection");
                conn.await.expect_err("failing read must fail H2 conn")
            });
            assert!(
                std::error::Error::source(&h2_err).is_none(),
                "h2::Error::source() returns None; get_io() is required"
            );
            let found = find_io_error_source(&h2_err).expect("must unwrap h2::Error::get_io()");
            assert_eq!(found.kind(), kind);
            let boxed = Box::new(h2_err);
            assert_eq!(
                find_io_error_source(&boxed).map(io::Error::kind),
                Some(kind),
                "must unwrap Box<h2::Error>::get_io()"
            );
            let shared = std::sync::Arc::new(*boxed);
            assert_eq!(
                find_io_error_source(&shared).map(io::Error::kind),
                Some(kind),
                "must unwrap Arc<h2::Error>::get_io()"
            );
        }

        // Bare h2::Error::from(Reason) (Kind::Reason): REFUSED_STREAM preserves
        // StreamReset(7); protocol/frame-size/internal errors classify as Protocol.
        let refused_err = h2::Error::from(h2::Reason::REFUSED_STREAM);
        assert_eq!(
            find_h2_error_source(&refused_err).and_then(h2::Error::reason),
            Some(h2::Reason::REFUSED_STREAM)
        );
        assert_eq!(
            classify_h2_http_kind(&refused_err),
            Some(DnsHttpKind::StreamReset {
                reason: Some(u32::from(h2::Reason::REFUSED_STREAM)),
            })
        );
        for proto_reason in [
            h2::Reason::PROTOCOL_ERROR,
            h2::Reason::FRAME_SIZE_ERROR,
            h2::Reason::INTERNAL_ERROR,
        ] {
            let err = h2::Error::from(proto_reason);
            assert_eq!(
                classify_h2_http_kind(&err),
                Some(DnsHttpKind::Protocol),
                "bare Kind::Reason({proto_reason:?}) must classify as permanent Protocol"
            );
        }

        // 2. HTTP/1.1 post-handshake rustls::Error wrapped in io::Error maps to DnsError::Tls
        //    with the underlying rustls error detail preserved in `message`.
        struct TlsAlertReadStream {
            wrote_request: bool,
        }
        impl hyper::rt::Read for TlsAlertReadStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    rustls::Error::AlertReceived(rustls::AlertDescription::BadRecordMac),
                )))
            }
        }
        impl hyper::rt::Write for TlsAlertReadStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.wrote_request = true;
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let ep = parse_doh_endpoint_url("https://dns.example.test/dns-query").unwrap();
        let query_wire = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let tls_err = smol::block_on(async {
            let req = build_doh_request(&ep, DohHttpVersion::Http1, &query_wire).unwrap();
            execute_doh_http1(
                TlsAlertReadStream {
                    wrote_request: false,
                },
                req,
            )
            .await
            .unwrap_err()
        });
        assert!(
            matches!(
                tls_err,
                DnsError::Tls {
                    kind: DnsTlsKind::PeerAlert(20),
                    ref message,
                } if message.contains("BadRecordMac")
            ),
            "expected post-handshake TLS PeerAlert(20) with cause text, got {tls_err:?}"
        );

        // 3. Peer sending malformed HTTP/2 frame triggers library-initiated GOAWAY,
        //    which must map to permanent DnsHttpKind::Protocol (NOT remote GoAway).
        struct MalformedH2FrameStream {
            sent_garbage: bool,
        }
        impl hyper::rt::Read for MalformedH2FrameStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                mut buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<io::Result<()>> {
                if self.sent_garbage {
                    return Poll::Ready(Ok(()));
                }
                self.sent_garbage = true;
                // Invalid HTTP/2 SETTINGS frame (length 5 is not a multiple of 6 -> FRAME_SIZE_ERROR).
                let bad_frame: &[u8] = &[
                    0x00, 0x00, 0x05, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5,
                ];
                buf.put_slice(bad_frame);
                Poll::Ready(Ok(()))
            }
        }
        impl hyper::rt::Write for MalformedH2FrameStream {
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

        let proto_err = smol::block_on(async {
            let exec = <super::super::transport::SendInlineExecutor as InlineH2Executor<
                MalformedH2FrameStream,
            >>::new();
            let (mut sender, conn) = hyper::client::conn::http2::Builder::new(exec.clone())
                .handshake::<_, Full<Bytes>>(MalformedH2FrameStream {
                    sent_garbage: false,
                })
                .await
                .unwrap();
            let mut conn = std::pin::pin!(conn);
            let mut conn_state = ConnDriveState::default();
            let req = build_doh_request(&ep, DohHttpVersion::Http2, &query_wire).unwrap();
            let err = drive_connection_step(
                conn.as_mut(),
                &mut conn_state,
                |cx| {
                    <super::super::transport::SendInlineExecutor as InlineH2Executor<
                        MalformedH2FrameStream,
                    >>::poll_tasks(&exec, cx)
                },
                || {
                    <super::super::transport::SendInlineExecutor as InlineH2Executor<
                        MalformedH2FrameStream,
                    >>::is_empty(&exec)
                },
                map_hyper_error,
                async { sender.send_request(req).await.map_err(map_hyper_error) },
            )
            .await
            .unwrap_err();
            <super::super::transport::SendInlineExecutor as InlineH2Executor<
                MalformedH2FrameStream,
            >>::clear(&exec);
            err
        });
        assert!(
            matches!(
                proto_err,
                DnsError::Http {
                    kind: DnsHttpKind::Protocol,
                    ..
                }
            ),
            "library-initiated H2 protocol GOAWAY must classify as permanent Protocol, got {proto_err:?}"
        );
    }
}
