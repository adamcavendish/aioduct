//! Zero-TLS pure HTTP helpers for DNS-over-HTTPS (RFC 8484).
//!
//! Shared between the TLS-backed single-exchange driver (`doh.rs`), the
//! persistent connection pool (`pool/doh.rs`), and the standalone fuzz harness
//! (`#[cfg(all(feature = "dns", feature = "__fuzz"))]`) without pulling in
//! `rustls` or `TlsStream`.

#![forbid(unsafe_code)]

use std::future::{Future, poll_fn};
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
use std::time::Duration;

use bytes::Bytes;
use http_body::Body as _;
use http_body_util::Full;

use crate::core::time::MonoTime;
use crate::dns::config::ValidatedDohEndpoint;
use crate::dns::driver::engine::{MonoDeadline, SleepUntilMono};
use crate::dns::driver::transport::DnsTransport;
use crate::dns::proto::doh::{
    DOH_MEDIA_TYPE, DohExchangeReply, append_bounded_dns_chunk, finalize_doh_reply,
    validate_doh_query_packet_len, validate_doh_response_head,
};
use crate::dns::{DnsError, DnsHttpKind};
use crate::error::{AioductError, HttpProtocolError, PeerOrigin};
use crate::h2_proto::settings::LocalSettings;
use crate::h2_transport::{H2Clock, H2OpenedResponse};
use crate::http2::Http2Config;

/// [`H2Clock`] backed by any [`DnsTransport`]'s monotonic clock and timer so
/// DoH HTTP/2 drivers respect virtual clocks and custom `RuntimeCompletion`
/// executors without hardcoding `Instant::now()` or `+ Send`.
pub(super) struct DnsTransportH2Clock<T> {
    _transport: PhantomData<fn() -> T>,
}

impl<T: DnsTransport> Default for DnsTransportH2Clock<T> {
    #[inline]
    fn default() -> Self {
        Self {
            _transport: PhantomData,
        }
    }
}

impl<T: DnsTransport> H2Clock for DnsTransportH2Clock<T> {
    type Sleep = Pin<Box<SleepUntilMono<T>>>;

    #[inline]
    fn now(&self) -> MonoTime {
        T::now()
    }

    #[inline]
    fn sleep_until(&self, deadline: MonoTime) -> Self::Sleep {
        Box::pin(MonoDeadline::new(deadline).sleep::<T>())
    }
}

/// Negotiated HTTP protocol version for a DNS-over-HTTPS session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DohHttpVersion {
    /// HTTP/1.1 over TLS (negotiated via `http/1.1` ALPN or no ALPN).
    Http1,
    /// HTTP/2 over TLS (negotiated via `h2` ALPN, RFC 8484 §5.2).
    Http2,
}

/// Bounded HTTP/2 flow-control window for a single-stream RFC 8484 DoH
/// exchange: fits a full 65,535-byte DNS reply plus one overflow detection byte
/// in a single RTT while bounding pre-head `DATA` buffering.
pub(super) const DOH_HTTP2_WINDOW_BYTES: u32 = 65_536;

/// Bounded HTTP/2 outbound write buffer for a single DNS query (<= 65,535 B).
pub(super) const DOH_HTTP2_MAX_SEND_BUF_BYTES: usize = 65_536;

/// Bounded HTTP/1.1 response header block cap matching HTTP/2's 16 KiB default
/// `SETTINGS_MAX_HEADER_LIST_SIZE`.
pub(super) const DOH_HTTP1_MAX_HEADER_BYTES: usize = 16 * 1024;

/// Bounded HTTP/1.1 read buffer cap (16 KiB headers + 64 KiB DNS payload).
pub(super) const DOH_HTTP1_MAX_BUF_BYTES: usize = 80 * 1024;

/// Maximum consecutive body frames processed before yielding cooperatively to
/// the executor so 1-byte-chunk floods cannot starve `MonoDeadline::race` or
/// sibling tasks on single-threaded executors (`CompioRuntime`, `SmolRuntime`,
/// `AsyncIoTransport`).
pub(super) const MAX_CONSECUTIVE_DOH_BODY_FRAMES: usize = 64;

pub(super) const MAX_INLINE_DRIVE_PASSES: usize = 8;

/// Construct bounded HTTP/2 [`LocalSettings`] for a single-exchange or inline
/// DoH connection.
pub(super) fn doh_h2_local_settings(conn_window_bytes: u32) -> LocalSettings {
    let cfg = Http2Config::new()
        .initial_stream_window_size(DOH_HTTP2_WINDOW_BYTES)
        .initial_connection_window_size(conn_window_bytes)
        .max_send_buf_size(DOH_HTTP2_MAX_SEND_BUF_BYTES);
    LocalSettings::from_config(Some(&cfg))
}

/// Construct bounded HTTP/2 [`LocalSettings`] for a pooled multiplexed DoH
/// connection with active-stream keep-alive PING detection on blackholed links.
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
pub(super) fn doh_h2_pool_local_settings(
    conn_window_bytes: u32,
    idle_timeout: Duration,
) -> LocalSettings {
    let interval = (idle_timeout / 2).clamp(Duration::from_secs(5), Duration::from_secs(15));
    let timeout = Duration::from_secs(5);
    let cfg = Http2Config::new()
        .initial_stream_window_size(DOH_HTTP2_WINDOW_BYTES)
        .initial_connection_window_size(conn_window_bytes)
        .max_send_buf_size(DOH_HTTP2_MAX_SEND_BUF_BYTES)
        .keep_alive_interval(Some(interval))
        .keep_alive_timeout(timeout)
        .keep_alive_while_idle(false);
    LocalSettings::from_config(Some(&cfg))
}

/// Construct an RFC 8484 POST request carrying raw binary DNS wire bytes.
pub(super) fn build_doh_request(
    endpoint: &ValidatedDohEndpoint,
    version: DohHttpVersion,
    packet: &[u8],
) -> Result<http::Request<Full<Bytes>>, DnsError> {
    validate_doh_query_packet_len(packet)?;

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

/// Shared inline connection-driver completion state across head and body steps.
#[derive(Default)]
pub(super) struct ConnDriveState {
    pub(super) done: bool,
    pub(super) err: Option<DnsError>,
}

/// Validate the RFC 8484 HTTP/1.1 response head and drain the body inline
/// alongside the Hyper connection driver, enforcing the 65,535-byte DNS cap.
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

/// Validate the RFC 8484 HTTP/2 response head and drain the body inline
/// alongside our single-task [`crate::h2_transport::H2Driver`].
pub(super) async fn collect_doh_h2_response_body<D>(
    mut driver: Pin<&mut D>,
    conn_state: &mut ConnDriveState,
    opened: H2OpenedResponse,
) -> Result<DohExchangeReply, DnsError>
where
    D: Future<Output = ()>,
{
    let H2OpenedResponse {
        response, mut body, ..
    } = opened;
    let age_secs = validate_doh_response_head(response.status(), response.headers())?;

    let mut wire = Vec::new();
    let mut frames_since_yield = 0usize;
    loop {
        let next_frame = drive_h2_inline_step(driver.as_mut(), conn_state, async {
            poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
                .await
                .transpose()
                .map_err(map_h2_aioduct_error)
        })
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

/// Drive our single-task `H2Driver` inline alongside a foreground request or
/// body-frame future without spawning any tasks.
pub(super) async fn drive_h2_inline_step<D, F, O>(
    mut driver: Pin<&mut D>,
    conn_state: &mut ConnDriveState,
    foreground: F,
) -> Result<O, DnsError>
where
    D: Future<Output = ()>,
    F: Future<Output = Result<O, DnsError>>,
{
    let mut foreground = std::pin::pin!(foreground);
    poll_fn(|cx| {
        for pass in 0..MAX_INLINE_DRIVE_PASSES {
            if let Poll::Ready(res) = foreground.as_mut().poll(cx) {
                return Poll::Ready(res);
            }
            let mut progressed = false;
            if !conn_state.done && driver.as_mut().poll(cx).is_ready() {
                conn_state.done = true;
                progressed = true;
            }
            if let Poll::Ready(res) = foreground.as_mut().poll(cx) {
                return Poll::Ready(res);
            }
            if conn_state.done {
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

/// Drive a Hyper HTTP/1.1 connection future and optional inline background
/// tasks alongside a foreground request or body-frame future without spawning.
pub(super) async fn drive_connection_step<C, ConnErr, F, O, P, E, M>(
    conn: Pin<&mut C>,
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
    struct ConnDriver<'a, C, M> {
        conn: Pin<&'a mut C>,
        state: &'a mut ConnDriveState,
        map_err: Option<M>,
    }
    impl<C, ConnErr, M> ConnDriver<'_, C, M>
    where
        C: Future<Output = Result<(), ConnErr>>,
        M: FnOnce(ConnErr) -> DnsError,
    {
        fn poll(&mut self, cx: &mut Context<'_>) -> bool {
            if self.state.done {
                return false;
            }
            match self.conn.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => {
                    self.state.done = true;
                    true
                }
                Poll::Ready(Err(err)) => {
                    self.state.done = true;
                    if let Some(mapper) = self.map_err.take() {
                        self.state.err = Some(mapper(err));
                    }
                    true
                }
                Poll::Pending => false,
            }
        }

        fn resolve_foreground<O>(
            &mut self,
            res: Result<O, DnsError>,
            cx: &mut Context<'_>,
        ) -> Result<O, DnsError> {
            let is_generic_conn_drop = |err: &DnsError| {
                matches!(
                    err,
                    DnsError::UnexpectedEof
                        | DnsError::Http {
                            kind: DnsHttpKind::Canceled | DnsHttpKind::Transport,
                            ..
                        }
                )
            };
            match res {
                Ok(val) => Ok(val),
                Err(fg_err) if is_generic_conn_drop(&fg_err) => {
                    let _ = self.poll(cx);
                    Err(self.state.err.take().unwrap_or(fg_err))
                }
                Err(fg_err) => Err(fg_err),
            }
        }
    }

    let mut driver = ConnDriver {
        conn,
        state: conn_state,
        map_err: Some(map_conn_err),
    };
    poll_fn(|cx| {
        for pass in 0..MAX_INLINE_DRIVE_PASSES {
            if let Poll::Ready(res) = foreground.as_mut().poll(cx) {
                return Poll::Ready(driver.resolve_foreground(res, cx));
            }
            let mut progressed = driver.poll(cx);
            if poll_background(cx) {
                progressed = true;
            }
            if let Poll::Ready(res) = foreground.as_mut().poll(cx) {
                return Poll::Ready(driver.resolve_foreground(res, cx));
            }
            if driver.state.done && background_empty() {
                return Poll::Ready(Err(driver
                    .state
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

/// Walk an error source chain (including `Box` and `Arc`) to locate the
/// underlying `std::io::Error`, if any.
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

/// Convert a structured [`AioductError`] from [`crate::h2_transport`] into a
/// value-typed [`DnsError`].
pub(super) fn map_h2_aioduct_error(err: AioductError) -> DnsError {
    match err.unwrap_context() {
        AioductError::Tls(tls) => {
            let kind = match tls {
                crate::tls::TlsError::Certificate { .. } => crate::dns::DnsTlsKind::Certificate,
                crate::tls::TlsError::AlpnMismatch { .. } => crate::dns::DnsTlsKind::AlpnMismatch,
                crate::tls::TlsError::PeerAlert {
                    alert_id: Some(code),
                    ..
                } => crate::dns::DnsTlsKind::PeerAlert(*code),
                _ => crate::dns::DnsTlsKind::Handshake,
            };
            DnsError::Tls {
                kind,
                message: tls.to_string(),
            }
        }
        AioductError::HttpProtocol(protocol) => match protocol {
            HttpProtocolError::Http2GoAway {
                origin,
                reason_code,
                ..
            } => DnsError::Http {
                kind: if *origin == PeerOrigin::Remote {
                    DnsHttpKind::GoAway {
                        reason: Some(u64::from(*reason_code)),
                    }
                } else {
                    DnsHttpKind::Protocol
                },
                message: protocol.to_string(),
            },
            HttpProtocolError::Http2Reset {
                origin,
                reason_code,
                ..
            } => DnsError::Http {
                kind: if *origin == PeerOrigin::Remote {
                    DnsHttpKind::StreamReset {
                        reason: Some(u64::from(*reason_code)),
                    }
                } else {
                    DnsHttpKind::Protocol
                },
                message: protocol.to_string(),
            },
            HttpProtocolError::Http2Protocol { .. }
            | HttpProtocolError::HeaderTooLarge { .. }
            | HttpProtocolError::Parse { .. }
            | HttpProtocolError::Protocol { .. } => DnsError::Http {
                kind: DnsHttpKind::Protocol,
                message: protocol.to_string(),
            },
            HttpProtocolError::ConnectionClosed { .. }
            | HttpProtocolError::IncompleteMessage { .. } => DnsError::UnexpectedEof,
            HttpProtocolError::Canceled { .. } | HttpProtocolError::BodyWriteAborted { .. } => {
                DnsError::Http {
                    kind: DnsHttpKind::Canceled,
                    message: protocol.to_string(),
                }
            }
            HttpProtocolError::Io {
                kind,
                os_code,
                message,
            } => {
                if *kind == std::io::ErrorKind::UnexpectedEof {
                    DnsError::UnexpectedEof
                } else {
                    DnsError::Io {
                        kind: *kind,
                        os_code: *os_code,
                        message: message.clone(),
                    }
                }
            }
            HttpProtocolError::Timeout { .. } => DnsError::Http {
                kind: DnsHttpKind::TimedOut,
                message: protocol.to_string(),
            },
            _ => DnsError::Http {
                kind: DnsHttpKind::Transport,
                message: protocol.to_string(),
            },
        },
        AioductError::Timeout => DnsError::TimedOut,
        AioductError::Io(io_err) => {
            if io_err.kind() == std::io::ErrorKind::UnexpectedEof {
                DnsError::UnexpectedEof
            } else {
                DnsError::Io {
                    kind: io_err.kind(),
                    os_code: io_err.raw_os_error(),
                    message: io_err.message().to_owned(),
                }
            }
        }
        other => DnsError::Http {
            kind: DnsHttpKind::Protocol,
            message: other.to_string(),
        },
    }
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

/// Convert a `hyper::Error` from HTTP/1.1 into a structured value-typed
/// [`DnsError`], classifying TLS, EOF, I/O, cancellation, and protocol errors.
pub(super) fn map_hyper_error(err: hyper::Error) -> DnsError {
    let io_source = find_io_error_source(&err);
    #[cfg(any(feature = "dot", feature = "doh"))]
    if let Some(io_err) = io_source
        && let Some(tls_kind) = super::tls::classify_rustls_in_io(io_err)
    {
        return DnsError::Tls {
            kind: tls_kind,
            message: format_hyper_cause(&err, io_err),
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
