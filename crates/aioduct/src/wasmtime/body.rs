use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use ::wasmtime_wasi_http::Error as ErrorCode;
use bytes::Bytes;
use http_body::{Body, Frame};
use pin_project_lite::pin_project;

use super::policy::{
    ExactOriginPolicy, RejectionObserver, RejectionReason, RequestTrailerPolicy, WasiHostError,
    header_section_size, limit_to_u32, notify_rejection_once,
};
use crate::clock::MonoClock;
use crate::core::time::MonoTime;
#[cfg(any(
    all(feature = "dns", not(target_arch = "wasm32")),
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use crate::dns::{DnsError, DnsHttpKind, DnsQuicKind};
use crate::runtime::time::SleepUntilMono;

/// Per-request side-channel slot carrying the exact `wasmtime_wasi_http::Error`
/// raised by a guest outgoing request body or host body/trailer policy check.
///
/// Kept on the per-request forwarding pipeline instead of inside
/// `AioductError`, avoiding both a `Mutex` inside the error type and
/// `downcast_ref` recovery across `hyper::Error`.
#[derive(Clone, Default)]
pub(crate) struct RequestBodyErrorSlot {
    code: Arc<Mutex<Option<ErrorCode>>>,
}

impl RequestBodyErrorSlot {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn record(&self, code: ErrorCode) {
        let mut slot = self
            .code
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(code);
        }
    }

    pub(crate) fn take(&self) -> Option<ErrorCode> {
        self.code
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

pub(crate) fn map_wasi_body_error_into_slot(
    slot: &RequestBodyErrorSlot,
    code: ErrorCode,
) -> crate::AioductError {
    let message = format!("{code:?}");
    slot.record(code);
    crate::AioductError::WasiHost(WasiHostError::OutgoingBody { message })
}

pub(crate) fn map_forward_error_with_slot(
    error: crate::AioductError,
    body_error_slot: &RequestBodyErrorSlot,
    deadline_expired: bool,
    on_deadline: impl FnOnce(),
) -> ErrorCode {
    if timeout_code_from_aioduct_error(&error).is_none()
        && error_may_originate_from_request_body(&error)
        && let Some(code) = body_error_slot.take()
    {
        return code;
    }
    if deadline_expired && timeout_code_from_aioduct_error(&error).is_some() {
        on_deadline();
    }
    map_aioduct_error(error)
}

fn error_may_originate_from_request_body(error: &crate::AioductError) -> bool {
    match error {
        crate::AioductError::WasiHost(
            WasiHostError::OutgoingBody { .. }
            | WasiHostError::RequestBodyLimitExceeded { .. }
            | WasiHostError::RequestTrailerProtected
            | WasiHostError::RequestTrailerDenied
            | WasiHostError::RequestTrailerHeaderLimit { .. },
        ) => true,
        // Wrapped request-body failures, aborted body writes, and locally
        // initiated HTTP/2 stream resets can all originate from the outgoing
        // request body pipeline and should consult the typed WASI body slot.
        crate::AioductError::HttpProtocol(
            crate::HttpProtocolError::Http2Reset {
                origin: crate::PeerOrigin::Local,
                ..
            }
            | crate::HttpProtocolError::RequestBody { .. }
            | crate::HttpProtocolError::BodyWriteAborted { .. },
        ) => true,
        crate::AioductError::Context { source, .. } => {
            error_may_originate_from_request_body(source)
        }
        _ => false,
    }
}

pub(crate) fn map_aioduct_error(error: crate::AioductError) -> ErrorCode {
    map_aioduct_error_ref(&error)
}

fn map_aioduct_error_ref(error: &crate::AioductError) -> ErrorCode {
    if let Some(code) = timeout_code_from_aioduct_error(error) {
        return code;
    }

    match error {
        crate::AioductError::InvalidUrl(_) => ErrorCode::HttpRequestUriInvalid,
        crate::AioductError::InvalidMethod(_) => ErrorCode::HttpRequestMethodInvalid,
        crate::AioductError::HttpsOnly(_) => ErrorCode::HttpRequestDenied,
        crate::AioductError::Tls(error) => tls_error_code(error),
        crate::AioductError::Proxy(error) => proxy_error_code(error),
        crate::AioductError::WasiHost(error) => wasi_host_error_code(error),
        crate::AioductError::DecodedSizeExceeded { limit_bytes }
        | crate::AioductError::DownloadTooLarge { limit_bytes, .. } => {
            ErrorCode::HttpResponseBodySize(Some(*limit_bytes))
        }
        crate::AioductError::NoAvailableEndpoints { .. } => ErrorCode::DestinationUnavailable,
        crate::AioductError::HttpProtocol(error) => http_protocol_error_code(error),
        crate::AioductError::BodyDecode {
            kind: crate::BodyDecodeKind::Decompress { encoding, .. },
            ..
        } => {
            let coding = match encoding {
                crate::DecompressEncoding::Gzip => "gzip",
                crate::DecompressEncoding::Deflate => "deflate",
                crate::DecompressEncoding::Brotli => "br",
                crate::DecompressEncoding::Zstd => "zstd",
            };
            ErrorCode::HttpResponseContentCoding(Some(coding.to_owned()))
        }
        crate::AioductError::BodyEncode { .. }
        | crate::AioductError::BodyDecode { .. }
        | crate::AioductError::BodyStream { .. } => ErrorCode::HttpProtocolError,
        crate::AioductError::ChunkDownload(_) => {
            ErrorCode::InternalError(Some("chunk_download".into()))
        }
        crate::AioductError::Entropy { .. } => ErrorCode::InternalError(Some("os entropy".into())),
        crate::AioductError::Internal { .. } => ErrorCode::InternalError(Some("internal".into())),
        crate::AioductError::PoolLimit { .. } => ErrorCode::ConnectionLimitReached,
        crate::AioductError::Io(error) => io_error_kind_code(error.kind()),
        crate::AioductError::EndpointDiscovery { kind, .. } => endpoint_discovery_error_code(*kind),
        #[cfg(any(
            all(feature = "dns", not(target_arch = "wasm32")),
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        crate::AioductError::Dns(error) => dns_error_code(error),
        crate::AioductError::Context { source, .. } => map_aioduct_error_ref(source),
        _ => ErrorCode::InternalError(Some("transport".into())),
    }
}

fn tls_error_code(error: &crate::tls::TlsError) -> ErrorCode {
    match error {
        crate::tls::TlsError::Certificate { .. } => ErrorCode::TlsCertificateError,
        crate::tls::TlsError::PeerAlert { alert_id, message } => ErrorCode::TlsAlertReceived {
            alert_id: *alert_id,
            alert_message: (!message.is_empty()).then(|| message.clone()),
        },
        crate::tls::TlsError::UnexpectedEof
        | crate::tls::TlsError::Io {
            kind:
                std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof,
            ..
        } => ErrorCode::ConnectionTerminated,
        crate::tls::TlsError::Io {
            kind: std::io::ErrorKind::TimedOut,
            ..
        } => ErrorCode::ConnectionTimeout,
        crate::tls::TlsError::AlpnMismatch { .. }
        | crate::tls::TlsError::Handshake { .. }
        | crate::tls::TlsError::Io { .. } => ErrorCode::TlsProtocolError,
        crate::tls::TlsError::InvalidConfig { .. }
        | crate::tls::TlsError::ConnectorNotConfigured
        | crate::tls::TlsError::BackendUnavailable
        | crate::tls::TlsError::PemEmpty
        | crate::tls::TlsError::PemPrivateKey
        | crate::tls::TlsError::PemNoCertificates
        | crate::tls::TlsError::PemUnsupportedSection(_)
        | crate::tls::TlsError::PemMalformed { .. }
        | crate::tls::TlsError::PemInvalidCertificate { .. } => ErrorCode::ConfigurationError,
    }
}

fn http_protocol_error_code(error: &crate::HttpProtocolError) -> ErrorCode {
    use crate::{
        HttpProtocolError, PeerOrigin, QuicCloseKind, QuicConnectErrorKind, QuicDriverErrorKind,
    };

    match error {
        HttpProtocolError::Io { kind, .. }
        | HttpProtocolError::QuicDriver {
            kind: QuicDriverErrorKind::Io { kind, .. },
            ..
        } => io_error_kind_code(*kind),
        HttpProtocolError::Timeout { .. } => ErrorCode::ConnectionTimeout,
        HttpProtocolError::IncompleteMessage { .. } => ErrorCode::HttpResponseIncomplete,
        HttpProtocolError::HeaderTooLarge { .. } => ErrorCode::HttpResponseHeaderSectionSize(None),
        HttpProtocolError::UpgradeUnavailable { .. } => ErrorCode::HttpUpgradeFailed,
        HttpProtocolError::ConnectionClosed { .. }
        | HttpProtocolError::Canceled { .. }
        | HttpProtocolError::DispatchGone { .. }
        | HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::Reset | QuicCloseKind::LocallyClosed,
            ..
        }
        | HttpProtocolError::QuicDriver {
            kind: QuicDriverErrorKind::Stopped,
            ..
        }
        | HttpProtocolError::QuicConnect {
            kind: QuicConnectErrorKind::EndpointStopping,
            ..
        } => ErrorCode::ConnectionTerminated,
        HttpProtocolError::QuicConnect {
            kind: QuicConnectErrorKind::CidsExhausted,
            ..
        }
        | HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::CidsExhausted,
            ..
        } => ErrorCode::ConnectionLimitReached,
        HttpProtocolError::QuicConnect {
            kind:
                QuicConnectErrorKind::InvalidServerName
                | QuicConnectErrorKind::InvalidRemoteAddress
                | QuicConnectErrorKind::NoDefaultClientConfig
                | QuicConnectErrorKind::UnsupportedVersion,
            ..
        } => ErrorCode::ConfigurationError,
        HttpProtocolError::QuicTransport {
            error_code: HttpProtocolError::QUIC_CONNECTION_REFUSED,
            ..
        } => ErrorCode::ConnectionRefused,
        HttpProtocolError::QuicTransport {
            origin,
            error_code,
            reason,
            ..
        } if (0x100..=0x1ff).contains(error_code) => {
            let alert = (*error_code - 0x100) as u8;
            match origin {
                PeerOrigin::Local => {
                    if HttpProtocolError::is_tls_certificate_alert(alert) {
                        ErrorCode::TlsCertificateError
                    } else {
                        ErrorCode::TlsProtocolError
                    }
                }
                PeerOrigin::Remote => ErrorCode::TlsAlertReceived {
                    alert_id: Some(alert),
                    alert_message: (!reason.is_empty()).then(|| reason.clone()),
                },
            }
        }
        HttpProtocolError::Parse { .. }
        | HttpProtocolError::RequestBody { .. }
        | HttpProtocolError::BodyWriteAborted { .. }
        | HttpProtocolError::Http2Reset { .. }
        | HttpProtocolError::Http2GoAway { .. }
        | HttpProtocolError::Http2Protocol { .. }
        | HttpProtocolError::Http3StreamReset { .. }
        | HttpProtocolError::Http3AmbiguousRejection { .. }
        | HttpProtocolError::Http3GoAway { .. }
        | HttpProtocolError::Http3Connection { .. }
        | HttpProtocolError::Http3Stream { .. }
        | HttpProtocolError::QuicTransport { .. }
        | HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::VersionMismatch,
            ..
        }
        | HttpProtocolError::QuicDriver {
            kind: QuicDriverErrorKind::Protocol,
            ..
        }
        | HttpProtocolError::Protocol { .. } => ErrorCode::HttpProtocolError,
    }
}

fn proxy_error_code(error: &crate::proxy::ProxyError) -> ErrorCode {
    use crate::proxy::{ProxyError, Socks4ReplyCode, Socks5ReplyCode};
    use http::StatusCode;

    match error {
        ProxyError::EmptyUrl
        | ProxyError::InvalidUrl { .. }
        | ProxyError::UnsupportedScheme { .. }
        | ProxyError::SchemeMismatch { .. }
        | ProxyError::InvalidEnvironmentVariable { .. }
        | ProxyError::ConnectHeadersUnsupported { .. }
        | ProxyError::NonTextualConnectHeader { .. }
        | ProxyError::ReservedConnectHeader { .. }
        | ProxyError::ConflictingProxyAuthorization
        | ProxyError::InvalidBasicCredentials { .. }
        | ProxyError::Socks4UserIdContainsNul
        | ProxyError::Socks4HostnameContainsNul
        | ProxyError::Socks5CredentialsTooLong
        | ProxyError::EmptyChain
        | ProxyError::ChainTooLong { .. }
        | ProxyError::TargetHostnameTooLong { .. }
        | ProxyError::Socks4Ipv6TargetUnsupported { .. } => ErrorCode::ConfigurationError,
        ProxyError::ConnectRejected { status, .. } => match *status {
            StatusCode::PROXY_AUTHENTICATION_REQUIRED | StatusCode::FORBIDDEN => {
                ErrorCode::HttpRequestDenied
            }
            StatusCode::GATEWAY_TIMEOUT | StatusCode::REQUEST_TIMEOUT => {
                ErrorCode::ConnectionTimeout
            }
            StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE => {
                ErrorCode::DestinationUnavailable
            }
            _ => ErrorCode::HttpProtocolError,
        },
        ProxyError::ConnectResponse(_) | ProxyError::SocksProtocol(_) => {
            ErrorCode::HttpProtocolError
        }
        ProxyError::Socks5Auth(_) => ErrorCode::HttpRequestDenied,
        ProxyError::Socks4Rejected { code } => match code {
            Socks4ReplyCode::RequestRejectedOrFailed => ErrorCode::DestinationUnavailable,
            Socks4ReplyCode::IdentdUnreachable | Socks4ReplyCode::IdentdUserMismatch => {
                ErrorCode::HttpRequestDenied
            }
            Socks4ReplyCode::Unknown(_) => ErrorCode::HttpProtocolError,
        },
        ProxyError::Socks5Rejected { code } => match code {
            Socks5ReplyCode::ConnectionNotAllowed => ErrorCode::HttpRequestDenied,
            Socks5ReplyCode::ConnectionRefused => ErrorCode::ConnectionRefused,
            Socks5ReplyCode::NetworkUnreachable
            | Socks5ReplyCode::HostUnreachable
            | Socks5ReplyCode::AddressTypeNotSupported => ErrorCode::DestinationUnavailable,
            Socks5ReplyCode::TtlExpired => ErrorCode::ConnectionTimeout,
            Socks5ReplyCode::GeneralFailure
            | Socks5ReplyCode::CommandNotSupported
            | Socks5ReplyCode::Unknown(_) => ErrorCode::HttpProtocolError,
        },
        ProxyError::NoUsableTargetAddress { .. } => ErrorCode::DestinationUnavailable,
        ProxyError::Io { kind, .. } => io_error_kind_code(*kind),
        ProxyError::Internal { .. } => ErrorCode::InternalError(Some("proxy".into())),
    }
}

fn wasi_host_error_code(error: &WasiHostError) -> ErrorCode {
    match error {
        WasiHostError::RequestBodyLimitExceeded { limit } => {
            ErrorCode::HttpRequestBodySize(Some(*limit))
        }
        WasiHostError::RequestTrailerProtected | WasiHostError::RequestTrailerDenied => {
            ErrorCode::HttpRequestDenied
        }
        WasiHostError::RequestTrailerHeaderLimit { limit } => {
            ErrorCode::HttpRequestTrailerSectionSize(Some(limit_to_u32(*limit)))
        }
        WasiHostError::OutgoingBody { message } => ErrorCode::InternalError(Some(message.clone())),
        WasiHostError::WorkerThread { .. }
        | WasiHostError::WorkerStartup
        | WasiHostError::WorkerClosed => ErrorCode::InternalError(Some("transport".into())),
        WasiHostError::MissingPolicy
        | WasiHostError::MissingTransport
        | WasiHostError::InvalidOrigin(_)
        | WasiHostError::UnsupportedScheme(_)
        | WasiHostError::MissingAuthority
        | WasiHostError::OriginMustNotContainPath
        | WasiHostError::InjectedForbiddenHeader(_)
        | WasiHostError::InvalidDeniedHeaderPrefix(_) => ErrorCode::ConfigurationError,
    }
}

pub(crate) fn timeout_code_from_aioduct_error(error: &crate::AioductError) -> Option<ErrorCode> {
    match error {
        crate::AioductError::Timeout => Some(ErrorCode::HttpResponseTimeout),
        crate::AioductError::ConnectTimeout | crate::AioductError::PoolWaitTimeout => {
            Some(ErrorCode::ConnectionTimeout)
        }
        crate::AioductError::ReadTimeout => Some(ErrorCode::ConnectionReadTimeout),
        crate::AioductError::WriteTimeout => Some(ErrorCode::ConnectionWriteTimeout),
        crate::AioductError::Io(error) if error.kind() == std::io::ErrorKind::TimedOut => {
            Some(ErrorCode::ConnectionTimeout)
        }
        crate::AioductError::Tls(tls) if tls.is_timeout() => Some(ErrorCode::ConnectionTimeout),
        crate::AioductError::Proxy(proxy) if proxy.is_timeout() => {
            Some(ErrorCode::ConnectionTimeout)
        }
        crate::AioductError::EndpointDiscovery {
            kind:
                crate::EndpointDiscoveryErrorKind::Timeout
                | crate::EndpointDiscoveryErrorKind::Io(std::io::ErrorKind::TimedOut),
            ..
        } => Some(ErrorCode::DnsTimeout),
        #[cfg(any(
            all(feature = "dns", not(target_arch = "wasm32")),
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        crate::AioductError::Dns(error) if error.is_timeout() => Some(ErrorCode::DnsTimeout),
        crate::AioductError::HttpProtocol(protocol) if protocol.is_timeout() => {
            Some(ErrorCode::ConnectionTimeout)
        }
        crate::AioductError::Context { source, .. } => timeout_code_from_aioduct_error(source),
        _ => None,
    }
}

fn endpoint_discovery_error_code(kind: crate::EndpointDiscoveryErrorKind) -> ErrorCode {
    match kind {
        crate::EndpointDiscoveryErrorKind::Timeout
        | crate::EndpointDiscoveryErrorKind::Io(std::io::ErrorKind::TimedOut) => {
            ErrorCode::DnsTimeout
        }
        crate::EndpointDiscoveryErrorKind::ServFail => ErrorCode::DnsError {
            rcode: Some("SERVFAIL".to_owned()),
            info_code: None,
        },
        crate::EndpointDiscoveryErrorKind::Io(_)
        | crate::EndpointDiscoveryErrorKind::Transient
        | crate::EndpointDiscoveryErrorKind::Permanent => ErrorCode::DnsError {
            rcode: None,
            info_code: None,
        },
    }
}

#[cfg(any(
    all(feature = "dns", not(target_arch = "wasm32")),
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
fn dns_error_code(error: &DnsError) -> ErrorCode {
    match error.leaf_failure() {
        DnsError::TimedOut
        | DnsError::Connect {
            kind: std::io::ErrorKind::TimedOut,
            ..
        }
        | DnsError::Io {
            kind: std::io::ErrorKind::TimedOut,
            ..
        }
        | DnsError::Http {
            kind: DnsHttpKind::TimedOut,
            ..
        } => ErrorCode::DnsTimeout,
        DnsError::Quic { kind, .. } => match kind {
            DnsQuicKind::TimedOut => ErrorCode::DnsTimeout,
            DnsQuicKind::Protocol
            | DnsQuicKind::StatelessReset
            | DnsQuicKind::VersionMismatch
            | DnsQuicKind::Closed
            | DnsQuicKind::StreamReset { .. }
            | DnsQuicKind::StreamStopped { .. }
            | DnsQuicKind::ApplicationClose { .. }
            | DnsQuicKind::Transport { .. } => ErrorCode::DnsError {
                rcode: None,
                info_code: None,
            },
        },
        DnsError::NoNameServers
        | DnsError::InvalidServerTarget { .. }
        | DnsError::ForbiddenPlaintextPort { .. }
        | DnsError::UnsupportedTransport => ErrorCode::ConfigurationError,
        DnsError::Entropy { .. } => ErrorCode::InternalError(Some("dns entropy".to_owned())),
        DnsError::ServerRcode { rcode } => ErrorCode::DnsError {
            rcode: crate::dns::error::rcode_name(*rcode).map(str::to_owned),
            // WASI `dns-error-payload.info-code` is the RFC 8914 Extended DNS
            // Error registry, NOT the numeric DNS RCODE.
            info_code: None,
        },
        DnsError::DnssecValidation(_) => ErrorCode::DnsError {
            rcode: Some("SERVFAIL".to_owned()),
            // RFC 8914 §4.7 Extended DNS Error code 6: DNSSEC Bogus.
            info_code: Some(6),
        },
        DnsError::Wire(_)
        | DnsError::MalformedResponse(_)
        | DnsError::ResponseMismatch(_)
        | DnsError::TruncatedTcpResponse
        | DnsError::Connect { .. }
        | DnsError::Io { .. }
        | DnsError::UnexpectedEof
        | DnsError::Framing(_)
        | DnsError::Tls { .. }
        | DnsError::Http { .. }
        | DnsError::AllServersFailed { .. } => ErrorCode::DnsError {
            rcode: None,
            info_code: None,
        },
    }
}

fn io_error_kind_code(kind: std::io::ErrorKind) -> ErrorCode {
    match kind {
        std::io::ErrorKind::ConnectionRefused => ErrorCode::ConnectionRefused,
        std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::BrokenPipe
        | std::io::ErrorKind::UnexpectedEof => ErrorCode::ConnectionTerminated,
        std::io::ErrorKind::TimedOut => ErrorCode::ConnectionTimeout,
        std::io::ErrorKind::NotFound => ErrorCode::DestinationNotFound,
        _ => ErrorCode::DestinationUnavailable,
    }
}

pin_project! {
    pub(crate) struct RequestLimitBody<B> {
        #[pin]
        inner: B,
        body_limit: Option<u64>,
        seen: u64,
        trailer_policy: Option<RequestTrailerPolicy>,
        rejection_observer: Option<RejectionObserver>,
        body_error_slot: RequestBodyErrorSlot,
        rejected: bool,
    }
}

impl<B> RequestLimitBody<B> {
    pub(crate) fn new_policy(
        inner: B,
        body_limit: Option<u64>,
        policy: &ExactOriginPolicy,
        body_error_slot: RequestBodyErrorSlot,
    ) -> Self {
        Self {
            inner,
            body_limit,
            seen: 0,
            trailer_policy: Some(RequestTrailerPolicy::from_policy(policy)),
            rejection_observer: policy.rejection_observer.clone(),
            body_error_slot,
            rejected: false,
        }
    }
}

impl<B> Body for RequestLimitBody<B>
where
    B: Body<Data = Bytes, Error = crate::AioductError>,
{
    type Data = Bytes;
    type Error = crate::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref()
                    && let Some(limit) = this.body_limit
                {
                    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
                    if this.seen.saturating_add(len) > *limit {
                        notify_rejection_once(
                            this.rejection_observer,
                            this.rejected,
                            RejectionReason::BodyLimit,
                        );
                        this.body_error_slot
                            .record(ErrorCode::HttpRequestBodySize(Some(*limit)));
                        return Poll::Ready(Some(Err(crate::AioductError::WasiHost(
                            WasiHostError::RequestBodyLimitExceeded { limit: *limit },
                        ))));
                    }
                    *this.seen = this.seen.saturating_add(len);
                }
                if let Some(trailers) = frame.trailers_ref()
                    && let Some(policy) = this.trailer_policy
                    && let Err(error) = policy.check(
                        trailers,
                        this.rejection_observer,
                        this.rejected,
                        this.body_error_slot,
                    )
                {
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

pin_project! {
    pub(crate) struct ResponseLimitBody<B> {
        #[pin]
        inner: B,
        body_limit: Option<u64>,
        header_limit: Option<usize>,
        seen: u64,
        rejection_observer: Option<RejectionObserver>,
        rejected: bool,
    }
}

impl<B> ResponseLimitBody<B> {
    pub(crate) fn new_policy(
        inner: B,
        body_limit: Option<u64>,
        header_limit: Option<usize>,
        rejection_observer: Option<RejectionObserver>,
    ) -> Self {
        Self {
            inner,
            body_limit,
            header_limit,
            seen: 0,
            rejection_observer,
            rejected: false,
        }
    }
}

impl<B> Body for ResponseLimitBody<B>
where
    B: Body<Data = Bytes, Error = ErrorCode>,
{
    type Data = Bytes;
    type Error = ErrorCode;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref()
                    && let Some(limit) = this.body_limit
                {
                    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
                    if this.seen.saturating_add(len) > *limit {
                        notify_rejection_once(
                            this.rejection_observer,
                            this.rejected,
                            RejectionReason::BodyLimit,
                        );
                        return Poll::Ready(Some(Err(ErrorCode::HttpResponseBodySize(Some(
                            *limit,
                        )))));
                    }
                    *this.seen = this.seen.saturating_add(len);
                }
                if let Some(trailers) = frame.trailers_ref()
                    && let Some(limit) = this.header_limit
                    && header_section_size(trailers) > *limit
                {
                    notify_rejection_once(
                        this.rejection_observer,
                        this.rejected,
                        RejectionReason::HeaderLimit,
                    );
                    return Poll::Ready(Some(Err(ErrorCode::HttpResponseTrailerSectionSize(
                        Some(limit_to_u32(*limit)),
                    ))));
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

pin_project! {
    pub(crate) struct DeadlineBody<B, R: crate::RuntimeCompletion> {
        #[pin]
        inner: B,
        clock: MonoClock,
        deadline: MonoTime,
        rejection_observer: Option<RejectionObserver>,
        rejected: bool,
        finished: bool,
        #[pin]
        timer: Option<SleepUntilMono<R>>,
    }
}

impl<B, R: crate::RuntimeCompletion> DeadlineBody<B, R> {
    pub(crate) fn new(
        inner: B,
        clock: MonoClock,
        deadline: MonoTime,
        rejection_observer: Option<RejectionObserver>,
    ) -> Self {
        clock.assert_runtime::<R>();
        Self {
            inner,
            clock,
            deadline,
            rejection_observer,
            rejected: false,
            finished: false,
            timer: None,
        }
    }
}

impl<B, R> Body for DeadlineBody<B, R>
where
    B: Body<Data = Bytes, Error = ErrorCode>,
    R: crate::RuntimeCompletion,
{
    type Data = Bytes;
    type Error = ErrorCode;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        if *this.finished {
            return Poll::Ready(None);
        }
        if this.clock.now() >= *this.deadline {
            *this.finished = true;
            this.timer.set(None);
            notify_rejection_once(
                this.rejection_observer,
                this.rejected,
                RejectionReason::Deadline,
            );
            return Poll::Ready(Some(Err(ErrorCode::HttpResponseTimeout)));
        }

        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(result) => {
                if result.is_none() || matches!(result, Some(Err(_))) || this.inner.is_end_stream()
                {
                    *this.finished = true;
                    this.timer.set(None);
                }
                if matches!(
                    result,
                    Some(Err(ErrorCode::HttpResponseTimeout
                        | ErrorCode::ConnectionReadTimeout
                        | ErrorCode::ConnectionWriteTimeout
                        | ErrorCode::ConnectionTimeout))
                ) && this.clock.now() >= *this.deadline
                {
                    notify_rejection_once(
                        this.rejection_observer,
                        this.rejected,
                        RejectionReason::Deadline,
                    );
                    return Poll::Ready(Some(Err(ErrorCode::HttpResponseTimeout)));
                }
                Poll::Ready(result)
            }
            Poll::Pending => {
                if this.timer.as_ref().get_ref().is_none() {
                    this.timer
                        .set(Some(this.clock.sleep_until::<R>(*this.deadline)));
                }
                if let Some(timer) = this.timer.as_mut().as_pin_mut()
                    && timer.poll(cx).is_ready()
                {
                    *this.finished = true;
                    this.timer.set(None);
                    notify_rejection_once(
                        this.rejection_observer,
                        this.rejected,
                        RejectionReason::Deadline,
                    );
                    return Poll::Ready(Some(Err(ErrorCode::HttpResponseTimeout)));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.finished
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}
