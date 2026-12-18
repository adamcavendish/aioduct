use std::error::Error as StdError;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Instant;

use ::wasmtime_wasi_http::Error as ErrorCode;
use bytes::Bytes;
use http_body::{Body, Frame};
use pin_project_lite::pin_project;

use super::policy::{
    ExactOriginPolicy, RejectionObserver, RejectionReason, RequestTrailerPolicy,
    RequestTrailerPolicyError, header_section_size, limit_to_u32, notify_rejection_once,
};

pub(crate) fn map_wasi_body_error(code: ErrorCode) -> crate::AioductError {
    crate::AioductError::Other(Box::new(WasiOutgoingBodyError {
        code: Mutex::new(Some(code)),
    }))
}

pub(crate) fn map_aioduct_error(error: crate::AioductError) -> ErrorCode {
    if let Some(code) = timeout_code_from_aioduct_error(&error) {
        return code;
    }
    if let Some(code) = request_trailer_policy_error_code_from_error(&error) {
        return code;
    }

    match error {
        crate::AioductError::InvalidUrl(_) => ErrorCode::HttpRequestUriInvalid,
        crate::AioductError::HttpsOnly(_) => ErrorCode::HttpRequestDenied,
        crate::AioductError::Tls(_) => ErrorCode::TlsProtocolError,
        crate::AioductError::Hyper(error) => {
            if let Some(code) = request_trailer_policy_error_code_from_error(&error) {
                code
            } else if let Some(limit) = request_body_limit_from_error(&error) {
                ErrorCode::HttpRequestBodySize(Some(limit))
            } else if let Some(code) = wasi_body_error_from_error(&error) {
                code
            } else {
                ErrorCode::HttpProtocolError
            }
        }
        crate::AioductError::PoolLimit { .. } | crate::AioductError::PoolWaitTimeout => {
            ErrorCode::ConnectionLimitReached
        }
        crate::AioductError::Io(error) => io_error_code(&error),
        crate::AioductError::EndpointDiscovery { kind, .. } => endpoint_discovery_error_code(kind),
        #[cfg(any(
            all(feature = "dns", not(target_arch = "wasm32")),
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        crate::AioductError::Dns(error) => dns_error_code(&error),
        crate::AioductError::Other(source) => {
            if let Some(code) = request_trailer_policy_error_code_from_error(source.as_ref()) {
                code
            } else if let Some(limit) = request_body_limit_from_error(source.as_ref()) {
                ErrorCode::HttpRequestBodySize(Some(limit))
            } else if let Some(code) = wasi_body_error_from_error(source.as_ref()) {
                code
            } else {
                ErrorCode::InternalError(Some("transport".into()))
            }
        }
        crate::AioductError::Context { source, .. } => {
            if let Some(error) = source.downcast_ref::<std::io::Error>() {
                io_error_code(error)
            } else if let Some(inner) = source.downcast_ref::<crate::AioductError>() {
                #[cfg(any(
                    all(feature = "dns", not(target_arch = "wasm32")),
                    feature = "__fuzz",
                    all(test, not(target_arch = "wasm32"))
                ))]
                if let Some(dns_err) = inner.dns() {
                    return dns_error_code(dns_err);
                }
                if let Some(kind) = endpoint_discovery_kind(inner) {
                    return endpoint_discovery_error_code(kind);
                }
                ErrorCode::DestinationUnavailable
            } else {
                ErrorCode::DestinationUnavailable
            }
        }
        _ => ErrorCode::InternalError(Some("transport".into())),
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
        crate::AioductError::Hyper(error) => timeout_code_from_error(error),
        crate::AioductError::Other(source) => timeout_code_from_error(source.as_ref()),
        crate::AioductError::Context { source, .. } => timeout_code_from_error(source.as_ref()),
        _ => None,
    }
}

fn timeout_code_from_error(error: &(dyn StdError + 'static)) -> Option<ErrorCode> {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(error) = error.downcast_ref::<crate::AioductError>()
            && let Some(code) = timeout_code_from_aioduct_error(error)
        {
            return Some(code);
        }
        if let Some(error) = error.downcast_ref::<std::io::Error>()
            && error.kind() == std::io::ErrorKind::TimedOut
        {
            return Some(ErrorCode::ConnectionTimeout);
        }
        current = error.source();
    }
    None
}

fn endpoint_discovery_kind(
    error: &crate::AioductError,
) -> Option<crate::EndpointDiscoveryErrorKind> {
    let mut current = Some(error);
    while let Some(err) = current {
        if let crate::AioductError::EndpointDiscovery { kind, .. } = err {
            return Some(*kind);
        }
        current = err.inner();
    }
    None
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
fn dns_error_code(error: &crate::dns::DnsError) -> ErrorCode {
    use crate::dns::DnsError;

    match error.leaf_failure() {
        DnsError::TimedOut
        | DnsError::Connect {
            kind: std::io::ErrorKind::TimedOut,
            ..
        }
        | DnsError::Io {
            kind: std::io::ErrorKind::TimedOut,
            ..
        } => ErrorCode::DnsTimeout,
        DnsError::NoNameServers
        | DnsError::InvalidServerTarget { .. }
        | DnsError::ForbiddenDotPort { .. }
        | DnsError::UnsupportedTransport => ErrorCode::ConfigurationError,
        DnsError::Entropy { .. } => ErrorCode::InternalError(Some("dns entropy".to_owned())),
        DnsError::ServerRcode { rcode } => ErrorCode::DnsError {
            rcode: crate::dns::error::rcode_name(*rcode).map(str::to_owned),
            // WASI `dns-error-payload.info-code` is the RFC 8914 Extended DNS
            // Error registry, NOT the numeric DNS RCODE.
            info_code: None,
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

fn io_error_code(error: &std::io::Error) -> ErrorCode {
    match error.kind() {
        std::io::ErrorKind::ConnectionRefused => ErrorCode::ConnectionRefused,
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe => {
            ErrorCode::ConnectionTerminated
        }
        std::io::ErrorKind::TimedOut => ErrorCode::ConnectionTimeout,
        std::io::ErrorKind::NotFound => ErrorCode::DestinationNotFound,
        _ => ErrorCode::DestinationUnavailable,
    }
}

pub(crate) fn request_body_limit_from_error(error: &(dyn StdError + 'static)) -> Option<u64> {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(limit) = error.downcast_ref::<RequestBodyLimitExceeded>() {
            return Some(limit.limit);
        }
        if let Some(crate::AioductError::Other(source)) =
            error.downcast_ref::<crate::AioductError>()
            && let Some(limit) = source.downcast_ref::<RequestBodyLimitExceeded>()
        {
            return Some(limit.limit);
        }
        current = error.source();
    }
    None
}

fn request_trailer_policy_error_code_from_error(
    error: &(dyn StdError + 'static),
) -> Option<ErrorCode> {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(error) = error.downcast_ref::<RequestTrailerPolicyError>() {
            return Some(error.to_error_code());
        }
        if let Some(crate::AioductError::Other(source)) =
            error.downcast_ref::<crate::AioductError>()
            && let Some(error) = source.downcast_ref::<RequestTrailerPolicyError>()
        {
            return Some(error.to_error_code());
        }
        current = error.source();
    }
    None
}

fn wasi_body_error_from_error(error: &(dyn StdError + 'static)) -> Option<ErrorCode> {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(error) = error.downcast_ref::<WasiOutgoingBodyError>() {
            return error.take_code();
        }
        if let Some(crate::AioductError::Other(source)) =
            error.downcast_ref::<crate::AioductError>()
            && let Some(error) = source.downcast_ref::<WasiOutgoingBodyError>()
        {
            return error.take_code();
        }
        current = error.source();
    }
    None
}

#[derive(Debug)]
struct WasiOutgoingBodyError {
    // The shared Wasmtime error can own I/O errors and is no longer Clone.
    // Recovery consumes the enclosing aioduct error but traverses its sources
    // by reference, so move the original error out exactly once.
    code: Mutex<Option<ErrorCode>>,
}

impl WasiOutgoingBodyError {
    fn take_code(&self) -> Option<ErrorCode> {
        self.code
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

impl fmt::Display for WasiOutgoingBodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WASI outgoing body error: {:?}", self.code)
    }
}

impl std::error::Error for WasiOutgoingBodyError {}

#[derive(Debug)]
struct RequestBodyLimitExceeded {
    limit: u64,
}

impl fmt::Display for RequestBodyLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WASI request body exceeded limit {}", self.limit)
    }
}

impl std::error::Error for RequestBodyLimitExceeded {}

pin_project! {
    pub(crate) struct RequestLimitBody<B> {
        #[pin]
        inner: B,
        body_limit: Option<u64>,
        seen: u64,
        trailer_policy: Option<RequestTrailerPolicy>,
        rejection_observer: Option<RejectionObserver>,
        rejected: bool,
    }
}

impl<B> RequestLimitBody<B> {
    pub(crate) fn new_policy(
        inner: B,
        body_limit: Option<u64>,
        policy: &ExactOriginPolicy,
    ) -> Self {
        Self {
            inner,
            body_limit,
            seen: 0,
            trailer_policy: Some(RequestTrailerPolicy::from_policy(policy)),
            rejection_observer: policy.rejection_observer.clone(),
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
                        return Poll::Ready(Some(Err(crate::AioductError::Other(Box::new(
                            RequestBodyLimitExceeded { limit: *limit },
                        )))));
                    }
                    *this.seen = this.seen.saturating_add(len);
                }
                if let Some(trailers) = frame.trailers_ref()
                    && let Some(policy) = this.trailer_policy
                    && let Err(error) =
                        policy.check(trailers, this.rejection_observer, this.rejected)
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
        deadline: Instant,
        rejection_observer: Option<RejectionObserver>,
        rejected: bool,
        #[pin]
        timer: Option<crate::runtime::time::SleepUntil<R>>,
    }
}

impl<B, R: crate::RuntimeCompletion> DeadlineBody<B, R> {
    pub(crate) fn new(
        inner: B,
        deadline: Instant,
        rejection_observer: Option<RejectionObserver>,
    ) -> Self {
        Self {
            inner,
            deadline,
            rejection_observer,
            rejected: false,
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
        if R::now() >= *this.deadline {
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
                if result.is_none() || matches!(result, Some(Err(_))) {
                    this.timer.set(None);
                }
                Poll::Ready(result)
            }
            Poll::Pending => {
                if this.timer.as_ref().get_ref().is_none() {
                    this.timer
                        .set(Some(crate::runtime::time::SleepUntil::new(*this.deadline)));
                }
                if let Some(timer) = this.timer.as_mut().as_pin_mut()
                    && timer.poll(cx).is_ready()
                {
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
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}
