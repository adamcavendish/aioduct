use std::sync::Arc;
use std::time::Duration;

use ::wasmtime_wasi_http::DEFAULT_FORBIDDEN_HEADERS;
use ::wasmtime_wasi_http::Error as ErrorCode;
use ::wasmtime_wasi_http::p2::body::HyperOutgoingBody;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Uri};
use http_body::Body;

use super::body::{RequestBodyErrorSlot, map_forward_error_with_slot};
pub(crate) use super::policy_core::{
    DeniedHeaderPolicy, Origin, OriginRejection, header_section_size, is_sensitive_header_name,
    known_body_exceeds_limit, limit_to_u32,
};
use crate::core::time::MonoTime;

pub(crate) type RejectionObserver = Arc<dyn Fn(RejectionReason) + Send + Sync>;

impl From<OriginRejection> for WasiHostError {
    fn from(error: OriginRejection) -> Self {
        match error {
            OriginRejection::InvalidOrigin(message) => Self::InvalidOrigin(message),
            OriginRejection::UnsupportedScheme(scheme) => Self::UnsupportedScheme(scheme),
            OriginRejection::MissingAuthority => Self::MissingAuthority,
            OriginRejection::OriginMustNotContainPath => Self::OriginMustNotContainPath,
        }
    }
}

/// Exact-origin host policy for WASI HTTP requests.
#[derive(Clone)]
pub struct ExactOriginPolicy {
    origin: Origin,
    pub(crate) origin_uri: Uri,
    forbid_sensitive_headers: bool,
    denied_headers: DeniedHeaderPolicy,
    pub(crate) injected_headers: HeaderMap,
    pub(crate) header_limit: Option<usize>,
    pub(crate) body_limit: Option<u64>,
    pub(crate) lifetime: Option<Duration>,
    pub(crate) rejection_observer: Option<RejectionObserver>,
}

impl std::fmt::Debug for ExactOriginPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExactOriginPolicy")
            .field("origin_uri", &self.origin_uri)
            .field("forbid_sensitive_headers", &self.forbid_sensitive_headers)
            .field("injected_header_count", &self.injected_headers.len())
            .field("header_limit", &self.header_limit)
            .field("body_limit", &self.body_limit)
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

impl ExactOriginPolicy {
    /// Create a policy for one allowed origin, for example `https://api.local:8443`.
    pub fn new(origin: &str) -> Result<Self, crate::AioductError> {
        let (parsed, origin_uri) =
            Origin::parse_policy_origin(origin).map_err(WasiHostError::from)?;
        Ok(Self {
            origin: parsed,
            origin_uri,
            forbid_sensitive_headers: false,
            denied_headers: DeniedHeaderPolicy::default(),
            injected_headers: HeaderMap::new(),
            header_limit: None,
            body_limit: None,
            lifetime: None,
            rejection_observer: None,
        })
    }

    /// Forbid guest-supplied sensitive headers such as `authorization` and `cookie`.
    pub fn forbid_sensitive_headers(mut self) -> Self {
        self.forbid_sensitive_headers = true;
        self
    }

    /// Forbid one guest-supplied request header name.
    pub fn deny_header(mut self, name: HeaderName) -> Self {
        self.denied_headers.deny_name(name);
        self
    }

    /// Forbid multiple guest-supplied request header names.
    pub fn deny_headers<I>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = HeaderName>,
    {
        for name in names {
            self = self.deny_header(name);
        }
        self
    }

    /// Forbid guest-supplied request headers with an ASCII case-insensitive prefix.
    pub fn deny_header_prefix(mut self, prefix: &'static str) -> Self {
        self.denied_headers.deny_prefix(prefix);
        self
    }

    /// Forbid guest-supplied request headers matching any ASCII case-insensitive prefix.
    pub fn deny_header_prefixes<I>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = &'static str>,
    {
        for prefix in prefixes {
            self = self.deny_header_prefix(prefix);
        }
        self
    }

    /// Inject a host-owned header after request validation.
    pub fn inject_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.injected_headers.insert(name, value);
        self
    }

    /// Set the maximum request and response header section size in bytes.
    pub fn header_limit(mut self, limit: usize) -> Self {
        self.header_limit = Some(limit);
        self
    }

    /// Set the maximum request and response body size in bytes.
    pub fn body_limit(mut self, limit: u64) -> Self {
        self.body_limit = Some(limit);
        self
    }

    /// Set a host-wide lifetime budget anchored once in
    /// [`WasiHttpHostBuilder::build`](crate::wasmtime::WasiHttpHostBuilder::build)
    /// covering all HTTP exchanges serviced by that host (including guest CPU
    /// time elapsed before the first request).
    ///
    /// A [`Duration::ZERO`] lifetime is immediately expired once the host is
    /// built, rejecting the first request with [`RejectionReason::Deadline`].
    ///
    /// When testing with a virtual-clock runtime (such as
    /// `tokio::time::pause()`), call
    /// [`WasiHttpHostBuilder::build`](crate::wasmtime::WasiHttpHostBuilder::build)
    /// inside the entered paused runtime so the lifetime anchors on that
    /// runtime's clock. Leaving `lifetime` unset does not sample the clock at
    /// build time.
    pub fn lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = Some(lifetime);
        self
    }

    /// Observe redacted, low-cardinality host-side rejection reasons.
    pub fn on_rejection(
        mut self,
        observer: impl Fn(RejectionReason) + Send + Sync + 'static,
    ) -> Self {
        self.rejection_observer = Some(Arc::new(observer));
        self
    }

    pub(crate) fn validate_config(&self) -> Result<(), WasiHostError> {
        for name in self.injected_headers.keys() {
            if DEFAULT_FORBIDDEN_HEADERS.contains(name) {
                return Err(WasiHostError::InjectedForbiddenHeader(name.clone()));
            }
        }
        if let Some(prefix) = self.denied_headers.first_invalid_prefix() {
            return Err(WasiHostError::InvalidDeniedHeaderPrefix(prefix));
        }
        Ok(())
    }

    pub(crate) fn validate_origin(&self, uri: &Uri) -> Result<(), ErrorCode> {
        let request_origin = Origin::from_uri(uri).map_err(|_| ErrorCode::HttpRequestUriInvalid)?;
        if request_origin != self.origin {
            return Err(self.request_denied(RejectionReason::OriginMismatch));
        }
        Ok(())
    }

    pub(crate) fn check_request_headers(&self, headers: &HeaderMap) -> Result<(), ErrorCode> {
        for (name, value) in headers {
            if self.is_protected_request_header(name)
                || (self.forbid_sensitive_headers && value.is_sensitive())
            {
                return Err(self.request_denied(RejectionReason::ProtectedHeader));
            }
            if self.is_denied_request_header(name) {
                return Err(self.request_denied(RejectionReason::DeniedHeader));
            }
        }
        Ok(())
    }

    pub(crate) fn check_request_header_limit(&self, headers: &HeaderMap) -> Result<(), ErrorCode> {
        let Some(limit) = self.header_limit else {
            return Ok(());
        };
        if header_section_size(headers) > limit {
            self.notify_rejection(RejectionReason::HeaderLimit);
            return Err(ErrorCode::HttpRequestHeaderSectionSize(Some(limit_to_u32(
                limit,
            ))));
        }
        Ok(())
    }

    pub(crate) fn check_request_body_known_limit(
        &self,
        headers: &HeaderMap,
        body: &HyperOutgoingBody,
    ) -> Result<(), ErrorCode> {
        let Some(limit) = self.body_limit else {
            return Ok(());
        };
        let hint = body.size_hint();
        if known_body_exceeds_limit(headers, hint.lower(), hint.upper(), limit) {
            self.notify_rejection(RejectionReason::BodyLimit);
            return Err(ErrorCode::HttpRequestBodySize(Some(limit)));
        }

        Ok(())
    }

    pub(crate) fn check_response_header_limit(&self, headers: &HeaderMap) -> Result<(), ErrorCode> {
        let Some(limit) = self.header_limit else {
            return Ok(());
        };
        if header_section_size(headers) > limit {
            self.notify_rejection(RejectionReason::HeaderLimit);
            return Err(ErrorCode::HttpResponseHeaderSectionSize(Some(
                limit_to_u32(limit),
            )));
        }
        Ok(())
    }

    pub(crate) fn is_protected_request_header(&self, name: &HeaderName) -> bool {
        DEFAULT_FORBIDDEN_HEADERS.contains(name)
            || (self.forbid_sensitive_headers
                && (is_sensitive_header_name(name) || self.injected_headers.contains_key(name)))
    }

    pub(crate) fn is_denied_request_header(&self, name: &HeaderName) -> bool {
        self.denied_headers.contains(name)
    }

    pub(crate) fn request_denied(&self, reason: RejectionReason) -> ErrorCode {
        self.notify_rejection(reason);
        ErrorCode::HttpRequestDenied
    }

    fn notify_rejection(&self, reason: RejectionReason) {
        if let Some(observer) = &self.rejection_observer {
            observer(reason);
        }
    }

    pub(crate) fn deadline_remaining(
        &self,
        deadline: MonoTime,
        now: MonoTime,
    ) -> Result<Duration, ErrorCode> {
        if now >= deadline {
            self.notify_rejection(RejectionReason::Deadline);
            return Err(ErrorCode::HttpResponseTimeout);
        }
        Ok(deadline.saturating_duration_since(now))
    }

    pub(crate) fn map_forward_error(
        &self,
        error: crate::AioductError,
        body_error_slot: &RequestBodyErrorSlot,
        deadline_expired: bool,
    ) -> ErrorCode {
        map_forward_error_with_slot(error, body_error_slot, deadline_expired, || {
            self.notify_rejection(RejectionReason::Deadline);
        })
    }
}

/// WASI HTTP host setup and request body/trailer policy errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WasiHostError {
    /// No policy was configured.
    #[error("missing WASI HTTP host policy")]
    MissingPolicy,

    /// No default transport is available for the enabled feature set.
    #[error("missing WASI HTTP host transport")]
    MissingTransport,

    /// The origin string is not a valid URI.
    #[error("invalid origin: {0}")]
    InvalidOrigin(String),

    /// The origin scheme is not supported.
    #[error("origin scheme must be http or https, got {0}")]
    UnsupportedScheme(String),

    /// The origin is missing an authority.
    #[error("origin must include an authority")]
    MissingAuthority,

    /// Origins must not include path or query components.
    #[error("origin must not include a path or query")]
    OriginMustNotContainPath,

    /// A host-injected header is forbidden by WASI HTTP.
    #[error("injected header is forbidden by WASI HTTP: {0}")]
    InjectedForbiddenHeader(HeaderName),

    /// A denied header prefix is empty or not a valid HTTP header-name prefix.
    #[error("denied header prefix is invalid: {0}")]
    InvalidDeniedHeaderPrefix(&'static str),

    /// The local-runtime host transport worker thread could not be spawned.
    #[error("failed to start WASI HTTP local transport worker ({kind:?}): {message}")]
    WorkerThread {
        /// Standard I/O error kind reported when spawning the worker thread.
        kind: std::io::ErrorKind,
        /// Raw OS error code when reported by the platform.
        os_code: Option<i32>,
        /// Diagnostic detail from thread creation.
        message: String,
    },

    /// The local-runtime host transport worker exited before it was ready.
    #[error("WASI HTTP local transport worker exited during startup")]
    WorkerStartup,

    /// The local-runtime host transport worker channel closed unexpectedly.
    #[error("WASI HTTP local transport worker closed")]
    WorkerClosed,

    /// A streaming guest request body exceeded the configured byte limit.
    #[error("WASI request body exceeded limit {limit}")]
    RequestBodyLimitExceeded {
        /// Configured maximum request body size in bytes.
        limit: u64,
    },

    /// Guest request trailers contained a protected or sensitive header.
    #[error("WASI request trailers contained protected header")]
    RequestTrailerProtected,

    /// Guest request trailers contained a host-denied header.
    #[error("WASI request trailers contained denied header")]
    RequestTrailerDenied,

    /// Guest request trailers exceeded the configured header section byte limit.
    #[error("WASI request trailers exceeded header limit {limit}")]
    RequestTrailerHeaderLimit {
        /// Configured maximum header/trailer section size in bytes.
        limit: usize,
    },

    /// The guest outgoing request body stream reported a WASI HTTP error.
    #[error("WASI outgoing body error: {message}")]
    OutgoingBody {
        /// Diagnostic detail formatted from the guest body error code.
        message: String,
    },
}

/// Low-cardinality reason for a host-side request rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RejectionReason {
    /// The request URI did not match the allowed origin.
    OriginMismatch,
    /// The request tried to supply a protected or sensitive header.
    ProtectedHeader,
    /// The request tried to supply a host-denied header.
    DeniedHeader,
    /// The request or response exceeded the configured header limit.
    HeaderLimit,
    /// The request or response exceeded the configured body limit.
    BodyLimit,
    /// The host deadline expired.
    Deadline,
}

impl RejectionReason {
    /// Return a stable, low-cardinality string for diagnostics and metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OriginMismatch => "origin_mismatch",
            Self::ProtectedHeader => "protected_header",
            Self::DeniedHeader => "denied_header",
            Self::HeaderLimit => "header_limit",
            Self::BodyLimit => "body_limit",
            Self::Deadline => "deadline",
        }
    }
}

#[derive(Clone)]
pub(crate) struct RequestTrailerPolicy {
    forbid_sensitive_headers: bool,
    denied_headers: DeniedHeaderPolicy,
    pub(crate) injected_headers: HeaderMap,
    pub(crate) header_limit: Option<usize>,
}

impl RequestTrailerPolicy {
    pub(crate) fn from_policy(policy: &ExactOriginPolicy) -> Self {
        Self {
            forbid_sensitive_headers: policy.forbid_sensitive_headers,
            denied_headers: policy.denied_headers.clone(),
            injected_headers: policy.injected_headers.clone(),
            header_limit: policy.header_limit,
        }
    }

    pub(crate) fn check(
        &self,
        trailers: &HeaderMap,
        observer: &Option<RejectionObserver>,
        rejected: &mut bool,
        body_error_slot: &RequestBodyErrorSlot,
    ) -> Result<(), crate::AioductError> {
        for (name, value) in trailers {
            if DEFAULT_FORBIDDEN_HEADERS.contains(name)
                || self.injected_headers.contains_key(name)
                || (self.forbid_sensitive_headers
                    && (is_sensitive_header_name(name) || value.is_sensitive()))
            {
                notify_rejection_once(observer, rejected, RejectionReason::ProtectedHeader);
                body_error_slot.record(ErrorCode::HttpRequestDenied);
                return Err(crate::AioductError::WasiHost(
                    WasiHostError::RequestTrailerProtected,
                ));
            }
            if self.is_denied_request_header(name) {
                notify_rejection_once(observer, rejected, RejectionReason::DeniedHeader);
                body_error_slot.record(ErrorCode::HttpRequestDenied);
                return Err(crate::AioductError::WasiHost(
                    WasiHostError::RequestTrailerDenied,
                ));
            }
        }

        if let Some(limit) = self.header_limit
            && header_section_size(trailers) > limit
        {
            notify_rejection_once(observer, rejected, RejectionReason::HeaderLimit);
            body_error_slot.record(ErrorCode::HttpRequestTrailerSectionSize(Some(
                limit_to_u32(limit),
            )));
            return Err(crate::AioductError::WasiHost(
                WasiHostError::RequestTrailerHeaderLimit { limit },
            ));
        }

        Ok(())
    }

    pub(crate) fn is_denied_request_header(&self, name: &HeaderName) -> bool {
        self.denied_headers.contains(name)
    }
}

pub(crate) fn notify_rejection_once(
    observer: &Option<RejectionObserver>,
    rejected: &mut bool,
    reason: RejectionReason,
) {
    if *rejected {
        return;
    }
    *rejected = true;
    if let Some(observer) = observer {
        observer(reason);
    }
}
